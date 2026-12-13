use crate::classify::{DirectoryScan, directory_scan};
use crate::disk::XdgDirs;
use crate::model::{ScanProgress, SystemHint};
use crate::scanner::{
    MAX_DEPTH, NO_PARENT, NodeSink, RawNode, SumAcc, expand_pool, io_pool, path_display_name,
};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::UNIX_EPOCH;

fn meta_mtime(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

struct Walk<'a> {
    exclude: Option<&'a Path>,
    xdg: &'a XdgDirs,
    sink: &'a NodeSink,
    progress: &'a ScanProgress,
}

impl Walk<'_> {
    fn visit<'s>(
        &'s self,
        scope: &rayon::Scope<'s>,
        path: PathBuf,
        id: usize,
        parent: usize,
        depth: usize,
    ) {
        if self.exclude == Some(&path) {
            return;
        }
        let progress = self.progress;
        let mut node = RawNode::placeholder(id, parent, path_display_name(&path), path, true);
        if progress.is_cancelled() {
            return self.sink.push(node);
        }
        let Ok(meta) = fs::symlink_metadata(&node.path) else {
            progress.skipped.fetch_add(1, Ordering::Relaxed);
            node.is_dir = false;
            return self.sink.push(node);
        };
        node.mtime_secs = meta_mtime(&meta);
        let file_type = meta.file_type();
        if file_type.is_symlink() || !file_type.is_dir() {
            progress.files.fetch_add(1, Ordering::Relaxed);
            progress.bytes.fetch_add(meta.len(), Ordering::Relaxed);
            node.is_dir = false;
            node.is_symlink = file_type.is_symlink();
            node.size = meta.len();
            node.file_count = 1;
            return self.sink.push(node);
        }
        let mode = directory_scan(
            &node.path,
            depth,
            self.xdg,
            self.exclude,
            self.sink.browsing(),
        );
        if mode == DirectoryScan::Summarize {
            let total = Arc::new(SumAcc::default());
            node.summarize_into(&total);
            let path = node.path.clone();
            self.sink.push(node);
            return self.sum(scope, path, total, depth);
        }
        progress.dirs.fetch_add(1, Ordering::Relaxed);
        if depth >= MAX_DEPTH {
            return self.sink.push(node);
        }
        let Ok(entries) = fs::read_dir(&node.path) else {
            progress.skipped.fetch_add(1, Ordering::Relaxed);
            return self.sink.push(node);
        };

        let mut subdirs = Vec::new();
        let mut files = Vec::new();
        for entry in entries.flatten() {
            let Ok(entry_type) = entry.file_type() else {
                continue;
            };
            if entry_type.is_dir() && !entry_type.is_symlink() {
                subdirs.push(entry.path());
                continue;
            }
            if mode == DirectoryScan::CacheListing && entry_type.is_symlink() {
                node.file_count += 1;
                continue;
            }
            let Ok(entry_meta) = entry.metadata() else {
                continue;
            };
            let mtime = meta_mtime(&entry_meta);
            node.mtime_secs = node.mtime_secs.max(mtime);
            node.size = node.size.saturating_add(entry_meta.len());
            node.file_count += 1;
            if mode == DirectoryScan::CacheListing {
                continue;
            }
            files.push(RawNode::file(
                id,
                entry.file_name().to_string_lossy().into_owned(),
                entry.path(),
                entry_meta.len(),
                mtime,
                entry_type.is_symlink(),
            ));
        }
        progress.files.fetch_add(node.file_count, Ordering::Relaxed);
        progress.bytes.fetch_add(node.size, Ordering::Relaxed);
        if mode == DirectoryScan::CacheListing && !self.sink.reserve_cache_rows(subdirs.len()) {
            let total = Arc::new(SumAcc::default());
            total.add(node.size, node.file_count, node.mtime_secs);
            node.summarize_into(&total);
            self.sink.push(node);
            for sub in subdirs {
                let total = Arc::clone(&total);
                scope.spawn(move |scope| self.sum(scope, sub, total, depth + 1));
            }
            return;
        }
        node.partial_files = mode == DirectoryScan::CacheListing && node.file_count > 0;
        self.sink.push_with_files(node, files);

        let first_id = self.sink.reserve_ids(subdirs.len());
        for (offset, sub) in subdirs.into_iter().enumerate() {
            scope.spawn(move |scope| self.visit(scope, sub, first_id + offset, id, depth + 1));
        }
    }

    fn sum<'s>(
        &'s self,
        scope: &rayon::Scope<'s>,
        path: PathBuf,
        total: Arc<SumAcc>,
        depth: usize,
    ) {
        let progress = self.progress;
        if progress.is_cancelled() || depth >= MAX_DEPTH {
            return;
        }
        let Ok(entries) = fs::read_dir(&path) else {
            progress.skipped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let mut bytes = 0u64;
        let mut files = 0u64;
        let mut newest_mtime = 0i64;
        for entry in entries.flatten() {
            let Ok(entry_type) = entry.file_type() else {
                continue;
            };
            if entry_type.is_symlink() {
                files += 1;
            } else if entry_type.is_dir() {
                let total = Arc::clone(&total);
                let sub = entry.path();
                scope.spawn(move |scope| self.sum(scope, sub, total, depth + 1));
            } else if let Ok(meta) = entry.metadata() {
                newest_mtime = newest_mtime.max(meta_mtime(&meta));
                bytes = bytes.saturating_add(meta.len());
                files += 1;
            }
        }
        progress.dirs.fetch_add(1, Ordering::Relaxed);
        progress.files.fetch_add(files, Ordering::Relaxed);
        progress.bytes.fetch_add(bytes, Ordering::Relaxed);
        total.add(bytes, files, newest_mtime);
    }
}

pub(crate) fn scan(
    scan_path: &Path,
    xdg: &XdgDirs,
    sink: &NodeSink,
    root_id: usize,
    progress: &ScanProgress,
    _include_system: bool,
    exclude: Option<&Path>,
) -> Vec<SystemHint> {
    let walk = Walk {
        exclude,
        xdg,
        sink,
        progress,
    };
    io_pool().install(|| {
        rayon::scope(|scope| walk.visit(scope, scan_path.to_path_buf(), root_id, NO_PARENT, 0));
    });
    Vec::new()
}

pub(crate) fn expand(
    path: &Path,
    parent_id: usize,
    known_names: Option<&HashSet<String>>,
    sink: &NodeSink,
    progress: &ScanProgress,
) -> bool {
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };
    let was_summarized = known_names.is_none();
    let xdg = XdgDirs::from_home(PathBuf::new());
    let walk = Walk {
        exclude: None,
        xdg: &xdg,
        sink,
        progress,
    };
    expand_pool().install(|| {
        rayon::scope(|scope| {
            for entry in entries.flatten() {
                if progress.is_cancelled() {
                    break;
                }
                let Ok(entry_type) = entry.file_type() else {
                    continue;
                };
                let name = entry.file_name().to_string_lossy().into_owned();
                if entry_type.is_dir() && !entry_type.is_symlink() {
                    if !was_summarized {
                        continue;
                    }
                    let total = Arc::new(SumAcc::default());
                    let mut node = RawNode::placeholder(
                        sink.reserve_ids(1),
                        parent_id,
                        name,
                        entry.path(),
                        true,
                    );
                    node.summarize_into(&total);
                    sink.push(node);
                    let walk = &walk;
                    scope.spawn(move |scope| walk.sum(scope, entry.path(), total, 1));
                } else if known_names.is_none_or(|known| !known.contains(&name))
                    && let Ok(meta) = entry.metadata()
                {
                    let mut node = RawNode::file(
                        parent_id,
                        name,
                        entry.path(),
                        meta.len(),
                        meta_mtime(&meta),
                        entry_type.is_symlink(),
                    );
                    node.id = sink.reserve_ids(1);
                    sink.push(node);
                }
            }
        });
    });
    true
}
