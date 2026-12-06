use crate::classify::{
    category_for_top_home_entry, classify_path, is_agent_container_name, is_opaque_fast_sum,
    is_protected, system_hint_targets, system_reason,
};
use crate::disk::{XdgDirs, query_disk_stats};
use crate::format::now_epoch_secs;
use crate::model::{Category, DirTree, Node, NodeId, ScanProgress, SystemHint, Verdict};
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

const HARDLINK_SHARDS: usize = 256;
const MAX_DEPTH: usize = 64;

struct HardlinkSet {
    shards: Vec<Mutex<HashSet<(u64, u64)>>>,
}

impl HardlinkSet {
    fn new() -> Self {
        let mut shards = Vec::with_capacity(HARDLINK_SHARDS);
        for _ in 0..HARDLINK_SHARDS {
            shards.push(Mutex::new(HashSet::new()));
        }
        Self { shards }
    }

    fn insert(&self, dev: u64, ino: u64) -> bool {
        let idx = (ino.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as usize;
        let mut guard = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        guard.insert((dev, ino))
    }
}

#[derive(Default, Clone, Copy)]
struct FastSum {
    bytes: u64,
    files: u64,
    newest_mtime: i64,
}

struct TempNode {
    name: String,
    path: PathBuf,
    size: u64,
    file_count: u64,
    is_dir: bool,
    is_symlink: bool,
    summarized: bool,
    mtime_secs: i64,
    children: Vec<TempNode>,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub path: Option<PathBuf>,
    pub include_system: bool,
}

pub fn scan(opts: &ScanOptions, progress: Arc<ScanProgress>) -> DirTree {
    let xdg = XdgDirs::detect();
    let now_secs = now_epoch_secs();
    let single_path_mode = opts.path.is_some();
    let scan_path = opts
        .path
        .clone()
        .unwrap_or_else(|| xdg.home.clone());
    let scan_path = fs::canonicalize(&scan_path).unwrap_or(scan_path);
    let disk = query_disk_stats(&scan_path);

    let root_dev = fs::symlink_metadata(&scan_path)
        .map(|m| metadata_dev(&m))
        .unwrap_or(0);
    let hardlinks = HardlinkSet::new();

    let (temp_root, system_hints) = if !single_path_mode && opts.include_system {
        rayon::join(
            || scan_dir_node(&scan_path, root_dev, 0, &xdg, &hardlinks, &progress),
            || scan_system_hints(&progress),
        )
    } else {
        (
            scan_dir_node(&scan_path, root_dev, 0, &xdg, &hardlinks, &progress),
            Vec::new(),
        )
    };

    let mut nodes = Vec::new();
    let root_id = flatten_tree(temp_root, None, &xdg, now_secs, &mut nodes);

    let category_roots = build_category_roots(&nodes, root_id, single_path_mode, &xdg);
    let quick_clean = collect_quick_clean(&nodes, root_id, &xdg);

    DirTree {
        root: root_id,
        scan_path,
        home_path: xdg.home,
        single_path_mode,
        nodes,
        category_roots,
        quick_clean,
        system_hints,
        disk,
        elapsed: progress.started_at.elapsed(),
        skipped_entries: progress.skipped.load(Ordering::Relaxed),
        now_secs,
    }
}

pub fn expand_summarized_node(tree: &mut DirTree, id: NodeId) {
    if !tree.nodes[id.0].summarized || !tree.nodes[id.0].is_dir || tree.nodes[id.0].deleted {
        return;
    }
    let path = tree.nodes[id.0].path.clone();
    let xdg = XdgDirs::from_home(tree.home_path.clone());
    let now_secs = tree.now_secs;
    let progress = ScanProgress::new();
    let hardlinks = HardlinkSet::new();
    let root_dev = fs::symlink_metadata(&path)
        .map(|m| metadata_dev(&m))
        .unwrap_or(0);

    let Ok(rd) = fs::read_dir(&path) else {
        tree.nodes[id.0].summarized = false;
        return;
    };
    let mut subdirs = Vec::new();
    let mut direct_children = Vec::new();
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let child_path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if ft.is_dir() && !ft.is_symlink() {
            subdirs.push((name, child_path));
        } else if let Ok(meta) = entry.metadata() {
            let size = if ft.is_symlink() {
                allocated_bytes(&meta)
            } else if is_duplicate_hardlink(&meta, metadata_dev(&meta), &hardlinks) {
                0
            } else {
                allocated_bytes(&meta)
            };
            direct_children.push(TempNode {
                name,
                path: child_path,
                size,
                file_count: 1,
                is_dir: false,
                is_symlink: ft.is_symlink(),
                summarized: false,
                mtime_secs: meta_mtime(&meta),
                children: Vec::new(),
            });
        }
    }

    let dir_children: Vec<TempNode> = subdirs
        .into_par_iter()
        .map(|(name, child_path)| {
            let sum = sum_dir_fast_entries(&child_path, root_dev, 1, &hardlinks, &progress);
            TempNode {
                name,
                path: child_path,
                size: sum.bytes,
                file_count: sum.files,
                is_dir: true,
                is_symlink: false,
                summarized: true,
                mtime_secs: sum.newest_mtime,
                children: Vec::new(),
            }
        })
        .collect();

    direct_children.extend(dir_children);
    direct_children.sort_unstable_by(|a, b| b.size.cmp(&a.size));

    let mut child_ids = Vec::with_capacity(direct_children.len());
    for child in direct_children {
        let cid = flatten_tree(child, Some(id), &xdg, now_secs, &mut tree.nodes);
        child_ids.push(cid);
    }
    tree.nodes[id.0].children = child_ids;
    tree.nodes[id.0].summarized = false;
}

fn scan_dir_node(
    path: &Path,
    root_dev: u64,
    depth: usize,
    xdg: &XdgDirs,
    hardlinks: &HardlinkSet,
    progress: &ScanProgress,
) -> TempNode {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());

    if progress.is_cancelled() {
        return empty_node(name, path.to_path_buf(), true);
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => {
            progress.skipped.fetch_add(1, Ordering::Relaxed);
            return empty_node(name, path.to_path_buf(), false);
        }
    };

    let mtime_secs = meta_mtime(&meta);
    let ft = meta.file_type();
    if ft.is_symlink() {
        let size = allocated_bytes(&meta);
        progress.files.fetch_add(1, Ordering::Relaxed);
        return TempNode {
            name,
            path: path.to_path_buf(),
            size,
            file_count: 1,
            is_dir: false,
            is_symlink: true,
            summarized: false,
            mtime_secs,
            children: Vec::new(),
        };
    }

    let dev = metadata_dev(&meta);
    if depth > 0 && root_dev != 0 && dev != root_dev {
        return empty_node(name, path.to_path_buf(), ft.is_dir());
    }

    if !ft.is_dir() {
        let size = if is_duplicate_hardlink(&meta, dev, hardlinks) {
            0
        } else {
            allocated_bytes(&meta)
        };
        progress.files.fetch_add(1, Ordering::Relaxed);
        progress.bytes.fetch_add(size, Ordering::Relaxed);
        return TempNode {
            name,
            path: path.to_path_buf(),
            size,
            file_count: 1,
            is_dir: false,
            is_symlink: false,
            summarized: false,
            mtime_secs,
            children: Vec::new(),
        };
    }

    if depth > 0 && is_opaque_fast_sum(path, xdg) {
        let sum = sum_dir_fast_entries(path, root_dev, depth, hardlinks, progress);
        return TempNode {
            name,
            path: path.to_path_buf(),
            size: sum.bytes,
            file_count: sum.files,
            is_dir: true,
            is_symlink: false,
            summarized: true,
            mtime_secs: sum.newest_mtime.max(mtime_secs),
            children: Vec::new(),
        };
    }

    progress.dirs.fetch_add(1, Ordering::Relaxed);
    if depth >= MAX_DEPTH {
        return empty_node(name, path.to_path_buf(), true);
    }

    let rd = match fs::read_dir(path) {
        Ok(rd) => rd,
        Err(_) => {
            progress.skipped.fetch_add(1, Ordering::Relaxed);
            return empty_node(name, path.to_path_buf(), true);
        }
    };

    let mut subdirs = Vec::new();
    let mut children = Vec::new();
    let mut local_bytes = 0u64;
    let mut local_files = 0u64;
    let mut local_skipped = 0u64;
    let mut newest_mtime = mtime_secs;

    for entry_res in rd {
        let Ok(entry) = entry_res else {
            local_skipped += 1;
            continue;
        };
        let Ok(eft) = entry.file_type() else {
            local_skipped += 1;
            continue;
        };
        if eft.is_dir() && !eft.is_symlink() {
            subdirs.push(entry.path());
            continue;
        }
        let Ok(emeta) = entry.metadata() else {
            local_skipped += 1;
            continue;
        };
        let emtime = meta_mtime(&emeta);
        if emtime > newest_mtime {
            newest_mtime = emtime;
        }
        let size = if eft.is_symlink() {
            allocated_bytes(&emeta)
        } else {
            let edev = metadata_dev(&emeta);
            if root_dev != 0 && edev != root_dev {
                0
            } else if is_duplicate_hardlink(&emeta, edev, hardlinks) {
                0
            } else {
                allocated_bytes(&emeta)
            }
        };
        local_bytes = local_bytes.saturating_add(size);
        local_files += 1;
        children.push(TempNode {
            name: entry.file_name().to_string_lossy().into_owned(),
            path: entry.path(),
            size,
            file_count: 1,
            is_dir: false,
            is_symlink: eft.is_symlink(),
            summarized: false,
            mtime_secs: emtime,
            children: Vec::new(),
        });
    }

    if local_files > 0 {
        progress.files.fetch_add(local_files, Ordering::Relaxed);
    }
    if local_bytes > 0 {
        progress.bytes.fetch_add(local_bytes, Ordering::Relaxed);
    }
    if local_skipped > 0 {
        progress.skipped.fetch_add(local_skipped, Ordering::Relaxed);
    }

    let dir_nodes: Vec<TempNode> = if subdirs.len() >= 2 && depth <= 32 {
        subdirs
            .into_par_iter()
            .map(|sub| scan_dir_node(&sub, root_dev, depth + 1, xdg, hardlinks, progress))
            .collect()
    } else {
        subdirs
            .into_iter()
            .map(|sub| scan_dir_node(&sub, root_dev, depth + 1, xdg, hardlinks, progress))
            .collect()
    };

    let mut total_size = local_bytes;
    let mut total_files = local_files;
    for d in dir_nodes {
        total_size = total_size.saturating_add(d.size);
        total_files = total_files.saturating_add(d.file_count);
        if d.mtime_secs > newest_mtime {
            newest_mtime = d.mtime_secs;
        }
        children.push(d);
    }
    children.sort_unstable_by(|a, b| b.size.cmp(&a.size));

    TempNode {
        name,
        path: path.to_path_buf(),
        size: total_size,
        file_count: total_files,
        is_dir: true,
        is_symlink: false,
        summarized: false,
        mtime_secs: newest_mtime,
        children,
    }
}

fn sum_dir_fast_entries(
    path: &Path,
    root_dev: u64,
    depth: usize,
    hardlinks: &HardlinkSet,
    progress: &ScanProgress,
) -> FastSum {
    if progress.is_cancelled() || depth >= MAX_DEPTH {
        return FastSum::default();
    }
    let Ok(rd) = fs::read_dir(path) else {
        progress.skipped.fetch_add(1, Ordering::Relaxed);
        return FastSum::default();
    };

    let mut local_bytes = 0u64;
    let mut local_files = 0u64;
    let mut local_skipped = 0u64;
    let mut newest_mtime = 0i64;
    let mut subdirs = Vec::new();

    for entry_res in rd {
        let Ok(entry) = entry_res else {
            local_skipped += 1;
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            local_skipped += 1;
            continue;
        };
        if ft.is_symlink() {
            local_files += 1;
            continue;
        }
        if ft.is_dir() {
            if let Ok(meta) = entry.metadata() {
                let dev = metadata_dev(&meta);
                if root_dev == 0 || dev == root_dev {
                    let m = meta_mtime(&meta);
                    if m > newest_mtime {
                        newest_mtime = m;
                    }
                    subdirs.push(entry.path());
                }
            }
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            local_skipped += 1;
            continue;
        };
        let dev = metadata_dev(&meta);
        let m = meta_mtime(&meta);
        if m > newest_mtime {
            newest_mtime = m;
        }
        if !is_duplicate_hardlink(&meta, dev, hardlinks) {
            local_bytes = local_bytes.saturating_add(allocated_bytes(&meta));
        }
        local_files += 1;
    }

    progress.dirs.fetch_add(1, Ordering::Relaxed);
    if local_files > 0 {
        progress.files.fetch_add(local_files, Ordering::Relaxed);
    }
    if local_bytes > 0 {
        progress.bytes.fetch_add(local_bytes, Ordering::Relaxed);
    }
    if local_skipped > 0 {
        progress.skipped.fetch_add(local_skipped, Ordering::Relaxed);
    }

    let sub_sum = if subdirs.len() >= 2 && depth <= 32 {
        subdirs
            .into_par_iter()
            .map(|sub| sum_dir_fast_entries(&sub, root_dev, depth + 1, hardlinks, progress))
            .reduce(FastSum::default, |a, b| FastSum {
                bytes: a.bytes.saturating_add(b.bytes),
                files: a.files.saturating_add(b.files),
                newest_mtime: a.newest_mtime.max(b.newest_mtime),
            })
    } else {
        let mut acc = FastSum::default();
        for sub in subdirs {
            let s = sum_dir_fast_entries(&sub, root_dev, depth + 1, hardlinks, progress);
            acc.bytes = acc.bytes.saturating_add(s.bytes);
            acc.files = acc.files.saturating_add(s.files);
            acc.newest_mtime = acc.newest_mtime.max(s.newest_mtime);
        }
        acc
    };

    FastSum {
        bytes: local_bytes.saturating_add(sub_sum.bytes),
        files: local_files.saturating_add(sub_sum.files),
        newest_mtime: newest_mtime.max(sub_sum.newest_mtime),
    }
}

fn scan_system_hints(progress: &ScanProgress) -> Vec<SystemHint> {
    let dummy_progress = ScanProgress::new();
    let mut hints: Vec<SystemHint> = system_hint_targets()
        .par_iter()
        .filter_map(|&raw| {
            if progress.is_cancelled() {
                return None;
            }
            let p = Path::new(raw);
            let meta = fs::symlink_metadata(p).ok()?;
            let dev = metadata_dev(&meta);
            let hl = HardlinkSet::new();
            let sum = sum_dir_fast_entries(p, dev, 0, &hl, &dummy_progress);
            if sum.bytes == 0 {
                return None;
            }
            Some(SystemHint {
                path: p.to_path_buf(),
                size: sum.bytes,
                reason: system_reason(raw).unwrap_or("system data").to_string(),
            })
        })
        .collect();
    hints.sort_unstable_by(|a, b| b.size.cmp(&a.size));
    hints
}

fn empty_node(name: String, path: PathBuf, is_dir: bool) -> TempNode {
    TempNode {
        name,
        path,
        size: 0,
        file_count: 0,
        is_dir,
        is_symlink: false,
        summarized: false,
        mtime_secs: 0,
        children: Vec::new(),
    }
}

fn flatten_tree(
    temp: TempNode,
    parent: Option<NodeId>,
    xdg: &XdgDirs,
    now_secs: i64,
    nodes: &mut Vec<Node>,
) -> NodeId {
    let id = NodeId(nodes.len());
    let class = classify_path(
        &temp.path,
        temp.is_dir,
        temp.is_symlink,
        temp.mtime_secs,
        now_secs,
        xdg,
    );
    let category = category_for_top_home_entry(&temp.path, xdg);

    nodes.push(Node {
        id,
        parent,
        name: temp.name,
        path: temp.path,
        size: temp.size,
        file_count: temp.file_count,
        is_dir: temp.is_dir,
        is_symlink: temp.is_symlink,
        mtime_secs: temp.mtime_secs,
        category,
        verdict: class.verdict,
        reason: class.reason,
        children: Vec::with_capacity(temp.children.len()),
        summarized: temp.summarized,
        deleted: false,
    });

    let mut child_ids = Vec::with_capacity(temp.children.len());
    for child in temp.children {
        let cid = flatten_tree(child, Some(id), xdg, now_secs, nodes);
        child_ids.push(cid);
    }
    nodes[id.0].children = child_ids;
    id
}

fn build_category_roots(
    nodes: &[Node],
    root_id: NodeId,
    single_path_mode: bool,
    xdg: &XdgDirs,
) -> Vec<(Category, Vec<NodeId>)> {
    let mut buckets: Vec<(Category, Vec<NodeId>)> = Category::DISJOINT
        .iter()
        .map(|&c| (c, Vec::new()))
        .collect();

    if single_path_mode {
        for &cid in &nodes[root_id.0].children {
            let cat = match nodes[cid.0].verdict {
                Verdict::Llm => Category::Llm,
                Verdict::Cache => Category::Caches,
                Verdict::Junk | Verdict::Unused => Category::Dev,
                Verdict::System => Category::System,
                Verdict::Protected | Verdict::Yours => Category::Home,
            };
            push_bucket(&mut buckets, cat, cid);
        }
        return buckets;
    }

    for &cid in &nodes[root_id.0].children {
        let child = &nodes[cid.0];
        if child.path == xdg.cache {
            for &cache_item in &child.children {
                let cat = category_for_top_home_entry(&nodes[cache_item.0].path, xdg);
                push_bucket(&mut buckets, cat, cache_item);
            }
            continue;
        }
        if child.path == xdg.home.join(".local") {
            for &local_child in &child.children {
                let lc = &nodes[local_child.0];
                if lc.path == xdg.data {
                    for &share_item in &lc.children {
                        let si = &nodes[share_item.0];
                        if si.path == xdg.data.join("Trash") {
                            for &t_sub in &si.children {
                                if nodes[t_sub.0].path == xdg.trash_files {
                                    for &trashed in &nodes[t_sub.0].children {
                                        push_bucket(&mut buckets, Category::Trash, trashed);
                                    }
                                }
                            }
                            continue;
                        }
                        let cat = category_for_top_home_entry(&si.path, xdg);
                        push_bucket(&mut buckets, cat, share_item);
                    }
                } else {
                    push_bucket(&mut buckets, Category::Apps, local_child);
                }
            }
            continue;
        }
        let cat = category_for_top_home_entry(&child.path, xdg);
        push_bucket(&mut buckets, cat, cid);
    }

    for (_, list) in &mut buckets {
        list.sort_unstable_by(|a, b| nodes[b.0].size.cmp(&nodes[a.0].size));
    }
    buckets
}

fn push_bucket(buckets: &mut [(Category, Vec<NodeId>)], cat: Category, id: NodeId) {
    if let Some((_, list)) = buckets.iter_mut().find(|(c, _)| *c == cat) {
        list.push(id);
    }
}

fn collect_quick_clean(nodes: &[Node], root_id: NodeId, xdg: &XdgDirs) -> Vec<NodeId> {
    let mut out = Vec::new();
    collect_quick_clean_rec(nodes, root_id, xdg, 0, &mut out);
    out.sort_unstable_by(|a, b| nodes[b.0].size.cmp(&nodes[a.0].size));
    out
}

fn collect_quick_clean_rec(
    nodes: &[Node],
    id: NodeId,
    xdg: &XdgDirs,
    depth: usize,
    out: &mut Vec<NodeId>,
) {
    if depth > 12 {
        return;
    }
    let node = &nodes[id.0];
    if node.deleted || node.size == 0 {
        return;
    }

    let is_expandable_container = node.path == xdg.home
        || node.path == xdg.cache
        || node.path == xdg.data
        || node.path == xdg.config
        || node.path == xdg.trash_files
        || node.path == xdg.data.join("Trash")
        || node.path == xdg.home.join(".local")
        || is_agent_container_name(&node.name)
        || (node.name == "userdata" && node.parent.is_some_and(|p| nodes[p.0].name == ".t3"))
        || (node.name == "providers" && node.path.to_string_lossy().contains("/.t3/userdata"));

    if depth > 0 && !is_expandable_container && node.verdict.is_reclaimable() && !is_protected(&node.path, xdg) {
        out.push(id);
        return;
    }

    if node.is_dir {
        for &cid in &node.children {
            collect_quick_clean_rec(nodes, cid, xdg, depth + 1, out);
        }
    }
}

fn meta_mtime(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(unix)]
fn allocated_bytes(meta: &fs::Metadata) -> u64 {
    let blocks_bytes = meta.blocks().saturating_mul(512);
    if blocks_bytes > 0 {
        blocks_bytes
    } else {
        meta.len()
    }
}

#[cfg(not(unix))]
fn allocated_bytes(meta: &fs::Metadata) -> u64 {
    meta.len()
}

#[cfg(unix)]
fn metadata_dev(meta: &fs::Metadata) -> u64 {
    meta.dev()
}

#[cfg(not(unix))]
fn metadata_dev(_meta: &fs::Metadata) -> u64 {
    0
}

#[cfg(unix)]
fn is_duplicate_hardlink(meta: &fs::Metadata, dev: u64, hardlinks: &HardlinkSet) -> bool {
    if meta.nlink() <= 1 {
        return false;
    }
    !hardlinks.insert(dev, meta.ino())
}

#[cfg(not(unix))]
fn is_duplicate_hardlink(_meta: &fs::Metadata, _dev: u64, _hardlinks: &HardlinkSet) -> bool {
    false
}
