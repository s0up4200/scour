use crate::format;
use crate::model::{DirTree, NodeId, ScanProgress};
use crate::preferences::write_private;
use crate::scanner::{ScanOptions, scan_excluding};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Serialize, Deserialize)]
struct Snapshot {
    root: PathBuf,
    time: i64,
    sizes: BTreeMap<PathBuf, u64>,
}

#[derive(Serialize)]
pub struct Change {
    pub path: PathBuf,
    pub delta_bytes: i128,
}

#[derive(Serialize)]
pub struct Report {
    pub root: PathBuf,
    pub previous: Option<i64>,
    pub current: i64,
    pub delta_bytes: i128,
    pub changes: Vec<Change>,
    pub saved: bool,
}

impl Report {
    pub fn plain(&self) -> String {
        let signed = |n: i128| {
            let sign = if n < 0 { "-" } else { "+" };
            format!("{sign}{}", format::bytes(n.unsigned_abs() as u64))
        };
        let Some(previous) = self.previous else {
            return if self.saved {
                "First snapshot saved. Run --changes again to compare.".into()
            } else {
                "No previous snapshot. Dry run saved nothing.".into()
            };
        };
        let mut out = format!(
            "Since the previous scan ({})   {}",
            format::short_age(previous, self.current),
            signed(self.delta_bytes)
        );
        for change in &self.changes {
            let path = change.path.to_string_lossy();
            let name: String = path.chars().flat_map(char::escape_default).collect();
            out.push_str(&format!("\n{:>13}  {name}", signed(change.delta_bytes)));
        }
        if !self.saved {
            out.push_str("\nDry run · snapshot unchanged");
        }
        out
    }
}

fn collect(tree: &DirTree, id: NodeId, sizes: &mut BTreeMap<PathBuf, u64>) {
    let n = tree.node(id);
    let rel = n.path.strip_prefix(&tree.scan_path).unwrap();
    let mut bytes = n.size;
    if id == tree.root
        || matches!(
            n.name.as_str(),
            ".cache" | ".t3" | ".codex" | ".claude" | ".cargo" | "Library"
        )
    {
        for &child in &n.children {
            let node = tree.node(child);
            if node.is_dir {
                bytes = bytes.saturating_sub(node.size);
                collect(tree, child, sizes);
            }
        }
    }
    if bytes != 0 {
        let key = if id == tree.root {
            PathBuf::from(".")
        } else {
            rel.to_owned()
        };
        sizes.insert(key, bytes);
    }
}

pub fn compare(opts: &ScanOptions, state: &Path, dry_run: bool, top: usize) -> io::Result<Report> {
    let root = opts
        .path
        .clone()
        .unwrap_or_else(|| crate::disk::XdgDirs::detect().home)
        .canonicalize()?;
    if !root.is_dir() {
        return Err(io::Error::other("scan changes need a directory"));
    }
    let mut key = DefaultHasher::new();
    root.hash(&mut key);
    let path = state.join(format!("snapshot-{:016x}.json", key.finish()));
    let lock = if dry_run {
        None
    } else {
        fs::create_dir_all(state)?;
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path.with_extension("lock"))?;
        file.try_lock().map_err(io::Error::other)?;
        Some(file)
    };
    let old: Option<Snapshot> = match fs::read(&path) {
        Ok(data) => Some(serde_json::from_slice(&data)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound && !path.is_symlink() => None,
        Err(e) => return Err(e),
    };
    if old.as_ref().is_some_and(|s| s.root != root) {
        return Err(io::Error::other("snapshot belongs to another scan path"));
    }
    let excluded = match state.canonicalize() {
        Ok(path) => Some(path),
        Err(e) if dry_run && e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if excluded.as_ref().is_some_and(|path| root.starts_with(path)) {
        return Err(io::Error::other("cannot compare the snapshot directory"));
    }
    let tree = scan_excluding(
        &ScanOptions {
            path: Some(root.clone()),
            include_system: false,
        },
        Arc::new(ScanProgress::new()),
        None,
        excluded.as_deref(),
    );
    if tree.skipped_entries > 0 || !tree.node(tree.root).is_dir {
        return Err(io::Error::other("incomplete scan, snapshot unchanged"));
    }
    let mut sizes = BTreeMap::new();
    collect(&tree, tree.root, &mut sizes);
    let snapshot = Snapshot {
        root: root.clone(),
        time: tree.now_secs,
        sizes,
    };
    let mut changes = Vec::new();
    let previous = old.map(|mut old| {
        for (path, &bytes) in &snapshot.sizes {
            let delta_bytes = i128::from(bytes) - i128::from(old.sizes.remove(path).unwrap_or(0));
            if delta_bytes != 0 {
                changes.push(Change {
                    path: path.clone(),
                    delta_bytes,
                });
            }
        }
        for (path, bytes) in old.sizes {
            changes.push(Change {
                path,
                delta_bytes: -i128::from(bytes),
            });
        }
        old.time
    });
    let delta_bytes = changes.iter().map(|c| c.delta_bytes).sum();
    changes.sort_by_key(|c| std::cmp::Reverse(c.delta_bytes.abs()));
    changes.truncate(top);
    if let Some(lock) = lock {
        write_private(&path, &serde_json::to_vec(&snapshot)?)?;
        lock.unlock()?;
    }
    Ok(Report {
        root,
        previous,
        current: tree.now_secs,
        delta_bytes,
        changes,
        saved: !dry_run,
    })
}
