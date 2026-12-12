use crate::format;
use crate::model::{DirTree, NodeId, ScanProgress};
use crate::preferences::write_private;
use crate::scanner::{ScanOptions, scan_excluding};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct SnapshotPath(PathBuf);

impl Serialize for SnapshotPath {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let Some(text) = self.0.to_str() {
            return serializer.serialize_str(text);
        }
        let raw = serde_json::to_string(self.0.as_os_str()).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&format!("\0{raw}"))
    }
}

impl<'de> Deserialize<'de> for SnapshotPath {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let key = String::deserialize(deserializer)?;
        match key.strip_prefix('\0') {
            Some(raw) => serde_json::from_str::<OsString>(raw)
                .map(|path| Self(path.into()))
                .map_err(serde::de::Error::custom),
            None => Ok(Self(key.into())),
        }
    }
}

fn report_path<S: serde::Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
    match path.to_str() {
        Some(text) => serializer.serialize_str(text),
        None => path.as_os_str().serialize(serializer),
    }
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    root: SnapshotPath,
    time: i64,
    sizes: BTreeMap<SnapshotPath, u64>,
    shared_bytes: Option<u64>,
}

#[derive(Serialize)]
pub struct Change {
    #[serde(serialize_with = "report_path")]
    pub path: PathBuf,
    pub delta_bytes: i128,
}

#[derive(Serialize)]
pub struct Report {
    #[serde(serialize_with = "report_path")]
    pub root: PathBuf,
    pub previous: Option<i64>,
    pub current: i64,
    pub delta_bytes: i128,
    pub shared_delta_bytes: Option<i128>,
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
        match self.shared_delta_bytes {
            Some(0) => {}
            Some(delta) => out.push_str(&format!("\n{:>13}  Shared hard links", signed(delta))),
            None => out.push_str("\nTotal only · previous snapshot grouped hard links by folder"),
        }
        for change in &self.changes {
            let name: String = match change.path.to_str() {
                Some(text) => text.chars().flat_map(char::escape_default).collect(),
                None => change
                    .path
                    .as_os_str()
                    .as_encoded_bytes()
                    .escape_ascii()
                    .to_string(),
            };
            out.push_str(&format!("\n{:>13}  {name}", signed(change.delta_bytes)));
        }
        if !self.saved {
            out.push_str("\nDry run · snapshot unchanged");
        }
        out
    }
}

fn collect(tree: &DirTree, id: NodeId, sizes: &mut BTreeMap<SnapshotPath, u64>) {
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
        sizes.insert(SnapshotPath(key), bytes);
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
    if old.as_ref().is_some_and(|s| s.root.0 != root) {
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
    let progress = Arc::new(ScanProgress {
        shared_bytes: Some(AtomicU64::new(0)),
        ..ScanProgress::new()
    });
    let tree = scan_excluding(
        &ScanOptions {
            path: Some(root.clone()),
            include_system: false,
        },
        Arc::clone(&progress),
        None,
        excluded.as_deref(),
    );
    if tree.skipped_entries > 0 || !tree.node(tree.root).is_dir {
        return Err(io::Error::other("incomplete scan, snapshot unchanged"));
    }
    let mut sizes = BTreeMap::new();
    collect(&tree, tree.root, &mut sizes);
    let shared = progress
        .shared_bytes
        .as_ref()
        .unwrap()
        .load(Ordering::Relaxed);
    let snapshot = Snapshot {
        root: SnapshotPath(root.clone()),
        time: tree.now_secs,
        shared_bytes: Some(shared),
        sizes,
    };
    let shared_delta_bytes = match &old {
        None => Some(0),
        Some(s) if s.shared_bytes.is_none() && shared != 0 => None,
        Some(s) => Some(i128::from(shared) - i128::from(s.shared_bytes.unwrap_or(0))),
    };
    let mut changes = Vec::new();
    let previous = old.map(|mut old| {
        for (path, &bytes) in &snapshot.sizes {
            let delta_bytes = i128::from(bytes) - i128::from(old.sizes.remove(path).unwrap_or(0));
            if delta_bytes != 0 {
                changes.push(Change {
                    path: path.0.clone(),
                    delta_bytes,
                });
            }
        }
        for (path, bytes) in old.sizes {
            changes.push(Change {
                path: path.0,
                delta_bytes: -i128::from(bytes),
            });
        }
        old.time
    });
    let delta_bytes = changes.iter().map(|c| c.delta_bytes).sum::<i128>()
        + shared_delta_bytes.unwrap_or(i128::from(shared));
    if shared_delta_bytes.is_none() {
        changes.clear();
    }
    changes.sort_by_key(|c| std::cmp::Reverse(c.delta_bytes.abs()));
    changes.truncate(top);
    if let Some(lock) = lock {
        write_private(&path, &serde_json::to_vec(&snapshot)?)?;
        lock.unlock()?;
    }
    Ok(Report {
        root,
        previous,
        shared_delta_bytes,
        current: tree.now_secs,
        delta_bytes,
        changes,
        saved: !dry_run,
    })
}
