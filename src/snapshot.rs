use crate::disk::{XdgDirs, query_disk_stats};
use crate::format::now_epoch_secs;
use crate::model::{Category, DirTree, Node, NodeId, SystemHint, Verdict};
use crate::scanner::{ScanOptions, ScanTarget, path_display_name};
use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const MAGIC: &[u8; 8] = b"scourscn";
const FORMAT: u32 = 1;
const END: &[u8; 8] = b"scournd\n";
const MAX_SAVED_DEPTH: u16 = 512;
const TEMP_SUFFIX: &str = ".tmp";
const STALE_TEMP_AGE: Duration = Duration::from_secs(3600);
const DROPPED: u32 = u32::MAX;

const IS_DIR: u8 = 1;
const IS_SYMLINK: u8 = 2;
const SUMMARIZED: u8 = 4;
const PARTIAL_FILES: u8 = 8;
const VERDICT_BITS: u8 = 3;

pub struct SavedScan {
    pub tree: DirTree,
    pub scanned_at_secs: i64,
}

pub fn default_dir(xdg: &XdgDirs) -> PathBuf {
    xdg.cache.join("scour")
}

pub fn slot(dir: &Path, single_path_mode: bool) -> PathBuf {
    dir.join(if single_path_mode {
        "path.scan"
    } else {
        "home.scan"
    })
}

pub fn load(dir: &Path, opts: &ScanOptions) -> Option<SavedScan> {
    let xdg = XdgDirs::detect();
    let target = ScanTarget::of(opts, &xdg);
    let bytes = fs::read(slot(dir, target.single_path_mode)).ok()?;
    decode(&bytes, target, &xdg.home, now_epoch_secs())
}

pub fn encode(tree: &DirTree) -> Vec<u8> {
    let mut saved_index = vec![DROPPED; tree.nodes.len()];
    let mut kept = 0u32;
    for node in &tree.nodes {
        let reachable = match node.parent {
            Some(parent) => saved_index[parent.0] != DROPPED,
            None => node.id == tree.root,
        };
        if reachable && !node.deleted && kept < DROPPED {
            saved_index[node.id.0] = kept;
            kept += 1;
        }
    }
    let saved = |id: &NodeId| Some(saved_index[id.0]).filter(|&index| index != DROPPED);

    let mut reasons: Vec<&str> = Vec::new();
    let mut reason_index: HashMap<&str, u32> = HashMap::new();
    for node in tree.nodes.iter().filter(|node| saved(&node.id).is_some()) {
        reason_index.entry(node.reason.as_str()).or_insert_with(|| {
            reasons.push(&node.reason);
            reasons.len() as u32 - 1
        });
    }

    let mut out = Encoder(Vec::with_capacity(tree.nodes.len() * 32));
    out.0.extend_from_slice(MAGIC);
    out.0.extend_from_slice(&FORMAT.to_le_bytes());
    out.path(&tree.scan_path);
    out.path(&tree.home_path);
    out.0.push(u8::from(tree.single_path_mode));
    out.0.push(u8::from(tree.include_system));
    out.signed(tree.now_secs);
    out.varint(u64::try_from(tree.elapsed.as_micros()).unwrap_or(u64::MAX));
    out.varint(tree.skipped_entries);
    out.varint(tree.system_hints.len() as u64);
    for hint in &tree.system_hints {
        out.path(&hint.path);
        out.varint(hint.size);
        out.bytes(hint.reason.as_bytes());
    }
    out.varint(reasons.len() as u64);
    for reason in &reasons {
        out.bytes(reason.as_bytes());
    }
    out.varint(u64::from(kept));
    for node in &tree.nodes {
        let Some(index) = saved(&node.id) else {
            continue;
        };
        let parent = node.parent.as_ref().and_then(saved).unwrap_or(index);
        out.varint(u64::from(index - parent));
        out.0.push(
            (u8::from(node.is_dir) * IS_DIR)
                | (u8::from(node.is_symlink) * IS_SYMLINK)
                | (u8::from(node.summarized) * SUMMARIZED)
                | (u8::from(node.partial_files) * PARTIAL_FILES),
        );
        out.0
            .push(verdict_code(node.verdict) | (category_code(node.category) << VERDICT_BITS));
        out.varint(u64::from(reason_index[node.reason.as_str()]));
        out.varint(node.size);
        out.varint(node.file_count);
        out.signed(node.mtime_secs);
        match node.path.file_name().filter(|_| node.parent.is_some()) {
            Some(name) => out.bytes(&os_bytes(name)),
            None => out.bytes(&[]),
        }
    }
    out.varint(tree.category_roots.len() as u64);
    for (category, ids) in &tree.category_roots {
        out.0.push(category_code(*category));
        out.indexes(ids.iter().filter_map(saved));
    }
    out.indexes(tree.quick_clean.iter().filter_map(saved));
    out.0.extend_from_slice(END);
    out.0
}

pub fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::other("a saved scan needs a file name"));
    };
    fs::create_dir_all(dir)?;
    let temp_prefix = format!("{}.", name.to_string_lossy());
    remove_stale_temps(dir, &temp_prefix);
    let temp = dir.join(format!("{temp_prefix}{}{TEMP_SUFFIX}", std::process::id()));
    let written = write_private(&temp, bytes).and_then(|()| fs::rename(&temp, path));
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let _ = fs::remove_file(path);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn remove_stale_temps(dir: &Path, prefix: &str) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        let stale = file_name.starts_with(prefix)
            && file_name.ends_with(TEMP_SUFFIX)
            && entry
                .metadata()
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|modified| modified.elapsed().ok())
                .is_some_and(|age| age > STALE_TEMP_AGE);
        if stale {
            let _ = fs::remove_file(entry.path());
        }
    }
}

pub(crate) fn decode(
    bytes: &[u8],
    target: ScanTarget,
    home: &Path,
    now_secs: i64,
) -> Option<SavedScan> {
    let mut input = Decoder { bytes, at: 0 };
    if input.take(MAGIC.len())? != MAGIC || input.take(4)? != FORMAT.to_le_bytes() {
        return None;
    }
    let same_scan = input.path()? == target.path
        && input.path()? == home
        && input.byte()? == u8::from(target.single_path_mode)
        && input.byte()? == u8::from(target.include_system);
    if !same_scan {
        return None;
    }
    let scanned_at_secs = input.signed()?;
    let elapsed = Duration::from_micros(input.varint()?);
    let skipped_entries = input.varint()?;
    let mut system_hints = Vec::new();
    for _ in 0..input.varint()? {
        system_hints.push(SystemHint {
            path: input.path()?,
            size: input.varint()?,
            reason: input.text()?.to_string(),
        });
    }
    let mut reasons = Vec::new();
    for _ in 0..input.varint()? {
        reasons.push(input.text()?);
    }

    let count = input.len_within(bytes.len())?;
    if count == 0 {
        return None;
    }
    let mut entries: Vec<SavedEntry> = Vec::with_capacity(count);
    let mut child_counts = vec![0u32; count];
    for index in 0..count {
        let back = usize::try_from(input.varint()?).ok()?;
        let flags = input.byte()?;
        let kind = input.byte()?;
        let reason = *reasons.get(usize::try_from(input.varint()?).ok()?)?;
        let size = input.varint()?;
        let file_count = input.varint()?;
        let mtime_secs = input.signed()?;
        let name = input.bytes()?;
        let (parent, depth) = if index == 0 {
            (0, 0)
        } else {
            let parent = index.checked_sub(back).filter(|_| back > 0)?;
            let above = &entries[parent];
            let depth = above.depth + 1;
            if above.flags & IS_DIR == 0 || depth > MAX_SAVED_DEPTH || !is_entry_name(name) {
                return None;
            }
            child_counts[parent] += 1;
            (parent as u32, depth)
        };
        entries.push(SavedEntry {
            parent,
            depth,
            flags,
            verdict: verdict_of(kind & ((1 << VERDICT_BITS) - 1))?,
            category: category_of(kind >> VERDICT_BITS)?,
            reason,
            size,
            file_count,
            mtime_secs,
            name,
        });
    }
    let mut category_roots = Vec::new();
    for _ in 0..input.varint()? {
        category_roots.push((category_of(input.byte()?)?, input.indexes(count)?));
    }
    let quick_clean = input.indexes(count)?;
    if input.take(END.len())? != END || input.at != bytes.len() {
        return None;
    }

    let mut nodes: Vec<Node> = Vec::with_capacity(count);
    for (index, (entry, &child_count)) in entries.iter().zip(&child_counts).enumerate() {
        let (name, path, parent) = if index == 0 {
            (path_display_name(&target.path), target.path.clone(), None)
        } else {
            let parent = entry.parent as usize;
            (
                String::from_utf8_lossy(entry.name).into_owned(),
                nodes[parent].path.join(os_str(entry.name)?),
                Some(NodeId(parent)),
            )
        };
        if let Some(parent) = parent {
            nodes[parent.0].children.push(NodeId(index));
        }
        nodes.push(Node {
            id: NodeId(index),
            parent,
            name,
            path,
            size: entry.size,
            file_count: entry.file_count,
            is_dir: entry.flags & IS_DIR != 0,
            is_symlink: entry.flags & IS_SYMLINK != 0,
            mtime_secs: entry.mtime_secs,
            category: entry.category,
            verdict: entry.verdict,
            reason: entry.reason.to_string(),
            children: Vec::with_capacity(child_count as usize),
            summarized: entry.flags & SUMMARIZED != 0,
            partial_files: entry.flags & PARTIAL_FILES != 0,
            deleted: false,
        });
    }
    for node in &mut nodes {
        node.children
            .sort_by(|a, b| entries[b.0].size.cmp(&entries[a.0].size));
    }

    Some(SavedScan {
        tree: DirTree {
            root: NodeId(0),
            disk: query_disk_stats(&target.path),
            scan_path: target.path,
            home_path: home.to_path_buf(),
            single_path_mode: target.single_path_mode,
            include_system: target.include_system,
            nodes,
            category_roots,
            quick_clean,
            system_hints,
            elapsed,
            skipped_entries,
            now_secs,
        },
        scanned_at_secs,
    })
}

struct SavedEntry<'a> {
    parent: u32,
    depth: u16,
    flags: u8,
    verdict: Verdict,
    category: Category,
    reason: &'a str,
    size: u64,
    file_count: u64,
    mtime_secs: i64,
    name: &'a [u8],
}

fn is_entry_name(name: &[u8]) -> bool {
    let Some(name) = os_str(name) else {
        return false;
    };
    let mut parts = Path::new(name).components();
    matches!(
        (parts.next(), parts.next()),
        (Some(Component::Normal(part)), None) if part == name
    )
}

fn verdict_code(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Llm => 0,
        Verdict::Cache => 1,
        Verdict::Junk => 2,
        Verdict::Unused => 3,
        Verdict::System => 4,
        Verdict::Protected => 5,
        Verdict::Yours => 6,
    }
}

fn verdict_of(code: u8) -> Option<Verdict> {
    Some(match code {
        0 => Verdict::Llm,
        1 => Verdict::Cache,
        2 => Verdict::Junk,
        3 => Verdict::Unused,
        4 => Verdict::System,
        5 => Verdict::Protected,
        6 => Verdict::Yours,
        _ => return None,
    })
}

fn category_code(category: Category) -> u8 {
    match category {
        Category::QuickClean => 0,
        Category::Llm => 1,
        Category::Caches => 2,
        Category::Dev => 3,
        Category::Trash => 4,
        Category::Downloads => 5,
        Category::Apps => 6,
        Category::Home => 7,
        Category::System => 8,
    }
}

fn category_of(code: u8) -> Option<Category> {
    Some(match code {
        0 => Category::QuickClean,
        1 => Category::Llm,
        2 => Category::Caches,
        3 => Category::Dev,
        4 => Category::Trash,
        5 => Category::Downloads,
        6 => Category::Apps,
        7 => Category::Home,
        8 => Category::System,
        _ => return None,
    })
}

#[cfg(unix)]
fn os_bytes(text: &OsStr) -> Cow<'_, [u8]> {
    use std::os::unix::ffi::OsStrExt;
    Cow::Borrowed(text.as_bytes())
}

#[cfg(not(unix))]
fn os_bytes(text: &OsStr) -> Cow<'_, [u8]> {
    match text.to_string_lossy() {
        Cow::Borrowed(text) => Cow::Borrowed(text.as_bytes()),
        Cow::Owned(text) => Cow::Owned(text.into_bytes()),
    }
}

#[cfg(unix)]
fn os_str(bytes: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn os_str(bytes: &[u8]) -> Option<&OsStr> {
    std::str::from_utf8(bytes).ok().map(OsStr::new)
}

struct Encoder(Vec<u8>);

impl Encoder {
    fn varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.0.push(value as u8 | 0x80);
            value >>= 7;
        }
        self.0.push(value as u8);
    }

    fn signed(&mut self, value: i64) {
        self.varint(((value << 1) ^ (value >> 63)) as u64);
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.varint(bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }

    fn path(&mut self, path: &Path) {
        self.bytes(&os_bytes(path.as_os_str()));
    }

    fn indexes(&mut self, indexes: impl Iterator<Item = u32>) {
        let indexes: Vec<u32> = indexes.collect();
        self.varint(indexes.len() as u64);
        for index in indexes {
            self.varint(u64::from(index));
        }
    }
}

struct Decoder<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Decoder<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(len)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    fn byte(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.at)?;
        self.at += 1;
        Some(byte)
    }

    fn varint(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Some(value);
            }
        }
        None
    }

    fn signed(&mut self) -> Option<i64> {
        let value = self.varint()?;
        Some((value >> 1) as i64 ^ -((value & 1) as i64))
    }

    fn len_within(&mut self, limit: usize) -> Option<usize> {
        usize::try_from(self.varint()?)
            .ok()
            .filter(|&len| len <= limit)
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.len_within(self.bytes.len())?;
        self.take(len)
    }

    fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.bytes()?).ok()
    }

    fn path(&mut self) -> Option<PathBuf> {
        os_str(self.bytes()?).map(PathBuf::from)
    }

    fn indexes(&mut self, count: usize) -> Option<Vec<NodeId>> {
        let len = self.len_within(self.bytes.len())?;
        let mut indexes = Vec::with_capacity(len);
        for _ in 0..len {
            let index = self.len_within(count - 1)?;
            indexes.push(NodeId(index));
        }
        Some(indexes)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::model::ScanProgress;
    use crate::scanner::scan;
    use crate::testdir::TestDir;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::time::SystemTime;

    fn scanned(dir: &Path) -> (ScanOptions, DirTree) {
        let opts = ScanOptions {
            path: Some(dir.to_path_buf()),
            include_system: false,
        };
        let tree = scan(&opts, Arc::new(ScanProgress::new()));
        (opts, tree)
    }

    fn small_project(label: &str) -> TestDir {
        let tmp = TestDir::new(label);
        fs::create_dir_all(tmp.path().join("app/node_modules/pkg")).unwrap();
        fs::write(tmp.path().join("app/node_modules/pkg/index.js"), b"js").unwrap();
        fs::write(tmp.path().join("app/main.rs"), vec![b'm'; 5_000]).unwrap();
        fs::write(tmp.path().join("notes.txt"), b"n").unwrap();
        tmp
    }

    fn read(bytes: &[u8], opts: &ScanOptions) -> Option<SavedScan> {
        let xdg = XdgDirs::detect();
        decode(bytes, ScanTarget::of(opts, &xdg), &xdg.home, 1_800_000_000)
    }

    fn replaced(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        assert_eq!(from.len(), to.len());
        let found: Vec<usize> = (0..bytes.len())
            .filter(|&at| bytes[at..].starts_with(from))
            .collect();
        let [at] = found[..] else {
            panic!("{from:?} must occur once, found at {found:?}");
        };
        let mut changed = bytes.to_vec();
        changed[at..at + to.len()].copy_from_slice(to);
        changed
    }

    fn folder(id: usize, parent: Option<usize>, path: &str, is_dir: bool) -> Node {
        Node {
            id: NodeId(id),
            parent: parent.map(NodeId),
            name: path_display_name(Path::new(path)),
            path: PathBuf::from(path),
            size: 1,
            file_count: 1,
            is_dir,
            is_symlink: false,
            mtime_secs: 1_700_000_000,
            category: Category::Home,
            verdict: Verdict::Yours,
            reason: String::new(),
            children: Vec::new(),
            summarized: false,
            partial_files: false,
            deleted: false,
        }
    }

    fn scanned_folder() -> ScanTarget {
        ScanTarget {
            path: PathBuf::from("/scanned"),
            single_path_mode: true,
            include_system: false,
        }
    }

    fn tree_of(nodes: Vec<Node>) -> DirTree {
        DirTree {
            root: NodeId(0),
            scan_path: scanned_folder().path,
            home_path: PathBuf::from("/home/someone"),
            single_path_mode: true,
            include_system: false,
            nodes,
            category_roots: Vec::new(),
            quick_clean: Vec::new(),
            system_hints: Vec::new(),
            disk: Default::default(),
            elapsed: Duration::ZERO,
            skipped_entries: 0,
            now_secs: 1_700_000_000,
        }
    }

    fn loads(bytes: &[u8]) -> bool {
        decode(bytes, scanned_folder(), Path::new("/home/someone"), 0).is_some()
    }

    #[test]
    fn every_cut_off_or_padded_saved_scan_is_refused() {
        let tmp = small_project("saved-cut");
        let (opts, tree) = scanned(tmp.path());
        let bytes = encode(&tree);

        assert!(read(&bytes, &opts).is_some());
        for len in 0..bytes.len() {
            assert!(
                read(&bytes[..len], &opts).is_none(),
                "cut at {len} of {}",
                bytes.len()
            );
        }
        let mut padded = bytes.clone();
        padded.push(0);
        assert!(read(&padded, &opts).is_none());
    }

    #[test]
    fn saved_scan_in_another_format_is_refused() {
        let tmp = small_project("saved-format");
        let (opts, tree) = scanned(tmp.path());
        let bytes = encode(&tree);

        let mut other_format = bytes.clone();
        other_format[MAGIC.len()] ^= 1;
        assert!(read(&other_format, &opts).is_none());
        let mut other_file = bytes.clone();
        other_file[0] ^= 1;
        assert!(read(&other_file, &opts).is_none());
        let mut other_ending = bytes.clone();
        *other_ending.last_mut().unwrap() ^= 1;
        assert!(read(&other_ending, &opts).is_none());
    }

    #[test]
    fn saved_scan_is_shown_only_for_the_same_folder_home_and_options() {
        let bytes = encode(&tree_of(vec![folder(0, None, "/scanned", true)]));
        let home = Path::new("/home/someone");

        assert!(decode(&bytes, scanned_folder(), home, 0).is_some());
        assert!(decode(&bytes, scanned_folder(), Path::new("/home/other"), 0).is_none());
        let other_folder = ScanTarget {
            path: PathBuf::from("/scanned-too"),
            ..scanned_folder()
        };
        assert!(decode(&bytes, other_folder, home, 0).is_none());
        let whole_home = ScanTarget {
            single_path_mode: false,
            ..scanned_folder()
        };
        assert!(decode(&bytes, whole_home, home, 0).is_none());
        let with_system = ScanTarget {
            include_system: true,
            ..scanned_folder()
        };
        assert!(decode(&bytes, with_system, home, 0).is_none());
    }

    #[test]
    fn entry_names_that_leave_their_folder_are_refused() {
        let holding = |path: &str| {
            encode(&tree_of(vec![
                folder(0, None, "/scanned", true),
                folder(1, Some(0), path, false),
            ]))
        };
        let two_letters = holding("/scanned/zz");
        let one_letter = holding("/scanned/q");

        assert!(loads(&two_letters));
        assert!(loads(&replaced(&two_letters, b"\x02zz", b"\x02z.")));
        assert!(!loads(&replaced(&two_letters, b"\x02zz", b"\x02..")));
        assert!(!loads(&replaced(&two_letters, b"\x02zz", b"\x02/z")));
        assert!(!loads(&replaced(&two_letters, b"\x02zz", b"\x02z/")));
        assert!(loads(&replaced(&one_letter, b"\x01q", b"\x01r")));
        assert!(!loads(&replaced(&one_letter, b"\x01q", b"\x01.")));
        assert!(!loads(&holding("/scanned/..")));
    }

    #[test]
    fn entry_must_sit_in_a_folder_saved_before_it() {
        let bytes = encode(&tree_of(vec![
            folder(0, None, "/scanned", true),
            folder(1, Some(0), "/scanned/zz", false),
        ]));
        let file_in_home =
            verdict_code(Verdict::Yours) | (category_code(Category::Home) << VERDICT_BITS);
        let in_folder = |steps_back: u8| {
            replaced(
                &bytes,
                &[0, 1, 0, file_in_home],
                &[0, steps_back, 0, file_in_home],
            )
        };

        assert!(loads(&in_folder(1)));
        assert!(!loads(&in_folder(0)));
        assert!(!loads(&in_folder(2)));
    }

    #[test]
    fn entries_of_a_deleted_folder_are_not_saved() {
        let mut nodes = vec![
            folder(0, None, "/scanned", true),
            folder(1, Some(0), "/scanned/gone", true),
            folder(2, Some(1), "/scanned/gone/inside", false),
            folder(3, Some(0), "/scanned/kept", false),
        ];
        nodes[1].deleted = true;
        let mut tree = tree_of(nodes);
        tree.quick_clean = vec![NodeId(2), NodeId(3)];
        tree.category_roots = vec![(Category::Home, vec![NodeId(1), NodeId(3)])];

        let loaded = decode(&encode(&tree), scanned_folder(), &tree.home_path, 0)
            .expect("saved scan loads")
            .tree;

        let names: Vec<&str> = loaded.nodes.iter().map(|node| node.name.as_str()).collect();
        assert_eq!(names, ["scanned", "kept"]);
        assert_eq!(loaded.node(NodeId(1)).parent, Some(NodeId(0)));
        assert_eq!(loaded.node(NodeId(0)).children, [NodeId(1)]);
        assert_eq!(loaded.quick_clean, [NodeId(1)]);
        assert_eq!(loaded.category_roots, [(Category::Home, vec![NodeId(1)])]);
    }

    #[test]
    fn saved_entries_keep_their_verdict_category_and_reason() {
        let mut nodes = vec![folder(0, None, "/scanned", true)];
        for category in Category::ALL {
            for verdict in (0..=u8::MAX).filter_map(verdict_of) {
                let id = nodes.len();
                let mut entry = folder(id, Some(0), &format!("/scanned/entry{id}"), false);
                entry.category = category;
                entry.verdict = verdict;
                entry.reason = format!("{verdict:?} in {category:?}");
                nodes.push(entry);
            }
        }
        let tree = tree_of(nodes);

        let loaded = decode(&encode(&tree), scanned_folder(), &tree.home_path, 0)
            .expect("saved scan loads")
            .tree;

        let kinds = |tree: &DirTree| -> Vec<(Category, Verdict, String)> {
            tree.nodes
                .iter()
                .map(|node| (node.category, node.verdict, node.reason.clone()))
                .collect()
        };
        assert_eq!(kinds(&loaded).len(), 1 + 9 * 7);
        assert_eq!(kinds(&loaded), kinds(&tree));
    }

    #[test]
    fn entry_inside_a_file_is_refused() {
        let in_a_folder = vec![
            folder(0, None, "/scanned", true),
            folder(1, Some(0), "/scanned/holder", true),
            folder(2, Some(1), "/scanned/holder/item", false),
        ];
        let mut in_a_file = in_a_folder.clone();
        in_a_file[1].is_dir = false;

        assert!(loads(&encode(&tree_of(in_a_folder))));
        assert!(!loads(&encode(&tree_of(in_a_file))));
    }

    #[test]
    fn folders_nested_deeper_than_the_limit_are_refused() {
        let nested = |depth: usize| {
            let mut path = String::from("/scanned");
            let mut nodes = vec![folder(0, None, &path, true)];
            for id in 1..=depth {
                path.push_str("/d");
                nodes.push(folder(id, Some(id - 1), &path, true));
            }
            encode(&tree_of(nodes))
        };

        assert!(loads(&nested(usize::from(MAX_SAVED_DEPTH))));
        assert!(!loads(&nested(usize::from(MAX_SAVED_DEPTH) + 1)));
    }

    #[test]
    fn every_verdict_and_category_keeps_its_code() {
        for code in 0..=u8::MAX {
            if let Some(verdict) = verdict_of(code) {
                assert_eq!(verdict_code(verdict), code);
            }
            if let Some(category) = category_of(code) {
                assert_eq!(category_code(category), code);
            }
        }
        for category in Category::ALL {
            assert_eq!(category_of(category_code(category)), Some(category));
        }
        assert_eq!((0..=u8::MAX).filter_map(verdict_of).count(), 7);
        assert!(
            (0..=u8::MAX)
                .filter_map(verdict_of)
                .all(|verdict| verdict_code(verdict) < 1 << VERDICT_BITS)
        );
    }

    #[test]
    fn written_scan_is_private_and_replaces_the_old_one_without_leftovers() {
        let tmp = TestDir::new("saved-write");
        let file = slot(&tmp.path().join("made/on/demand"), true);

        write(&file, b"first").unwrap();
        write(&file, b"second").unwrap();

        assert_eq!(fs::read(&file).unwrap(), b"second");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let names: Vec<_> = fs::read_dir(file.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["path.scan"]);
    }

    #[test]
    fn only_temp_files_older_than_an_hour_are_cleared() {
        let tmp = TestDir::new("saved-stale");
        let aged = |name: &str, age: Duration| {
            let path = tmp.path().join(name);
            fs::write(&path, b"x").unwrap();
            fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(SystemTime::now() - age)
                .unwrap();
            path
        };
        let abandoned = aged(
            "home.scan.4242.tmp",
            STALE_TEMP_AGE + Duration::from_secs(60),
        );
        let in_progress = aged(
            "home.scan.4243.tmp",
            STALE_TEMP_AGE - Duration::from_secs(60),
        );
        let unrelated = aged("old-notes", STALE_TEMP_AGE + Duration::from_secs(60));
        let unrelated_temp = aged("notes.tmp", STALE_TEMP_AGE + Duration::from_secs(60));

        write(&slot(tmp.path(), false), b"scan").unwrap();

        assert!(!abandoned.exists());
        assert!(in_progress.exists());
        assert!(unrelated.exists());
        assert!(unrelated_temp.exists());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::is_entry_name;

    #[test]
    fn entry_names_with_a_drive_prefix_are_refused() {
        assert!(is_entry_name(b"zz"));
        assert!(!is_entry_name(b"C:zz"));
        assert!(!is_entry_name(b"C:"));
        assert!(!is_entry_name(b"z\\z"));
    }
}
