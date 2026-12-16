use crate::classify::{
    DirectoryScan, directory_scan, is_agent_container_name, is_cache_entry, is_installer_name,
    is_tcc_skip_dir, system_hint_targets, system_reason,
};
use crate::disk::XdgDirs;
use crate::links::{Key, LinkBatch, LinkTable, ShardEntries, WalkLinks};
use crate::model::{ScanProgress, SystemHint};
use crate::scanner::{
    MAX_DEPTH, NO_PARENT, NodeSink, RawNode, SumAcc, expand_pool, io_pool, path_display_name,
};
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fstat, openat};
use std::cell::RefCell;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, OsStr};
use std::hash::{BuildHasherDefault, Hasher};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(target_os = "macos")]
use dfdu_sys::{VDIR, VLNK, parse_bulk_record, read_bulk};
#[cfg(target_os = "linux")]
use rustix::fs::{RawDir, StatxFlags, fstatfs, makedev, statx};
#[cfg(target_os = "linux")]
use std::mem::MaybeUninit;

#[cfg(any(target_os = "linux", target_os = "macos"))]
const DIR_BUF_BYTES: usize = 65_536;
const INLINE_STAT_LIMIT: usize = 128;
const STAT_CHUNK: usize = 128;
const CULPRIT_FILE_KEEP_MIN_BYTES: u64 = 1_048_576;
const HARDLINK_SHARDS: usize = 256;
const HARDLINK_FILTER_WORDS: usize = 1 << 18;

#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ (b as u64)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }

    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LinkStat {
    mtime: i64,
    size: u64,
    nlink: u64,
}

enum ShardMap {
    SingleDev(HashMap<u64, u32, BuildHasherDefault<FxHasher>>),
    MultiDev(HashMap<(u64, u64), u32, BuildHasherDefault<FxHasher>>),
}

impl ShardMap {
    fn new(single_dev: bool) -> Self {
        if single_dev {
            Self::SingleDev(HashMap::default())
        } else {
            Self::MultiDev(HashMap::default())
        }
    }
}

struct HardlinkShard {
    map: ShardMap,
    entries: ShardEntries,
}

impl HardlinkShard {
    fn new(single_dev: bool) -> Self {
        Self {
            map: ShardMap::new(single_dev),
            entries: ShardEntries::default(),
        }
    }
}

pub(crate) struct HardlinkSet {
    fixed_dev: Option<u64>,
    shards: Vec<Mutex<HardlinkShard>>,
    filter: Option<OnceLock<Vec<AtomicU64>>>,
    any_multi: AtomicBool,
}

struct LinkSlot {
    shard: usize,
    word: usize,
    mask: u64,
}

impl HardlinkSet {
    fn new(answers_lookups: bool, fixed_dev: Option<u64>) -> Self {
        let single_dev = fixed_dev.is_some();
        Self {
            fixed_dev,
            shards: (0..HARDLINK_SHARDS)
                .map(|_| Mutex::new(HardlinkShard::new(single_dev)))
                .collect(),
            filter: answers_lookups.then(OnceLock::new),
            any_multi: AtomicBool::new(false),
        }
    }

    fn slot(ino: u64) -> LinkSlot {
        LinkSlot {
            shard: (ino.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as usize,
            word: (ino >> 6) as usize % HARDLINK_FILTER_WORDS,
            mask: 1 << (ino & 63),
        }
    }

    #[inline]
    fn note_multi(&self) {
        if !self.any_multi.load(Ordering::Relaxed) {
            self.any_multi.store(true, Ordering::Relaxed);
        }
    }

    fn insert(&self, dev: u64, ino: u64, stat: LinkStat) -> (bool, u32) {
        let slot = Self::slot(ino);
        let (fresh, local_idx, non_empty) = {
            let mut shard = self.shards[slot.shard]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let HardlinkShard { map, entries } = &mut *shard;
            match map {
                ShardMap::SingleDev(m) => match m.entry(ino) {
                    Entry::Vacant(vacant) => {
                        let idx = entries.push(stat.size, stat.mtime, stat.nlink);
                        assert!(idx < (1 << 24), "too many hardlinks in one shard");
                        vacant.insert(idx);
                        (true, idx, stat.size > 0)
                    }
                    Entry::Occupied(occ) => {
                        let idx = *occ.get();
                        let (sz, _, _, _) = entries.get(idx);
                        if sz > 0 {
                            entries.mark_multi(idx);
                        }
                        (false, idx, sz > 0)
                    }
                },
                ShardMap::MultiDev(m) => match m.entry((dev, ino)) {
                    Entry::Vacant(vacant) => {
                        let idx = entries.push(stat.size, stat.mtime, stat.nlink);
                        assert!(idx < (1 << 24), "too many hardlinks in one shard");
                        vacant.insert(idx);
                        (true, idx, stat.size > 0)
                    }
                    Entry::Occupied(occ) => {
                        let idx = *occ.get();
                        let (sz, _, _, _) = entries.get(idx);
                        if sz > 0 {
                            entries.mark_multi(idx);
                        }
                        (false, idx, sz > 0)
                    }
                },
            }
        };
        if !fresh {
            if non_empty {
                self.note_multi();
            }
        } else if let Some(filter) = &self.filter {
            let words = filter.get_or_init(|| {
                (0..HARDLINK_FILTER_WORDS)
                    .map(|_| AtomicU64::new(0))
                    .collect()
            });
            words[slot.word].fetch_or(slot.mask, Ordering::Relaxed);
        }
        (fresh, ((slot.shard as u32) << 24) | local_idx)
    }

    fn lookup(&self, dev: u64, ino: u64) -> Option<(u32, LinkStat)> {
        if self.fixed_dev.is_some_and(|d| d != dev) {
            return None;
        }
        let words = self.filter.as_ref()?.get()?;
        let slot = Self::slot(ino);
        if words[slot.word].load(Ordering::Relaxed) & slot.mask != slot.mask {
            return None;
        }
        let (local_idx, stat) = {
            let mut shard = self.shards[slot.shard]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let local_idx = match &shard.map {
                ShardMap::SingleDev(m) => *m.get(&ino)?,
                ShardMap::MultiDev(m) => *m.get(&(dev, ino))?,
            };
            let (size, mtime, nlink, _) = shard.entries.get(local_idx);
            if size > 0 {
                shard.entries.mark_multi(local_idx);
            }
            (
                local_idx,
                LinkStat {
                    mtime,
                    size,
                    nlink: nlink as u64,
                },
            )
        };
        if stat.size > 0 {
            self.note_multi();
        }
        let raw_id = ((slot.shard as u32) << 24) | local_idx;
        Some((raw_id, stat))
    }

    pub(crate) fn into_walk_links(self, collapse_single: bool) -> WalkLinks {
        let fixed_dev = self.fixed_dev;
        let has_multi = self.any_multi.into_inner();
        drop(self.filter);

        if collapse_single && !has_multi {
            let mut any_entries = false;
            let mut shard_entries = Vec::with_capacity(self.shards.len());
            for m in self.shards {
                let shard = m.into_inner().unwrap_or_else(|e| e.into_inner());
                drop(shard.map);
                if shard.entries.len() > 0 {
                    any_entries = true;
                }
                shard_entries.push(shard.entries);
            }
            return if any_entries {
                WalkLinks::all_external(shard_entries)
            } else {
                WalkLinks::default()
            };
        }

        let mut offsets = Vec::with_capacity(self.shards.len() + 1);
        let mut total_raw = 0usize;
        let mut total_multi = 0usize;
        let mut total_single = 0usize;
        let mut shards: Vec<HardlinkShard> = Vec::with_capacity(self.shards.len());
        for m in self.shards {
            let shard = m.into_inner().unwrap_or_else(|e| e.into_inner());
            offsets.push(total_raw);
            let len = shard.entries.len();
            total_raw += len;
            for idx in 0..len {
                let (size, _, _, multi) = shard.entries.get(idx as u32);
                if size == 0 {
                    continue;
                }
                if collapse_single && !multi {
                    total_single += 1;
                } else {
                    total_multi += 1;
                }
            }
            shards.push(shard);
        }
        offsets.push(total_raw);

        if total_multi == 0 && total_single == 0 {
            return WalkLinks::default();
        }

        let mut remap = vec![u32::MAX; total_raw];
        let mut bytes = Vec::with_capacity(total_multi);
        let mut totals = Vec::with_capacity(total_multi);
        let mut single_sizes = Vec::with_capacity(total_single);
        let mut inos = if fixed_dev.is_some() {
            Vec::with_capacity(total_multi)
        } else {
            Vec::new()
        };
        let mut keys: Vec<Key> = if fixed_dev.is_none() {
            Vec::with_capacity(total_multi)
        } else {
            Vec::new()
        };

        for (shard_idx, shard) in shards.into_iter().enumerate() {
            let base = offsets[shard_idx];
            let entries = shard.entries;
            if collapse_single {
                for idx in 0..entries.len() {
                    let (size, _, _, multi) = entries.get(idx as u32);
                    if size == 0 || multi {
                        continue;
                    }
                    let sidx = single_sizes.len() as u32;
                    assert!(sidx < ((1 << 31) - 1), "too many external hardlinks");
                    single_sizes.push(size);
                    remap[base + idx] = (1 << 31) | sidx;
                }
            }
            match shard.map {
                ShardMap::SingleDev(mut m) => {
                    for (ino, idx) in m.drain() {
                        let (size, _, nlink, multi) = entries.get(idx);
                        if size == 0 || (collapse_single && !multi) {
                            continue;
                        }
                        let dense = bytes.len() as u32;
                        assert!(dense < (1 << 31), "too many shared hardlinks");
                        remap[base + idx as usize] = dense;
                        inos.push(ino);
                        bytes.push(size);
                        totals.push(nlink);
                    }
                }
                ShardMap::MultiDev(mut m) => {
                    for ((dev, ino), idx) in m.drain() {
                        let (size, _, nlink, multi) = entries.get(idx);
                        if size == 0 || (collapse_single && !multi) {
                            continue;
                        }
                        let dense = bytes.len() as u32;
                        assert!(dense < (1 << 31), "too many shared hardlinks");
                        remap[base + idx as usize] = dense;
                        keys.push((ino, dev));
                        bytes.push(size);
                        totals.push(nlink);
                    }
                }
            }
        }

        let table = match fixed_dev {
            Some(dev) if !bytes.is_empty() => LinkTable::single_dev(dev, inos, bytes, totals),
            _ if !bytes.is_empty() => LinkTable::multi_dev(keys, bytes, totals),
            _ => LinkTable::default(),
        };
        WalkLinks::remapped(table, offsets, remap, single_sizes)
    }

    pub(crate) fn snapshot_walk_links(&self) -> WalkLinks {
        let fixed_dev = self.fixed_dev;
        let mut bytes = Vec::new();
        let mut totals = Vec::new();
        let mut inos = Vec::new();
        let mut keys: Vec<Key> = Vec::new();
        let mut offsets = Vec::with_capacity(self.shards.len() + 1);
        let mut remap = Vec::new();

        for shard_mutex in &self.shards {
            let shard = shard_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let base = remap.len();
            offsets.push(base);
            remap.resize(base + shard.entries.len(), u32::MAX);
            match &shard.map {
                ShardMap::SingleDev(m) => {
                    for (&ino, &idx) in m {
                        let (size, _, nlink, _) = shard.entries.get(idx);
                        if size == 0 {
                            continue;
                        }
                        let dense = bytes.len() as u32;
                        remap[base + idx as usize] = dense;
                        inos.push(ino);
                        bytes.push(size);
                        totals.push(nlink);
                    }
                }
                ShardMap::MultiDev(m) => {
                    for (&(dev, ino), &idx) in m {
                        let (size, _, nlink, _) = shard.entries.get(idx);
                        if size == 0 {
                            continue;
                        }
                        let dense = bytes.len() as u32;
                        remap[base + idx as usize] = dense;
                        keys.push((ino, dev));
                        bytes.push(size);
                        totals.push(nlink);
                    }
                }
            }
        }
        offsets.push(remap.len());

        let table = match fixed_dev {
            Some(dev) if !bytes.is_empty() => LinkTable::single_dev(dev, inos, bytes, totals),
            _ if !bytes.is_empty() => LinkTable::multi_dev(keys, bytes, totals),
            _ => LinkTable::default(),
        };
        WalkLinks::remapped(table, offsets, remap, Vec::new())
    }

    fn unique_bytes(&self) -> u64 {
        let mut total = 0u64;
        for shard_mutex in &self.shards {
            let shard = shard_mutex.lock().unwrap_or_else(|e| e.into_inner());
            for i in 0..shard.entries.len() {
                if let Some(sz) = shard.entries.size_of(i) {
                    total = total.saturating_add(sz);
                }
            }
        }
        total
    }
}

#[derive(Default)]
struct LocalProgress {
    dirs: u64,
    files: u64,
    bytes: u64,
    skipped: u64,
}

impl LocalProgress {
    fn flush_into(&mut self, progress: &ScanProgress) {
        let batch = std::mem::take(self);
        if batch.dirs > 0 {
            progress.dirs.fetch_add(batch.dirs, Ordering::Relaxed);
        }
        if batch.files > 0 {
            progress.files.fetch_add(batch.files, Ordering::Relaxed);
        }
        if batch.bytes > 0 {
            progress.bytes.fetch_add(batch.bytes, Ordering::Relaxed);
        }
        if batch.skipped > 0 {
            progress.skipped.fetch_add(batch.skipped, Ordering::Relaxed);
        }
    }
}

thread_local! {
    static LOCAL_PROGRESS: RefCell<LocalProgress> = const {
        RefCell::new(LocalProgress { dirs: 0, files: 0, bytes: 0, skipped: 0 })
    };
}

fn record_progress(progress: &ScanProgress, dirs: u64, files: u64, bytes: u64, skipped: u64) {
    LOCAL_PROGRESS.with(|cell| {
        let mut local = cell.borrow_mut();
        local.dirs += dirs;
        local.files += files;
        local.bytes += bytes;
        local.skipped += skipped;
        if local.dirs >= 64 || local.files >= 4096 {
            local.flush_into(progress);
        }
    });
}

fn flush_local_progress(progress: &ScanProgress) {
    LOCAL_PROGRESS.with(|cell| cell.borrow_mut().flush_into(progress));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dir,
    File,
    Symlink,
    Other,
}

impl From<FileType> for Kind {
    fn from(file_type: FileType) -> Self {
        match file_type {
            FileType::Directory => Self::Dir,
            FileType::RegularFile => Self::File,
            FileType::Symlink => Self::Symlink,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Copy)]
struct EntryStat {
    size: u64,
    mtime: i64,
    dev: u64,
    ino: u64,
    nlink: u64,
    is_dir: bool,
    is_symlink: bool,
}

impl EntryStat {
    fn is_hardlink(&self) -> bool {
        !self.is_symlink && self.nlink > 1 && self.ino != 0
    }
}

#[cfg(target_os = "linux")]
fn stat_at<Fd: AsFd, P: rustix::path::Arg>(dir: Fd, name: P) -> rustix::io::Result<EntryStat> {
    let st = statx(
        dir,
        name,
        AtFlags::SYMLINK_NOFOLLOW | AtFlags::STATX_DONT_SYNC,
        StatxFlags::TYPE
            | StatxFlags::NLINK
            | StatxFlags::INO
            | StatxFlags::SIZE
            | StatxFlags::BLOCKS
            | StatxFlags::MTIME,
    )?;
    let size = if st.stx_mask & StatxFlags::BLOCKS.bits() != 0 {
        st.stx_blocks.saturating_mul(512)
    } else {
        st.stx_size
    };
    let mode_type = st.stx_mode & 0o170_000;
    Ok(EntryStat {
        size,
        mtime: st.stx_mtime.tv_sec,
        dev: makedev(st.stx_dev_major, st.stx_dev_minor) as u64,
        ino: st.stx_ino,
        nlink: st.stx_nlink as u64,
        is_dir: mode_type == 0o040_000,
        is_symlink: mode_type == 0o120_000,
    })
}

#[cfg(not(target_os = "linux"))]
fn stat_at<Fd: AsFd, P: rustix::path::Arg>(dir: Fd, name: P) -> rustix::io::Result<EntryStat> {
    let st = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let mode_type = (st.st_mode as u32) & 0o170_000;
    Ok(EntryStat {
        size: (st.st_blocks as u64).saturating_mul(512),
        mtime: st.st_mtime as i64,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        nlink: st.st_nlink as u64,
        is_dir: mode_type == 0o040_000,
        is_symlink: mode_type == 0o120_000,
    })
}

fn open_dir_path(path: &Path, nofollow: bool) -> rustix::io::Result<OwnedFd> {
    let mut flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    if nofollow {
        flags |= OFlags::NOFOLLOW;
    }
    openat(CWD, path, flags, Mode::empty())
}

#[derive(Clone, Copy, Default)]
struct FsTraits {
    dir_size_counts_names: bool,
    dirent_ino_is_inode: bool,
}

#[cfg(target_os = "linux")]
fn fs_traits(fd: &OwnedFd) -> FsTraits {
    const BTRFS: i64 = 0x9123_683E;
    const EXT: i64 = 0xEF53;
    const XFS: i64 = 0x5846_5342;
    const F2FS: i64 = 0xF2F5_2010;
    const TMPFS: i64 = 0x0102_1994;
    match fstatfs(fd).map(|s| s.f_type) {
        Ok(BTRFS) => FsTraits {
            dir_size_counts_names: true,
            dirent_ino_is_inode: true,
        },
        Ok(EXT | XFS | F2FS | TMPFS) => FsTraits {
            dir_size_counts_names: false,
            dirent_ino_is_inode: true,
        },
        _ => FsTraits::default(),
    }
}

#[cfg(not(target_os = "linux"))]
fn fs_traits(_fd: &OwnedFd) -> FsTraits {
    FsTraits::default()
}

#[cfg(target_os = "linux")]
thread_local! {
    static DIR_BUF_POOL: RefCell<Vec<Vec<MaybeUninit<u8>>>> = const { RefCell::new(Vec::new()) };
}

#[cfg(target_os = "linux")]
fn read_dir_entries(
    fd: &OwnedFd,
    name_bytes: Option<u64>,
    mut on_entry: impl FnMut(&CStr, Kind, u64),
) -> u64 {
    if name_bytes == Some(0) {
        return 0;
    }
    let mut buf = DIR_BUF_POOL
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_else(|| vec![MaybeUninit::uninit(); DIR_BUF_BYTES]);
    let mut read_errors = 0u64;
    let mut seen_bytes = 0u64;
    {
        let mut entries = RawDir::new(fd, &mut buf);
        while let Some(entry) = entries.next() {
            let Ok(entry) = entry else {
                read_errors += 1;
                break;
            };
            let cname = entry.file_name();
            let raw = cname.to_bytes();
            if raw == b"." || raw == b".." {
                continue;
            }
            on_entry(cname, entry.file_type().into(), entry.ino());
            seen_bytes += raw.len() as u64;
            if name_bytes == Some(seen_bytes) {
                break;
            }
        }
    }
    DIR_BUF_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        if pool.len() < 4 {
            pool.push(buf);
        }
    });
    read_errors
}

#[cfg(not(target_os = "linux"))]
fn read_dir_entries(
    fd: &OwnedFd,
    _name_bytes: Option<u64>,
    mut on_entry: impl FnMut(&CStr, Kind, u64),
) -> u64 {
    let Ok(mut dir) = rustix::fs::Dir::read_from(fd) else {
        return 1;
    };
    let mut read_errors = 0u64;
    while let Some(entry) = dir.read() {
        let Ok(entry) = entry else {
            read_errors += 1;
            break;
        };
        let cname = entry.file_name();
        let raw = cname.to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        on_entry(cname, entry.file_type().into(), entry.ino());
    }
    read_errors
}

#[cfg(target_os = "macos")]
thread_local! {
    static BULK_BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

struct OpenDir {
    fd: OwnedFd,
    mtime: i64,
    name_bytes: Option<u64>,
}

#[derive(Clone, Copy)]
struct Span {
    start: u32,
    end: u32,
}

impl Span {
    fn append(names: &mut Vec<u8>, name: &[u8]) -> Self {
        let start = names.len() as u32;
        names.extend_from_slice(name);
        names.push(0);
        Self {
            start,
            end: names.len() as u32,
        }
    }

    fn cname(self, names: &[u8]) -> &CStr {
        CStr::from_bytes_until_nul(&names[self.start as usize..self.end as usize])
            .expect("nul-terminated name")
    }
}

#[derive(Clone, Copy)]
struct Sub {
    name: Span,
    mtime: i64,
    dev_known: bool,
}

#[derive(Clone, Copy)]
struct Spilled {
    name: Span,
    kind: Kind,
    ino: u64,
}

struct Parent {
    fd: OwnedFd,
    names: Vec<u8>,
    path: PathBuf,
}

impl Parent {
    fn cname(&self, sub: Sub) -> &CStr {
        sub.name.cname(&self.names)
    }

    fn name(&self, sub: Sub) -> &[u8] {
        self.cname(sub).to_bytes()
    }
}

#[derive(PartialEq, Eq)]
enum OpenFail {
    Unreadable,
    OtherDevice,
}

struct Volume<'a> {
    dev: u64,
    fs: FsTraits,
    hardlinks: Arc<HardlinkSet>,
    progress: &'a ScanProgress,
    reports_progress: bool,
}

impl<'a> Volume<'a> {
    fn rooted_at(
        fd: OwnedFd,
        stat: Option<rustix::fs::Stat>,
        progress: &'a ScanProgress,
        reports_progress: bool,
    ) -> (Self, OpenDir) {
        let stat = stat.as_ref();
        let fs = if stat.is_some() {
            fs_traits(&fd)
        } else {
            FsTraits::default()
        };
        let dev = stat.map_or(0, |st| st.st_dev as u64);
        let volume = Self {
            dev,
            fs,
            hardlinks: Arc::new(HardlinkSet::new(
                fs.dirent_ino_is_inode,
                (dev != 0).then_some(dev),
            )),
            progress,
            reports_progress,
        };
        let dir = OpenDir {
            fd,
            mtime: stat.map_or(0, |st| st.st_mtime as i64),
            name_bytes: stat.and_then(|st| volume.dir_name_bytes(st.st_size as u64)),
        };
        (volume, dir)
    }

    fn dir_name_bytes(&self, dir_size: u64) -> Option<u64> {
        (self.fs.dir_size_counts_names && dir_size.is_multiple_of(2)).then_some(dir_size / 2)
    }

    fn cancelled(&self) -> bool {
        self.progress.is_cancelled()
    }

    fn record(&self, dirs: u64, files: u64, bytes: u64, skipped: u64) {
        if self.reports_progress {
            record_progress(self.progress, dirs, files, bytes, skipped);
        }
    }

    fn counted_link(&self, kind: Kind, ino: u64) -> Option<(u32, LinkStat)> {
        if kind != Kind::File {
            return None;
        }
        self.hardlinks.lookup(self.dev, ino)
    }

    fn open_child(&self, parent: &Parent, sub: Sub) -> Result<OpenDir, OpenFail> {
        let fd = openat(
            &parent.fd,
            parent.cname(sub),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| OpenFail::Unreadable)?;
        if sub.dev_known {
            return Ok(OpenDir {
                fd,
                mtime: sub.mtime,
                name_bytes: None,
            });
        }
        let st = fstat(&fd).map_err(|_| OpenFail::Unreadable)?;
        if self.dev != 0 && st.st_dev as u64 != self.dev {
            return Err(OpenFail::OtherDevice);
        }
        Ok(OpenDir {
            fd,
            mtime: sub.mtime.max(st.st_mtime as i64),
            name_bytes: self.dir_name_bytes(st.st_size as u64),
        })
    }

    fn sum_dir(&'a self, scope: &rayon::Scope<'a>, dir: OpenDir, total: Arc<SumAcc>, depth: usize) {
        if self.cancelled() || depth >= MAX_DEPTH {
            return;
        }
        let mut listing = Listing::new(self, None, 0);
        listing.list(&dir);
        self.sum_listing(scope, dir, total, depth, listing);
    }

    fn sum_listing(
        &'a self,
        scope: &rayon::Scope<'a>,
        dir: OpenDir,
        total: Arc<SumAcc>,
        depth: usize,
        listing: Listing<'_>,
    ) {
        let Listing {
            tallier,
            names,
            subs,
            spilled,
        } = listing;
        let tally = tallier.tally;
        self.record(
            1,
            tally.files,
            tally.bytes.saturating_add(tally.first_link_bytes),
            tally.skipped,
        );
        tally.sum_into(&total);

        if subs.is_empty() && spilled.is_empty() {
            return;
        }
        let parent = Arc::new(Parent {
            fd: dir.fd,
            names,
            path: PathBuf::new(),
        });
        if !spilled.is_empty() {
            let into = FanoutInto::Total(Arc::clone(&total));
            Fanout::start(scope, self, &parent, spilled, into);
        }
        let Some((&last, rest)) = subs.split_last() else {
            return;
        };
        for &sub in rest {
            let (parent, total) = (Arc::clone(&parent), Arc::clone(&total));
            scope.spawn(move |scope| self.sum_child(scope, parent, sub, total, depth + 1));
        }
        self.sum_child(scope, parent, last, total, depth + 1);
    }

    fn sum_child(
        &'a self,
        scope: &rayon::Scope<'a>,
        parent: Arc<Parent>,
        sub: Sub,
        total: Arc<SumAcc>,
        depth: usize,
    ) {
        if self.cancelled() {
            return;
        }
        let dir = match self.open_child(&parent, sub) {
            Ok(dir) => dir,
            Err(OpenFail::OtherDevice) => return,
            Err(OpenFail::Unreadable) => return self.record(0, 0, 0, 1),
        };
        drop(parent);
        total.note_mtime(dir.mtime);
        self.sum_dir(scope, dir, total, depth);
    }

    fn summarize_child(
        &'a self,
        scope: &rayon::Scope<'a>,
        sink: &NodeSink,
        parent: Arc<Parent>,
        sub: Sub,
        id: usize,
        parent_id: usize,
    ) {
        if self.cancelled() {
            return;
        }
        let name = parent.name(sub);
        let mut node = RawNode::placeholder(
            id,
            parent_id,
            String::from_utf8_lossy(name).into_owned(),
            parent.path.join(OsStr::from_bytes(name)),
            true,
        );
        let dir = match self.open_child(&parent, sub) {
            Ok(dir) => dir,
            Err(OpenFail::OtherDevice) => return sink.push(node),
            Err(OpenFail::Unreadable) => return,
        };
        drop(parent);
        let total = Arc::new(SumAcc::default());
        node.mtime_secs = dir.mtime;
        node.summarize_into(&total);
        sink.push(node);
        self.sum_dir(scope, dir, total, 1);
    }
}

#[derive(Clone, Copy)]
struct Keep<'a> {
    parent: usize,
    path: &'a Path,
    all: bool,
    known: Option<&'a HashSet<String>>,
}

impl Keep<'_> {
    fn file_node(&self, name: &[u8], size: u64, mtime: i64, is_symlink: bool) -> RawNode {
        RawNode::file(
            self.parent,
            String::from_utf8_lossy(name).into_owned(),
            self.path.join(OsStr::from_bytes(name)),
            size,
            mtime,
            is_symlink,
        )
    }
}

#[derive(Default)]
struct Tally {
    bytes: u64,
    first_link_bytes: u64,
    files: u64,
    skipped: u64,
    newest_mtime: i64,
    links: Vec<u32>,
    kept: Vec<RawNode>,
    largest: Option<RawNode>,
}

impl Tally {
    fn sum_into(self, total: &SumAcc) {
        total.add(self.bytes, self.files, self.newest_mtime);
        total.add_links(self.links);
    }

    fn absorb(&mut self, other: Tally) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.first_link_bytes = self.first_link_bytes.saturating_add(other.first_link_bytes);
        self.files += other.files;
        self.skipped += other.skipped;
        self.newest_mtime = self.newest_mtime.max(other.newest_mtime);
        if self.links.is_empty() && self.links.capacity() < other.links.len() {
            self.links = other.links;
        } else {
            self.links.extend_from_slice(&other.links);
        }
        self.kept.extend(other.kept);
        if let Some(theirs) = other.largest
            && self
                .largest
                .as_ref()
                .is_none_or(|mine| theirs.size > mine.size)
        {
            self.largest = Some(theirs);
        }
    }

    fn settle_into(mut self, sink: &NodeSink, mut node: RawNode, keep_all: bool) {
        let mut kept = std::mem::take(&mut self.kept);
        kept.extend(self.largest.take());
        let kept_files = kept.iter().filter(|kept| !kept.is_dir).count() as u64;
        node.partial_files = !keep_all && self.files > kept_files;
        node.size = self.bytes;
        node.links = LinkBatch::from_vec(self.links);
        node.file_count = self.files;
        node.mtime_secs = self.newest_mtime;
        sink.push_with_files(node, kept);
    }
}

struct Tallier<'a> {
    volume: &'a Volume<'a>,
    keep: Option<Keep<'a>>,
    tally: Tally,
}

impl Tallier<'_> {
    fn is_known(&self, name: &[u8]) -> bool {
        self.keep
            .and_then(|keep| keep.known)
            .is_some_and(|known| known.contains(String::from_utf8_lossy(name).as_ref()))
    }

    fn is_dir_after_all(&mut self, dir: &OwnedFd, cname: &CStr, kind: Kind, ino: u64) -> bool {
        let name = cname.to_bytes();
        if kind == Kind::Symlink && self.keep.is_none() {
            self.tally.files += 1;
            return false;
        }
        if self.is_known(name) {
            return false;
        }
        if let Some((raw_id, stat)) = self.volume.counted_link(kind, ino) {
            self.hardlink(name, raw_id, stat, false);
            return false;
        }
        let Ok(st) = stat_at(dir, cname) else {
            self.tally.skipped += 1;
            return false;
        };
        if kind == Kind::Other && st.is_dir && !st.is_symlink {
            return true;
        }
        self.statted(name, &st);
        false
    }

    fn statted(&mut self, name: &[u8], st: &EntryStat) {
        if st.is_symlink && self.keep.is_none() {
            self.tally.files += 1;
            return;
        }
        let local = self.volume.dev == 0 || self.volume.dev == st.dev;
        if local && st.is_hardlink() {
            let stat = LinkStat {
                mtime: st.mtime,
                size: st.size,
                nlink: st.nlink,
            };
            let (first, raw_id) = self.volume.hardlinks.insert(st.dev, st.ino, stat);
            return self.hardlink(name, raw_id, stat, first);
        }
        let size = if local || st.is_symlink { st.size } else { 0 };
        self.file(name, size, st.mtime, st.is_symlink, None);
    }

    fn hardlink(&mut self, name: &[u8], raw_id: u32, stat: LinkStat, first: bool) {
        if let Some(shared) = &self.volume.progress.shared_bytes {
            if first {
                shared.fetch_add(stat.size, Ordering::Relaxed);
            }
            return self.file(name, 0, stat.mtime, false, None);
        }
        if stat.size == 0 {
            return self.file(name, 0, stat.mtime, false, None);
        }
        if first {
            self.tally.first_link_bytes =
                self.tally.first_link_bytes.saturating_add(stat.size);
        }
        self.file(name, stat.size, stat.mtime, false, Some(raw_id));
    }

    fn file(&mut self, name: &[u8], size: u64, mtime: i64, is_symlink: bool, link: Option<u32>) {
        let tally = &mut self.tally;
        if let Some(raw_id) = link {
            tally.links.push(raw_id);
        } else {
            tally.bytes = tally.bytes.saturating_add(size);
        }
        tally.files += 1;
        tally.newest_mtime = tally.newest_mtime.max(mtime);
        let Some(keep) = &self.keep else {
            return;
        };
        let file = || {
            let mut node = keep.file_node(name, size, mtime, is_symlink);
            if let Some(raw_id) = link {
                node.links.push(raw_id);
            }
            node
        };
        if keep.all || std::str::from_utf8(name).is_ok_and(is_installer_name) {
            tally.kept.push(file());
        } else if size >= CULPRIT_FILE_KEEP_MIN_BYTES
            && tally.largest.as_ref().is_none_or(|prev| size > prev.size)
        {
            tally.largest = Some(file());
        }
    }
}

struct NodeParts {
    node: Option<RawNode>,
    tallies: Vec<(usize, Tally)>,
}

enum FanoutInto<'a> {
    Total(Arc<SumAcc>),
    Node {
        sink: &'a NodeSink,
        file_parent: Option<usize>,
        parts: Mutex<NodeParts>,
    },
}

impl<'a> FanoutInto<'a> {
    fn node(sink: &'a NodeSink, node: RawNode, listed: Tally, file_parent: Option<usize>) -> Self {
        Self::Node {
            sink,
            file_parent,
            parts: Mutex::new(NodeParts {
                node: Some(node),
                tallies: vec![(0, listed)],
            }),
        }
    }
}

struct Fanout<'a> {
    volume: &'a Volume<'a>,
    parent: Arc<Parent>,
    files: Vec<Spilled>,
    into: FanoutInto<'a>,
}

impl<'a> Fanout<'a> {
    fn start(
        scope: &rayon::Scope<'a>,
        volume: &'a Volume<'a>,
        parent: &Arc<Parent>,
        files: Vec<Spilled>,
        into: FanoutInto<'a>,
    ) {
        let chunks = files.len().div_ceil(STAT_CHUNK);
        let fanout = Arc::new(Self {
            volume,
            parent: Arc::clone(parent),
            files,
            into,
        });
        for chunk in 0..chunks {
            let fanout = Arc::clone(&fanout);
            scope.spawn(move |_| fanout.stat_chunk(chunk));
        }
    }

    fn stat_chunk(&self, chunk: usize) {
        let volume = self.volume;
        let parent = &*self.parent;
        let keep = match &self.into {
            FanoutInto::Node {
                file_parent: Some(id),
                ..
            } => Some(Keep {
                parent: *id,
                path: &parent.path,
                all: false,
                known: None,
            }),
            _ => None,
        };
        let mut tallier = Tallier {
            volume,
            keep,
            tally: Tally::default(),
        };
        if !volume.cancelled() {
            let first = chunk * STAT_CHUNK;
            let files = &self.files[first..(first + STAT_CHUNK).min(self.files.len())];
            for file in files {
                let cname = file.name.cname(&parent.names);
                tallier.is_dir_after_all(&parent.fd, cname, file.kind, file.ino);
            }
        }
        let tally = tallier.tally;
        volume.record(
            0,
            tally.files,
            tally.bytes.saturating_add(tally.first_link_bytes),
            tally.skipped,
        );
        match &self.into {
            FanoutInto::Total(total) => tally.sum_into(total),
            FanoutInto::Node { sink, parts, .. } => {
                let mut parts = parts.lock().unwrap_or_else(|e| e.into_inner());
                parts.tallies.push((chunk + 1, tally));
                if parts.tallies.len() <= self.files.len().div_ceil(STAT_CHUNK) {
                    return;
                }
                let Some(node) = parts.node.take() else {
                    return;
                };
                let mut tallies = std::mem::take(&mut parts.tallies);
                drop(parts);
                tallies.sort_unstable_by_key(|(order, _)| *order);
                let total_links: usize = tallies.iter().map(|(_, p)| p.links.len()).sum();
                let mut whole = Tally::default();
                if total_links > 0 {
                    whole.links.reserve_exact(total_links);
                }
                for (_, part) in tallies {
                    whole.absorb(part);
                }
                whole.settle_into(sink, node, false);
            }
        }
    }
}

struct Listing<'a> {
    tallier: Tallier<'a>,
    names: Vec<u8>,
    subs: Vec<Sub>,
    spilled: Vec<Spilled>,
}

impl<'a> Listing<'a> {
    fn new(volume: &'a Volume<'a>, keep: Option<Keep<'a>>, dir_mtime: i64) -> Self {
        Self {
            tallier: Tallier {
                volume,
                keep,
                tally: Tally {
                    newest_mtime: dir_mtime,
                    ..Tally::default()
                },
            },
            names: Vec::new(),
            subs: Vec::new(),
            spilled: Vec::new(),
        }
    }

    fn list(&mut self, dir: &OpenDir) {
        #[cfg(target_os = "macos")]
        {
            if self.list_bulk(dir) {
                return;
            }
        }
        self.list_entries(dir);
    }

    fn list_entries(&mut self, dir: &OpenDir) {
        let keep = self.tallier.keep;
        let stats_inline = keep.is_some_and(|keep| keep.all);
        let mut inline_left = INLINE_STAT_LIMIT;

        let read_errors = read_dir_entries(&dir.fd, dir.name_bytes, |cname, kind, ino| {
            let may_spill = match kind {
                Kind::File => true,
                Kind::Symlink => keep.is_some(),
                Kind::Dir | Kind::Other => false,
            };
            if !may_spill || stats_inline {
                return self.entry(&dir.fd, cname, kind, ino);
            }
            if inline_left > 0 {
                inline_left -= 1;
                return self.entry(&dir.fd, cname, kind, ino);
            }
            self.spilled.push(Spilled {
                name: Span::append(&mut self.names, cname.to_bytes()),
                kind,
                ino,
            });
        });
        self.tallier.tally.skipped += read_errors;

        if self.spilled.len() < STAT_CHUNK {
            for file in std::mem::take(&mut self.spilled) {
                let cname = file.name.cname(&self.names);
                self.tallier
                    .is_dir_after_all(&dir.fd, cname, file.kind, file.ino);
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn list_bulk(&mut self, dir: &OpenDir) -> bool {
        let mut buf = BULK_BUF_POOL
            .with(|pool| pool.borrow_mut().pop())
            .unwrap_or_else(|| vec![0u8; DIR_BUF_BYTES]);
        let mut any_batch = false;
        let listed = loop {
            match read_bulk(dir.fd.as_fd(), &mut buf) {
                Ok(0) => break true,
                Ok(count) => {
                    any_batch = true;
                    self.bulk_batch(&buf, count);
                }
                Err(_) if !any_batch => break false,
                Err(_) => {
                    self.tallier.tally.skipped += 1;
                    break true;
                }
            }
        };
        BULK_BUF_POOL.with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < 4 {
                pool.push(buf);
            }
        });
        listed
    }

    #[cfg(target_os = "macos")]
    fn bulk_batch(&mut self, buf: &[u8], count: u32) {
        let root_dev = self.tallier.volume.dev;
        let mut offset = 0usize;
        for _ in 0..count {
            let Ok((entry, next)) = parse_bulk_record(buf, offset) else {
                self.tallier.tally.skipped += 1;
                break;
            };
            offset = next;
            let name = entry.name;
            if name == b"." || name == b".." {
                continue;
            }
            if entry.error != 0 {
                self.tallier.tally.skipped += 1;
                continue;
            }
            let mtime = entry.mtime.map(|(secs, _)| secs).unwrap_or(0);
            match entry.obj_type {
                Some(VDIR) => {
                    if let Some(dev) = entry.dev
                        && root_dev != 0
                        && (dev as u64) != root_dev
                    {
                        self.foreign_dir(name);
                        continue;
                    }
                    let tally = &mut self.tallier.tally;
                    tally.newest_mtime = tally.newest_mtime.max(mtime);
                    self.subdir(name, mtime, entry.dev.is_some());
                }
                Some(VLNK) if self.tallier.keep.is_none() => self.tallier.tally.files += 1,
                Some(obj_type) => {
                    if self.tallier.is_known(name) {
                        continue;
                    }
                    self.tallier.statted(
                        name,
                        &EntryStat {
                            size: entry.alloc.or(entry.size).unwrap_or(0).max(0) as u64,
                            mtime,
                            dev: entry.dev.map(|dev| dev as u64).unwrap_or(root_dev),
                            ino: entry.ino.unwrap_or(0),
                            nlink: entry.nlink.unwrap_or(1) as u64,
                            is_dir: false,
                            is_symlink: obj_type == VLNK,
                        },
                    );
                }
                None => self.tallier.tally.skipped += 1,
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn foreign_dir(&mut self, name: &[u8]) {
        if let Some(keep) = &self.tallier.keep {
            self.tallier.tally.kept.push(RawNode::placeholder(
                0,
                keep.parent,
                String::from_utf8_lossy(name).into_owned(),
                keep.path.join(OsStr::from_bytes(name)),
                true,
            ));
        }
    }

    fn subdir(&mut self, name: &[u8], mtime: i64, dev_known: bool) {
        self.subs.push(Sub {
            name: Span::append(&mut self.names, name),
            mtime,
            dev_known,
        });
    }

    fn entry(&mut self, dir: &OwnedFd, cname: &CStr, kind: Kind, ino: u64) {
        if kind == Kind::Dir || self.tallier.is_dir_after_all(dir, cname, kind, ino) {
            self.subdir(cname.to_bytes(), 0, false);
        }
    }
}

struct Tree<'a> {
    exclude: Option<&'a Path>,
    volume: Volume<'a>,
    xdg: &'a XdgDirs,
    library_logs: PathBuf,
    sink: &'a NodeSink,
}

impl<'a> Tree<'a> {
    fn keeps_all_files(&self, node: &RawNode, depth: usize) -> bool {
        let xdg = self.xdg;
        depth == 0
            || (depth == 1 && !is_cache_entry(&node.path, xdg))
            || node.path == xdg.downloads
            || node.path == xdg.trash_files
            || node.path == xdg.mac_trash
            || node.path == xdg.cache
            || node.path == xdg.library_caches
            || node.path == self.library_logs
            || is_agent_container_name(&node.name)
    }

    fn scan_dir(&'a self, scope: &rayon::Scope<'a>, dir: OpenDir, node: RawNode, depth: usize) {
        let volume = &self.volume;
        if volume.cancelled() || depth >= MAX_DEPTH {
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
            let mut node = node;
            node.mtime_secs = dir.mtime;
            node.summarize_into(&total);
            self.sink.push(node);
            return volume.sum_dir(scope, dir, total, depth);
        }
        let file_parent = (mode == DirectoryScan::List).then_some(node.id);
        let keep_all = file_parent.is_some() && self.keeps_all_files(&node, depth);
        let keep = file_parent.map(|parent| Keep {
            parent,
            path: &node.path,
            all: keep_all,
            known: None,
        });
        let mut listing = Listing::new(volume, keep, dir.mtime);
        listing.list(&dir);
        if mode == DirectoryScan::CacheListing && !self.sink.reserve_cache_rows(listing.subs.len())
        {
            let total = Arc::new(SumAcc::default());
            let mut folder = node.clone();
            folder.mtime_secs = dir.mtime;
            folder.summarize_into(&total);
            self.sink.push(folder);
            return volume.sum_listing(scope, dir, total, depth, listing);
        }
        let Listing {
            tallier,
            names,
            subs,
            spilled,
        } = listing;
        let tally = tallier.tally;
        volume.record(
            1,
            tally.files,
            tally.bytes.saturating_add(tally.first_link_bytes),
            tally.skipped,
        );

        let id = node.id;
        if subs.is_empty() && spilled.is_empty() {
            return tally.settle_into(self.sink, node, keep_all);
        }
        let parent = Arc::new(Parent {
            fd: dir.fd,
            names,
            path: node.path.clone(),
        });
        if spilled.is_empty() {
            tally.settle_into(self.sink, node, keep_all);
        } else {
            let into = FanoutInto::node(self.sink, node, tally, file_parent);
            Fanout::start(scope, volume, &parent, spilled, into);
        }
        let Some((&last, rest)) = subs.split_last() else {
            return;
        };

        let first_id = self.sink.reserve_ids(subs.len());
        for (offset, &sub) in rest.iter().enumerate() {
            let parent = Arc::clone(&parent);
            scope.spawn(move |scope| {
                self.enter_child(scope, parent, sub, first_id + offset, id, depth + 1);
            });
        }
        self.enter_child(scope, parent, last, first_id + rest.len(), id, depth + 1);
    }

    fn enter_child(
        &'a self,
        scope: &rayon::Scope<'a>,
        parent: Arc<Parent>,
        sub: Sub,
        id: usize,
        parent_id: usize,
        depth: usize,
    ) {
        let volume = &self.volume;
        if volume.cancelled() {
            return;
        }
        let name = parent.name(sub);
        let mut node = RawNode::placeholder(
            id,
            parent_id,
            String::from_utf8_lossy(name).into_owned(),
            parent.path.join(OsStr::from_bytes(name)),
            true,
        );
        if self.exclude == Some(&node.path) {
            return;
        }
        if is_tcc_skip_dir(&node.path, self.xdg) {
            node.summarized = true;
            return self.sink.push(node);
        }
        let dir = match volume.open_child(&parent, sub) {
            Ok(dir) => dir,
            Err(fail) => {
                if fail == OpenFail::Unreadable {
                    volume.record(0, 0, 0, 1);
                }
                return self.sink.push(node);
            }
        };
        drop(parent);
        self.scan_dir(scope, dir, node, depth);
    }
}

struct HintTarget<'a> {
    raw: &'static str,
    volume: Volume<'a>,
    total: Arc<SumAcc>,
}

fn open_hint_targets(progress: &ScanProgress) -> (Vec<HintTarget<'_>>, Vec<OpenDir>) {
    let mut targets = Vec::new();
    let mut dirs = Vec::new();
    for &raw in system_hint_targets() {
        let Ok(fd) = open_dir_path(Path::new(raw), true) else {
            continue;
        };
        let Ok(stat) = fstat(&fd) else {
            continue;
        };
        let (volume, dir) = Volume::rooted_at(fd, Some(stat), progress, false);
        targets.push(HintTarget {
            raw,
            volume,
            total: Arc::new(SumAcc::default()),
        });
        dirs.push(dir);
    }
    (targets, dirs)
}

fn root_as_file(
    mut root: RawNode,
    scan_path: &Path,
    sink: &NodeSink,
    progress: &ScanProgress,
) -> RawNode {
    match stat_at(CWD, scan_path) {
        Ok(st) => {
            progress.files.fetch_add(1, Ordering::Relaxed);
            progress.bytes.fetch_add(st.size, Ordering::Relaxed);
            root.is_dir = false;
            root.is_symlink = st.is_symlink;
            root.size = st.size;
            if st.is_hardlink() && st.size > 0 {
                let set = HardlinkSet::new(false, (st.dev != 0).then_some(st.dev));
                let (_, raw_id) = set.insert(
                    st.dev,
                    st.ino,
                    LinkStat {
                        mtime: st.mtime,
                        size: st.size,
                        nlink: st.nlink,
                    },
                );
                sink.set_hardlinks(Arc::new(set));
                root.links.push(raw_id);
            }
            root.file_count = 1;
            root.mtime_secs = st.mtime;
        }
        Err(_) => {
            progress.skipped.fetch_add(1, Ordering::Relaxed);
        }
    }
    root
}

pub(crate) fn scan(
    scan_path: &Path,
    xdg: &XdgDirs,
    sink: &NodeSink,
    root_id: usize,
    progress: &ScanProgress,
    include_system: bool,
    exclude: Option<&Path>,
) -> Vec<SystemHint> {
    let (hint_targets, hint_dirs) = if include_system {
        open_hint_targets(progress)
    } else {
        (Vec::new(), Vec::new())
    };
    let root = RawNode::placeholder(
        root_id,
        NO_PARENT,
        path_display_name(scan_path),
        scan_path.to_path_buf(),
        true,
    );
    let (tree, root_dir) = open_dir_path(scan_path, false)
        .ok()
        .map(|fd| {
            let stat = fstat(&fd).ok();
            let (volume, dir) = Volume::rooted_at(fd, stat, progress, true);
            sink.set_hardlinks(Arc::clone(&volume.hardlinks));
            let tree = Tree {
                exclude,
                volume,
                xdg,
                library_logs: xdg.library.join("Logs"),
                sink,
            };
            (tree, dir)
        })
        .unzip();

    io_pool().install(|| {
        rayon::scope(|scope| {
            for (target, dir) in hint_targets.iter().zip(hint_dirs) {
                scope.spawn(move |scope| {
                    target
                        .volume
                        .sum_dir(scope, dir, Arc::clone(&target.total), 0);
                });
            }
            match (&tree, root_dir) {
                (Some(tree), Some(dir)) => tree.scan_dir(scope, dir, root, 0),
                _ => sink.push(root_as_file(root, scan_path, sink, progress)),
            }
        });
    });
    io_pool().broadcast(|_| flush_local_progress(progress));

    let mut hints: Vec<SystemHint> = hint_targets
        .into_iter()
        .filter_map(|target| {
            let mut size = target.total.bytes();
            if progress.shared_bytes.is_none() {
                size = size.saturating_add(target.volume.hardlinks.unique_bytes());
            }
            (size > 0).then(|| SystemHint {
                path: PathBuf::from(target.raw),
                size,
                reason: system_reason(target.raw)
                    .unwrap_or("system data")
                    .to_string(),
            })
        })
        .collect();
    hints.sort_unstable_by(|a, b| b.size.cmp(&a.size));
    hints
}

pub(crate) fn expand(
    path: &Path,
    parent_id: usize,
    known_names: Option<&HashSet<String>>,
    sink: &NodeSink,
    progress: &ScanProgress,
) -> bool {
    let Ok(fd) = open_dir_path(path, false) else {
        return false;
    };
    let was_summarized = known_names.is_none();
    let stat = fstat(&fd).ok();
    let (volume, dir) = Volume::rooted_at(fd, stat, progress, false);
    sink.set_hardlinks(Arc::clone(&volume.hardlinks));

    let keep = Keep {
        parent: parent_id,
        path,
        all: true,
        known: known_names,
    };
    let mut listing = Listing::new(&volume, Some(keep), 0);
    listing.list(&dir);
    if progress.is_cancelled() {
        return false;
    }
    let Listing {
        tallier,
        names,
        subs,
        ..
    } = listing;
    let mut direct = tallier.tally.kept;
    if !was_summarized {
        direct.retain(|node| !node.is_dir);
    }
    let first_id = sink.reserve_ids(direct.len());
    for (offset, mut node) in direct.into_iter().enumerate() {
        node.id = first_id + offset;
        sink.push(node);
    }
    if !was_summarized {
        return true;
    }

    let first_sub_id = sink.reserve_ids(subs.len());
    let parent = Arc::new(Parent {
        fd: dir.fd,
        names,
        path: path.to_path_buf(),
    });
    let volume = &volume;
    expand_pool().install(|| {
        rayon::scope(|scope| {
            for (offset, &sub) in subs.iter().enumerate() {
                if progress.is_cancelled() {
                    break;
                }
                let parent = Arc::clone(&parent);
                scope.spawn(move |scope| {
                    let id = first_sub_id + offset;
                    volume.summarize_child(scope, sink, parent, sub, id, parent_id);
                });
            }
        });
    });
    true
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::testdir::TestDir;
    use std::fs;

    fn names_listed(dir: &Path, name_bytes: Option<u64>) -> Vec<String> {
        let fd = open_dir_path(dir, false).expect("open test dir");
        let mut names = Vec::new();
        let read_errors = read_dir_entries(&fd, name_bytes, |cname, _, _| {
            names.push(cname.to_string_lossy().into_owned());
        });
        assert_eq!(read_errors, 0);
        names
    }

    #[test]
    fn listing_stops_once_the_expected_name_bytes_are_read() {
        let tmp = TestDir::new("name-bytes");
        for name in ["a", "bb", "ccc"] {
            fs::write(tmp.path().join(name), b"x").unwrap();
        }
        let all = names_listed(tmp.path(), None);
        assert_eq!(all.len(), 3);

        assert_eq!(names_listed(tmp.path(), Some(6)), all);
        assert_eq!(
            names_listed(tmp.path(), Some(all[0].len() as u64)),
            all[..1]
        );
        assert_eq!(names_listed(tmp.path(), Some(1_000)), all);
        assert!(names_listed(tmp.path(), Some(0)).is_empty());
    }

    #[test]
    fn only_a_filesystem_whose_dir_size_counts_names_predicts_name_bytes() {
        let progress = ScanProgress::new();
        let volume = |dir_size_counts_names| Volume {
            dev: 0,
            fs: FsTraits {
                dir_size_counts_names,
                dirent_ino_is_inode: false,
            },
            hardlinks: Arc::new(HardlinkSet::new(false, None)),
            progress: &progress,
            reports_progress: false,
        };
        assert_eq!(volume(true).dir_name_bytes(12), Some(6));
        assert_eq!(volume(true).dir_name_bytes(0), Some(0));
        assert_eq!(volume(true).dir_name_bytes(13), None);
        assert_eq!(volume(false).dir_name_bytes(12), None);
    }

    fn link_stat(mtime: i64) -> LinkStat {
        LinkStat {
            mtime,
            size: 8192,
            nlink: 3,
        }
    }

    #[test]
    fn only_regular_file_entries_are_answered_from_recorded_hardlinks() {
        let progress = ScanProgress::new();
        let volume = Volume {
            dev: 7,
            fs: FsTraits::default(),
            hardlinks: Arc::new(HardlinkSet::new(true, Some(7))),
            progress: &progress,
            reports_progress: false,
        };
        assert!(volume.hardlinks.insert(7, 42, link_stat(1_000)).0);
        assert_eq!(
            volume.counted_link(Kind::File, 42).map(|(_, s)| s),
            Some(link_stat(1_000))
        );
        assert_eq!(volume.counted_link(Kind::Other, 42), None);
        assert_eq!(volume.counted_link(Kind::Symlink, 42), None);
        assert_eq!(volume.counted_link(Kind::File, 43), None);

        let empty = TestDir::new("cached-link");
        let dir = open_dir_path(empty.path(), false).unwrap();
        let mut tallier = Tallier {
            volume: &volume,
            keep: None,
            tally: Tally::default(),
        };
        assert!(!tallier.is_dir_after_all(&dir, c"missing", Kind::File, 42));
        assert_eq!(tallier.tally.skipped, 0);
        assert_eq!(tallier.tally.files, 1);
        assert_eq!(tallier.tally.links.len(), 1);
        assert!(!tallier.is_dir_after_all(&dir, c"missing", Kind::File, 43));
        assert_eq!(tallier.tally.skipped, 1);
    }

    #[test]
    fn hardlink_set_answers_only_when_built_for_lookups() {
        let set = HardlinkSet::new(true, None);
        assert_eq!(set.lookup(1, 42), None);
        assert!(set.insert(1, 42, link_stat(1_000)).0);
        assert!(!set.insert(1, 42, link_stat(2_000)).0);
        assert_eq!(set.lookup(1, 42).map(|(_, s)| s), Some(link_stat(1_000)));
        assert_eq!(set.lookup(2, 42), None);

        let silent = HardlinkSet::new(false, None);
        assert!(silent.insert(1, 42, link_stat(1_000)).0);
        assert!(!silent.insert(1, 42, link_stat(2_000)).0);
        assert_eq!(silent.lookup(1, 42), None);
    }

    #[test]
    fn hardlink_set_returns_the_first_mtime_of_every_recorded_inode_and_no_other() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let set = HardlinkSet::new(true, Some(7));
        let mut recorded = HashMap::new();
        for round in 0..200_000i64 {
            let ino = next() >> 20;
            let (fresh, _) = set.insert(7, ino, link_stat(round));
            assert_eq!(fresh, !recorded.contains_key(&ino));
            recorded.entry(ino).or_insert(link_stat(round));
        }
        for (&ino, &mtime) in &recorded {
            assert_eq!(set.lookup(7, ino).map(|(_, s)| s), Some(mtime));
        }
        for _ in 0..200_000 {
            let ino = next() >> 20;
            assert_eq!(set.lookup(7, ino).map(|(_, s)| s), recorded.get(&ino).copied());
        }
    }
}
