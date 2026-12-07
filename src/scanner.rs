use crate::classify::{
    category_for_top_home_entry, classify_path, is_agent_container_name, is_installer_name,
    is_opaque_fast_sum, is_protected, is_tcc_skip_dir, system_hint_targets, system_reason,
};
use crate::disk::{XdgDirs, query_disk_stats};
use crate::format::now_epoch_secs;
use crate::model::{Category, DirTree, Node, NodeId, ScanProgress, SystemHint, Verdict};
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs;
use std::hash::{BuildHasherDefault, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
#[cfg(not(unix))]
use std::time::UNIX_EPOCH;

#[cfg(target_os = "macos")]
use dfdu_sys::{VDIR, VLNK, parse_bulk_record, performance_cores, read_bulk};
#[cfg(target_os = "macos")]
use rustix::fd::AsFd;
#[cfg(unix)]
use rustix::fd::OwnedFd;
#[cfg(unix)]
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fstat, openat};
#[cfg(target_os = "linux")]
use rustix::fs::{RawDir, StatxFlags, makedev, statx};
#[cfg(unix)]
use std::cell::RefCell;
#[cfg(unix)]
use std::ffi::{CStr, OsStr};
#[cfg(target_os = "linux")]
use std::mem::MaybeUninit;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

const HARDLINK_SHARDS: usize = 256;
const MAX_DEPTH: usize = 64;
#[cfg(any(target_os = "linux", target_os = "macos"))]
const DIR_BUF_BYTES: usize = 65_536;
#[cfg(unix)]
const INLINE_STAT_LIMIT: usize = 128;
#[cfg(unix)]
const PARALLEL_STAT_CHUNK: usize = 128;
const CULPRIT_FILE_KEEP_MIN_BYTES: u64 = 1_048_576;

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

type FxHashSet<T> = HashSet<T, BuildHasherDefault<FxHasher>>;

struct HardlinkSet {
    shards: Vec<Mutex<FxHashSet<(u64, u64)>>>,
}

impl HardlinkSet {
    fn new() -> Self {
        let mut shards = Vec::with_capacity(HARDLINK_SHARDS);
        for _ in 0..HARDLINK_SHARDS {
            shards.push(Mutex::new(FxHashSet::default()));
        }
        Self { shards }
    }

    fn insert(&self, dev: u64, ino: u64) -> bool {
        let idx = (ino.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as usize;
        let mut guard = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        guard.insert((dev, ino))
    }
}

fn io_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(8);
        #[cfg(target_os = "macos")]
        let threads = performance_cores().unwrap_or(cpus).clamp(4, 12);
        #[cfg(not(target_os = "macos"))]
        let threads = cpus.clamp(4, 32);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("scour-io-{i}"))
            .build()
            .expect("build scour io pool")
    })
}

#[cfg(unix)]
#[derive(Default)]
struct LocalProgress {
    dirs: u64,
    files: u64,
    bytes: u64,
    skipped: u64,
}

#[cfg(target_os = "linux")]
thread_local! {
    static DIR_BUF_POOL: RefCell<Vec<Vec<MaybeUninit<u8>>>> = const { RefCell::new(Vec::new()) };
}

#[cfg(target_os = "macos")]
thread_local! {
    static BULK_BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

#[cfg(target_os = "macos")]
fn take_bulk_buf() -> Vec<u8> {
    BULK_BUF_POOL.with(|pool| {
        pool.borrow_mut()
            .pop()
            .unwrap_or_else(|| vec![0u8; DIR_BUF_BYTES])
    })
}

#[cfg(target_os = "macos")]
fn return_bulk_buf(buf: Vec<u8>) {
    BULK_BUF_POOL.with(|pool| {
        let mut p = pool.borrow_mut();
        if p.len() < 4 {
            p.push(buf);
        }
    });
}

#[cfg(target_os = "macos")]
fn push_name_bytes(arena: &mut Vec<u8>, raw: &[u8]) -> (u32, u32) {
    let start = arena.len() as u32;
    arena.extend_from_slice(raw);
    arena.push(0);
    (start, arena.len() as u32)
}

#[cfg(unix)]
thread_local! {
    static LOCAL_PROGRESS: RefCell<LocalProgress> = const { RefCell::new(LocalProgress { dirs: 0, files: 0, bytes: 0, skipped: 0 }) };
}

#[cfg(target_os = "linux")]
fn take_dir_buf() -> Vec<MaybeUninit<u8>> {
    DIR_BUF_POOL.with(|pool| {
        pool.borrow_mut()
            .pop()
            .unwrap_or_else(|| vec![MaybeUninit::uninit(); DIR_BUF_BYTES])
    })
}

#[cfg(target_os = "linux")]
fn return_dir_buf(buf: Vec<MaybeUninit<u8>>) {
    DIR_BUF_POOL.with(|pool| {
        let mut p = pool.borrow_mut();
        if p.len() < 4 {
            p.push(buf);
        }
    });
}

#[cfg(target_os = "linux")]
fn for_each_dir_entry<F>(dir_fd: &OwnedFd, mut on_entry: F) -> u64
where
    F: FnMut(&CStr, FileType),
{
    let mut read_errors = 0u64;
    let mut buf = take_dir_buf();
    let mut iter = RawDir::new(dir_fd, &mut buf);
    while let Some(entry_res) = iter.next() {
        let Ok(entry) = entry_res else {
            read_errors += 1;
            continue;
        };
        let cname = entry.file_name();
        let raw = cname.to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        on_entry(cname, entry.file_type());
    }
    drop(iter);
    return_dir_buf(buf);
    read_errors
}

#[cfg(all(unix, not(target_os = "linux")))]
fn for_each_dir_entry<F>(dir_fd: &OwnedFd, mut on_entry: F) -> u64
where
    F: FnMut(&CStr, FileType),
{
    let Ok(mut dir) = rustix::fs::Dir::read_from(dir_fd) else {
        return 1;
    };
    let mut read_errors = 0u64;
    while let Some(entry_res) = dir.read() {
        let Ok(entry) = entry_res else {
            read_errors += 1;
            continue;
        };
        let cname = entry.file_name();
        let raw = cname.to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        on_entry(cname, entry.file_type());
    }
    read_errors
}

#[cfg(unix)]
fn record_progress(progress: &ScanProgress, dirs: u64, files: u64, bytes: u64, skipped: u64) {
    LOCAL_PROGRESS.with(|cell| {
        let mut lp = cell.borrow_mut();
        lp.dirs += dirs;
        lp.files += files;
        lp.bytes += bytes;
        lp.skipped += skipped;
        if lp.dirs >= 64 || lp.files >= 4096 {
            if lp.dirs > 0 {
                progress.dirs.fetch_add(lp.dirs, Ordering::Relaxed);
                lp.dirs = 0;
            }
            if lp.files > 0 {
                progress.files.fetch_add(lp.files, Ordering::Relaxed);
                lp.files = 0;
            }
            if lp.bytes > 0 {
                progress.bytes.fetch_add(lp.bytes, Ordering::Relaxed);
                lp.bytes = 0;
            }
            if lp.skipped > 0 {
                progress.skipped.fetch_add(lp.skipped, Ordering::Relaxed);
                lp.skipped = 0;
            }
        }
    });
}

#[cfg(unix)]
fn flush_all_progress(progress: &ScanProgress) {
    io_pool().broadcast(|_| {
        LOCAL_PROGRESS.with(|cell| {
            let mut lp = cell.borrow_mut();
            if lp.dirs > 0 {
                progress.dirs.fetch_add(lp.dirs, Ordering::Relaxed);
                lp.dirs = 0;
            }
            if lp.files > 0 {
                progress.files.fetch_add(lp.files, Ordering::Relaxed);
                lp.files = 0;
            }
            if lp.bytes > 0 {
                progress.bytes.fetch_add(lp.bytes, Ordering::Relaxed);
                lp.bytes = 0;
            }
            if lp.skipped > 0 {
                progress.skipped.fetch_add(lp.skipped, Ordering::Relaxed);
                lp.skipped = 0;
            }
        });
    });
}

#[derive(Default, Clone, Copy)]
struct FastSum {
    bytes: u64,
    files: u64,
    newest_mtime: i64,
}

#[cfg(unix)]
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

struct TempNode {
    name: String,
    path: PathBuf,
    size: u64,
    file_count: u64,
    is_dir: bool,
    is_symlink: bool,
    summarized: bool,
    partial_files: bool,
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
    let scan_path = opts.path.clone().unwrap_or_else(|| xdg.home.clone());
    let scan_path = fs::canonicalize(&scan_path).unwrap_or(scan_path);
    let disk = query_disk_stats(&scan_path);
    let hardlinks = HardlinkSet::new();

    let (temp_root, system_hints) = io_pool().install(|| {
        let res = if !single_path_mode && opts.include_system {
            rayon::join(
                || scan_root(&scan_path, &xdg, &hardlinks, &progress),
                || scan_system_hints(&progress),
            )
        } else {
            (
                scan_root(&scan_path, &xdg, &hardlinks, &progress),
                Vec::new(),
            )
        };
        #[cfg(unix)]
        flush_all_progress(&progress);
        res
    });

    let mut nodes = Vec::with_capacity(4096);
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

#[cfg(unix)]
fn scan_root(
    scan_path: &Path,
    xdg: &XdgDirs,
    hardlinks: &HardlinkSet,
    progress: &ScanProgress,
) -> TempNode {
    let name = path_display_name(scan_path);
    match open_dir_path(scan_path, false) {
        Ok(dir_fd) => {
            let (root_dev, dir_mtime) = fstat_dev_mtime(&dir_fd).unwrap_or((0, 0));
            scan_dir_fd(
                dir_fd,
                scan_path,
                root_dev,
                dir_mtime,
                0,
                xdg,
                hardlinks,
                progress,
            )
        }
        Err(_) => {
            if let Ok(st) = stat_path_unix(scan_path) {
                record_progress(progress, 0, 1, st.size, 0);
                TempNode {
                    name,
                    path: scan_path.to_path_buf(),
                    size: st.size,
                    file_count: 1,
                    is_dir: false,
                    is_symlink: st.is_symlink,
                    summarized: false,
                    partial_files: false,
                    mtime_secs: st.mtime,
                    children: Vec::new(),
                }
            } else {
                record_progress(progress, 0, 0, 0, 1);
                empty_node(name, scan_path.to_path_buf(), true)
            }
        }
    }
}

#[cfg(unix)]
fn open_dir_path(path: &Path, nofollow: bool) -> Result<OwnedFd, rustix::io::Errno> {
    let mut flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    if nofollow {
        flags |= OFlags::NOFOLLOW;
    }
    openat(CWD, path, flags, Mode::empty())
}

#[cfg(unix)]
fn open_dir_at(parent: &OwnedFd, name: &CStr) -> Result<OwnedFd, rustix::io::Errno> {
    openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
}

#[cfg(unix)]
fn fstat_dev_mtime(fd: &OwnedFd) -> Result<(u64, i64), rustix::io::Errno> {
    let st = fstat(fd)?;
    Ok((st.st_dev as u64, st.st_mtime as i64))
}

#[cfg(target_os = "linux")]
fn stat_at(dir_fd: &OwnedFd, name: &CStr) -> Result<EntryStat, rustix::io::Errno> {
    let st = statx(
        dir_fd,
        name,
        AtFlags::SYMLINK_NOFOLLOW | AtFlags::STATX_DONT_SYNC,
        StatxFlags::TYPE
            | StatxFlags::NLINK
            | StatxFlags::INO
            | StatxFlags::SIZE
            | StatxFlags::BLOCKS
            | StatxFlags::MTIME,
    )?;
    let blocks_bytes = st.stx_blocks.saturating_mul(512);
    let size = if blocks_bytes > 0 {
        blocks_bytes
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

#[cfg(all(unix, not(target_os = "linux")))]
fn stat_at(dir_fd: &OwnedFd, name: &CStr) -> Result<EntryStat, rustix::io::Errno> {
    let st = rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let blocks_bytes = (st.st_blocks as u64).saturating_mul(512);
    let size = if blocks_bytes > 0 {
        blocks_bytes
    } else {
        st.st_size as u64
    };
    let mode_type = (st.st_mode as u32) & 0o170_000;
    Ok(EntryStat {
        size,
        mtime: st.st_mtime as i64,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        nlink: st.st_nlink as u64,
        is_dir: mode_type == 0o040_000,
        is_symlink: mode_type == 0o120_000,
    })
}

#[cfg(unix)]
fn stat_path_unix(path: &Path) -> Result<EntryStat, rustix::io::Errno> {
    #[cfg(target_os = "linux")]
    {
        let st = statx(
            CWD,
            path,
            AtFlags::SYMLINK_NOFOLLOW | AtFlags::STATX_DONT_SYNC,
            StatxFlags::TYPE
                | StatxFlags::NLINK
                | StatxFlags::INO
                | StatxFlags::SIZE
                | StatxFlags::BLOCKS
                | StatxFlags::MTIME,
        )?;
        let blocks_bytes = st.stx_blocks.saturating_mul(512);
        let size = if blocks_bytes > 0 {
            blocks_bytes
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
    {
        let st = rustix::fs::statat(CWD, path, AtFlags::SYMLINK_NOFOLLOW)?;
        let blocks_bytes = (st.st_blocks as u64).saturating_mul(512);
        let size = if blocks_bytes > 0 {
            blocks_bytes
        } else {
            st.st_size as u64
        };
        let mode_type = (st.st_mode as u32) & 0o170_000;
        Ok(EntryStat {
            size,
            mtime: st.st_mtime as i64,
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            nlink: st.st_nlink as u64,
            is_dir: mode_type == 0o040_000,
            is_symlink: mode_type == 0o120_000,
        })
    }
}

#[cfg(unix)]
fn cstr_slice(arena: &[u8], start: u32, end: u32) -> &CStr {
    CStr::from_bytes_with_nul(&arena[start as usize..end as usize]).expect("valid nul-terminated name")
}

#[cfg(unix)]
fn name_bytes_no_nul(arena: &[u8], start: u32, end: u32) -> &[u8] {
    &arena[start as usize..(end as usize).saturating_sub(1)]
}

#[cfg(unix)]
fn push_name(arena: &mut Vec<u8>, cname: &CStr) -> (u32, u32) {
    let bytes = cname.to_bytes_with_nul();
    let start = arena.len() as u32;
    arena.extend_from_slice(bytes);
    (start, arena.len() as u32)
}

#[cfg(target_os = "macos")]
fn bulk_entry_size(alloc: Option<i64>, logical: Option<i64>) -> u64 {
    let a = alloc.unwrap_or(0).max(0) as u64;
    if a > 0 {
        a
    } else {
        logical.unwrap_or(0).max(0) as u64
    }
}

#[cfg(target_os = "macos")]
fn sum_dir_fd(
    dir_fd: OwnedFd,
    root_dev: u64,
    depth: usize,
    hardlinks: &HardlinkSet,
    progress: &ScanProgress,
) -> FastSum {
    if progress.is_cancelled() || depth >= MAX_DEPTH {
        return FastSum::default();
    }

    let mut local_bytes = 0u64;
    let mut local_files = 0u64;
    let mut local_skipped = 0u64;
    let mut newest_mtime = 0i64;
    let mut sub_arena = Vec::new();
    let mut subdirs: Vec<(u32, u32, i64, bool)> = Vec::new();
    let mut any_batch = false;

    let mut buf = take_bulk_buf();
    loop {
        match read_bulk(dir_fd.as_fd(), &mut buf) {
            Ok(0) => break,
            Ok(count) => {
                any_batch = true;
                let mut off = 0usize;
                for _ in 0..count {
                    let Ok((entry, next)) = parse_bulk_record(&buf, off) else {
                        local_skipped += 1;
                        break;
                    };
                    off = next;
                    if entry.name == b"." || entry.name == b".." {
                        continue;
                    }
                    if entry.error != 0 {
                        local_skipped += 1;
                        continue;
                    }
                    let emtime = entry.mtime.map(|(s, _)| s).unwrap_or(0);
                    match entry.obj_type {
                        Some(VDIR) => {
                            let dev_known = entry.dev.is_some();
                            if let Some(d) = entry.dev
                                && root_dev != 0
                                && (d as u64) != root_dev
                            {
                                continue;
                            }
                            if emtime > newest_mtime {
                                newest_mtime = emtime;
                            }
                            let (s, e) = push_name_bytes(&mut sub_arena, entry.name);
                            subdirs.push((s, e, emtime, dev_known));
                        }
                        Some(VLNK) => {
                            local_files += 1;
                        }
                        Some(_) => {
                            if emtime > newest_mtime {
                                newest_mtime = emtime;
                            }
                            let dev = entry.dev.map(|d| d as u64).unwrap_or(root_dev);
                            let nlink = entry.nlink.unwrap_or(1) as u64;
                            let ino = entry.ino.unwrap_or(0);
                            if (root_dev == 0 || dev == root_dev)
                                && (nlink <= 1 || ino == 0 || hardlinks.insert(dev, ino))
                            {
                                local_bytes = local_bytes
                                    .saturating_add(bulk_entry_size(entry.alloc, entry.size));
                            }
                            local_files += 1;
                        }
                        None => {
                            local_skipped += 1;
                        }
                    }
                }
            }
            Err(_) => {
                return_bulk_buf(buf);
                if !any_batch {
                    return sum_dir_fd_posix(dir_fd, root_dev, depth, hardlinks, progress);
                }
                local_skipped += 1;
                record_progress(progress, 1, local_files, local_bytes, local_skipped);
                return FastSum {
                    bytes: local_bytes,
                    files: local_files,
                    newest_mtime,
                };
            }
        }
    }
    return_bulk_buf(buf);

    record_progress(progress, 1, local_files, local_bytes, local_skipped);

    if subdirs.is_empty() {
        return FastSum {
            bytes: local_bytes,
            files: local_files,
            newest_mtime,
        };
    }

    if subdirs.len() == 1 {
        let (start, end, cmtime, dev_known) = subdirs[0];
        let child_res = open_dir_at(&dir_fd, cstr_slice(&sub_arena, start, end));
        drop(dir_fd);
        drop(sub_arena);
        if let Ok(child_fd) = child_res {
            let mut m = cmtime;
            if !dev_known {
                let Ok((cdev, fm)) = fstat_dev_mtime(&child_fd) else {
                    return FastSum {
                        bytes: local_bytes,
                        files: local_files,
                        newest_mtime,
                    };
                };
                if root_dev != 0 && cdev != root_dev {
                    return FastSum {
                        bytes: local_bytes,
                        files: local_files,
                        newest_mtime,
                    };
                }
                m = m.max(fm);
            }
            let s = sum_dir_fd(child_fd, root_dev, depth + 1, hardlinks, progress);
            return FastSum {
                bytes: local_bytes.saturating_add(s.bytes),
                files: local_files.saturating_add(s.files),
                newest_mtime: newest_mtime.max(m).max(s.newest_mtime),
            };
        }
        return FastSum {
            bytes: local_bytes,
            files: local_files,
            newest_mtime,
        };
    }

    let walk_child = |start: u32, end: u32, cmtime: i64, dev_known: bool| -> FastSum {
        if progress.is_cancelled() {
            return FastSum::default();
        }
        let Ok(child_fd) = open_dir_at(&dir_fd, cstr_slice(&sub_arena, start, end)) else {
            record_progress(progress, 0, 0, 0, 1);
            return FastSum::default();
        };
        let mut m = cmtime;
        if !dev_known {
            let Ok((cdev, fm)) = fstat_dev_mtime(&child_fd) else {
                return FastSum::default();
            };
            if root_dev != 0 && cdev != root_dev {
                return FastSum::default();
            }
            m = m.max(fm);
        }
        let mut s = sum_dir_fd(child_fd, root_dev, depth + 1, hardlinks, progress);
        if m > s.newest_mtime {
            s.newest_mtime = m;
        }
        s
    };

    let sub_sum = if depth <= 32 {
        subdirs
            .par_iter()
            .map(|&(start, end, cmtime, dev_known)| walk_child(start, end, cmtime, dev_known))
            .reduce(FastSum::default, |a, b| FastSum {
                bytes: a.bytes.saturating_add(b.bytes),
                files: a.files.saturating_add(b.files),
                newest_mtime: a.newest_mtime.max(b.newest_mtime),
            })
    } else {
        let mut acc = FastSum::default();
        for &(start, end, cmtime, dev_known) in &subdirs {
            if progress.is_cancelled() {
                break;
            }
            let s = walk_child(start, end, cmtime, dev_known);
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

#[cfg(all(unix, not(target_os = "macos")))]
fn sum_dir_fd(
    dir_fd: OwnedFd,
    root_dev: u64,
    depth: usize,
    hardlinks: &HardlinkSet,
    progress: &ScanProgress,
) -> FastSum {
    sum_dir_fd_posix(dir_fd, root_dev, depth, hardlinks, progress)
}

#[cfg(unix)]
fn sum_dir_fd_posix(
    dir_fd: OwnedFd,
    root_dev: u64,
    depth: usize,
    hardlinks: &HardlinkSet,
    progress: &ScanProgress,
) -> FastSum {
    if progress.is_cancelled() || depth >= MAX_DEPTH {
        return FastSum::default();
    }

    let mut local_bytes = 0u64;
    let mut local_files = 0u64;
    let mut local_skipped = 0u64;
    let mut newest_mtime = 0i64;
    let mut inline_count = 0usize;

    let mut sub_arena = Vec::new();
    let mut subdirs: Vec<(u32, u32)> = Vec::new();
    let mut spill_arena = Vec::new();
    let mut spill_files: Vec<(u32, u32, bool)> = Vec::new();

    local_skipped += for_each_dir_entry(&dir_fd, |cname, ft| {
        match ft {
            FileType::Symlink => {
                local_files += 1;
            }
            FileType::Directory => {
                let range = push_name(&mut sub_arena, cname);
                subdirs.push(range);
            }
            ft => {
                let is_unknown = ft != FileType::RegularFile;
                if inline_count < INLINE_STAT_LIMIT {
                    inline_count += 1;
                    let Ok(st) = stat_at(&dir_fd, cname) else {
                        local_skipped += 1;
                        return;
                    };
                    if is_unknown && st.is_dir && !st.is_symlink {
                        let range = push_name(&mut sub_arena, cname);
                        subdirs.push(range);
                        return;
                    }
                    if st.is_symlink {
                        local_files += 1;
                        return;
                    }
                    if st.mtime > newest_mtime {
                        newest_mtime = st.mtime;
                    }
                    if (root_dev == 0 || st.dev == root_dev)
                        && (st.nlink <= 1 || hardlinks.insert(st.dev, st.ino))
                    {
                        local_bytes = local_bytes.saturating_add(st.size);
                    }
                    local_files += 1;
                } else {
                    let (start, end) = push_name(&mut spill_arena, cname);
                    spill_files.push((start, end, is_unknown));
                }
            }
        }
    });

    if !spill_files.is_empty() {
        if spill_files.len() >= PARALLEL_STAT_CHUNK {
            let extra_subdirs: Mutex<Vec<(u32, u32)>> = Mutex::new(Vec::new());
            let (f_bytes, f_files, f_skipped, f_mtime) = spill_files
                .par_chunks(PARALLEL_STAT_CHUNK)
                .map(|chunk| {
                    let mut b = 0u64;
                    let mut f = 0u64;
                    let mut sk = 0u64;
                    let mut mt = 0i64;
                    let mut local_extra = Vec::new();
                    for &(start, end, is_unknown) in chunk {
                        let cname = cstr_slice(&spill_arena, start, end);
                        let Ok(st) = stat_at(&dir_fd, cname) else {
                            sk += 1;
                            continue;
                        };
                        if is_unknown && st.is_dir && !st.is_symlink {
                            local_extra.push((start, end));
                            continue;
                        }
                        if st.is_symlink {
                            f += 1;
                            continue;
                        }
                        if st.mtime > mt {
                            mt = st.mtime;
                        }
                        if (root_dev == 0 || st.dev == root_dev)
                            && (st.nlink <= 1 || hardlinks.insert(st.dev, st.ino))
                        {
                            b = b.saturating_add(st.size);
                        }
                        f += 1;
                    }
                    if !local_extra.is_empty()
                        && let Ok(mut guard) = extra_subdirs.lock()
                    {
                        guard.extend(local_extra);
                    }
                    (b, f, sk, mt)
                })
                .reduce(
                    || (0, 0, 0, 0),
                    |a, b| (a.0.saturating_add(b.0), a.1 + b.1, a.2 + b.2, a.3.max(b.3)),
                );
            local_bytes = local_bytes.saturating_add(f_bytes);
            local_files += f_files;
            local_skipped += f_skipped;
            newest_mtime = newest_mtime.max(f_mtime);
            if let Ok(extra) = extra_subdirs.into_inner() {
                for (start, end) in extra {
                    let range = push_name(&mut sub_arena, cstr_slice(&spill_arena, start, end));
                    subdirs.push(range);
                }
            }
        } else {
            for &(start, end, is_unknown) in &spill_files {
                let cname = cstr_slice(&spill_arena, start, end);
                let Ok(st) = stat_at(&dir_fd, cname) else {
                    local_skipped += 1;
                    continue;
                };
                if is_unknown && st.is_dir && !st.is_symlink {
                    let range = push_name(&mut sub_arena, cname);
                    subdirs.push(range);
                    continue;
                }
                if st.is_symlink {
                    local_files += 1;
                    continue;
                }
                if st.mtime > newest_mtime {
                    newest_mtime = st.mtime;
                }
                if (root_dev == 0 || st.dev == root_dev)
                    && (st.nlink <= 1 || hardlinks.insert(st.dev, st.ino))
                {
                    local_bytes = local_bytes.saturating_add(st.size);
                }
                local_files += 1;
            }
        }
        drop(spill_files);
        drop(spill_arena);
    }

    record_progress(progress, 1, local_files, local_bytes, local_skipped);

    if subdirs.is_empty() {
        return FastSum {
            bytes: local_bytes,
            files: local_files,
            newest_mtime,
        };
    }

    if subdirs.len() == 1 {
        let (start, end) = subdirs[0];
        let child_res = open_dir_at(&dir_fd, cstr_slice(&sub_arena, start, end));
        drop(dir_fd);
        drop(sub_arena);
        if let Ok(child_fd) = child_res
            && let Ok((cdev, cmtime)) = fstat_dev_mtime(&child_fd)
            && (root_dev == 0 || cdev == root_dev)
        {
            let s = sum_dir_fd(child_fd, root_dev, depth + 1, hardlinks, progress);
            return FastSum {
                bytes: local_bytes.saturating_add(s.bytes),
                files: local_files.saturating_add(s.files),
                newest_mtime: newest_mtime.max(cmtime).max(s.newest_mtime),
            };
        }
        return FastSum {
            bytes: local_bytes,
            files: local_files,
            newest_mtime,
        };
    }

    let sub_sum = if depth <= 32 {
        subdirs
            .par_iter()
            .map(|&(start, end)| {
                if progress.is_cancelled() {
                    return FastSum::default();
                }
                let Ok(child_fd) = open_dir_at(&dir_fd, cstr_slice(&sub_arena, start, end)) else {
                    record_progress(progress, 0, 0, 0, 1);
                    return FastSum::default();
                };
                let Ok((cdev, cmtime)) = fstat_dev_mtime(&child_fd) else {
                    return FastSum::default();
                };
                if root_dev != 0 && cdev != root_dev {
                    return FastSum::default();
                }
                let mut s = sum_dir_fd(child_fd, root_dev, depth + 1, hardlinks, progress);
                if cmtime > s.newest_mtime {
                    s.newest_mtime = cmtime;
                }
                s
            })
            .reduce(FastSum::default, |a, b| FastSum {
                bytes: a.bytes.saturating_add(b.bytes),
                files: a.files.saturating_add(b.files),
                newest_mtime: a.newest_mtime.max(b.newest_mtime),
            })
    } else {
        let mut acc = FastSum::default();
        for &(start, end) in &subdirs {
            if progress.is_cancelled() {
                break;
            }
            let Ok(child_fd) = open_dir_at(&dir_fd, cstr_slice(&sub_arena, start, end)) else {
                record_progress(progress, 0, 0, 0, 1);
                continue;
            };
            let Ok((cdev, cmtime)) = fstat_dev_mtime(&child_fd) else {
                continue;
            };
            if root_dev != 0 && cdev != root_dev {
                continue;
            }
            let s = sum_dir_fd(child_fd, root_dev, depth + 1, hardlinks, progress);
            acc.bytes = acc.bytes.saturating_add(s.bytes);
            acc.files = acc.files.saturating_add(s.files);
            acc.newest_mtime = acc.newest_mtime.max(cmtime).max(s.newest_mtime);
        }
        acc
    };

    FastSum {
        bytes: local_bytes.saturating_add(sub_sum.bytes),
        files: local_files.saturating_add(sub_sum.files),
        newest_mtime: newest_mtime.max(sub_sum.newest_mtime),
    }
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
fn scan_dir_fd(
    dir_fd: OwnedFd,
    path: &Path,
    root_dev: u64,
    dir_mtime: i64,
    depth: usize,
    xdg: &XdgDirs,
    hardlinks: &HardlinkSet,
    progress: &ScanProgress,
) -> TempNode {
    let name = path_display_name(path);
    if progress.is_cancelled() || depth >= MAX_DEPTH {
        return empty_node(name, path.to_path_buf(), true);
    }

    let keep_all_files = depth <= 1
        || path == xdg.downloads
        || path == xdg.trash_files
        || path == xdg.mac_trash
        || path == xdg.cache
        || path == xdg.library_caches
        || path == xdg.library.join("Logs")
        || is_agent_container_name(&name);

    let mut local_bytes = 0u64;
    let mut local_files = 0u64;
    let mut local_skipped = 0u64;
    let mut newest_mtime = dir_mtime;
    let mut children = Vec::new();
    let mut partial_files = false;
    let mut sub_arena = Vec::new();
    let mut subdirs: Vec<(u32, u32, i64, bool)> = Vec::new();
    let mut best_large: Option<(u64, String, PathBuf, i64, bool)> = None;
    let mut any_batch = false;

    let mut buf = take_bulk_buf();
    loop {
        match read_bulk(dir_fd.as_fd(), &mut buf) {
            Ok(0) => break,
            Ok(count) => {
                any_batch = true;
                let mut off = 0usize;
                for _ in 0..count {
                    let Ok((entry, next)) = parse_bulk_record(&buf, off) else {
                        local_skipped += 1;
                        break;
                    };
                    off = next;
                    let raw = entry.name;
                    if raw == b"." || raw == b".." {
                        continue;
                    }
                    if entry.error != 0 {
                        local_skipped += 1;
                        continue;
                    }
                    let emtime = entry.mtime.map(|(s, _)| s).unwrap_or(0);
                    match entry.obj_type {
                        Some(VDIR) => {
                            let dev_known = entry.dev.is_some();
                            if let Some(d) = entry.dev
                                && root_dev != 0
                                && (d as u64) != root_dev
                            {
                                let child_name = String::from_utf8_lossy(raw).into_owned();
                                let child_path = path.join(OsStr::from_bytes(raw));
                                children.push(empty_node(child_name, child_path, true));
                                continue;
                            }
                            if emtime > newest_mtime {
                                newest_mtime = emtime;
                            }
                            let (s, e) = push_name_bytes(&mut sub_arena, raw);
                            subdirs.push((s, e, emtime, dev_known));
                        }
                        Some(obj_type) => {
                            let is_symlink = obj_type == VLNK;
                            if emtime > newest_mtime {
                                newest_mtime = emtime;
                            }
                            let dev = entry.dev.map(|d| d as u64).unwrap_or(root_dev);
                            let nlink = entry.nlink.unwrap_or(1) as u64;
                            let ino = entry.ino.unwrap_or(0);
                            let raw_size = bulk_entry_size(entry.alloc, entry.size);
                            let size = if is_symlink {
                                raw_size
                            } else if root_dev != 0 && dev != root_dev {
                                0
                            } else if nlink > 1 && ino != 0 && !hardlinks.insert(dev, ino) {
                                0
                            } else {
                                raw_size
                            };
                            local_bytes = local_bytes.saturating_add(size);
                            local_files += 1;

                            if keep_all_files {
                                children.push(TempNode {
                                    name: String::from_utf8_lossy(raw).into_owned(),
                                    path: path.join(OsStr::from_bytes(raw)),
                                    size,
                                    file_count: 1,
                                    is_dir: false,
                                    is_symlink,
                                    summarized: false,
                                    partial_files: false,
                                    mtime_secs: emtime,
                                    children: Vec::new(),
                                });
                            } else if let Ok(s) = std::str::from_utf8(raw)
                                && is_installer_name(s)
                            {
                                children.push(TempNode {
                                    name: s.to_string(),
                                    path: path.join(s),
                                    size,
                                    file_count: 1,
                                    is_dir: false,
                                    is_symlink,
                                    summarized: false,
                                    partial_files: false,
                                    mtime_secs: emtime,
                                    children: Vec::new(),
                                });
                            } else if size >= CULPRIT_FILE_KEEP_MIN_BYTES
                                && best_large.as_ref().is_none_or(|prev| size > prev.0)
                            {
                                best_large = Some((
                                    size,
                                    String::from_utf8_lossy(raw).into_owned(),
                                    path.join(OsStr::from_bytes(raw)),
                                    emtime,
                                    is_symlink,
                                ));
                            }
                        }
                        None => {
                            local_skipped += 1;
                        }
                    }
                }
            }
            Err(_) => {
                if !any_batch {
                    return_bulk_buf(buf);
                    return scan_dir_fd_posix(
                        dir_fd, path, root_dev, dir_mtime, depth, xdg, hardlinks, progress,
                    );
                }
                local_skipped += 1;
                break;
            }
        }
    }
    return_bulk_buf(buf);

    if let Some((size, child_name, child_path, mtime, is_symlink)) = best_large {
        children.push(TempNode {
            name: child_name,
            path: child_path,
            size,
            file_count: 1,
            is_dir: false,
            is_symlink,
            summarized: false,
            partial_files: false,
            mtime_secs: mtime,
            children: Vec::new(),
        });
    }
    if !keep_all_files && local_files > children.len() as u64 {
        partial_files = true;
    }

    record_progress(progress, 1, local_files, local_bytes, local_skipped);

    let scan_sub = |start: u32, end: u32, cmtime: i64, dev_known: bool| -> Option<TempNode> {
        if progress.is_cancelled() {
            return None;
        }
        let cname = cstr_slice(&sub_arena, start, end);
        let raw = name_bytes_no_nul(&sub_arena, start, end);
        let child_name = String::from_utf8_lossy(raw).into_owned();
        let child_path = path.join(OsStr::from_bytes(raw));
        if is_tcc_skip_dir(&child_path, xdg) {
            record_progress(progress, 0, 0, 0, 1);
            return Some(TempNode {
                name: child_name,
                path: child_path,
                size: 0,
                file_count: 0,
                is_dir: true,
                is_symlink: false,
                summarized: true,
                partial_files: false,
                mtime_secs: 0,
                children: Vec::new(),
            });
        }
        let Ok(child_fd) = open_dir_at(&dir_fd, cname) else {
            record_progress(progress, 0, 0, 0, 1);
            return Some(empty_node(child_name, child_path, true));
        };
        let mut m = cmtime;
        if !dev_known {
            let Ok((cdev, fm)) = fstat_dev_mtime(&child_fd) else {
                record_progress(progress, 0, 0, 0, 1);
                return Some(empty_node(child_name, child_path, true));
            };
            if root_dev != 0 && cdev != root_dev {
                return Some(empty_node(child_name, child_path, true));
            }
            m = m.max(fm);
        }
        if is_opaque_fast_sum(&child_path, xdg) {
            let sum = sum_dir_fd(child_fd, root_dev, depth + 1, hardlinks, progress);
            return Some(TempNode {
                name: child_name,
                path: child_path,
                size: sum.bytes,
                file_count: sum.files,
                is_dir: true,
                is_symlink: false,
                summarized: true,
                partial_files: false,
                mtime_secs: sum.newest_mtime.max(m),
                children: Vec::new(),
            });
        }
        Some(scan_dir_fd(
            child_fd,
            &child_path,
            root_dev,
            m,
            depth + 1,
            xdg,
            hardlinks,
            progress,
        ))
    };

    let dir_nodes: Vec<TempNode> = if subdirs.len() >= 2 && depth <= 32 {
        subdirs
            .par_iter()
            .filter_map(|&(start, end, cmtime, dev_known)| scan_sub(start, end, cmtime, dev_known))
            .collect()
    } else if subdirs.len() == 1 {
        let (start, end, cmtime, dev_known) = subdirs[0];
        let raw = name_bytes_no_nul(&sub_arena, start, end);
        let child_name = String::from_utf8_lossy(raw).into_owned();
        let child_path = path.join(OsStr::from_bytes(raw));
        if is_tcc_skip_dir(&child_path, xdg) {
            record_progress(progress, 0, 0, 0, 1);
            vec![TempNode {
                name: child_name,
                path: child_path,
                size: 0,
                file_count: 0,
                is_dir: true,
                is_symlink: false,
                summarized: true,
                partial_files: false,
                mtime_secs: 0,
                children: Vec::new(),
            }]
        } else {
            let opened = open_dir_at(&dir_fd, cstr_slice(&sub_arena, start, end));
            drop(dir_fd);
            drop(sub_arena);
            match opened {
                Ok(child_fd) => {
                    let mut m = cmtime;
                    let same_dev = if dev_known {
                        true
                    } else if let Ok((cdev, fm)) = fstat_dev_mtime(&child_fd) {
                        m = m.max(fm);
                        root_dev == 0 || cdev == root_dev
                    } else {
                        false
                    };
                    if !same_dev {
                        vec![empty_node(child_name, child_path, true)]
                    } else if is_opaque_fast_sum(&child_path, xdg) {
                        let sum = sum_dir_fd(child_fd, root_dev, depth + 1, hardlinks, progress);
                        vec![TempNode {
                            name: child_name,
                            path: child_path,
                            size: sum.bytes,
                            file_count: sum.files,
                            is_dir: true,
                            is_symlink: false,
                            summarized: true,
                            partial_files: false,
                            mtime_secs: sum.newest_mtime.max(m),
                            children: Vec::new(),
                        }]
                    } else {
                        vec![scan_dir_fd(
                            child_fd,
                            &child_path,
                            root_dev,
                            m,
                            depth + 1,
                            xdg,
                            hardlinks,
                            progress,
                        )]
                    }
                }
                Err(_) => {
                    record_progress(progress, 0, 0, 0, 1);
                    vec![empty_node(child_name, child_path, true)]
                }
            }
        }
    } else {
        subdirs
            .iter()
            .filter_map(|&(start, end, cmtime, dev_known)| scan_sub(start, end, cmtime, dev_known))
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
        partial_files,
        mtime_secs: newest_mtime,
        children,
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
#[allow(clippy::too_many_arguments)]
fn scan_dir_fd(
    dir_fd: OwnedFd,
    path: &Path,
    root_dev: u64,
    dir_mtime: i64,
    depth: usize,
    xdg: &XdgDirs,
    hardlinks: &HardlinkSet,
    progress: &ScanProgress,
) -> TempNode {
    scan_dir_fd_posix(
        dir_fd, path, root_dev, dir_mtime, depth, xdg, hardlinks, progress,
    )
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn scan_dir_fd_posix(
    dir_fd: OwnedFd,
    path: &Path,
    root_dev: u64,
    dir_mtime: i64,
    depth: usize,
    xdg: &XdgDirs,
    hardlinks: &HardlinkSet,
    progress: &ScanProgress,
) -> TempNode {
    let name = path_display_name(path);
    if progress.is_cancelled() || depth >= MAX_DEPTH {
        return empty_node(name, path.to_path_buf(), true);
    }

    let keep_all_files = depth <= 1
        || path == xdg.downloads
        || path == xdg.trash_files
        || path == xdg.mac_trash
        || path == xdg.cache
        || path == xdg.library_caches
        || path == xdg.library.join("Logs")
        || is_agent_container_name(&name);

    let mut local_bytes = 0u64;
    let mut local_files = 0u64;
    let mut local_skipped = 0u64;
    let mut newest_mtime = dir_mtime;
    let mut children = Vec::new();
    let mut partial_files = false;

    let mut sub_arena = Vec::new();
    let mut subdirs: Vec<(u32, u32)> = Vec::new();
    let mut spill_arena = Vec::new();
    let mut spill_files: Vec<(u32, u32, bool)> = Vec::new();
    let mut best_large: Option<(u64, String, PathBuf, i64, bool)> = None;
    let mut inline_count = 0usize;

    local_skipped += for_each_dir_entry(&dir_fd, |cname, ft| {
        let raw = cname.to_bytes();
        match ft {
            FileType::Directory => {
                let range = push_name(&mut sub_arena, cname);
                subdirs.push(range);
            }
            ft => {
                let is_unknown = ft != FileType::RegularFile && ft != FileType::Symlink;
                if keep_all_files || inline_count < INLINE_STAT_LIMIT {
                    inline_count += 1;
                    let Ok(st) = stat_at(&dir_fd, cname) else {
                        local_skipped += 1;
                        return;
                    };
                    if is_unknown && st.is_dir && !st.is_symlink {
                        let range = push_name(&mut sub_arena, cname);
                        subdirs.push(range);
                        return;
                    }
                    if st.mtime > newest_mtime {
                        newest_mtime = st.mtime;
                    }
                    let size = if st.is_symlink {
                        st.size
                    } else if root_dev != 0 && st.dev != root_dev {
                        0
                    } else if st.nlink > 1 && !hardlinks.insert(st.dev, st.ino) {
                        0
                    } else {
                        st.size
                    };
                    local_bytes = local_bytes.saturating_add(size);
                    local_files += 1;

                    if keep_all_files {
                        let child_name = String::from_utf8_lossy(raw).into_owned();
                        let child_path = path.join(OsStr::from_bytes(raw));
                        children.push(TempNode {
                            name: child_name,
                            path: child_path,
                            size,
                            file_count: 1,
                            is_dir: false,
                            is_symlink: st.is_symlink,
                            summarized: false,
                            partial_files: false,
                            mtime_secs: st.mtime,
                            children: Vec::new(),
                        });
                    } else if let Ok(s) = std::str::from_utf8(raw)
                        && is_installer_name(s)
                    {
                        children.push(TempNode {
                            name: s.to_string(),
                            path: path.join(s),
                            size,
                            file_count: 1,
                            is_dir: false,
                            is_symlink: st.is_symlink,
                            summarized: false,
                            partial_files: false,
                            mtime_secs: st.mtime,
                            children: Vec::new(),
                        });
                    } else if size >= CULPRIT_FILE_KEEP_MIN_BYTES
                        && best_large.as_ref().is_none_or(|prev| size > prev.0)
                    {
                        best_large = Some((
                            size,
                            String::from_utf8_lossy(raw).into_owned(),
                            path.join(OsStr::from_bytes(raw)),
                            st.mtime,
                            st.is_symlink,
                        ));
                    }
                } else {
                    let (start, end) = push_name(&mut spill_arena, cname);
                    spill_files.push((start, end, is_unknown));
                }
            }
        }
    });

    if !spill_files.is_empty() {
        let extra_subdirs: Mutex<Vec<(u32, u32)>> = Mutex::new(Vec::new());
        let notable_files: Mutex<Vec<TempNode>> = Mutex::new(Vec::new());
        let (f_bytes, f_files, f_skipped, f_mtime, largest) = spill_files
            .par_chunks(PARALLEL_STAT_CHUNK)
            .map(|chunk| {
                let mut b = 0u64;
                let mut f = 0u64;
                let mut sk = 0u64;
                let mut mt = 0i64;
                let mut best: Option<(u64, u32, u32, i64, bool)> = None;
                let mut local_extra = Vec::new();
                let mut local_notable = Vec::new();
                for &(start, end, is_unknown) in chunk {
                    let cname = cstr_slice(&spill_arena, start, end);
                    let Ok(st) = stat_at(&dir_fd, cname) else {
                        sk += 1;
                        continue;
                    };
                    if is_unknown && st.is_dir && !st.is_symlink {
                        local_extra.push((start, end));
                        continue;
                    }
                    if st.mtime > mt {
                        mt = st.mtime;
                    }
                    let size = if st.is_symlink {
                        st.size
                    } else if root_dev != 0 && st.dev != root_dev {
                        0
                    } else if st.nlink > 1 && !hardlinks.insert(st.dev, st.ino) {
                        0
                    } else {
                        st.size
                    };
                    b = b.saturating_add(size);
                    f += 1;
                    let raw = name_bytes_no_nul(&spill_arena, start, end);
                    if let Ok(s) = std::str::from_utf8(raw)
                        && is_installer_name(s)
                    {
                        local_notable.push(TempNode {
                            name: s.to_string(),
                            path: path.join(s),
                            size,
                            file_count: 1,
                            is_dir: false,
                            is_symlink: st.is_symlink,
                            summarized: false,
                            partial_files: false,
                            mtime_secs: st.mtime,
                            children: Vec::new(),
                        });
                    } else if size >= CULPRIT_FILE_KEEP_MIN_BYTES
                        && best.is_none_or(|prev| size > prev.0)
                    {
                        best = Some((size, start, end, st.mtime, st.is_symlink));
                    }
                }
                if !local_extra.is_empty()
                    && let Ok(mut guard) = extra_subdirs.lock()
                {
                    guard.extend(local_extra);
                }
                if !local_notable.is_empty()
                    && let Ok(mut guard) = notable_files.lock()
                {
                    guard.extend(local_notable);
                }
                (b, f, sk, mt, best)
            })
            .reduce(
                || (0, 0, 0, 0, None),
                |a, b| {
                    let best = match (a.4, b.4) {
                        (Some(x), Some(y)) => Some(if x.0 >= y.0 { x } else { y }),
                        (Some(x), None) => Some(x),
                        (None, Some(y)) => Some(y),
                        (None, None) => None,
                    };
                    (
                        a.0.saturating_add(b.0),
                        a.1 + b.1,
                        a.2 + b.2,
                        a.3.max(b.3),
                        best,
                    )
                },
            );
        local_bytes = local_bytes.saturating_add(f_bytes);
        local_files += f_files;
        local_skipped += f_skipped;
        newest_mtime = newest_mtime.max(f_mtime);
        if let Ok(extra) = extra_subdirs.into_inner() {
            for (start, end) in extra {
                let range = push_name(&mut sub_arena, cstr_slice(&spill_arena, start, end));
                subdirs.push(range);
            }
        }
        if let Ok(notable) = notable_files.into_inner() {
            children.extend(notable);
        }
        if let Some((size, start, end, mtime, is_symlink)) = largest
            && best_large.as_ref().is_none_or(|prev| size > prev.0)
        {
            let raw = name_bytes_no_nul(&spill_arena, start, end);
            best_large = Some((
                size,
                String::from_utf8_lossy(raw).into_owned(),
                path.join(OsStr::from_bytes(raw)),
                mtime,
                is_symlink,
            ));
        }
        drop(spill_files);
        drop(spill_arena);
    }

    if let Some((size, child_name, child_path, mtime, is_symlink)) = best_large {
        children.push(TempNode {
            name: child_name,
            path: child_path,
            size,
            file_count: 1,
            is_dir: false,
            is_symlink,
            summarized: false,
            partial_files: false,
            mtime_secs: mtime,
            children: Vec::new(),
        });
    }
    if !keep_all_files && local_files > children.len() as u64 {
        partial_files = true;
    }

    record_progress(progress, 1, local_files, local_bytes, local_skipped);

    let scan_sub = |start: u32, end: u32| -> Option<TempNode> {
        if progress.is_cancelled() {
            return None;
        }
        let cname = cstr_slice(&sub_arena, start, end);
        let raw = name_bytes_no_nul(&sub_arena, start, end);
        let child_name = String::from_utf8_lossy(raw).into_owned();
        let child_path = path.join(OsStr::from_bytes(raw));
        if is_tcc_skip_dir(&child_path, xdg) {
            record_progress(progress, 0, 0, 0, 1);
            return Some(TempNode {
                name: child_name,
                path: child_path,
                size: 0,
                file_count: 0,
                is_dir: true,
                is_symlink: false,
                summarized: true,
                partial_files: false,
                mtime_secs: 0,
                children: Vec::new(),
            });
        }
        let Ok(child_fd) = open_dir_at(&dir_fd, cname) else {
            record_progress(progress, 0, 0, 0, 1);
            return Some(empty_node(child_name, child_path, true));
        };
        let Ok((cdev, cmtime)) = fstat_dev_mtime(&child_fd) else {
            record_progress(progress, 0, 0, 0, 1);
            return Some(empty_node(child_name, child_path, true));
        };
        if root_dev != 0 && cdev != root_dev {
            return Some(empty_node(child_name, child_path, true));
        }
        if is_opaque_fast_sum(&child_path, xdg) {
            let sum = sum_dir_fd(child_fd, root_dev, depth + 1, hardlinks, progress);
            return Some(TempNode {
                name: child_name,
                path: child_path,
                size: sum.bytes,
                file_count: sum.files,
                is_dir: true,
                is_symlink: false,
                summarized: true,
                partial_files: false,
                mtime_secs: sum.newest_mtime.max(cmtime),
                children: Vec::new(),
            });
        }
        Some(scan_dir_fd(
            child_fd,
            &child_path,
            root_dev,
            cmtime,
            depth + 1,
            xdg,
            hardlinks,
            progress,
        ))
    };

    let dir_nodes: Vec<TempNode> = if subdirs.len() >= 2 && depth <= 32 {
        subdirs
            .par_iter()
            .filter_map(|&(start, end)| scan_sub(start, end))
            .collect()
    } else if subdirs.len() == 1 {
        let (start, end) = subdirs[0];
        let raw = name_bytes_no_nul(&sub_arena, start, end);
        let child_name = String::from_utf8_lossy(raw).into_owned();
        let child_path = path.join(OsStr::from_bytes(raw));
        if is_tcc_skip_dir(&child_path, xdg) {
            record_progress(progress, 0, 0, 0, 1);
            vec![TempNode {
                name: child_name,
                path: child_path,
                size: 0,
                file_count: 0,
                is_dir: true,
                is_symlink: false,
                summarized: true,
                partial_files: false,
                mtime_secs: 0,
                children: Vec::new(),
            }]
        } else {
            let opened = open_dir_at(&dir_fd, cstr_slice(&sub_arena, start, end));
            drop(dir_fd);
            drop(sub_arena);
            match opened {
                Ok(child_fd) => match fstat_dev_mtime(&child_fd) {
                    Ok((cdev, cmtime)) if root_dev == 0 || cdev == root_dev => {
                        if is_opaque_fast_sum(&child_path, xdg) {
                            let sum = sum_dir_fd(child_fd, root_dev, depth + 1, hardlinks, progress);
                            vec![TempNode {
                                name: child_name,
                                path: child_path,
                                size: sum.bytes,
                                file_count: sum.files,
                                is_dir: true,
                                is_symlink: false,
                                summarized: true,
                                partial_files: false,
                                mtime_secs: sum.newest_mtime.max(cmtime),
                                children: Vec::new(),
                            }]
                        } else {
                            vec![scan_dir_fd(
                                child_fd,
                                &child_path,
                                root_dev,
                                cmtime,
                                depth + 1,
                                xdg,
                                hardlinks,
                                progress,
                            )]
                        }
                    }
                    _ => vec![empty_node(child_name, child_path, true)],
                },
                Err(_) => {
                    record_progress(progress, 0, 0, 0, 1);
                    vec![empty_node(child_name, child_path, true)]
                }
            }
        }
    } else {
        subdirs
            .iter()
            .filter_map(|&(start, end)| scan_sub(start, end))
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
        partial_files,
        mtime_secs: newest_mtime,
        children,
    }
}

#[cfg(unix)]
pub fn expand_summarized_node(tree: &mut DirTree, id: NodeId) {
    let is_summarized = tree.nodes[id.0].summarized;
    let is_partial = tree.nodes[id.0].partial_files;
    if (!is_summarized && !is_partial) || !tree.nodes[id.0].is_dir || tree.nodes[id.0].deleted {
        return;
    }
    let path = tree.nodes[id.0].path.clone();
    let xdg = XdgDirs::from_home(tree.home_path.clone());
    let now_secs = tree.now_secs;
    let progress = ScanProgress::new();
    let hardlinks = HardlinkSet::new();

    let Ok(dir_fd) = open_dir_path(&path, false) else {
        tree.nodes[id.0].summarized = false;
        tree.nodes[id.0].partial_files = false;
        return;
    };
    let root_dev = fstat_dev_mtime(&dir_fd).map(|(d, _)| d).unwrap_or(0);

    let mut sub_arena = Vec::new();
    let mut subdirs: Vec<(u32, u32)> = Vec::new();
    let mut direct_children = Vec::new();
    let existing: HashSet<String> = if is_summarized {
        HashSet::new()
    } else {
        tree.nodes[id.0]
            .children
            .iter()
            .map(|&cid| tree.nodes[cid.0].name.clone())
            .collect()
    };

    let _ = for_each_dir_entry(&dir_fd, |cname, ft| {
        let raw = cname.to_bytes();
        match ft {
            FileType::Directory => {
                if is_summarized {
                    let range = push_name(&mut sub_arena, cname);
                    subdirs.push(range);
                }
            }
            ft => {
                let child_name = String::from_utf8_lossy(raw).into_owned();
                if !is_summarized && existing.contains(&child_name) {
                    return;
                }
                let Ok(st) = stat_at(&dir_fd, cname) else {
                    return;
                };
                if ft != FileType::RegularFile && ft != FileType::Symlink && st.is_dir && !st.is_symlink {
                    if is_summarized {
                        let range = push_name(&mut sub_arena, cname);
                        subdirs.push(range);
                    }
                    return;
                }
                let size = if st.is_symlink {
                    st.size
                } else if root_dev != 0 && st.dev != root_dev {
                    0
                } else if st.nlink > 1 && !hardlinks.insert(st.dev, st.ino) {
                    0
                } else {
                    st.size
                };
                direct_children.push(TempNode {
                    name: child_name,
                    path: path.join(OsStr::from_bytes(raw)),
                    size,
                    file_count: 1,
                    is_dir: false,
                    is_symlink: st.is_symlink,
                    summarized: false,
                    partial_files: false,
                    mtime_secs: st.mtime,
                    children: Vec::new(),
                });
            }
        }
    });

    if is_summarized {
        let dir_children: Vec<TempNode> = io_pool().install(|| {
            subdirs
                .par_iter()
                .filter_map(|&(start, end)| {
                    let cname = cstr_slice(&sub_arena, start, end);
                    let raw = name_bytes_no_nul(&sub_arena, start, end);
                    let child_name = String::from_utf8_lossy(raw).into_owned();
                    let child_path = path.join(OsStr::from_bytes(raw));
                    let child_fd = open_dir_at(&dir_fd, cname).ok()?;
                    let (cdev, cmtime) = fstat_dev_mtime(&child_fd).ok()?;
                    if root_dev != 0 && cdev != root_dev {
                        return Some(empty_node(child_name, child_path, true));
                    }
                    let sum = sum_dir_fd(child_fd, root_dev, 1, &hardlinks, &progress);
                    Some(TempNode {
                        name: child_name,
                        path: child_path,
                        size: sum.bytes,
                        file_count: sum.files,
                        is_dir: true,
                        is_symlink: false,
                        summarized: true,
                        partial_files: false,
                        mtime_secs: sum.newest_mtime.max(cmtime),
                        children: Vec::new(),
                    })
                })
                .collect()
        });

        direct_children.extend(dir_children);
        direct_children.sort_unstable_by(|a, b| b.size.cmp(&a.size));

        let mut child_ids = Vec::with_capacity(direct_children.len());
        for child in direct_children {
            let cid = flatten_tree(child, Some(id), &xdg, now_secs, &mut tree.nodes);
            child_ids.push(cid);
        }
        tree.nodes[id.0].children = child_ids;
        tree.nodes[id.0].summarized = false;
        tree.nodes[id.0].partial_files = false;
    } else {
        let mut child_ids = std::mem::take(&mut tree.nodes[id.0].children);
        for child in direct_children {
            let cid = flatten_tree(child, Some(id), &xdg, now_secs, &mut tree.nodes);
            child_ids.push(cid);
        }
        child_ids.sort_unstable_by(|a, b| tree.nodes[b.0].size.cmp(&tree.nodes[a.0].size));
        tree.nodes[id.0].children = child_ids;
        tree.nodes[id.0].partial_files = false;
    }
}

#[cfg(unix)]
fn scan_system_hints(progress: &ScanProgress) -> Vec<SystemHint> {
    let dummy_progress = ScanProgress::new();
    let mut hints: Vec<SystemHint> = system_hint_targets()
        .par_iter()
        .filter_map(|&raw| {
            if progress.is_cancelled() {
                return None;
            }
            let p = Path::new(raw);
            let dir_fd = open_dir_path(p, true).ok()?;
            let (dev, _) = fstat_dev_mtime(&dir_fd).ok()?;
            let hl = HardlinkSet::new();
            let sum = sum_dir_fd(dir_fd, dev, 0, &hl, &dummy_progress);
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

#[cfg(not(unix))]
fn scan_root(
    scan_path: &Path,
    xdg: &XdgDirs,
    hardlinks: &HardlinkSet,
    progress: &ScanProgress,
) -> TempNode {
    scan_dir_node(scan_path, 0, 0, xdg, hardlinks, progress)
}

#[cfg(not(unix))]
pub fn expand_summarized_node(tree: &mut DirTree, id: NodeId) {
    if (!tree.nodes[id.0].summarized && !tree.nodes[id.0].partial_files)
        || !tree.nodes[id.0].is_dir
        || tree.nodes[id.0].deleted
    {
        return;
    }
    let path = tree.nodes[id.0].path.clone();
    let xdg = XdgDirs::from_home(tree.home_path.clone());
    let now_secs = tree.now_secs;
    let progress = ScanProgress::new();
    let hardlinks = HardlinkSet::new();

    let Ok(rd) = fs::read_dir(&path) else {
        tree.nodes[id.0].summarized = false;
        tree.nodes[id.0].partial_files = false;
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
            direct_children.push(TempNode {
                name,
                path: child_path,
                size: meta.len(),
                file_count: 1,
                is_dir: false,
                is_symlink: ft.is_symlink(),
                summarized: false,
                partial_files: false,
                mtime_secs: meta_mtime(&meta),
                children: Vec::new(),
            });
        }
    }

    let dir_children: Vec<TempNode> = subdirs
        .into_par_iter()
        .map(|(name, child_path)| {
            let sum = sum_dir_fast_entries(&child_path, 0, 1, &hardlinks, &progress);
            TempNode {
                name,
                path: child_path,
                size: sum.bytes,
                file_count: sum.files,
                is_dir: true,
                is_symlink: false,
                summarized: true,
                partial_files: false,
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
    tree.nodes[id.0].partial_files = false;
}

#[cfg(not(unix))]
fn scan_dir_node(
    path: &Path,
    root_dev: u64,
    depth: usize,
    xdg: &XdgDirs,
    hardlinks: &HardlinkSet,
    progress: &ScanProgress,
) -> TempNode {
    let name = path_display_name(path);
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
    if ft.is_symlink() || !ft.is_dir() {
        let size = meta.len();
        progress.files.fetch_add(1, Ordering::Relaxed);
        progress.bytes.fetch_add(size, Ordering::Relaxed);
        return TempNode {
            name,
            path: path.to_path_buf(),
            size,
            file_count: 1,
            is_dir: false,
            is_symlink: ft.is_symlink(),
            summarized: false,
            partial_files: false,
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
            partial_files: false,
            mtime_secs: sum.newest_mtime.max(mtime_secs),
            children: Vec::new(),
        };
    }
    progress.dirs.fetch_add(1, Ordering::Relaxed);
    if depth >= MAX_DEPTH {
        return empty_node(name, path.to_path_buf(), true);
    }
    let Ok(rd) = fs::read_dir(path) else {
        progress.skipped.fetch_add(1, Ordering::Relaxed);
        return empty_node(name, path.to_path_buf(), true);
    };
    let mut subdirs = Vec::new();
    let mut children = Vec::new();
    let mut local_bytes = 0u64;
    let mut local_files = 0u64;
    let mut newest_mtime = mtime_secs;
    for entry in rd.flatten() {
        let Ok(eft) = entry.file_type() else { continue };
        if eft.is_dir() && !eft.is_symlink() {
            subdirs.push(entry.path());
            continue;
        }
        let Ok(emeta) = entry.metadata() else { continue };
        let emtime = meta_mtime(&emeta);
        newest_mtime = newest_mtime.max(emtime);
        let size = emeta.len();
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
            partial_files: false,
            mtime_secs: emtime,
            children: Vec::new(),
        });
    }
    progress.files.fetch_add(local_files, Ordering::Relaxed);
    progress.bytes.fetch_add(local_bytes, Ordering::Relaxed);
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
        newest_mtime = newest_mtime.max(d.mtime_secs);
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
        partial_files: false,
        mtime_secs: newest_mtime,
        children,
    }
}

#[cfg(not(unix))]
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
    let mut newest_mtime = 0i64;
    let mut subdirs = Vec::new();
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            local_files += 1;
            continue;
        }
        if ft.is_dir() {
            subdirs.push(entry.path());
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            newest_mtime = newest_mtime.max(meta_mtime(&meta));
            local_bytes = local_bytes.saturating_add(meta.len());
            local_files += 1;
        }
    }
    progress.dirs.fetch_add(1, Ordering::Relaxed);
    progress.files.fetch_add(local_files, Ordering::Relaxed);
    progress.bytes.fetch_add(local_bytes, Ordering::Relaxed);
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

#[cfg(not(unix))]
fn scan_system_hints(_progress: &ScanProgress) -> Vec<SystemHint> {
    Vec::new()
}

#[cfg(not(unix))]
fn meta_mtime(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn path_display_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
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
        partial_files: false,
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
        partial_files: temp.partial_files,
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
        if child.path == xdg.mac_trash {
            for &trashed in &child.children {
                push_bucket(&mut buckets, Category::Trash, trashed);
            }
            continue;
        }
        if child.path == xdg.library {
            for &lib_child in &child.children {
                let lc = &nodes[lib_child.0];
                if lc.path == xdg.library_caches
                    || lc.path == xdg.library.join("Logs")
                    || lc.path == xdg.library.join("Application Support")
                {
                    for &sub_item in &lc.children {
                        let cat = category_for_top_home_entry(&nodes[sub_item.0].path, xdg);
                        push_bucket(&mut buckets, cat, sub_item);
                    }
                } else {
                    let cat = category_for_top_home_entry(&lc.path, xdg);
                    push_bucket(&mut buckets, cat, lib_child);
                }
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
        || node.path == xdg.mac_trash
        || node.path == xdg.data.join("Trash")
        || node.path == xdg.home.join(".local")
        || node.path == xdg.library
        || node.path == xdg.library_caches
        || node.path == xdg.library.join("Logs")
        || node.path == xdg.library.join("Application Support")
        || node.path == xdg.library.join("Developer")
        || node.path == xdg.library.join("Developer/Xcode")
        || node.path == xdg.library.join("Developer/CoreSimulator")
        || node.path == xdg.library.join("pnpm")
        || node.path == xdg.library.join("Application Support/Claude")
        || node.path == xdg.library.join("Application Support/Cursor")
        || (node.name.starts_with("t3code")
            && node
                .parent
                .is_some_and(|p| nodes[p.0].path == xdg.library.join("Application Support")))
        || is_agent_container_name(&node.name)
        || (node.name == "userdata" && node.parent.is_some_and(|p| nodes[p.0].name == ".t3"))
        || (node.name == "providers" && node.path.to_string_lossy().contains("/.t3/userdata"));

    if depth > 0
        && !is_expandable_container
        && node.verdict.is_reclaimable()
        && !is_protected(&node.path, xdg)
    {
        out.push(id);
        return;
    }

    if node.is_dir {
        for &cid in &node.children {
            collect_quick_clean_rec(nodes, cid, xdg, depth + 1, out);
        }
    }
}
