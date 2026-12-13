use crate::classify::is_bulk_mark_safe_with;
use crate::disk::{XdgDirs, query_disk_stats};
use crate::model::{DirTree, DiskStats, NodeId};
use crate::preferences::Preferences;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[cfg(unix)]
use rustix::fd::OwnedFd;
#[cfg(unix)]
use rustix::fs::{
    AtFlags, CWD, Dev, FileType, Mode, OFlags, Stat, fchmod, fstat, lstat, openat, stat, statat,
    unlinkat,
};
#[cfg(target_os = "linux")]
use rustix::fs::{RawDir, fstatfs};
#[cfg(target_os = "linux")]
use std::cell::RefCell;
#[cfg(unix)]
use std::ffi::CStr;
#[cfg(target_os = "linux")]
use std::mem::MaybeUninit;

#[cfg(target_os = "linux")]
const DEL_DIR_BUF_BYTES: usize = 65_536;
#[cfg(target_os = "linux")]
const BTRFS_SUPER_MAGIC: i64 = 0x9123_683e;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteMode {
    Smart,
    Permanent,
    Trash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveAction {
    Permanent,
    Trash,
}

#[derive(Debug, Default, Clone)]
pub struct DeleteSummary {
    pub deleted_count: usize,
    pub trashed_count: usize,
    pub permanent_count: usize,
    pub permanent_bytes: u64,
    pub trashed_bytes: u64,
    pub free_space_change: Option<i128>,
    pub protected_skipped: usize,
    pub files_removed: u64,
    pub cancelled: bool,
    pub errors: Vec<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct PlannedDelete {
    pub id: NodeId,
    pub path: PathBuf,
    pub display_name: String,
    pub action: EffectiveAction,
}

#[derive(Debug, Clone)]
pub struct DeletePlan {
    pub items: Vec<PlannedDelete>,
    pub protected_skipped: usize,
    pub dry_run: bool,
    pub scan_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct DeleteBatchOutcome {
    pub succeeded: Vec<(NodeId, EffectiveAction)>,
    pub protected_skipped: usize,
    pub files_removed: u64,
    pub cancelled: bool,
    pub errors: Vec<String>,
    pub dry_run: bool,
    pub previous_disk: Option<DiskStats>,
    pub updated_disk: Option<DiskStats>,
}

pub struct DeleteProgress {
    pub items_done: AtomicU64,
    pub items_total: AtomicU64,
    pub files_removed: AtomicU64,
    pub cancelled: AtomicBool,
    pub current_target: Mutex<String>,
    pub started_at: Instant,
}

impl DeleteProgress {
    pub fn new(total_items: usize) -> Self {
        Self {
            items_done: AtomicU64::new(0),
            items_total: AtomicU64::new(total_items as u64),
            files_removed: AtomicU64::new(0),
            cancelled: AtomicBool::new(false),
            current_target: Mutex::new(String::new()),
            started_at: Instant::now(),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub fn set_current_target(&self, name: &str) {
        if let Ok(mut guard) = self.current_target.lock() {
            guard.clear();
            guard.push_str(name);
        }
    }

    pub fn snapshot(&self) -> DeleteSnapshot {
        let current_target = self
            .current_target
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        DeleteSnapshot {
            items_done: self.items_done.load(Ordering::Relaxed),
            items_total: self.items_total.load(Ordering::Relaxed),
            files_removed: self.files_removed.load(Ordering::Relaxed),
            cancelled: self.is_cancelled(),
            current_target,
            elapsed: self.started_at.elapsed(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeleteSnapshot {
    pub items_done: u64,
    pub items_total: u64,
    pub files_removed: u64,
    pub cancelled: bool,
    pub current_target: String,
    pub elapsed: Duration,
}

fn btrfs_delete_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .thread_name(|i| format!("scour-del-btrfs-{i}"))
            .build()
            .expect("build btrfs delete pool")
    })
}

fn fast_delete_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(8);
        rayon::ThreadPoolBuilder::new()
            .num_threads(cpus.clamp(4, 16))
            .thread_name(|i| format!("scour-del-{i}"))
            .build()
            .expect("build delete pool")
    })
}

#[cfg(target_os = "linux")]
thread_local! {
    static DEL_BUF_POOL: RefCell<Vec<Vec<MaybeUninit<u8>>>> = const { RefCell::new(Vec::new()) };
}

#[cfg(target_os = "linux")]
fn take_del_buf() -> Vec<MaybeUninit<u8>> {
    DEL_BUF_POOL.with(|pool| {
        pool.borrow_mut()
            .pop()
            .unwrap_or_else(|| vec![MaybeUninit::uninit(); DEL_DIR_BUF_BYTES])
    })
}

#[cfg(target_os = "linux")]
fn return_del_buf(buf: Vec<MaybeUninit<u8>>) {
    DEL_BUF_POOL.with(|pool| {
        let mut p = pool.borrow_mut();
        if p.len() < 4 {
            p.push(buf);
        }
    });
}

#[cfg(target_os = "linux")]
fn for_each_del_entry<F>(dir_fd: &OwnedFd, mut on_entry: F) -> Result<(), String>
where
    F: FnMut(&CStr, FileType, u64),
{
    let mut buf = take_del_buf();
    let mut iter = RawDir::new(dir_fd, &mut buf);
    while let Some(entry_res) = iter.next() {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                drop(iter);
                return_del_buf(buf);
                return Err(err.to_string());
            }
        };
        let cname = entry.file_name();
        let raw = cname.to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        on_entry(cname, entry.file_type(), entry.ino());
    }
    drop(iter);
    return_del_buf(buf);
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn for_each_del_entry<F>(dir_fd: &OwnedFd, mut on_entry: F) -> Result<(), String>
where
    F: FnMut(&CStr, FileType, u64),
{
    let mut dir = rustix::fs::Dir::read_from(dir_fd).map_err(|e| e.to_string())?;
    while let Some(entry_res) = dir.read() {
        let entry = entry_res.map_err(|e| e.to_string())?;
        let cname = entry.file_name();
        let raw = cname.to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        on_entry(cname, entry.file_type(), entry.ino());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn is_btrfs_fd(fd: &OwnedFd) -> bool {
    fstatfs(fd)
        .map(|s| s.f_type == BTRFS_SUPER_MAGIC)
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn is_btrfs_path(path: &Path) -> bool {
    let target = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    openat(
        CWD,
        target,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(|fd| is_btrfs_fd(&fd))
    .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn is_btrfs_path(_path: &Path) -> bool {
    false
}

pub fn effective_action(tree: &DirTree, id: NodeId, mode: DeleteMode) -> EffectiveAction {
    action_for(
        tree.node(id),
        mode,
        &XdgDirs::from_home(tree.home_path.clone()),
        &tree.preferences,
    )
}

fn action_for(
    n: &crate::model::Node,
    mode: DeleteMode,
    xdg: &XdgDirs,
    prefs: &Preferences,
) -> EffectiveAction {
    match mode {
        DeleteMode::Permanent => EffectiveAction::Permanent,
        DeleteMode::Trash => EffectiveAction::Trash,
        DeleteMode::Smart => {
            if (!prefs.is_excluded(&n.path)
                && is_bulk_mark_safe_with(&n.path, n.verdict, xdg, prefs.is_not_system(&n.path)))
                || n.path.starts_with(&xdg.trash_files)
                || n.path.starts_with(&xdg.mac_trash)
            {
                EffectiveAction::Permanent
            } else {
                EffectiveAction::Trash
            }
        }
    }
}

pub fn collapse_nested(tree: &DirTree, ids: &[NodeId]) -> Vec<NodeId> {
    if ids.is_empty() {
        return Vec::new();
    }
    let set: HashSet<NodeId> = ids.iter().copied().collect();
    let mut result = Vec::with_capacity(set.len());
    for &id in &set {
        let mut has_marked_ancestor = false;
        let mut cursor = tree.node(id).parent;
        while let Some(pid) = cursor {
            if set.contains(&pid) {
                has_marked_ancestor = true;
                break;
            }
            cursor = tree.node(pid).parent;
        }
        if !has_marked_ancestor {
            result.push(id);
        }
    }
    result.sort_unstable_by(|a, b| tree.node(*b).size.cmp(&tree.node(*a).size));
    result
}

pub fn plan_delete(tree: &DirTree, ids: &[NodeId], mode: DeleteMode, dry_run: bool) -> DeletePlan {
    let mut plan = DeletePlan {
        items: Vec::new(),
        protected_skipped: 0,
        dry_run,
        scan_path: tree.scan_path.clone(),
    };
    if ids.is_empty() {
        return plan;
    }

    let xdg = XdgDirs::from_home(tree.home_path.clone());
    let targets = collapse_nested(tree, ids);
    for id in targets {
        let n = tree.node(id);
        if n.deleted {
            continue;
        }
        if !n.verdict.is_deletable() || tree.preferences.is_protected(&n.path, &xdg) {
            plan.protected_skipped += 1;
            continue;
        }
        plan.items.push(PlannedDelete {
            id,
            path: n.path.clone(),
            display_name: n.name.clone(),
            action: action_for(n, mode, &xdg, &tree.preferences),
        });
    }
    plan
}

pub fn execute_delete_plan(plan: &DeletePlan, progress: &DeleteProgress) -> DeleteBatchOutcome {
    let mut outcome = DeleteBatchOutcome {
        succeeded: Vec::with_capacity(plan.items.len()),
        protected_skipped: plan.protected_skipped,
        files_removed: 0,
        cancelled: false,
        errors: Vec::new(),
        dry_run: plan.dry_run,
        previous_disk: None,
        updated_disk: None,
    };

    if plan.items.is_empty() {
        return outcome;
    }

    if plan.dry_run {
        for item in &plan.items {
            if progress.is_cancelled() {
                outcome.cancelled = true;
                break;
            }
            progress.set_current_target(&item.display_name);
            progress.files_removed.fetch_add(1, Ordering::Relaxed);
            outcome.succeeded.push((item.id, item.action));
            progress.items_done.fetch_add(1, Ordering::Relaxed);
        }
        outcome.files_removed = progress.files_removed.load(Ordering::Relaxed);
        return outcome;
    }

    outcome.previous_disk = Some(query_disk_stats(&plan.scan_path));
    let pool = if is_btrfs_path(&plan.scan_path) {
        btrfs_delete_pool()
    } else {
        fast_delete_pool()
    };

    let succeeded: Mutex<Vec<(NodeId, EffectiveAction)>> =
        Mutex::new(Vec::with_capacity(plan.items.len()));
    let errors: Mutex<Vec<String>> = Mutex::new(Vec::new());

    pool.install(|| {
        if plan.items.len() >= 2 {
            plan.items.par_iter().for_each(|item| {
                if progress.is_cancelled() {
                    return;
                }
                progress.set_current_target(&item.display_name);
                match execute_fs_delete_in_pool(&item.path, item.action, progress) {
                    Ok(()) => {
                        if let Ok(mut guard) = succeeded.lock() {
                            guard.push((item.id, item.action));
                        }
                    }
                    Err(err) => {
                        if !progress.is_cancelled()
                            && let Ok(mut guard) = errors.lock()
                        {
                            guard.push(format!("{}: {err}", item.path.display()));
                        }
                    }
                }
                progress.items_done.fetch_add(1, Ordering::Relaxed);
            });
        } else {
            let item = &plan.items[0];
            if !progress.is_cancelled() {
                progress.set_current_target(&item.display_name);
                match execute_fs_delete_in_pool(&item.path, item.action, progress) {
                    Ok(()) => {
                        if let Ok(mut guard) = succeeded.lock() {
                            guard.push((item.id, item.action));
                        }
                    }
                    Err(err) => {
                        if !progress.is_cancelled()
                            && let Ok(mut guard) = errors.lock()
                        {
                            guard.push(format!("{}: {err}", item.path.display()));
                        }
                    }
                }
                progress.items_done.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    outcome.succeeded = succeeded.into_inner().unwrap_or_default();
    outcome.errors = errors.into_inner().unwrap_or_default();
    outcome.cancelled = progress.is_cancelled();
    outcome.files_removed = progress.files_removed.load(Ordering::Relaxed);
    if !outcome.succeeded.is_empty() || outcome.files_removed > 0 {
        outcome.updated_disk = Some(query_disk_stats(&plan.scan_path));
    }
    outcome
}

pub fn apply_delete_outcome(tree: &mut DirTree, outcome: DeleteBatchOutcome) -> DeleteSummary {
    let mut summary = DeleteSummary {
        protected_skipped: outcome.protected_skipped,
        files_removed: outcome.files_removed,
        cancelled: outcome.cancelled,
        errors: outcome.errors,
        dry_run: outcome.dry_run,
        ..Default::default()
    };

    let multiple = outcome.succeeded.len() > 1;
    let mut changed = HashMap::new();
    for (id, action) in outcome.succeeded {
        let bytes = if multiple {
            tree.remove_node(id, |_, folder, reorder| {
                *changed.entry(folder).or_insert(false) |= reorder;
            })
        } else {
            tree.mark_node_deleted(id)
        };
        summary.deleted_count += 1;
        match action {
            EffectiveAction::Permanent => {
                summary.permanent_count += 1;
                summary.permanent_bytes = summary.permanent_bytes.saturating_add(bytes);
            }
            EffectiveAction::Trash => {
                summary.trashed_count += 1;
                summary.trashed_bytes = summary.trashed_bytes.saturating_add(bytes);
            }
        }
    }

    for (folder, reorder) in changed {
        tree.refresh_children(folder, reorder);
    }

    if let Some(disk) = outcome.updated_disk.filter(|d| d.total_bytes > 0) {
        if let Some(before) = outcome.previous_disk.filter(|d| d.total_bytes == disk.total_bytes) {
            summary.free_space_change = Some(i128::from(disk.available_bytes) - i128::from(before.available_bytes));
        }
        tree.disk = disk;
    } else if summary.dry_run && summary.permanent_count > 0 {
        tree.disk.used_bytes = tree.disk.used_bytes.saturating_sub(summary.permanent_bytes);
        tree.disk.available_bytes = tree
            .disk
            .available_bytes
            .saturating_add(summary.permanent_bytes);
    }

    summary
}

pub fn delete_nodes(
    tree: &mut DirTree,
    ids: &[NodeId],
    mode: DeleteMode,
    dry_run: bool,
) -> DeleteSummary {
    let plan = plan_delete(tree, ids, mode, dry_run);
    let progress = DeleteProgress::new(plan.items.len());
    let outcome = execute_delete_plan(&plan, &progress);
    apply_delete_outcome(tree, outcome)
}

fn execute_fs_delete_in_pool(
    path: &Path,
    action: EffectiveAction,
    progress: &DeleteProgress,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    match action {
        EffectiveAction::Permanent => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                fs::remove_file(path).map_err(|e| e.to_string())?;
                progress.files_removed.fetch_add(1, Ordering::Relaxed);
                Ok(())
            } else {
                remove_dir_in_pool(path, progress)
            }
        }
        EffectiveAction::Trash => {
            trash::delete(path).map_err(|e| e.to_string())?;
            progress.files_removed.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }
}

pub fn remove_dir_parallel(path: &Path, progress: &DeleteProgress) -> Result<(), String> {
    if progress.is_cancelled() {
        return Err("cancelled".to_string());
    }
    let pool = if is_btrfs_path(path) {
        btrfs_delete_pool()
    } else {
        fast_delete_pool()
    };
    pool.install(|| remove_dir_in_pool(path, progress))
}

#[cfg(unix)]
fn remove_dir_in_pool(path: &Path, progress: &DeleteProgress) -> Result<(), String> {
    let filesystem = stat(holder_of(path)).map_err(|e| e.to_string())?.st_dev;
    remove_dir_on(path, filesystem, progress)
}

#[cfg(unix)]
fn holder_of(path: &Path) -> PathBuf {
    match (path.file_name(), path.parent()) {
        (None, _) => path.join(".."),
        (Some(_), Some(holder)) if !holder.as_os_str().is_empty() => holder.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

#[cfg(unix)]
fn stays_on(filesystem: Dev, found: rustix::io::Result<Stat>, name: &str) -> Result<(), String> {
    if found.map_err(|e| e.to_string())?.st_dev == filesystem {
        return Ok(());
    }
    Err(format!("{name} is on another filesystem and was left in place"))
}

#[cfg(unix)]
fn remove_dir_on(path: &Path, filesystem: Dev, progress: &DeleteProgress) -> Result<(), String> {
    if progress.is_cancelled() {
        return Err("cancelled".to_string());
    }
    let dir_fd = match openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) => {
            stays_on(filesystem, lstat(path), "it")?;
            let _ = rustix::fs::chmodat(CWD, path, Mode::RWXU, AtFlags::empty());
            openat(
                CWD,
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|e| e.to_string())?
        }
        Err(err) => return Err(err.to_string()),
    };
    stays_on(filesystem, fstat(&dir_fd), "it")?;
    unlink_dir_fd(dir_fd, filesystem, progress)?;
    if progress.is_cancelled() {
        return Err("cancelled".to_string());
    }
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.to_string()),
    }
}

#[cfg(unix)]
fn unlink_dir_fd(dir_fd: OwnedFd, filesystem: Dev, progress: &DeleteProgress) -> Result<(), String> {
    if progress.is_cancelled() {
        return Err("cancelled".to_string());
    }

    let mut arena = Vec::with_capacity(2048);
    let mut files: Vec<(u64, u32, u32)> = Vec::new();
    let mut subdirs: Vec<(u64, u32, u32)> = Vec::new();
    let mut unknowns: Vec<(u64, u32, u32)> = Vec::new();

    for_each_del_entry(&dir_fd, |cname, ft, ino| {
        let start = arena.len() as u32;
        arena.extend_from_slice(cname.to_bytes_with_nul());
        let end = arena.len() as u32;
        match ft {
            FileType::Directory => subdirs.push((ino, start, end)),
            FileType::Unknown => unknowns.push((ino, start, end)),
            _ => files.push((ino, start, end)),
        }
    })?;

    if files.len() > 1 {
        files.sort_unstable_by_key(|x| x.0);
    }
    if subdirs.len() > 1 {
        subdirs.sort_unstable_by_key(|x| x.0);
    }

    let mut chmod_done = false;
    let mut batch_removed = 0u64;
    for (idx, &(_, start, end)) in files.iter().enumerate() {
        if (idx & 63) == 0 && progress.is_cancelled() {
            if batch_removed > 0 {
                progress
                    .files_removed
                    .fetch_add(batch_removed, Ordering::Relaxed);
            }
            return Err("cancelled".to_string());
        }
        let cname = CStr::from_bytes_with_nul(&arena[start as usize..end as usize])
            .expect("valid nul-terminated name");
        match unlinkat(&dir_fd, cname, AtFlags::empty()) {
            Ok(()) => {
                batch_removed += 1;
                if batch_removed >= 256 {
                    progress
                        .files_removed
                        .fetch_add(batch_removed, Ordering::Relaxed);
                    batch_removed = 0;
                }
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) if !chmod_done => {
                chmod_done = true;
                let _ = fchmod(&dir_fd, Mode::RWXU);
                match unlinkat(&dir_fd, cname, AtFlags::empty()) {
                    Ok(()) => batch_removed += 1,
                    Err(rustix::io::Errno::NOENT) => {}
                    Err(err) => {
                        if batch_removed > 0 {
                            progress
                                .files_removed
                                .fetch_add(batch_removed, Ordering::Relaxed);
                        }
                        return Err(err.to_string());
                    }
                }
            }
            Err(err) => {
                if batch_removed > 0 {
                    progress
                        .files_removed
                        .fetch_add(batch_removed, Ordering::Relaxed);
                }
                return Err(err.to_string());
            }
        }
    }
    if batch_removed > 0 {
        progress
            .files_removed
            .fetch_add(batch_removed, Ordering::Relaxed);
    }

    for &(ino, start, end) in &unknowns {
        if progress.is_cancelled() {
            return Err("cancelled".to_string());
        }
        let cname = CStr::from_bytes_with_nul(&arena[start as usize..end as usize])
            .expect("valid nul-terminated name");
        match unlinkat(&dir_fd, cname, AtFlags::empty()) {
            Ok(()) => {
                progress.files_removed.fetch_add(1, Ordering::Relaxed);
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(rustix::io::Errno::ISDIR | rustix::io::Errno::PERM) => {
                subdirs.push((ino, start, end));
            }
            Err(err) => return Err(err.to_string()),
        }
    }

    if progress.is_cancelled() {
        return Err("cancelled".to_string());
    }

    let remove_sub = |start: u32, end: u32| -> Result<(), String> {
        if progress.is_cancelled() {
            return Err("cancelled".to_string());
        }
        let cname = CStr::from_bytes_with_nul(&arena[start as usize..end as usize])
            .expect("valid nul-terminated name");
        let child_fd = match openat(
            &dir_fd,
            cname,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) => {
                let found = statat(&dir_fd, cname, AtFlags::SYMLINK_NOFOLLOW);
                stays_on(filesystem, found, &cname.to_string_lossy())?;
                let _ = rustix::fs::chmodat(&dir_fd, cname, Mode::RWXU, AtFlags::empty());
                openat(
                    &dir_fd,
                    cname,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map_err(|e| e.to_string())?
            }
            Err(err) => return Err(err.to_string()),
        };
        stays_on(filesystem, fstat(&child_fd), &cname.to_string_lossy())?;
        unlink_dir_fd(child_fd, filesystem, progress)?;
        if progress.is_cancelled() {
            return Err("cancelled".to_string());
        }
        match unlinkat(&dir_fd, cname, AtFlags::REMOVEDIR) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) => {
                let _ = fchmod(&dir_fd, Mode::RWXU);
                match unlinkat(&dir_fd, cname, AtFlags::REMOVEDIR) {
                    Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
                    Err(err) => Err(err.to_string()),
                }
            }
            Err(err) => Err(err.to_string()),
        }
    };

    if subdirs.len() >= 2 {
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        subdirs.par_iter().for_each(|&(_, start, end)| {
            if progress.is_cancelled() {
                return;
            }
            if let Err(err) = remove_sub(start, end)
                && !progress.is_cancelled()
                && let Ok(mut guard) = first_err.lock()
                && guard.is_none()
            {
                *guard = Some(err);
            }
        });
        if let Some(err) = first_err.into_inner().ok().flatten() {
            return Err(err);
        }
    } else if subdirs.len() == 1 {
        let (_, start, end) = subdirs[0];
        remove_sub(start, end)?;
    }

    Ok(())
}

#[cfg(not(unix))]
fn remove_dir_in_pool(path: &Path, progress: &DeleteProgress) -> Result<(), String> {
    if progress.is_cancelled() {
        return Err("cancelled".to_string());
    }
    let rd = fs::read_dir(path).map_err(|e| e.to_string())?;
    let mut files = Vec::new();
    let mut subdirs = Vec::new();
    for entry_res in rd {
        let entry = entry_res.map_err(|e| e.to_string())?;
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_dir() && !ft.is_symlink() {
            subdirs.push(entry.path());
        } else {
            files.push(entry.path());
        }
    }

    let mut removed = 0u64;
    for file_path in &files {
        if progress.is_cancelled() {
            if removed > 0 {
                progress.files_removed.fetch_add(removed, Ordering::Relaxed);
            }
            return Err("cancelled".to_string());
        }
        match fs::remove_file(file_path) {
            Ok(()) => removed += 1,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.to_string()),
        }
    }
    if removed > 0 {
        progress.files_removed.fetch_add(removed, Ordering::Relaxed);
    }

    if subdirs.len() >= 2 {
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        subdirs.par_iter().for_each(|sub| {
            if progress.is_cancelled() {
                return;
            }
            if let Err(err) = remove_dir_in_pool(sub, progress)
                && !progress.is_cancelled()
                && let Ok(mut guard) = first_err.lock()
                && guard.is_none()
            {
                *guard = Some(err);
            }
        });
        if let Some(err) = first_err.into_inner().ok().flatten() {
            return Err(err);
        }
    } else {
        for sub in &subdirs {
            remove_dir_in_pool(sub, progress)?;
        }
    }

    if progress.is_cancelled() {
        return Err("cancelled".to_string());
    }

    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.to_string()),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::testdir::TestDir;
    use std::os::unix::fs::PermissionsExt;

    fn folder_with_subfolders(tmp: &TestDir) -> PathBuf {
        let folder = tmp.path().join("folder");
        fs::create_dir_all(folder.join("sub/deeper")).unwrap();
        fs::write(folder.join("top.bin"), b"t").unwrap();
        fs::write(folder.join("sub/kept.txt"), b"k").unwrap();
        fs::write(folder.join("sub/deeper/kept.txt"), b"k").unwrap();
        folder
    }

    fn lock(folder: &Path) {
        fs::set_permissions(folder, fs::Permissions::from_mode(0o000)).unwrap();
    }

    fn is_locked(folder: &Path) -> bool {
        fs::symlink_metadata(folder).unwrap().permissions().mode() & 0o777 == 0
    }

    fn opened(folder: &Path) -> OwnedFd {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        openat(CWD, folder, flags, Mode::empty()).unwrap()
    }

    #[test]
    fn delete_leaves_a_subfolder_on_another_filesystem_in_place() {
        let tmp = TestDir::new("delete-other-filesystem");
        let folder = folder_with_subfolders(&tmp);
        let elsewhere = stat(&folder).unwrap().st_dev + 1;
        let progress = DeleteProgress::new(1);

        let left = unlink_dir_fd(opened(&folder), elsewhere, &progress);

        assert_eq!(left, Err("sub is on another filesystem and was left in place".to_string()));
        assert!(!folder.join("top.bin").exists());
        assert!(folder.join("sub/kept.txt").exists() && folder.join("sub/deeper/kept.txt").exists());

        assert_eq!(remove_dir_in_pool(&folder, &progress), Ok(()));
        assert!(!folder.exists());
    }

    #[test]
    fn delete_leaves_an_item_on_another_filesystem_than_its_folder_in_place() {
        let tmp = TestDir::new("delete-mount-point");
        let folder = folder_with_subfolders(&tmp);
        let elsewhere = stat(&folder).unwrap().st_dev + 1;

        let left = remove_dir_on(&folder, elsewhere, &DeleteProgress::new(1));

        assert_eq!(left, Err("it is on another filesystem and was left in place".to_string()));
        assert!(folder.join("top.bin").exists() && folder.join("sub/deeper/kept.txt").exists());
    }

    #[test]
    fn delete_keeps_the_permissions_of_a_folder_on_another_filesystem() {
        let tmp = TestDir::new("delete-locked-other-filesystem");
        let folder = folder_with_subfolders(&tmp);
        let sub = folder.join("sub");
        let elsewhere = stat(&folder).unwrap().st_dev + 1;
        let progress = DeleteProgress::new(1);
        lock(&sub);

        let left = unlink_dir_fd(opened(&folder), elsewhere, &progress);

        assert_eq!(left, Err("sub is on another filesystem and was left in place".to_string()));
        assert!(is_locked(&sub));

        lock(&folder);

        let left = remove_dir_on(&folder, elsewhere, &progress);

        assert_eq!(left, Err("it is on another filesystem and was left in place".to_string()));
        assert!(is_locked(&folder));

        assert_eq!(remove_dir_in_pool(&folder, &progress), Ok(()));
        assert!(!folder.exists());
    }

    #[test]
    fn a_folder_named_by_dots_is_held_by_the_folder_above_it() {
        assert_eq!(holder_of(Path::new("held/folder")), Path::new("held"));
        assert_eq!(holder_of(Path::new("folder")), Path::new("."));
        assert_eq!(holder_of(Path::new(".")), Path::new("./.."));
        assert_eq!(holder_of(Path::new("folder/..")), Path::new("folder/../.."));
    }
}
