use crate::classify::is_protected;
use crate::disk::{XdgDirs, query_disk_stats};
use crate::model::{DirTree, DiskStats, NodeId};
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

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
    pub freed_bytes: u64,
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

pub fn effective_action(tree: &DirTree, id: NodeId, mode: DeleteMode) -> EffectiveAction {
    match mode {
        DeleteMode::Permanent => EffectiveAction::Permanent,
        DeleteMode::Trash => EffectiveAction::Trash,
        DeleteMode::Smart => {
            if tree.node(id).verdict.prefers_permanent_delete() {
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
        if !n.verdict.is_deletable() || is_protected(&n.path, &xdg) {
            plan.protected_skipped += 1;
            continue;
        }
        plan.items.push(PlannedDelete {
            id,
            path: n.path.clone(),
            display_name: n.name.clone(),
            action: effective_action(tree, id, mode),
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
        updated_disk: None,
    };

    for item in &plan.items {
        if progress.is_cancelled() {
            outcome.cancelled = true;
            break;
        }
        progress.set_current_target(&item.display_name);
        let res = if plan.dry_run {
            progress.files_removed.fetch_add(1, Ordering::Relaxed);
            Ok(())
        } else {
            execute_fs_delete(&item.path, item.action, progress)
        };
        match res {
            Ok(()) => {
                outcome.succeeded.push((item.id, item.action));
            }
            Err(err) => {
                if progress.is_cancelled() {
                    outcome.cancelled = true;
                    break;
                }
                outcome.errors.push(format!("{}: {err}", item.path.display()));
            }
        }
        progress.items_done.fetch_add(1, Ordering::Relaxed);
    }

    outcome.files_removed = progress.files_removed.load(Ordering::Relaxed);
    if !plan.dry_run && (!outcome.succeeded.is_empty() || outcome.files_removed > 0) {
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

    for (id, action) in outcome.succeeded {
        let bytes = tree.mark_node_deleted(id);
        summary.deleted_count += 1;
        summary.freed_bytes = summary.freed_bytes.saturating_add(bytes);
        match action {
            EffectiveAction::Permanent => summary.permanent_count += 1,
            EffectiveAction::Trash => summary.trashed_count += 1,
        }
    }

    if let Some(disk) = outcome.updated_disk {
        tree.disk = disk;
    } else if summary.dry_run && summary.permanent_count > 0 {
        tree.disk.used_bytes = tree.disk.used_bytes.saturating_sub(summary.freed_bytes);
        tree.disk.available_bytes = tree
            .disk
            .available_bytes
            .saturating_add(summary.freed_bytes);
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

fn execute_fs_delete(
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
                remove_dir_parallel(path, progress)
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

    if files.len() >= 16 {
        let removed_count = AtomicU64::new(0);
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        files.par_iter().for_each(|file_path| {
            if progress.is_cancelled() {
                return;
            }
            match fs::remove_file(file_path) {
                Ok(()) => {
                    removed_count.fetch_add(1, Ordering::Relaxed);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    if let Ok(mut guard) = first_err.lock()
                        && guard.is_none()
                    {
                        *guard = Some(err.to_string());
                    }
                }
            }
        });
        let removed = removed_count.load(Ordering::Relaxed);
        if removed > 0 {
            progress.files_removed.fetch_add(removed, Ordering::Relaxed);
        }
        if let Some(err) = first_err.into_inner().ok().flatten() {
            return Err(err);
        }
    } else {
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
    }

    if progress.is_cancelled() {
        return Err("cancelled".to_string());
    }

    if subdirs.len() >= 2 {
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        subdirs.par_iter().for_each(|sub| {
            if progress.is_cancelled() {
                return;
            }
            if let Err(err) = remove_dir_parallel(sub, progress)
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
            remove_dir_parallel(sub, progress)?;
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
