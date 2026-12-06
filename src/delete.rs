use crate::classify::is_protected;
use crate::disk::{XdgDirs, query_disk_stats};
use crate::model::{DirTree, NodeId};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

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
    pub errors: Vec<String>,
    pub dry_run: bool,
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

pub fn delete_nodes(
    tree: &mut DirTree,
    ids: &[NodeId],
    mode: DeleteMode,
    dry_run: bool,
) -> DeleteSummary {
    let mut summary = DeleteSummary {
        dry_run,
        ..Default::default()
    };
    if ids.is_empty() {
        return summary;
    }

    let xdg = XdgDirs::from_home(tree.home_path.clone());
    let targets = collapse_nested(tree, ids);

    for id in targets {
        let (path, verdict, deleted) = {
            let n = tree.node(id);
            (n.path.clone(), n.verdict, n.deleted)
        };
        if deleted {
            continue;
        }
        if !verdict.is_deletable() || is_protected(&path, &xdg) {
            summary.protected_skipped += 1;
            continue;
        }

        let action = effective_action(tree, id, mode);
        let outcome = if dry_run {
            Ok(())
        } else {
            execute_fs_delete(&path, action)
        };

        match outcome {
            Ok(()) => {
                let bytes = tree.mark_node_deleted(id);
                summary.deleted_count += 1;
                summary.freed_bytes = summary.freed_bytes.saturating_add(bytes);
                match action {
                    EffectiveAction::Permanent => summary.permanent_count += 1,
                    EffectiveAction::Trash => summary.trashed_count += 1,
                }
            }
            Err(err) => {
                summary.errors.push(format!("{}: {err}", path.display()));
            }
        }
    }

    if summary.deleted_count > 0 {
        if dry_run {
            if summary.permanent_count > 0 {
                tree.disk.used_bytes = tree.disk.used_bytes.saturating_sub(summary.freed_bytes);
                tree.disk.available_bytes = tree
                    .disk
                    .available_bytes
                    .saturating_add(summary.freed_bytes);
            }
        } else {
            tree.disk = query_disk_stats(&tree.scan_path);
        }
    }

    summary
}

fn execute_fs_delete(path: &Path, action: EffectiveAction) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    match action {
        EffectiveAction::Permanent => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                fs::remove_file(path).map_err(|e| e.to_string())
            } else {
                fs::remove_dir_all(path).map_err(|e| e.to_string())
            }
        }
        EffectiveAction::Trash => trash::delete(path).map_err(|e| e.to_string()),
    }
}
