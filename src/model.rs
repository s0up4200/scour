use crate::links::{Selection, SharedLinks};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    QuickClean,
    Llm,
    Caches,
    Dev,
    Trash,
    Downloads,
    Apps,
    Home,
    System,
}

impl Category {
    pub const ALL: [Category; 9] = [
        Category::QuickClean,
        Category::Llm,
        Category::Caches,
        Category::Dev,
        Category::Trash,
        Category::Downloads,
        Category::Apps,
        Category::Home,
        Category::System,
    ];

    pub const DISJOINT: [Category; 8] = [
        Category::Llm,
        Category::Caches,
        Category::Dev,
        Category::Trash,
        Category::Downloads,
        Category::Apps,
        Category::Home,
        Category::System,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::QuickClean => "Quick Clean",
            Category::Llm => "LLM & Agents",
            Category::Caches => "Caches",
            Category::Dev => "Dev & Builds",
            Category::Trash => "Trash",
            Category::Downloads => "Downloads",
            Category::Apps => "Apps & Data",
            Category::Home => "Home & Repos",
            Category::System => "System",
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            Category::QuickClean => "Caches & build output",
            Category::Llm => "Agent scratch, sessions, models & LLM caches",
            Category::Caches => "App, package manager & browser caches",
            Category::Dev => "Toolchains, cargo, go & build outputs",
            Category::Trash => "Items in Trash (permanent delete frees space)",
            Category::Downloads => "Downloaded installers & archives",
            Category::Apps => "Local app data & configuration",
            Category::Home => "Repositories, documents & personal files",
            Category::System => "OS packages, logs & images (read-only)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Llm,
    Cache,
    Junk,
    Unused,
    System,
    Protected,
    Yours,
}

impl Verdict {
    pub fn tag(self) -> &'static str {
        match self {
            Verdict::Llm => "llm",
            Verdict::Cache => "cache",
            Verdict::Junk => "junk",
            Verdict::Unused => "unused",
            Verdict::System => "system",
            Verdict::Protected => "locked",
            Verdict::Yours => "",
        }
    }

    pub fn is_reclaimable(self) -> bool {
        matches!(self, Verdict::Llm | Verdict::Cache | Verdict::Junk)
    }

    pub fn is_deletable(self) -> bool {
        !matches!(self, Verdict::System | Verdict::Protected)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId(pub usize);

#[derive(Debug, Clone)]
pub struct Node {
    pub id: NodeId,
    pub parent: Option<NodeId>,
    pub name: String,
    pub path: PathBuf,
    pub size: u64,
    pub shared: SharedLinks,
    pub file_count: u64,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub mtime_secs: i64,
    pub category: Category,
    pub verdict: Verdict,
    pub reason: String,
    pub children: Vec<NodeId>,
    pub summarized: bool,
    pub partial_files: bool,
    pub deleted: bool,
}

impl Node {
    pub(crate) fn needs_listing(&self) -> bool {
        self.is_dir && !self.deleted && (self.summarized || self.partial_files)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Culprit {
    pub path: PathBuf,
    pub relative: String,
    pub size: u64,
    pub share_pct: u8,
    pub verdict: Verdict,
    pub reason: String,
    #[serde(skip)]
    pub node_id: Option<NodeId>,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct DiskStats {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemHint {
    pub path: PathBuf,
    pub size: u64,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct DirTree {
    pub totals: std::sync::OnceLock<[u64; Category::ALL.len()]>,
    pub preferences: crate::preferences::Preferences,
    pub root: NodeId,
    pub scan_path: PathBuf,
    pub home_path: PathBuf,
    pub single_path_mode: bool,
    pub nodes: Vec<Node>,
    pub category_roots: Vec<(Category, Vec<NodeId>)>,
    pub quick_clean: Vec<NodeId>,
    pub system_hints: Vec<SystemHint>,
    pub disk: DiskStats,
    pub elapsed: Duration,
    pub skipped_entries: u64,
    pub now_secs: i64,
}

impl DirTree {
    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id.0]
    }

    pub fn node_mut(&mut self, id: NodeId) -> &mut Node {
        &mut self.nodes[id.0]
    }

    pub fn find(&self, path: &std::path::Path) -> Option<NodeId> {
        let below_root = path.strip_prefix(&self.scan_path).ok()?;
        below_root
            .components()
            .try_fold(self.root, |at, part| self.child_named(at, part.as_os_str()))
    }

    pub(crate) fn needs_listing_for(&self, path: &std::path::Path) -> bool {
        let Ok(relative) = path.strip_prefix(&self.scan_path) else {
            return false;
        };
        let mut at = self.root;
        for part in relative.components() {
            let Some(child) = self.child_named(at, part.as_os_str()) else {
                return self.node(at).needs_listing();
            };
            at = child;
        }
        false
    }

    pub fn find_listing(
        &mut self,
        path: &std::path::Path,
        list: impl Fn(&mut DirTree, NodeId),
    ) -> Option<NodeId> {
        let below_root = path.strip_prefix(&self.scan_path).ok()?;
        below_root.components().try_fold(self.root, |at, part| {
            self.child_named(at, part.as_os_str()).or_else(|| {
                list(self, at);
                self.child_named(at, part.as_os_str())
            })
        })
    }

    pub fn adopt_listing(&mut self, id: NodeId, listed: &DirTree) {
        let folder = &self.nodes[id.0];
        if !folder.summarized && !folder.partial_files {
            return;
        }
        let Some(source) = listed
            .find(&folder.path)
            .map(|id| &listed.nodes[id.0])
            .filter(|source| !source.summarized && !source.partial_files)
        else {
            return;
        };
        let known: std::collections::HashSet<&str> = folder
            .children
            .iter()
            .map(|child| self.nodes[child.0].name.as_str())
            .collect();
        let missing: Vec<NodeId> = source
            .children
            .iter()
            .copied()
            .filter(|child| !known.contains(listed.nodes[child.0].name.as_str()))
            .collect();
        let mut children = std::mem::take(&mut self.nodes[id.0].children);
        for child in missing {
            children.push(self.graft(id, listed, child));
        }
        children.sort_by(|a, b| self.nodes[b.0].size.cmp(&self.nodes[a.0].size));
        let folder = &mut self.nodes[id.0];
        folder.children = children;
        folder.summarized = false;
        folder.partial_files = false;
    }

    fn graft(&mut self, parent: NodeId, listed: &DirTree, source: NodeId) -> NodeId {
        let id = NodeId(self.nodes.len());
        let mut node = listed.nodes[source.0].clone();
        let children = std::mem::take(&mut node.children);
        node.id = id;
        node.parent = Some(parent);
        self.nodes.push(node);
        let children = children
            .into_iter()
            .map(|child| self.graft(id, listed, child))
            .collect();
        self.nodes[id.0].children = children;
        id
    }

    pub fn child_named(&self, id: NodeId, name: &std::ffi::OsStr) -> Option<NodeId> {
        self.nodes[id.0]
            .children
            .iter()
            .copied()
            .find(|&child| self.nodes[child.0].path.file_name() == Some(name))
    }

    pub fn active_children(&self, id: NodeId) -> Vec<NodeId> {
        self.nodes[id.0]
            .children
            .iter()
            .copied()
            .filter(|&cid| !self.nodes[cid.0].deleted)
            .collect()
    }

    pub fn category_items(&self, cat: Category) -> Vec<NodeId> {
        if cat == Category::QuickClean {
            return self
                .quick_clean
                .iter()
                .copied()
                .filter(|&id| !self.nodes[id.0].deleted && self.nodes[id.0].size > 0)
                .collect();
        }
        self.category_roots
            .iter()
            .find(|(c, _)| *c == cat)
            .map(|(_, ids)| {
                ids.iter()
                    .copied()
                    .filter(|&id| !self.nodes[id.0].deleted)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn category_size(&self, cat: Category) -> u64 {
        let totals = self.totals.get_or_init(|| {
            let mut totals = [0u64; Category::ALL.len()];
            let multiple = self
                .category_roots
                .iter()
                .flat_map(|(_, ids)| ids)
                .filter(|&&id| self.node(id).shared.bytes() > 0)
                .nth(1)
                .is_some();
            let mut counted = HashSet::new();
            for &(category, ref ids) in &self.category_roots {
                if category == Category::System {
                    continue;
                }
                for &id in ids {
                    let node = self.node(id);
                    if !node.deleted {
                        let duplicate = if multiple {
                            node.shared.duplicate_bytes(&mut counted)
                        } else {
                            0
                        };
                        totals[category as usize] += node.size.saturating_sub(duplicate);
                    }
                }
            }
            totals[Category::QuickClean as usize] = self
                .selection(self.category_items(Category::QuickClean))
                .reclaimable();
            totals
        });
        if cat == Category::System {
            let hints_sum: u64 = self.system_hints.iter().map(|h| h.size).sum();
            let home_measured = Category::DISJOINT.iter().map(|&c| totals[c as usize]).sum();
            return self
                .disk
                .used_bytes
                .saturating_sub(home_measured)
                .max(hints_sum);
        }
        totals[cat as usize]
    }

    pub(crate) fn selection(&self, ids: impl IntoIterator<Item = NodeId>) -> Selection {
        let mut exclusive = 0u64;
        let shared = ids.into_iter().map(|id| {
            let node = self.node(id);
            exclusive = exclusive.saturating_add(node.size.saturating_sub(node.shared.bytes()));
            node.shared.clone()
        });
        let mut size = 0;
        let shared = SharedLinks::combine(Default::default(), shared, &mut size);
        Selection {
            size: size.saturating_add(exclusive),
            shared: shared.bytes(),
        }
    }

    pub fn quick_clean_total(&self) -> u64 {
        self.category_size(Category::QuickClean)
    }

    pub fn find_culprit(&self, id: NodeId, is_whole: impl Fn(&std::path::Path) -> bool) -> Option<Culprit> {
        let start = self.node(id);
        if !start.is_dir || start.size == 0 || start.deleted || is_whole(&start.path) {
            return None;
        }
        let mut current = id;
        let mut depth = 0usize;
        while depth < 12 {
            let node = self.node(current);
            if !node.is_dir || node.size == 0 {
                break;
            }
            if depth > 0 && is_whole(&node.path) {
                break;
            }
            let biggest = node
                .children
                .iter()
                .copied()
                .filter(|&cid| !self.nodes[cid.0].deleted)
                .max_by_key(|&cid| self.nodes[cid.0].size);
            let Some(next) = biggest else {
                break;
            };
            let next_node = self.node(next);
            if next_node.size.saturating_mul(100) <= node.size.saturating_mul(50) {
                break;
            }
            current = next;
            depth += 1;
        }
        if current == id {
            return None;
        }
        let target = self.node(current);
        let share_pct = ((target.size as u128 * 100) / start.size.max(1) as u128).min(100) as u8;
        let relative = target
            .path
            .strip_prefix(&start.path)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| target.name.clone());
        let relative = if target.is_dir && !relative.ends_with('/') {
            format!("{relative}/")
        } else {
            relative
        };
        Some(Culprit {
            path: target.path.clone(),
            relative,
            size: target.size,
            share_pct,
            verdict: target.verdict,
            reason: target.reason.clone(),
            node_id: Some(current),
        })
    }

    pub fn mark_node_deleted(&mut self, id: NodeId) -> u64 {
        if self.node(id).deleted {
            return 0;
        }
        let freed = self
            .node(id)
            .size
            .saturating_sub(self.node(id).shared.bytes());
        self.remove_nodes([(id, true)]);
        freed
    }

    pub(crate) fn remove_nodes(&mut self, items: impl IntoIterator<Item = (NodeId, bool)>) {
        self.totals.take();
        let mut changed = HashMap::new();
        let mut unlinked = HashMap::new();
        for (id, permanent) in items {
            if self.node(id).deleted {
                continue;
            }
            self.mark_subtree_deleted(id);
            let removed = self.node(id);
            if permanent {
                removed.shared.count_removed(&mut unlinked);
            }
            let exclusive = removed.size.saturating_sub(removed.shared.bytes());
            let files = removed.file_count;
            let parent = removed.parent;
            let mut folder = parent;
            while let Some(shrunk) = folder {
                let (reorder, shared) = changed.entry(shrunk).or_insert((false, Vec::new()));
                *reorder |= Some(shrunk) != parent;
                shared.extend_from_slice(self.node(id).shared.entries());
                let node = self.node_mut(shrunk);
                node.size = node.size.saturating_sub(exclusive);
                node.file_count = node.file_count.saturating_sub(files);
                folder = node.parent;
            }
        }
        for (&id, (_, removed)) in &changed {
            let node = self.node_mut(id);
            node.shared.remove(removed, &mut node.size);
        }
        if !unlinked.is_empty() {
            for node in self.nodes.iter_mut().filter(|n| !n.deleted) {
                node.shared.unlink(&unlinked);
            }
        }
        for (folder, (reorder, _)) in changed {
            self.refresh_children(folder, reorder);
        }
    }

    pub(crate) fn refresh_children(&mut self, folder: NodeId, reorder: bool) {
        let mut kids = std::mem::take(&mut self.nodes[folder.0].children);
        kids.retain(|&id| !self.nodes[id.0].deleted);
        self.nodes[folder.0].children = kids;
        if reorder {
            self.order_by_size(folder);
        }
    }

    fn order_by_size(&mut self, folder: NodeId) {
        let mut kids = std::mem::take(&mut self.nodes[folder.0].children);
        kids.sort_by_key(|id| std::cmp::Reverse(self.nodes[id.0].size));
        self.nodes[folder.0].children = kids;
    }

    fn mark_subtree_deleted(&mut self, id: NodeId) {
        let mut stack = vec![id];
        while let Some(curr) = stack.pop() {
            if self.nodes[curr.0].deleted {
                continue;
            }
            self.nodes[curr.0].deleted = true;
            stack.extend_from_slice(&self.nodes[curr.0].children);
        }
    }
}

pub struct ScanProgress {
    pub(crate) shared_bytes: Option<AtomicU64>,
    pub files: AtomicU64,
    pub dirs: AtomicU64,
    pub bytes: AtomicU64,
    pub skipped: AtomicU64,
    pub cancelled: AtomicBool,
    pub started_at: Instant,
}

impl ScanProgress {
    pub fn new() -> Self {
        Self {
            shared_bytes: None,
            files: AtomicU64::new(0),
            dirs: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
            cancelled: AtomicBool::new(false),
            started_at: Instant::now(),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> ScanSnapshot {
        ScanSnapshot {
            files: self.files.load(Ordering::Relaxed),
            dirs: self.dirs.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            skipped: self.skipped.load(Ordering::Relaxed),
            elapsed: self.started_at.elapsed(),
        }
    }
}

impl Default for ScanProgress {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ScanSnapshot {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub skipped: u64,
    pub elapsed: Duration,
}
