use crate::classify::{
    Classification, QuickCleanPolicy, category_for_top_home_entry, classify_path,
    is_agent_container_name, is_bulk_mark_safe_with, is_cache_entry, quick_clean_policy,
};
use crate::disk::{XdgDirs, query_disk_stats};
use crate::format::now_epoch_secs;
use crate::links::{LinkBatch, LinkCombiner, SharedLinks, WalkLinks};
use crate::model::{Category, DirTree, DiskStats, Node, NodeId, ScanProgress, SystemHint, Verdict};
use crate::preferences::Preferences;
#[cfg(unix)]
use crate::walk;
#[cfg(not(unix))]
use crate::walk_std as walk;
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) const NO_PARENT: usize = usize::MAX;
pub(crate) const MAX_DEPTH: usize = 64;
const EXTRA_CACHE_ROWS: usize = 4096;

pub(crate) fn io_threads() -> usize {
    static THREADS: OnceLock<usize> = OnceLock::new();
    *THREADS.get_or_init(|| {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(8);
        #[cfg(target_os = "macos")]
        let threads = dfdu_sys::performance_cores().unwrap_or(cpus).clamp(4, 12);
        #[cfg(not(target_os = "macos"))]
        let threads = cpus.clamp(4, 32);
        threads
    })
}

pub(crate) fn io_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(io_threads())
            .thread_name(|i| format!("scour-io-{i}"))
            .build()
            .expect("build scour cpu pool")
    })
}

pub(crate) fn expand_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(io_threads())
            .thread_name(|i| format!("scour-expand-{i}"))
            .build()
            .expect("build scour expand pool")
    })
}

pub(crate) fn path_display_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

#[derive(Default)]
pub(crate) struct SumAcc {
    bytes: AtomicU64,
    links: OnceLock<Vec<Mutex<Vec<u32>>>>,
    files: AtomicU64,
    newest_mtime: AtomicI64,
}

impl SumAcc {
    pub(crate) fn add_links(&self, links: Vec<u32>) {
        if links.is_empty() {
            return;
        }
        let shards = self
            .links
            .get_or_init(|| (0..io_threads()).map(|_| Mutex::default()).collect());
        let index = rayon::current_thread_index().unwrap_or(0) % shards.len();
        let mut slot = shards[index].lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_empty() {
            *slot = links;
        } else {
            slot.extend_from_slice(&links);
        }
    }

    pub(crate) fn has_links(&self) -> bool {
        self.links.get().is_some()
    }

    pub(crate) fn for_each_link(self: Arc<Self>, f: &mut dyn FnMut(u32)) {
        if self.links.get().is_none() {
            return;
        }
        match Arc::try_unwrap(self) {
            Ok(acc) => {
                for shard in acc.links.into_inner().unwrap_or_default() {
                    let batch = shard.into_inner().unwrap_or_else(|e| e.into_inner());
                    for &id in &batch {
                        f(id);
                    }
                }
            }
            Err(acc) => {
                for shard in acc.links.get().unwrap() {
                    let batch = shard.lock().unwrap_or_else(|e| e.into_inner());
                    for &id in batch.as_slice() {
                        f(id);
                    }
                }
            }
        }
    }

    pub(crate) fn snapshot_links(&self) -> LinkBatch {
        let Some(shards) = self.links.get() else {
            return LinkBatch::default();
        };
        let mut out = Vec::new();
        for shard in shards {
            let batch = shard.lock().unwrap_or_else(|e| e.into_inner());
            out.extend_from_slice(&batch);
        }
        LinkBatch::from_vec(out)
    }

    pub(crate) fn add(&self, bytes: u64, files: u64, newest_mtime: i64) {
        if bytes > 0 {
            self.bytes.fetch_add(bytes, Ordering::Relaxed);
        }
        if files > 0 {
            self.files.fetch_add(files, Ordering::Relaxed);
        }
        self.note_mtime(newest_mtime);
    }

    pub(crate) fn note_mtime(&self, mtime: i64) {
        if mtime > self.newest_mtime.load(Ordering::Relaxed) {
            self.newest_mtime.fetch_max(mtime, Ordering::Relaxed);
        }
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    fn files(&self) -> u64 {
        self.files.load(Ordering::Relaxed)
    }

    fn newest_mtime(&self) -> i64 {
        self.newest_mtime.load(Ordering::Relaxed)
    }
}

#[derive(Clone)]
pub(crate) struct RawNode {
    pub(crate) id: usize,
    pub(crate) parent: usize,
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    pub(crate) size: u64,
    pub(crate) links: LinkBatch,
    pub(crate) file_count: u64,
    pub(crate) mtime_secs: i64,
    pub(crate) is_dir: bool,
    pub(crate) is_symlink: bool,
    pub(crate) summarized: bool,
    pub(crate) partial_files: bool,
    pub(crate) subtree: Option<Arc<SumAcc>>,
}

impl RawNode {
    pub(crate) fn placeholder(
        id: usize,
        parent: usize,
        name: String,
        path: PathBuf,
        is_dir: bool,
    ) -> Self {
        Self {
            id,
            parent,
            name,
            path,
            size: 0,
            links: LinkBatch::default(),
            file_count: 0,
            mtime_secs: 0,
            is_dir,
            is_symlink: false,
            summarized: false,
            partial_files: false,
            subtree: None,
        }
    }

    pub(crate) fn file(
        parent: usize,
        name: String,
        path: PathBuf,
        size: u64,
        mtime_secs: i64,
        is_symlink: bool,
    ) -> Self {
        Self {
            size,
            file_count: 1,
            mtime_secs,
            is_symlink,
            ..Self::placeholder(0, parent, name, path, false)
        }
    }

    pub(crate) fn summarize_into(&mut self, subtree: &Arc<SumAcc>) {
        self.summarized = true;
        self.subtree = Some(Arc::clone(subtree));
    }
}

pub(crate) struct NodeSink {
    first_id: usize,
    next_id: AtomicUsize,
    nodes: Mutex<Vec<RawNode>>,
    cache_rows_left: Option<Mutex<usize>>,
    #[cfg(unix)]
    hardlinks: OnceLock<Arc<walk::HardlinkSet>>,
}

impl NodeSink {
    pub(crate) fn starting_at(first_id: usize) -> Self {
        Self {
            first_id,
            next_id: AtomicUsize::new(first_id),
            nodes: Mutex::new(Vec::new()),
            cache_rows_left: None,
            #[cfg(unix)]
            hardlinks: OnceLock::new(),
        }
    }

    #[cfg(unix)]
    pub(crate) fn set_hardlinks(&self, set: Arc<walk::HardlinkSet>) {
        let _ = self.hardlinks.set(set);
    }

    fn snapshot_walk_links(&self) -> WalkLinks {
        #[cfg(unix)]
        {
            if let Some(set) = self.hardlinks.get() {
                return set.snapshot_walk_links();
            }
        }
        WalkLinks::default()
    }

    fn take_walk_links(&mut self, collapse_single: bool) -> WalkLinks {
        #[cfg(unix)]
        {
            if let Some(set) = self.hardlinks.take() {
                return match Arc::try_unwrap(set) {
                    Ok(owned) => owned.into_walk_links(collapse_single),
                    Err(shared) => shared.snapshot_walk_links(),
                };
            }
        }
        let _ = collapse_single;
        WalkLinks::default()
    }

    fn for_browsing() -> Self {
        Self {
            cache_rows_left: Some(Mutex::new(EXTRA_CACHE_ROWS)),
            ..Self::starting_at(0)
        }
    }

    pub(crate) fn browsing(&self) -> bool {
        self.cache_rows_left.is_some()
    }

    pub(crate) fn reserve_cache_rows(&self, count: usize) -> bool {
        let Some(left) = &self.cache_rows_left else {
            return false;
        };
        if count == 0 {
            return true;
        }
        let mut left = left.lock().unwrap_or_else(|e| e.into_inner());
        if count > *left {
            return false;
        }
        *left -= count;
        true
    }

    pub(crate) fn reserve_ids(&self, count: usize) -> usize {
        self.next_id.fetch_add(count, Ordering::Relaxed)
    }

    pub(crate) fn push(&self, node: RawNode) {
        self.nodes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(node);
    }

    fn copy_new_into(&self, seen: &mut Vec<RawNode>) {
        let nodes = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
        seen.extend_from_slice(&nodes[seen.len()..]);
    }

    pub(crate) fn push_with_files(&self, node: RawNode, mut files: Vec<RawNode>) {
        if files.is_empty() {
            return self.push(node);
        }
        let first = self.reserve_ids(files.len());
        for (offset, file) in files.iter_mut().enumerate() {
            file.id = first + offset;
        }
        files.push(node);
        self.nodes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(files);
    }
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub path: Option<PathBuf>,
    pub include_system: bool,
}

struct ScanTarget {
    path: PathBuf,
    single_path_mode: bool,
    include_system: bool,
}

impl ScanTarget {
    fn of(opts: &ScanOptions, xdg: &XdgDirs) -> Self {
        let single_path_mode = opts.path.is_some();
        let path = opts.path.clone().unwrap_or_else(|| xdg.home.clone());
        Self {
            path: fs::canonicalize(&path).unwrap_or(path),
            single_path_mode,
            include_system: !single_path_mode && opts.include_system,
        }
    }
}

pub fn scan(opts: &ScanOptions, progress: Arc<ScanProgress>) -> DirTree {
    scan_excluding(opts, progress, None)
}

pub struct LiveUpdates<'a> {
    pub every: Duration,
    pub show: &'a (dyn Fn(DirTree) + Sync),
}

struct Scanned<'a> {
    root: NodeId,
    target: &'a ScanTarget,
    xdg: &'a XdgDirs,
    disk: DiskStats,
    progress: &'a ScanProgress,
    now_secs: i64,
}

impl Scanned<'_> {
    fn tree(&self, nodes: Vec<Node>, system_hints: Vec<SystemHint>) -> DirTree {
        let ScanTarget {
            path,
            single_path_mode,
            ..
        } = self.target;
        let category_roots = build_category_roots(&nodes, self.root, *single_path_mode, self.xdg);
        let default_prefs = Preferences::default();
        let quick_clean = collect_quick_clean(&nodes, self.root, self.xdg, &default_prefs);
        DirTree {
            totals: Default::default(),
            preferences: default_prefs,
            root: self.root,
            scan_path: path.clone(),
            home_path: self.xdg.home.clone(),
            single_path_mode: *single_path_mode,
            nodes,
            category_roots,
            quick_clean,
            system_hints,
            disk: self.disk,
            elapsed: self.progress.started_at.elapsed(),
            skipped_entries: self.progress.skipped.load(Ordering::Relaxed),
            now_secs: self.now_secs,
        }
    }
}

pub fn scan_live(
    opts: &ScanOptions,
    progress: Arc<ScanProgress>,
    live: Option<LiveUpdates<'_>>,
) -> DirTree {
    scan_with(opts, progress, live, None, NodeSink::for_browsing())
}

pub(crate) fn scan_excluding(
    opts: &ScanOptions,
    progress: Arc<ScanProgress>,
    exclude: Option<&Path>,
) -> DirTree {
    scan_with(opts, progress, None, exclude, NodeSink::starting_at(0))
}

fn scan_with(
    opts: &ScanOptions,
    progress: Arc<ScanProgress>,
    live: Option<LiveUpdates<'_>>,
    exclude: Option<&Path>,
    sink: NodeSink,
) -> DirTree {
    let xdg = XdgDirs::detect();
    let target = ScanTarget::of(opts, &xdg);
    let scanned = Scanned {
        root: NodeId(sink.reserve_ids(1)),
        target: &target,
        xdg: &xdg,
        disk: query_disk_stats(&target.path),
        progress: &progress,
        now_secs: now_epoch_secs(),
    };

    let over = AtomicBool::new(false);
    let system_hints = thread::scope(|threads| {
        let (finished, scanning) = mpsc::channel::<()>();
        if let Some(live) = &live {
            let mut partial = Partial::of(&sink, &scanned, &over);
            threads.spawn(move || {
                let mut wait = live.every;
                while scanning.recv_timeout(wait) == Err(RecvTimeoutError::Timeout) {
                    let started = Instant::now();
                    if let Some(tree) = partial.tree() {
                        (live.show)(tree);
                    }
                    wait = live.every.max(started.elapsed() * PARTIAL_TREE_REST);
                }
            });
        }
        let system_hints = walk::scan(
            &target.path,
            &xdg,
            &sink,
            scanned.root.0,
            &progress,
            target.include_system,
            exclude,
        );
        over.store(true, Ordering::Relaxed);
        drop(finished);
        system_hints
    });
    let nodes = assemble(sink, &xdg, scanned.now_secs);
    scanned.tree(nodes, system_hints)
}

pub(crate) struct FolderRequest {
    pub path: PathBuf,
    known: Option<HashSet<String>>,
    home: PathBuf,
    now: i64,
}

impl FolderRequest {
    pub fn new(tree: &DirTree, id: NodeId) -> Option<Self> {
        let node = tree.node(id);
        if !node.needs_listing() {
            return None;
        }
        let known = (!node.summarized).then(|| {
            node.children
                .iter()
                .map(|&child| tree.node(child).name.clone())
                .collect()
        });
        Some(Self {
            path: node.path.clone(),
            known,
            home: tree.home_path.clone(),
            now: tree.now_secs,
        })
    }

    pub fn read(self, progress: &ScanProgress) -> Option<Vec<Node>> {
        let sink = NodeSink::starting_at(0);
        if progress.is_cancelled()
            || !walk::expand(&self.path, NO_PARENT, self.known.as_ref(), &sink, progress)
            || progress.is_cancelled()
        {
            return None;
        }
        let xdg = XdgDirs::from_home(self.home);
        Some(assemble_on(expand_pool(), sink, &xdg, self.now, false))
    }
}

pub(crate) fn add_listing(tree: &mut DirTree, id: NodeId, mut fresh: Vec<Node>) {
    let xdg = XdgDirs::from_home(tree.home_path.clone());
    tree.preferences
        .reclassify_allowed(&mut fresh, &xdg, tree.now_secs);
    tree.preferences.protect(&mut fresh);
    let mut children = std::mem::take(&mut tree.node_mut(id).children);
    if !children.is_empty() {
        let known: HashSet<_> = children
            .iter()
            .map(|&child| &tree.node(child).path)
            .collect();
        fresh.retain(|node| !known.contains(&node.path));
    }
    if fresh.iter().any(|node| node.shared.has_entries()) {
        let mut fresh_counts = std::collections::HashMap::new();
        for node in &fresh {
            node.shared.count_keys(&mut fresh_counts);
        }
        let mut existing_keys = HashSet::new();
        tree.node(id).shared.collect_keys(&mut existing_keys);
        for &child in &children {
            tree.node(child).shared.collect_keys(&mut existing_keys);
        }
        for node in &mut fresh {
            node.shared.collapse_external(&fresh_counts, &existing_keys);
        }
    }
    let reclassified = fresh
        .iter()
        .any(|node| tree.preferences.is_not_system(&node.path));
    for mut child in fresh {
        child.id = NodeId(tree.nodes.len());
        child.parent = Some(id);
        children.push(child.id);
        tree.nodes.push(child);
    }
    children.sort_by_key(|&child| std::cmp::Reverse(tree.node(child).size));
    let folder = tree.node_mut(id);
    folder.children = children;
    folder.summarized = false;
    folder.partial_files = false;
    if reclassified {
        tree.refresh_quick_clean(&xdg);
    }
}

pub fn expand_summarized_node(tree: &mut DirTree, id: NodeId) {
    expand_with_progress(tree, id, &ScanProgress::new());
}

pub(crate) fn expand_with_progress(tree: &mut DirTree, id: NodeId, progress: &ScanProgress) {
    if let Some(request) = FolderRequest::new(tree, id) {
        let children = request.read(progress).unwrap_or_default();
        add_listing(tree, id, children);
    }
}

const PARTIAL_TREE_REST: u32 = 4;

struct Class {
    mtime_secs: i64,
    verdict: Classification,
    category: Category,
}

impl Class {
    fn of(node: &Node, xdg: &XdgDirs, now_secs: i64) -> Self {
        Self {
            mtime_secs: node.mtime_secs,
            verdict: classify_path(
                &node.path,
                node.is_dir,
                node.is_symlink,
                node.mtime_secs,
                now_secs,
                xdg,
            ),
            category: category_for_top_home_entry(&node.path, xdg),
        }
    }
}

struct Partial<'a> {
    sink: &'a NodeSink,
    scanned: &'a Scanned<'a>,
    over: &'a AtomicBool,
    seen: Vec<RawNode>,
    classes: Vec<Option<Class>>,
}

impl<'a> Partial<'a> {
    fn of(sink: &'a NodeSink, scanned: &'a Scanned<'a>, over: &'a AtomicBool) -> Self {
        Self {
            sink,
            scanned,
            over,
            seen: Vec::new(),
            classes: Vec::new(),
        }
    }

    fn tree(&mut self) -> Option<DirTree> {
        self.sink.copy_new_into(&mut self.seen);
        if !self.seen.iter().any(|raw| raw.id == self.scanned.root.0) {
            return None;
        }
        let first_id = self.sink.first_id;
        let id_end = self.sink.next_id.load(Ordering::Relaxed);
        let mut raw = self.seen.clone();
        // Snapshot subtree link IDs BEFORE snapshotting HardlinkSet so every raw_id is present.
        for r in &mut raw {
            if let Some(acc) = &r.subtree {
                r.size = acc.bytes();
                r.file_count = acc.files();
                r.mtime_secs = r.mtime_secs.max(acc.newest_mtime());
                r.links = acc.snapshot_links();
                r.subtree = None;
            }
        }
        let walk_links = self.sink.snapshot_walk_links();
        raw.sort_unstable_by_key(|r| r.id);
        let raw_ids: Vec<usize> = raw.iter().map(|r| r.id).collect();
        let mut nodes = link(first_id, id_end, raw, &walk_links);

        let sizes: Vec<u64> = nodes.iter().map(|n| n.size).collect();
        self.classes.resize_with(id_end - first_id, || None);
        for (node, raw_id) in nodes.iter_mut().zip(raw_ids) {
            if self.over.load(Ordering::Relaxed) {
                return None;
            }
            order_children(node, &sizes, first_id);
            let class = match &mut self.classes[raw_id - first_id] {
                Some(class) if class.mtime_secs == node.mtime_secs => class,
                slot => slot.insert(Class::of(node, self.scanned.xdg, self.scanned.now_secs)),
            };
            node.verdict = class.verdict.verdict;
            node.reason = class.verdict.reason.clone();
            node.category = class.category;
        }
        Some(self.scanned.tree(nodes, Vec::new()))
    }
}

fn assemble(sink: NodeSink, xdg: &XdgDirs, now_secs: i64) -> Vec<Node> {
    assemble_on(io_pool(), sink, xdg, now_secs, true)
}

fn assemble_on(
    pool: &rayon::ThreadPool,
    mut sink: NodeSink,
    xdg: &XdgDirs,
    now_secs: i64,
    collapse_single: bool,
) -> Vec<Node> {
    let first_id = sink.first_id;
    let walk_links = sink.take_walk_links(collapse_single);
    let mut raw = sink.nodes.into_inner().unwrap_or_else(|e| e.into_inner());
    raw.sort_unstable_by_key(|r| r.id);
    let mut nodes = link(first_id, sink.next_id.into_inner(), raw, &walk_links);
    drop(walk_links);

    let sizes: Vec<u64> = nodes.iter().map(|n| n.size).collect();
    pool.install(|| {
        nodes.par_iter_mut().for_each(|node| {
            order_children(node, &sizes, first_id);
            let class = Class::of(node, xdg, now_secs);
            node.verdict = class.verdict.verdict;
            node.reason = class.verdict.reason;
            node.category = class.category;
        });
    });
    nodes
}

fn order_children(node: &mut Node, sizes: &[u64], first_id: usize) {
    node.children.reverse();
    node.children
        .sort_by(|a, b| sizes[b.0 - first_id].cmp(&sizes[a.0 - first_id]));
}

enum PendingLinks {
    None,
    Direct(LinkBatch),
    Subtree(Arc<SumAcc>),
}

impl PendingLinks {
    fn has_any(&self) -> bool {
        match self {
            Self::None => false,
            Self::Direct(b) => !b.is_empty(),
            Self::Subtree(acc) => acc.has_links(),
        }
    }
}

fn link(first_id: usize, id_end: usize, raw: Vec<RawNode>, walk_links: &WalkLinks) -> Vec<Node> {
    let mut dense = vec![NO_PARENT; id_end - first_id];
    for (index, r) in raw.iter().enumerate() {
        dense[r.id - first_id] = first_id + index;
    }
    let resolve_parent = |parent: usize| -> Option<NodeId> {
        if parent == NO_PARENT {
            None
        } else if parent < first_id {
            Some(NodeId(parent))
        } else {
            Some(dense[parent - first_id])
                .filter(|&id| id != NO_PARENT)
                .map(NodeId)
        }
    };

    let mut pending = Vec::with_capacity(raw.len());
    let mut nodes: Vec<Node> = raw
        .into_iter()
        .enumerate()
        .map(|(index, r)| {
            let (size, file_count, mtime_secs) = match &r.subtree {
                Some(acc) => (
                    acc.bytes(),
                    acc.files(),
                    r.mtime_secs.max(acc.newest_mtime()),
                ),
                None => (r.size, r.file_count, r.mtime_secs),
            };
            let links = match r.subtree {
                Some(acc) if acc.has_links() => PendingLinks::Subtree(acc),
                Some(_) => PendingLinks::None,
                None if !r.links.is_empty() => PendingLinks::Direct(r.links),
                None => PendingLinks::None,
            };
            pending.push(links);
            Node {
                shared: SharedLinks::default(),
                id: NodeId(first_id + index),
                parent: resolve_parent(r.parent),
                name: r.name,
                path: r.path,
                size,
                file_count,
                is_dir: r.is_dir,
                is_symlink: r.is_symlink,
                mtime_secs,
                category: Category::Home,
                verdict: Verdict::Yours,
                reason: String::new(),
                children: Vec::new(),
                summarized: r.summarized,
                partial_files: r.partial_files,
                deleted: false,
            }
        })
        .collect();

    let mut combiner = LinkCombiner::new(walk_links.table.len());
    for index in (0..nodes.len()).rev() {
        let links = pending.pop().unwrap();
        let has_direct = links.has_any();
        let node = &nodes[index];
        let mut size = if node.is_dir || !has_direct {
            node.size
        } else {
            0
        };
        let children = node
            .children
            .iter()
            .map(|&id| &nodes[id.0 - first_id])
            .filter(|child| child.is_dir)
            .map(|child| &child.shared);
        let shared = combiner.combine(
            walk_links,
            has_direct,
            |emit| match links {
                PendingLinks::None => {}
                PendingLinks::Direct(batch) => {
                    for &id in batch.as_slice() {
                        emit(id);
                    }
                }
                PendingLinks::Subtree(acc) => acc.for_each_link(emit),
            },
            children,
            &mut size,
        );
        nodes[index].shared = shared;
        nodes[index].size = size;
        let Some(parent) = nodes[index].parent.filter(|p| p.0 >= first_id) else {
            continue;
        };
        let (ancestors, rest) = nodes.split_at_mut(index);
        let child = &rest[0];
        let parent = &mut ancestors[parent.0 - first_id];
        parent.children.push(child.id);
        if child.is_dir {
            parent.size = parent
                .size
                .saturating_add(child.size.saturating_sub(child.shared.bytes()));
            parent.file_count = parent.file_count.saturating_add(child.file_count);
            parent.mtime_secs = parent.mtime_secs.max(child.mtime_secs);
        }
    }

    nodes
}

pub(crate) fn build_category_roots(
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

struct QuickCleanContainers {
    paths: Vec<PathBuf>,
    app_support: PathBuf,
}

impl QuickCleanContainers {
    fn new(xdg: &XdgDirs) -> Self {
        let app_support = xdg.library.join("Application Support");
        let paths = vec![
            xdg.home.clone(),
            xdg.cache.clone(),
            xdg.data.clone(),
            xdg.config.clone(),
            xdg.trash_files.clone(),
            xdg.mac_trash.clone(),
            xdg.data.join("Trash"),
            xdg.home.join(".local"),
            xdg.library.clone(),
            xdg.library_caches.clone(),
            xdg.library.join("Logs"),
            app_support.clone(),
            xdg.library.join("Developer"),
            xdg.library.join("Developer/Xcode"),
            xdg.library.join("Developer/CoreSimulator"),
            xdg.library.join("pnpm"),
            app_support.join("Claude"),
            app_support.join("Cursor"),
        ];
        Self { paths, app_support }
    }

    fn holds(&self, nodes: &[Node], node: &Node) -> bool {
        self.paths.contains(&node.path)
            || (node.name.starts_with("t3code")
                && node
                    .parent
                    .is_some_and(|p| nodes[p.0].path == self.app_support))
            || is_agent_container_name(&node.name)
            || (node.name == "userdata" && node.parent.is_some_and(|p| nodes[p.0].name == ".t3"))
            || (node.name == "providers" && node.path.to_string_lossy().contains("/.t3/userdata"))
    }
}

pub(crate) fn collect_quick_clean(
    nodes: &[Node],
    root_id: NodeId,
    xdg: &XdgDirs,
    prefs: &Preferences,
) -> Vec<NodeId> {
    let containers = QuickCleanContainers::new(xdg);
    let mut out = Vec::new();
    collect_quick_clean_rec(nodes, root_id, xdg, prefs, &containers, 0, &mut out);
    out.sort_unstable_by(|a, b| {
        nodes[b.0]
            .size
            .cmp(&nodes[a.0].size)
            .then_with(|| nodes[a.0].path.cmp(&nodes[b.0].path))
    });
    out
}

fn collect_quick_clean_rec(
    nodes: &[Node],
    id: NodeId,
    xdg: &XdgDirs,
    prefs: &Preferences,
    containers: &QuickCleanContainers,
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

    if depth > 0
        && node.verdict.is_reclaimable()
        && !containers.holds(nodes, node)
        && !prefs.is_excluded(&node.path)
        && is_bulk_mark_safe_with(&node.path, node.verdict, xdg, prefs.is_not_system(&node.path))
    {
        out.push(id);
        return;
    }

    if node.is_dir
        && (depth == 0
            || !is_cache_entry(&node.path, xdg)
            || quick_clean_policy(&node.path, xdg) == QuickCleanPolicy::DescendContainer)
    {
        for &cid in &node.children {
            collect_quick_clean_rec(nodes, cid, xdg, prefs, containers, depth + 1, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::testdir::TestDir;
    #[cfg(unix)]
    use std::collections::BTreeMap;

    #[cfg(unix)]
    #[test]
    fn folder_opens_while_every_scan_worker_is_busy() {
        let tmp = TestDir::new("expand-busy");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        std::fs::write(root.join("node_modules/pkg/index.js"), b"x").unwrap();
        let opts = ScanOptions {
            path: Some(root.clone()),
            include_system: false,
        };
        let mut tree = scan(&opts, Arc::new(ScanProgress::new()));
        let modules = tree.find(&root.join("node_modules")).expect("scanned folder");
        assert!(tree.node(modules).summarized);

        let busy = Arc::new(std::sync::Barrier::new(io_threads() + 1));
        let release = Arc::new(std::sync::Barrier::new(io_threads() + 1));
        let (held, let_go) = (Arc::clone(&busy), Arc::clone(&release));
        io_pool().spawn_broadcast(move |_| {
            held.wait();
            let_go.wait();
        });
        busy.wait();
        let (opened, listing) = mpsc::channel();
        thread::spawn(move || {
            expand_summarized_node(&mut tree, modules);
            let _ = opened.send(tree.node(modules).children.len());
        });
        let listed = listing.recv_timeout(Duration::from_secs(5));
        release.wait();

        assert_eq!(listed, Ok(1));
    }

    fn fake_xdg() -> XdgDirs {
        XdgDirs::from_home(PathBuf::from("/fake/home"))
    }

    fn dir(id: usize, parent: usize, name: &str, own_bytes: u64, own_files: u64) -> RawNode {
        let mut node =
            RawNode::placeholder(id, parent, name.into(), Path::new("/t").join(name), true);
        node.size = own_bytes;
        node.file_count = own_files;
        node
    }

    fn file(id: usize, parent: usize, name: &str, size: u64) -> RawNode {
        let mut node = RawNode::file(
            parent,
            name.into(),
            Path::new("/t").join(name),
            size,
            0,
            false,
        );
        node.id = id;
        node
    }

    const DAY: i64 = 86_400;
    const NOW: i64 = 1_000 * DAY;

    fn scan_of_t<R>(sink: &NodeSink, check: impl FnOnce(&mut Partial<'_>, &AtomicBool) -> R) -> R {
        let (xdg, progress, over) = (fake_xdg(), ScanProgress::new(), AtomicBool::new(false));
        let target = ScanTarget {
            path: PathBuf::from("/t"),
            single_path_mode: true,
            include_system: false,
        };
        let scanned = Scanned {
            root: NodeId(0),
            target: &target,
            xdg: &xdg,
            disk: DiskStats::default(),
            progress: &progress,
            now_secs: NOW,
        };
        check(&mut Partial::of(sink, &scanned, &over), &over)
    }

    fn shape(nodes: &[Node]) -> Vec<String> {
        nodes
            .iter()
            .map(|n| {
                format!(
                    "{} {:?} in {:?} holds {:?}: {} bytes, {} files, mtime {}, {:?} {:?} {:?}",
                    n.id.0,
                    n.path,
                    n.parent,
                    n.children,
                    n.size,
                    n.file_count,
                    n.mtime_secs,
                    n.verdict,
                    n.reason,
                    n.category,
                )
            })
            .collect()
    }

    fn sizes(tree: &DirTree) -> Vec<(&str, u64, u64)> {
        tree.nodes
            .iter()
            .map(|n| (n.name.as_str(), n.size, n.file_count))
            .collect()
    }

    #[test]
    fn partial_tree_holds_what_the_scan_has_listed_so_far() {
        let sink = NodeSink::starting_at(0);
        sink.reserve_ids(5);
        sink.push(dir(0, NO_PARENT, "root", 0, 0));
        sink.push(dir(1, 0, "a", 100, 1));
        sink.push(file(3, 1, "big", 100));

        let last = scan_of_t(&sink, |partial, _| {
            let tree = partial.tree().expect("the scanned folder is listed");
            assert_eq!(sizes(&tree), [("root", 100, 1), ("a", 100, 1), ("big", 100, 1)]);
            assert_eq!(tree.root, NodeId(0));
            assert_eq!(tree.scan_path, Path::new("/t"));

            let growing = Arc::new(SumAcc::default());
            growing.add(10, 1, 0);
            let mut summed = dir(4, 0, "summed", 0, 0);
            summed.summarize_into(&growing);
            sink.push(summed);
            sink.push(dir(2, 0, "b", 50, 2));
            let tree = partial.tree().expect("still scanning");
            assert_eq!(
                sizes(&tree),
                [("root", 160, 4), ("a", 100, 1), ("b", 50, 2), ("big", 100, 1), ("summed", 10, 1)]
            );

            growing.add(990, 9, 0);
            let tree = partial.tree().expect("still scanning");
            assert_eq!(tree.node(tree.root).size, 1_150);
            let largest_first: Vec<&str> = tree
                .node(tree.root)
                .children
                .iter()
                .map(|&id| tree.node(id).name.as_str())
                .collect();
            assert_eq!(largest_first, ["summed", "a", "b"]);
            shape(&tree.nodes)
        });

        assert_eq!(last, shape(&assemble(sink, &fake_xdg(), NOW)));
    }

    #[test]
    fn partial_tree_judges_a_folder_again_when_a_newer_subfolder_turns_up() {
        let sink = NodeSink::starting_at(0);
        sink.reserve_ids(3);
        sink.push(dir(0, NO_PARENT, "root", 0, 0));
        let mut untouched = dir(1, 0, "untouched", 5, 1);
        untouched.mtime_secs = DAY;
        sink.push(untouched);

        let last = scan_of_t(&sink, |partial, _| {
            let tree = partial.tree().expect("the scanned folder is listed");
            assert_eq!(tree.nodes[1].verdict, Verdict::Unused);
            assert_eq!(tree.nodes[1].reason, "untouched for over a year");

            let mut recent = dir(2, 1, "recent", 5, 1);
            recent.mtime_secs = NOW - DAY;
            sink.push(recent);
            let tree = partial.tree().expect("still scanning");
            assert_eq!(tree.nodes[1].verdict, Verdict::Yours);
            shape(&tree.nodes)
        });

        assert_eq!(last, shape(&assemble(sink, &fake_xdg(), NOW)));
    }

    #[test]
    fn partial_tree_waits_for_the_scanned_folder_and_ends_with_the_scan() {
        let sink = NodeSink::starting_at(0);
        sink.reserve_ids(2);
        sink.push(dir(1, 0, "a", 100, 1));

        scan_of_t(&sink, |partial, over| {
            assert!(partial.tree().is_none());
            sink.push(dir(0, NO_PARENT, "root", 0, 0));
            assert_eq!(partial.tree().map(|tree| tree.nodes.len()), Some(2));
            assert_eq!(partial.tree().map(|tree| tree.nodes.len()), Some(2));

            over.store(true, Ordering::Relaxed);
            assert!(partial.tree().is_none());
        });
    }

    #[test]
    fn assemble_closes_id_gaps_and_keeps_parent_links() {
        let sink = NodeSink::starting_at(0);
        sink.reserve_ids(6);
        sink.push(file(5, 2, "big", 300));
        sink.push(dir(2, 0, "sub", 300, 1));
        sink.push(dir(0, NO_PARENT, "root", 0, 0));
        sink.push(file(4, 3, "orphan", 7));

        let nodes = assemble(sink, &fake_xdg(), 0);

        let names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["root", "sub", "orphan", "big"]);
        for (index, node) in nodes.iter().enumerate() {
            assert_eq!(node.id, NodeId(index));
        }
        assert_eq!(nodes[1].parent, Some(NodeId(0)));
        assert_eq!(nodes[3].parent, Some(NodeId(1)));
        assert_eq!(nodes[2].parent, None);
        assert_eq!(nodes[0].children, [NodeId(1)]);
        assert_eq!(nodes[1].children, [NodeId(3)]);
        assert_eq!((nodes[0].size, nodes[0].file_count), (300, 1));
    }

    #[test]
    fn assemble_numbers_expanded_nodes_after_the_existing_tree() {
        let sink = NodeSink::starting_at(10);
        sink.reserve_ids(3);
        sink.push(file(12, 4, "late", 1));
        sink.push(file(10, 4, "early", 2));

        let nodes = assemble(sink, &fake_xdg(), 0);

        let listed: Vec<(usize, &str, Option<NodeId>)> = nodes
            .iter()
            .map(|n| (n.id.0, n.name.as_str(), n.parent))
            .collect();
        assert_eq!(
            listed,
            [
                (10, "early", Some(NodeId(4))),
                (11, "late", Some(NodeId(4)))
            ]
        );
    }

    #[test]
    fn assemble_carries_every_directory_size_to_exactly_one_parentless_node() {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..200 {
            let reserved = 1 + (next() % 60) as usize;
            let sink = NodeSink::starting_at(0);
            sink.reserve_ids(reserved);
            let mut own_total = 0u64;
            let mut pushed = 0usize;
            for id in 0..reserved {
                if id > 0 && next() % 5 == 0 {
                    continue;
                }
                let parent = if id == 0 {
                    NO_PARENT
                } else {
                    (next() % id as u64) as usize
                };
                let own = next() % 1_000;
                own_total += own;
                pushed += 1;
                sink.push(dir(id, parent, &format!("d{id}"), own, own % 3));
            }

            let nodes = assemble(sink, &fake_xdg(), 0);

            assert_eq!(nodes.len(), pushed);
            let top_total: u64 = nodes
                .iter()
                .filter(|n| n.parent.is_none())
                .map(|n| n.size)
                .sum();
            assert_eq!(top_total, own_total);
            for (index, node) in nodes.iter().enumerate() {
                assert_eq!(node.id, NodeId(index));
                if let Some(parent) = node.parent {
                    assert!(parent.0 < index);
                    let listed = nodes[parent.0]
                        .children
                        .iter()
                        .filter(|&&c| c == node.id)
                        .count();
                    assert_eq!(listed, 1);
                }
                assert!(
                    node.children
                        .windows(2)
                        .all(|w| nodes[w[0].0].size >= nodes[w[1].0].size)
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn extra_cache_rows_over_budget_still_contribute_to_totals() {
        let tmp = TestDir::new("cache-budget");
        let mut xdg = fake_xdg();
        xdg.cache = tmp.path().join("custom-cache");
        let project = xdg.cache.join("tool/project");
        fs::create_dir_all(project.join("one")).unwrap();
        fs::create_dir(project.join("two")).unwrap();
        fs::write(project.join("two/blob"), vec![1; 8192]).unwrap();
        fs::write(project.join("direct"), vec![1; 8192]).unwrap();
        for scan in [crate::walk::scan, crate::walk_std::scan] {
            let sink = NodeSink::for_browsing();
            assert!(sink.reserve_cache_rows(EXTRA_CACHE_ROWS - 1));
            let id = sink.reserve_ids(1);
            scan(
                &xdg.cache,
                &xdg,
                &sink,
                id,
                &ScanProgress::new(),
                false,
                None,
            );
            assert!(sink.reserve_cache_rows(1));
            assert!(!sink.reserve_cache_rows(1));
            let nodes = assemble(sink, &xdg, 0);
            let project = nodes.iter().find(|n| n.path == project).unwrap();
            assert!(project.summarized && project.children.is_empty());
            assert_eq!(project.file_count, 2);
            assert_eq!(nodes[id].file_count, 2);
            assert!(project.size > 0);
            assert_eq!(project.size, nodes[id].size);
        }
    }

    #[cfg(unix)]
    #[test]
    fn loose_files_do_not_use_the_last_cache_directory_slot() {
        let tmp = TestDir::new("cache-direct-files");
        let mut xdg = fake_xdg();
        xdg.cache = tmp.path().join("custom-cache");
        let project = xdg.cache.join("tool/project");
        fs::create_dir_all(project.join("subdir")).unwrap();
        fs::write(project.join("subdir/child"), vec![1; 8192]).unwrap();
        for n in 0..300 {
            fs::write(project.join(format!("{n}.pkg")), b"x").unwrap();
        }
        for scan in [crate::walk::scan, crate::walk_std::scan] {
            let read = |sink: NodeSink| {
                let id = sink.reserve_ids(1);
                scan(
                    &xdg.cache,
                    &xdg,
                    &sink,
                    id,
                    &ScanProgress::new(),
                    false,
                    None,
                );
                assemble(sink, &xdg, 0)
            };
            let sink = NodeSink::for_browsing();
            assert!(sink.reserve_cache_rows(EXTRA_CACHE_ROWS - 1));
            let nodes = read(sink);
            let folder = nodes.iter().find(|n| n.path == project).unwrap();
            assert!(!folder.summarized && folder.partial_files);
            assert_eq!(folder.children.len(), 1);
            assert_eq!(nodes[folder.children[0].0].name, "subdir");
            assert_eq!(folder.file_count, 301);
            assert_eq!(nodes[0].size, read(NodeSink::starting_at(0))[0].size);
        }
    }

    #[cfg(unix)]
    #[test]
    fn cache_entries_keep_two_levels_of_directory_totals() {
        let tmp = TestDir::new("cache-listing");
        let root = tmp.path();
        let mut xdg = fake_xdg();
        xdg.cache = root.join("custom-cache");
        xdg.library_caches = root.join("Library/Caches");
        for cache in [&xdg.cache, &xdg.library_caches] {
            let scratch = cache.join("agent-scratch");
            fs::create_dir_all(scratch.join("build/deep")).unwrap();
            fs::write(scratch.join("build/deep/output"), vec![1; 8192]).unwrap();
            fs::create_dir(scratch.join("empty")).unwrap();
            let mixed = cache.join(".claude");
            fs::create_dir_all(mixed.join("project")).unwrap();
            fs::write(mixed.join("project/output"), vec![1; 8192]).unwrap();
            fs::write(mixed.join("log"), b"log").unwrap();
        }

        for scan in [crate::walk::scan, crate::walk_std::scan] {
            let read = |path: &Path, sink: NodeSink| {
                let id = sink.reserve_ids(1);
                scan(path, &xdg, &sink, id, &ScanProgress::new(), false, None);
                assemble(sink, &xdg, 0)
            };
            let nodes = read(root, NodeSink::for_browsing());
            let report = read(root, NodeSink::starting_at(0));
            for cache in [&xdg.cache, &xdg.library_caches] {
                let scratch = cache.join("agent-scratch");
                let folder = nodes.iter().find(|n| n.path == scratch).unwrap();
                assert!(!folder.summarized && !folder.partial_files);
                assert_eq!(folder.children.len(), 2);
                let build = &nodes[folder.children[0].0];
                assert_eq!(build.name, "build");
                assert!(!build.summarized && build.children.len() == 1);
                let deep = &nodes[build.children[0].0];
                assert_eq!(deep.name, "deep");
                assert!(deep.summarized && deep.children.is_empty());
                assert_eq!((deep.file_count, deep.size), (1, build.size));
                assert_eq!((build.file_count, folder.file_count), (1, 1));
                assert!(build.size > 0);
                assert_eq!(build.size, folder.size);
                let folded = report.iter().find(|n| n.path == build.path).unwrap();
                assert!(folded.summarized && folded.children.is_empty());
                assert_eq!(
                    (folded.size, folded.file_count),
                    (build.size, build.file_count)
                );
                let direct = read(&scratch, NodeSink::for_browsing());
                assert!(direct.iter().any(|n| n.path == scratch.join("build/deep")));

                let mixed = cache.join(".claude");
                let folder = nodes.iter().find(|n| n.path == mixed).unwrap();
                assert_eq!(folder.file_count, 2);
                assert!(!folder.summarized);
                assert!(
                    nodes
                        .iter()
                        .any(|n| n.path == mixed.join("project") && !n.summarized)
                );
            }
            assert!(collect_quick_clean(&nodes, NodeId(0), &xdg, &Preferences::default()).is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn portable_walk_finds_the_same_directories_and_file_counts_as_the_fd_walk() {
        let tmp = TestDir::new("walk-std");
        let root = tmp.path();
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::create_dir_all(root.join("a/node_modules/pkg")).unwrap();
        fs::create_dir_all(root.join("empty")).unwrap();
        for i in 0..30 {
            fs::write(root.join(format!("a/b/file_{i}")), b"x").unwrap();
        }
        fs::write(root.join("top.txt"), b"top").unwrap();
        fs::write(root.join("a/node_modules/pkg/index.js"), b"js").unwrap();
        fs::write(root.join("a/node_modules/readme"), b"r").unwrap();
        std::os::unix::fs::symlink("top.txt", root.join("a/link")).unwrap();

        type Shape = BTreeMap<PathBuf, (u64, bool)>;
        let shape = |nodes: Vec<Node>| -> Shape {
            nodes
                .into_iter()
                .filter(|n| n.is_dir)
                .map(|n| (n.path, (n.file_count, n.summarized)))
                .collect()
        };
        let xdg = fake_xdg();

        let fd_sink = NodeSink::starting_at(0);
        let fd_root = fd_sink.reserve_ids(1);
        crate::walk::scan(root, &xdg, &fd_sink, fd_root, &ScanProgress::new(), false, None);
        let fd_shape = shape(assemble(fd_sink, &xdg, 0));

        let std_sink = NodeSink::starting_at(0);
        let std_root = std_sink.reserve_ids(1);
        crate::walk_std::scan(root, &xdg, &std_sink, std_root, &ScanProgress::new(), false, None);
        let std_shape = shape(assemble(std_sink, &xdg, 0));

        assert_eq!(fd_shape[root], (34, false));
        assert_eq!(fd_shape[&root.join("a/node_modules")], (2, true));
        assert_eq!(std_shape, fd_shape);
    }

    #[cfg(unix)]
    #[test]
    fn portable_expand_lists_the_same_entries_as_the_fd_expand() {
        let tmp = TestDir::new("expand-std");
        let root = tmp.path();
        fs::create_dir_all(root.join("pkg/lib")).unwrap();
        fs::write(root.join("pkg/lib/a.js"), b"a").unwrap();
        fs::write(root.join("pkg/lib/b.js"), b"b").unwrap();
        fs::write(root.join("readme"), b"r").unwrap();
        fs::write(root.join("known"), b"k").unwrap();

        type Expand = fn(&Path, usize, Option<&HashSet<String>>, &NodeSink, &ScanProgress) -> bool;
        let known = HashSet::from(["known".to_string()]);
        let listed = |expand: Expand, known_names: Option<&HashSet<String>>| {
            let sink = NodeSink::starting_at(1);
            assert!(expand(root, 0, known_names, &sink, &ScanProgress::new()));
            let mut entries: Vec<(String, bool, u64, bool)> = assemble(sink, &fake_xdg(), 0)
                .into_iter()
                .map(|n| (n.name, n.is_dir, n.file_count, n.summarized))
                .collect();
            entries.sort();
            entries
        };
        let entry =
            |name: &str, is_dir, files, summarized| (name.to_string(), is_dir, files, summarized);

        let whole = listed(crate::walk::expand, None);
        assert_eq!(
            whole,
            [
                entry("known", false, 1, false),
                entry("pkg", true, 2, true),
                entry("readme", false, 1, false),
            ]
        );
        assert_eq!(listed(crate::walk_std::expand, None), whole);

        let missing_files = listed(crate::walk::expand, Some(&known));
        assert_eq!(missing_files, [entry("readme", false, 1, false)]);
        assert_eq!(listed(crate::walk_std::expand, Some(&known)), missing_files);

        let gone = root.join("gone");
        let sink = NodeSink::starting_at(1);
        assert!(!crate::walk::expand(
            &gone,
            0,
            None,
            &sink,
            &ScanProgress::new()
        ));
        assert!(!crate::walk_std::expand(
            &gone,
            0,
            None,
            &sink,
            &ScanProgress::new()
        ));
    }

    #[cfg(unix)]
    #[test]
    fn add_listing_refreshes_quick_clean_for_not_system_children() {
        let tmp = TestDir::new("expand-not-system");
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let config = tmp.path().join("config.toml");
        fs::write(&config, "not_system = [\"/var/git\"]\nmin_bytes = 500\n").unwrap();
        let prefs = Preferences::load(&config, &home).unwrap();
        let xdg = XdgDirs::from_home(home.clone());
        let now = 1_750_000_000i64;

        let make = |id: usize, parent: Option<usize>, path: &str, name: &str, size: u64, children: Vec<usize>, summarized: bool| {
            let p = PathBuf::from(path);
            let c = classify_path(&p, true, false, now, now, &xdg);
            Node {
                shared: Default::default(),
                id: NodeId(id),
                parent: parent.map(NodeId),
                name: name.to_string(),
                path: p,
                size,
                file_count: 1,
                mtime_secs: now,
                is_dir: true,
                is_symlink: false,
                summarized,
                partial_files: false,
                verdict: c.verdict,
                category: Category::Home,
                reason: c.reason,
                children: children.into_iter().map(NodeId).collect(),
                deleted: false,
            }
        };

        let mut tree = DirTree {
            totals: Default::default(),
            preferences: Preferences::default(),
            root: NodeId(0),
            scan_path: PathBuf::from("/var/git"),
            home_path: xdg.home.clone(),
            single_path_mode: true,
            nodes: vec![
                make(0, None, "/var/git", "git", 2000, vec![1], false),
                make(1, Some(0), "/var/git/.venv", ".venv", 2000, vec![], true),
            ],
            category_roots: Vec::new(),
            quick_clean: Vec::new(),
            system_hints: Vec::new(),
            disk: DiskStats::default(),
            elapsed: Duration::ZERO,
            skipped_entries: 0,
            now_secs: now,
        };
        tree.apply_preferences(prefs);
        assert!(tree.quick_clean.is_empty());

        add_listing(
            &mut tree,
            NodeId(1),
            vec![
                make(99, None, "/var/git/.venv/node_modules", "node_modules", 1500, vec![], true),
                make(100, None, "/var/git/.venv/.next", ".next", 100, vec![], true),
            ],
        );

        assert_eq!(tree.quick_clean.len(), 1);
        assert_eq!(
            tree.node(tree.quick_clean[0]).path,
            Path::new("/var/git/.venv/node_modules")
        );
    }
}
