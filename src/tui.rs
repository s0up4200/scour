use crate::classify::{is_bulk_mark_safe_with, is_whole_unit};
use crate::disk::XdgDirs;
use crate::delete::{
    DeleteBatchOutcome, DeleteMode, DeletePlan, DeleteProgress, DeleteSummary, EffectiveAction,
    apply_delete_outcome, collapse_nested, effective_action, execute_delete_plan, plan_delete,
};
use crate::format::{self, shorten_home};
use crate::links::Selection;
use crate::model::{Category, DirTree, Node, NodeId, ScanProgress, Verdict};
use crate::preferences::{Preferences, SortMode};
use crate::scanner::{
    FolderRequest, LiveUpdates, ScanOptions, add_listing, expand_pool, expand_with_progress,
    scan_live,
};
use crate::theme::{Theme, ThemeWatcher};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph};
use ratatui::{Frame, Terminal};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct TuiOptions {
    pub preferences: Preferences,
    pub scan: ScanOptions,
    pub initial_category: Option<Category>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FocusPane {
    Categories,
    Items,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterMode {
    All,
    Reclaimable,
    LlmAndCaches,
}

impl FilterMode {
    fn next(self) -> Self {
        match self {
            FilterMode::All => FilterMode::Reclaimable,
            FilterMode::Reclaimable => FilterMode::LlmAndCaches,
            FilterMode::LlmAndCaches => FilterMode::All,
        }
    }

    fn label(self) -> &'static str {
        match self {
            FilterMode::All => "all",
            FilterMode::Reclaimable => "reclaimable",
            FilterMode::LlmAndCaches => "llm+cache",
        }
    }

    fn matches(self, v: Verdict) -> bool {
        match self {
            FilterMode::All => true,
            FilterMode::Reclaimable => v.is_reclaimable() || v == Verdict::Unused,
            FilterMode::LlmAndCaches => matches!(v, Verdict::Llm | Verdict::Cache),
        }
    }
}

impl SortMode {
    fn next(self) -> Self {
        match self {
            SortMode::Size => SortMode::Age,
            SortMode::Age => SortMode::Name,
            SortMode::Name => SortMode::Size,
        }
    }

    fn label(self) -> &'static str {
        match self {
            SortMode::Size => "size",
            SortMode::Age => "age",
            SortMode::Name => "name",
        }
    }
}

#[derive(Debug, Clone)]
enum Overlay {
    None,
    Help,
    ConfirmBatch {
        plan: DeletePlan,
        smart: HashMap<NodeId, EffectiveAction>,
        excluded: HashSet<NodeId>,
        cursor: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    Plain,
    Bulk,
    UntouchedSince(i64),
}

impl Mark {
    fn still_holds(self, tree: &DirTree, id: NodeId, xdg: &XdgDirs) -> bool {
        let n = tree.node(id);
        if self != Mark::Plain && !bulk_candidate(tree, id, xdg) {
            return false;
        }
        let mtime_secs = n.mtime_secs;
        match self {
            Mark::Plain | Mark::Bulk => n.verdict.is_deletable(),
            Mark::UntouchedSince(cutoff) => mtime_secs > 0 && mtime_secs <= cutoff,
        }
    }
}

const DAY_SECS: i64 = 86_400;

fn bulk_candidate(tree: &DirTree, id: NodeId, xdg: &XdgDirs) -> bool {
    let n = tree.node(id);
    tree.preferences.permits_bulk(n, tree.now_secs)
        && !tree.preferences.is_excluded(&n.path)
        && is_bulk_mark_safe_with(
            &n.path,
            n.verdict,
            xdg,
            tree.preferences.is_not_system(&n.path),
        )
}

fn parse_age_days(input: &str) -> Option<i64> {
    let input = input.trim().to_ascii_lowercase();
    let digits = input.find(|c: char| !c.is_ascii_digit()).unwrap_or(input.len());
    let (number, unit) = input.split_at(digits);
    let days_per_unit = match unit.trim() {
        "" | "d" => 1,
        "w" => 7,
        "mo" => 30,
        "y" => 365,
        _ => return None,
    };
    let days = number.parse::<i64>().ok()?.checked_mul(days_per_unit)?;
    (1..=100 * 365).contains(&days).then_some(days)
}

struct AgeMatches {
    cutoff: i64,
    ids: Vec<NodeId>,
}

#[derive(Debug, Clone)]
struct FlashMessage {
    text: String,
    is_error: bool,
    until: Instant,
}

enum ScanNews {
    Partial(DirTree),
    Complete(DirTree),
}

struct ActiveScan {
    progress: Arc<ScanProgress>,
    rx: Receiver<ScanNews>,
}

impl ActiveScan {
    fn restore(&self, mut tree: DirTree, place: Place) -> Self {
        let (tx, rx) = mpsc::channel();
        let progress = Arc::clone(&self.progress);
        thread::spawn(move || {
            for path in place.paths() {
                if progress.is_cancelled() {
                    return;
                }
                tree.find_listing(path, |tree, id| expand_with_progress(tree, id, &progress));
            }
            let _ = tx.send(ScanNews::Complete(tree));
        });
        Self {
            rx,
            progress: Arc::clone(&self.progress),
        }
    }
}

struct ActiveListing {
    path: PathBuf,
    progress: Arc<ScanProgress>,
    rx: Option<Receiver<Vec<Node>>>,
}

impl Drop for ActiveListing {
    fn drop(&mut self) {
        self.progress.cancel();
    }
}

impl ActiveListing {
    fn start(request: FolderRequest) -> Self {
        let path = request.path.clone();
        let progress = Arc::new(ScanProgress::new());
        let reader = Arc::clone(&progress);
        let (tx, rx) = mpsc::channel();
        expand_pool().spawn(move || {
            if let Some(children) = request.read(&reader) {
                let _ = tx.send(children);
            }
        });
        Self {
            path,
            progress,
            rx: Some(rx),
        }
    }
}

struct Place {
    folders: Vec<PathBuf>,
    selected: Option<PathBuf>,
    marked: Vec<(PathBuf, bool, Mark)>,
}

impl Place {
    fn paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.folders
            .iter()
            .chain(&self.selected)
            .chain(self.marked.iter().map(|(path, _, _)| path))
    }
}

struct ActiveDelete {
    progress: Arc<DeleteProgress>,
    rx: Receiver<DeleteBatchOutcome>,
    single_name: Option<String>,
    targets: Vec<NodeId>,
}

struct QueuedDelete {
    plan: DeletePlan,
    single_name: Option<String>,
}

struct App {
    opts: TuiOptions,
    theme: Theme,
    theme_watcher: ThemeWatcher,
    tree: Option<DirTree>,
    growing: bool,
    steered: bool,
    scanning: Option<ActiveScan>,
    listing: Option<ActiveListing>,
    deleting: Option<ActiveDelete>,
    delete_queue: VecDeque<QueuedDelete>,
    in_flight_delete: HashSet<NodeId>,
    quit_after_delete: bool,
    focus: FocusPane,
    selected_cat_idx: usize,
    nav_stack: Vec<NodeId>,
    item_state: ListState,
    cat_state: ListState,
    marked: HashMap<NodeId, Mark>,
    selections: RefCell<VecDeque<(Vec<NodeId>, Selection)>>,
    changed_since_marked: usize,
    filter: FilterMode,
    sort: SortMode,
    search_active: bool,
    search_query: String,
    age_input: Option<String>,
    last_age_input: String,
    overlay: Overlay,
    flash: Option<FlashMessage>,
    tick: usize,
    should_quit: bool,
}

impl App {
    fn new(opts: TuiOptions) -> Self {
        let initial_cat = opts.initial_category.unwrap_or(Category::QuickClean);
        let selected_cat_idx = Category::ALL
            .iter()
            .position(|&c| c == initial_cat)
            .unwrap_or(0);
        let mut cat_state = ListState::default();
        cat_state.select(Some(selected_cat_idx));
        let mut item_state = ListState::default();
        item_state.select(Some(0));
        let (theme_watcher, theme) = ThemeWatcher::new();

        let mut app = Self {
            sort: opts.preferences.sort,
            opts,
            theme,
            theme_watcher,
            tree: None,
            growing: false,
            steered: false,
            scanning: None,
            listing: None,
            deleting: None,
            delete_queue: VecDeque::new(),
            in_flight_delete: HashSet::new(),
            quit_after_delete: false,
            focus: FocusPane::Items,
            selected_cat_idx,
            nav_stack: Vec::new(),
            item_state,
            cat_state,
            marked: HashMap::new(),
            selections: RefCell::default(),
            changed_since_marked: 0,
            filter: FilterMode::All,
            search_active: false,
            search_query: String::new(),
            age_input: None,
            last_age_input: "30d".to_string(),
            overlay: Overlay::None,
            flash: None,
            tick: 0,
            should_quit: false,
        };
        app.start_scan();
        app
    }

    fn start_scan(&mut self) {
        self.listing = None;
        if let Some(prev) = &self.scanning {
            prev.progress.cancel();
        }
        let progress = Arc::new(ScanProgress::new());
        let (tx, rx) = mpsc::channel();
        let (progress_bg, scan_opts) = (Arc::clone(&progress), self.opts.scan.clone());
        let shows_partial_trees = self.shows_partial_trees();
        thread::spawn(move || {
            let show = |tree| {
                let _ = tx.send(ScanNews::Partial(tree));
            };
            let live = shows_partial_trees.then_some(LiveUpdates {
                every: PARTIAL_TREE_INTERVAL,
                show: &show,
            });
            let _ = tx.send(ScanNews::Complete(scan_live(&scan_opts, progress_bg, live)));
        });
        self.scanning = Some(ActiveScan { progress, rx });
    }

    fn poll_scan(&mut self) -> bool {
        let Some(active) = &self.scanning else {
            return false;
        };
        let Some(news) = active.rx.try_iter().last() else {
            return false;
        };
        match news {
            ScanNews::Partial(tree) => {
                if self.shows_partial_trees() {
                    self.show(tree, true, self.place());
                }
            }
            ScanNews::Complete(tree) => {
                let place = match self.place() {
                    Some(place) if place.paths().any(|path| tree.needs_listing_for(path)) => {
                        self.scanning = Some(active.restore(tree, place));
                        return true;
                    }
                    place => place,
                };
                self.listing = None;
                let count = tree.node(tree.root).file_count;
                let elapsed = tree.elapsed;
                self.scanning = None;
                let gone = match self.show(tree, false, place) {
                    0 => String::new(),
                    marks => format!(" · {marks} marked item(s) no longer exist"),
                };
                let changed = match std::mem::take(&mut self.changed_since_marked) {
                    0 => String::new(),
                    marks => format!(" · unmarked {marks} item(s) changed since marking"),
                };
                self.set_flash(
                    format!(
                        "Scanned {} files in {}{gone}{changed}",
                        format::count(count),
                        format::duration(elapsed)
                    ),
                    false,
                    Duration::from_secs(4),
                );
            }
        }
        true
    }

    fn shows_partial_trees(&self) -> bool {
        self.tree.is_none() || self.growing
    }

    fn show(&mut self, mut tree: DirTree, growing: bool, place: Option<Place>) -> usize {
        self.selections.get_mut().clear();
        tree.apply_preferences(self.opts.preferences.clone());
        let earlier = self.tree.replace(tree).filter(|_| growing);
        self.growing = growing;
        match place {
            Some(place) => self.return_to(place, earlier.as_ref()),
            None => {
                self.open_first_view();
                0
            }
        }
    }

    fn open_first_view(&mut self) {
        let Some(tree) = &self.tree else {
            return;
        };
        self.marked.clear();
        self.nav_stack.clear();
        if tree.single_path_mode {
            self.nav_stack.push(tree.root);
            self.focus = FocusPane::Items;
        } else if self.opts.initial_category.is_none() {
            let first = usize::from(tree.category_items(Category::QuickClean).is_empty());
            self.selected_cat_idx = first;
            self.cat_state.select(Some(first));
        }
        self.item_state.select(Some(0));
    }

    fn place(&self) -> Option<Place> {
        if !self.steered {
            return None;
        }
        let tree = self.tree.as_ref()?;
        let path = |id: &NodeId| tree.node(*id).path.clone();
        let visible = self.visible_nodes();
        Some(Place {
            folders: self.nav_stack.iter().map(path).collect(),
            selected: self.selected_node(&visible).as_ref().map(path),
            marked: self
                .marked
                .iter()
                .map(|(id, &mark)| (path(id), tree.node(*id).is_dir, mark))
                .collect(),
        })
    }

    fn return_to(&mut self, place: Place, earlier: Option<&DirTree>) -> usize {
        if matches!(self.overlay, Overlay::ConfirmBatch { .. }) {
            self.overlay = Overlay::None;
        }
        self.nav_stack.clear();
        self.marked.clear();
        let Some(tree) = self.tree.as_mut() else {
            return 0;
        };
        let list = |tree: &mut DirTree, id: NodeId| {
            if let Some(earlier) = earlier {
                tree.adopt_listing(id, earlier);
            }
        };
        for folder in &place.folders {
            if let Some(id) = tree.find_listing(folder, list).filter(|&id| tree.node(id).is_dir) {
                list(tree, id);
                self.nav_stack.push(id);
            }
        }
        if tree.single_path_mode && self.nav_stack.is_empty() && !place.folders.is_empty() {
            self.nav_stack.push(tree.root);
        }
        let xdg = XdgDirs::from_home(tree.home_path.clone());
        let mut gone = 0;
        for (path, is_dir, mark) in &place.marked {
            match tree.find_listing(path, list).filter(|&id| tree.node(id).is_dir == *is_dir) {
                None => gone += 1,
                Some(id) if mark.still_holds(tree, id, &xdg) => {
                    self.marked.insert(id, *mark);
                }
                Some(_) => self.changed_since_marked += 1,
            }
        }

        let visible = self.visible_nodes();
        let selected = self.tree.as_ref().zip(place.selected).and_then(|(tree, path)| {
            visible.iter().position(|&id| tree.node(id).path == path)
        });
        if selected.is_some() {
            self.item_state.select(selected);
        } else if !self.nav_stack.is_empty() || self.current_category() != Category::System {
            self.clamp_item_selection(visible.len());
        }
        gone
    }

    fn scan_percent(&self) -> Option<u64> {
        let scanned = self.scanning.as_ref()?.progress.snapshot().files;
        let tree = self.tree.as_ref().filter(|_| !self.growing)?;
        let expected = Some(tree.node(tree.root).file_count).filter(|&files| files > 0)?;
        Some((scanned.saturating_mul(100) / expected).min(99))
    }

    fn deletes_wait_for_scan(&mut self) -> bool {
        if self.scanning.is_none() {
            return false;
        }
        let progress = self
            .scan_percent()
            .map(|percent| format!(" ({percent}%)"))
            .unwrap_or_default();
        self.set_flash(
            format!("Still scanning{progress} — deleting unlocks when the scan ends"),
            true,
            Duration::from_secs(3),
        );
        true
    }

    fn poll_delete(&mut self) {
        let finished = if let Some(active) = &self.deleting {
            active.rx.try_recv().ok()
        } else {
            None
        };
        if let Some(outcome) = finished {
            let active = self.deleting.take();
            if let Some(a) = &active {
                for id in &a.targets {
                    self.in_flight_delete.remove(id);
                }
            }
            let succeeded_ids: Vec<NodeId> = outcome.succeeded.iter().map(|(id, _)| *id).collect();
            let summary = if let Some(tree) = self.tree.as_mut() {
                self.selections.get_mut().clear();
                apply_delete_outcome(tree, outcome)
            } else {
                return;
            };
            for id in &succeeded_ids {
                self.marked.remove(id);
            }
            if !summary.cancelled && let Some(a) = &active {
                for id in &a.targets {
                    if self.tree.as_ref().is_some_and(|t| t.node(*id).deleted) {
                        self.marked.remove(id);
                    }
                }
            }
            let single_name = active.and_then(|a| a.single_name);
            self.apply_delete_feedback(&summary, single_name.as_deref());

            if summary.cancelled {
                self.delete_queue.clear();
                self.in_flight_delete.clear();
                if self.quit_after_delete {
                    self.should_quit = true;
                }
            } else {
                while self.deleting.is_none()
                    && let Some(next) = self.delete_queue.pop_front()
                {
                    self.launch_delete_batch(next);
                }
                if self.deleting.is_none() && self.quit_after_delete {
                    self.should_quit = true;
                }
            }

            let len = self.visible_nodes().len();
            self.clamp_item_selection(len);
        }
    }

    fn is_in_flight(&self, tree: &DirTree, id: NodeId) -> bool {
        if self.in_flight_delete.is_empty() {
            return false;
        }
        let mut cursor = Some(id);
        while let Some(nid) = cursor {
            if self.in_flight_delete.contains(&nid) {
                return true;
            }
            cursor = tree.node(nid).parent;
        }
        false
    }

    fn start_delete(&mut self, plan: DeletePlan, single_name: Option<String>) {
        if plan.items.is_empty() || self.deletes_wait_for_scan() {
            return;
        }
        let count = plan.items.len();
        for item in &plan.items {
            self.in_flight_delete.insert(item.id);
            self.marked.remove(&item.id);
        }
        let batch = QueuedDelete { plan, single_name };
        if self.deleting.is_some() {
            self.delete_queue.push_back(batch);
            self.set_flash(
                format!("Queued {count} item(s) for background cleanup"),
                false,
                Duration::from_secs(2),
            );
        } else {
            self.launch_delete_batch(batch);
        }
        self.clamp_item_selection(self.visible_nodes().len());
    }

    fn launch_delete_batch(&mut self, batch: QueuedDelete) {
        let QueuedDelete { plan, single_name } = batch;
        let targets = plan.items.iter().map(|item| item.id).collect();
        let progress = Arc::new(DeleteProgress::new(plan.items.len()));
        if let Some(first) = plan.items.first() {
            progress.set_current_target(&first.display_name);
        }
        let progress_bg = Arc::clone(&progress);
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let outcome = execute_delete_plan(&plan, &progress_bg);
            let _ = tx.send(outcome);
        });
        self.deleting = Some(ActiveDelete {
            progress,
            rx,
            single_name,
            targets,
        });
    }

    fn current_category(&self) -> Category {
        Category::ALL[self.selected_cat_idx]
    }

    fn visible_nodes(&self) -> Vec<NodeId> {
        let Some(tree) = &self.tree else {
            return Vec::new();
        };
        let mut ids = if let Some(&dir_id) = self.nav_stack.last() {
            tree.active_children(dir_id)
        } else if self.current_category() == Category::System {
            Vec::new()
        } else {
            tree.category_items(self.current_category())
        };

        if !self.in_flight_delete.is_empty() {
            ids.retain(|&id| !self.is_in_flight(tree, id));
        }

        if self.filter != FilterMode::All {
            ids.retain(|&id| self.filter.matches(tree.node(id).verdict));
        }

        if !self.search_query.is_empty() {
            let query = self.search_query.as_str();
            ids.retain(|&id| {
                let n = tree.node(id);
                contains_ignore_ascii_case(&n.name, query)
                    || contains_ignore_ascii_case(&n.path.to_string_lossy(), query)
                    || contains_ignore_ascii_case(&n.reason, query)
            });
        }

        match self.sort {
            SortMode::Size => {
                ids.sort_by_key(|&id| std::cmp::Reverse(tree.node(id).size));
            }
            SortMode::Age => {
                ids.sort_unstable_by(|a, b| {
                    tree.node(*a)
                        .mtime_secs
                        .cmp(&tree.node(*b).mtime_secs)
                        .then_with(|| tree.node(*b).size.cmp(&tree.node(*a).size))
                });
            }
            SortMode::Name => {
                let lowercase = |id: &NodeId| tree.node(*id).name.bytes().map(|b| b.to_ascii_lowercase());
                ids.sort_unstable_by(|a, b| lowercase(a).cmp(lowercase(b)));
            }
        }
        ids
    }

    fn selected_node(&self, visible: &[NodeId]) -> Option<NodeId> {
        let idx = self.item_state.selected()?;
        visible.get(idx).copied()
    }

    fn clamp_item_selection(&mut self, len: usize) {
        if len == 0 {
            self.item_state.select(None);
        } else {
            let curr = self.item_state.selected().unwrap_or(0);
            self.item_state.select(Some(curr.min(len - 1)));
        }
    }

    fn set_flash(&mut self, text: String, is_error: bool, ttl: Duration) {
        self.flash = Some(FlashMessage {
            text,
            is_error,
            until: Instant::now() + ttl,
        });
    }

    fn active_flash(&self) -> Option<&FlashMessage> {
        self.flash.as_ref().filter(|f| Instant::now() < f.until)
    }

    fn review_targets(&self, tree: &DirTree) -> Vec<NodeId> {
        self.marked
            .keys()
            .copied()
            .filter(|&id| !tree.node(id).deleted && !self.is_in_flight(tree, id))
            .collect()
    }

    fn selection(&self, tree: &DirTree, ids: Vec<NodeId>) -> Selection {
        let mut recent = self.selections.borrow_mut();
        if let Some((_, selection)) = recent.iter().find(|(key, _)| *key == ids) {
            return *selection;
        }
        let selection = tree.selection(ids.iter().copied());
        recent.push_front((ids, selection));
        recent.truncate(4);
        selection
    }

    fn marked_stats(&self) -> (usize, Selection) {
        let Some(tree) = &self.tree else {
            return (0, Selection::default());
        };
        let ids = self.review_targets(tree);
        let collapsed = collapse_nested(tree, &ids);
        (collapsed.len(), self.selection(tree, collapsed))
    }

    fn handle_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        self.steered = true;
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            if let Some(active) = &self.scanning {
                active.progress.cancel();
            }
            if let Some(active) = &self.deleting {
                active.progress.cancel();
            }
            self.delete_queue.clear();
            self.should_quit = true;
            return;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('x') {
            if let Some(active) = &self.deleting {
                active.progress.cancel();
                self.delete_queue.clear();
                self.set_flash("Cancelling background cleanup...".to_string(), true, Duration::from_secs(3));
            }
            return;
        }

        if self.quit_after_delete {
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
                if let Some(active) = &self.deleting {
                    active.progress.cancel();
                }
                self.delete_queue.clear();
                self.should_quit = true;
            }
            return;
        }

        if self.tree.is_none() {
            if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                if let Some(active) = &self.scanning {
                    active.progress.cancel();
                }
                self.should_quit = true;
            }
            return;
        }

        if self.search_active {
            self.handle_search_key(key);
            return;
        }

        if self.age_input.is_some() {
            self.handle_age_key(key);
            return;
        }

        match self.overlay {
            Overlay::Help => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter) {
                    self.overlay = Overlay::None;
                }
                return;
            }
            Overlay::ConfirmBatch { .. } => {
                self.handle_confirm_key(key);
                return;
            }
            Overlay::None => {}
        }

        if key.modifiers.contains(KeyModifiers::ALT) {
            match key.code {
                KeyCode::Char('d') => {
                    self.delete_highlighted_now(DeleteMode::Smart);
                    return;
                }
                KeyCode::Char('D') => {
                    self.delete_highlighted_now(DeleteMode::Permanent);
                    return;
                }
                _ => {}
            }
        }

        if key.modifiers.contains(KeyModifiers::SHIFT)
            && matches!(key.code, KeyCode::Delete | KeyCode::Backspace)
        {
            self.delete_highlighted_now(DeleteMode::Permanent);
            return;
        }

        match key.code {
            KeyCode::Char('q') => {
                if self.deleting.is_some() {
                    self.quit_after_delete = true;
                } else {
                    self.should_quit = true;
                }
            }
            KeyCode::Char('?') => self.overlay = Overlay::Help,
            KeyCode::Tab => {
                self.focus = match self.focus {
                    FocusPane::Categories => FocusPane::Items,
                    FocusPane::Items => FocusPane::Categories,
                };
            }
            KeyCode::Char('r') => {
                if self.deleting.is_some() {
                    self.set_flash(
                        "Cleanup running in background — wait or press Ctrl+x to cancel before rescanning".to_string(),
                        true,
                        Duration::from_secs(3),
                    );
                } else if self.growing {
                    self.set_flash(
                        "Already scanning — rescan when this scan ends".to_string(),
                        true,
                        Duration::from_secs(3),
                    );
                } else {
                    self.start_scan();
                    self.set_flash("Rescanning...".to_string(), false, Duration::from_secs(2));
                }
            }
            KeyCode::Char('/') => {
                self.search_active = true;
                self.focus = FocusPane::Items;
            }
            KeyCode::Char('f') => {
                self.filter = self.filter.next();
                self.item_state.select(Some(0));
                self.set_flash(
                    format!("Filter: {}", self.filter.label()),
                    false,
                    Duration::from_secs(2),
                );
            }
            KeyCode::Char('s') => {
                self.sort = self.sort.next();
                self.item_state.select(Some(0));
                self.set_flash(
                    format!("Sort: {}", self.sort.label()),
                    false,
                    Duration::from_secs(2),
                );
            }
            KeyCode::Char(c @ '1'..='9') => {
                let idx = (c as usize) - ('1' as usize);
                if idx < Category::ALL.len() {
                    self.select_category(idx);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => self.move_cursor(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_cursor(1),
            KeyCode::PageUp => self.move_cursor(-15),
            KeyCode::PageDown => self.move_cursor(15),
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => self.move_cursor(-15),
            KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => self.move_cursor(15),
            KeyCode::Home => self.jump_edge(true),
            KeyCode::End | KeyCode::Char('G') => self.jump_edge(false),
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => self.enter_selection(),
            KeyCode::Left | KeyCode::Char('h') | KeyCode::Backspace | KeyCode::Esc => self.go_back(),
            KeyCode::Char(' ') => self.toggle_mark_current(true),
            KeyCode::Char('m') => self.toggle_mark_current(false),
            KeyCode::Char('M') => self.mark_all_visible_reclaimable(),
            KeyCode::Char('o') => {
                self.age_input = Some(self.last_age_input.clone());
                self.focus = FocusPane::Items;
            }
            KeyCode::Char('u') => {
                let n = self.marked.len();
                self.marked.clear();
                if n > 0 {
                    self.set_flash(format!("Cleared {n} mark(s)"), false, Duration::from_secs(2));
                }
            }
            KeyCode::Char('x') => self.open_batch_confirm(),
            KeyCode::Char('D') => self.delete_highlighted_now(DeleteMode::Smart),
            KeyCode::Char('g') => self.jump_to_culprit(),
            _ => {}
        }
    }

    fn handle_search_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                self.search_query.clear();
                self.search_active = false;
                self.item_state.select(Some(0));
            }
            KeyCode::Enter => {
                self.search_active = false;
                let len = self.visible_nodes().len();
                self.clamp_item_selection(len);
            }
            KeyCode::Backspace => {
                self.search_query.pop();
                self.item_state.select(Some(0));
            }
            KeyCode::Char(c) => {
                self.search_query.push(c);
                self.item_state.select(Some(0));
            }
            _ => {}
        }
    }

    fn handle_age_key(&mut self, key: KeyEvent) {
        let Some(input) = self.age_input.as_mut() else {
            return;
        };
        match key.code {
            KeyCode::Esc => self.age_input = None,
            KeyCode::Enter => {
                if let Some(days) = parse_age_days(input) {
                    self.last_age_input = std::mem::take(input);
                    self.age_input = None;
                    self.mark_untouched(days);
                }
            }
            KeyCode::Backspace => {
                input.pop();
            }
            KeyCode::Char(c) if input.len() < 8 => input.push(c),
            _ => {}
        }
    }

    fn age_matches(&self, days: i64) -> AgeMatches {
        let Some(tree) = &self.tree else {
            return AgeMatches { cutoff: 0, ids: Vec::new() };
        };
        let cutoff = tree.now_secs - days * DAY_SECS;
        let xdg = XdgDirs::from_home(tree.home_path.clone());
        let mut ids = self.visible_nodes();
        ids.retain(|&id| {
            let n = tree.node(id);
            n.mtime_secs > 0 && n.mtime_secs <= cutoff && bulk_candidate(tree, id, &xdg)
        });
        AgeMatches { cutoff, ids }
    }

    fn mark_untouched(&mut self, days: i64) {
        let AgeMatches { cutoff, ids } = self.age_matches(days);
        let mut added = 0usize;
        for id in &ids {
            if let std::collections::hash_map::Entry::Vacant(entry) = self.marked.entry(*id) {
                entry.insert(Mark::UntouchedSince(cutoff));
                added += 1;
            }
        }
        let msg = if ids.is_empty() {
            format!("Nothing here is untouched for {days}+ days")
        } else {
            format!("Marked {added} item(s) untouched for {days}+ days · press [x] to review & delete")
        };
        self.set_flash(msg, false, Duration::from_secs(3));
    }

    fn handle_confirm_key(&mut self, key: KeyEvent) {
        let Overlay::ConfirmBatch { plan, smart, excluded, cursor } = &mut self.overlay else {
            return;
        };
        let last = plan.items.len() - 1;
        let id = plan.items[*cursor].id;
        match key.code {
            KeyCode::Esc | KeyCode::Char('n' | 'N') => self.overlay = Overlay::None,
            KeyCode::Up | KeyCode::Char('k') => *cursor = cursor.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => *cursor = (*cursor + 1).min(last),
            KeyCode::Home => *cursor = 0,
            KeyCode::End => *cursor = last,
            KeyCode::PageUp => *cursor = cursor.saturating_sub(10),
            KeyCode::PageDown => *cursor = (*cursor + 10).min(last),
            KeyCode::Char(' ') => {
                if !excluded.remove(&id) {
                    excluded.insert(id);
                }
            }
            KeyCode::Char('g') => {
                plan.items.sort_by_key(|row| (excluded.contains(&row.id), row.action == EffectiveAction::Trash));
                *cursor = plan.items.iter().position(|row| row.id == id).unwrap();
            }
            KeyCode::Char(c @ ('p' | 't' | 'a' | 'P' | 'T' | 'A')) => {
                let rows = if c.is_ascii_lowercase() {
                    &mut plan.items[..]
                } else {
                    std::slice::from_mut(&mut plan.items[*cursor])
                };
                for row in rows {
                    row.action = match c {
                        'p' | 'P' => EffectiveAction::Permanent,
                        't' | 'T' => EffectiveAction::Trash,
                        _ => smart[&row.id],
                    };
                }
            }
            KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                plan.items.retain(|row| !excluded.contains(&row.id));
                self.marked.clear();
                if let Overlay::ConfirmBatch { plan, .. } = std::mem::replace(&mut self.overlay, Overlay::None) {
                    if plan.items.is_empty() {
                        self.set_flash("All items skipped · nothing deleted".into(), false, Duration::from_secs(3));
                    } else {
                        self.start_delete(plan, None);
                    }
                }
            }
            _ => {}
        }
    }

    fn select_category(&mut self, idx: usize) {
        self.selected_cat_idx = idx;
        self.cat_state.select(Some(idx));
        self.nav_stack.clear();
        self.search_query.clear();
        self.item_state.select(Some(0));
        self.focus = FocusPane::Items;
    }

    fn move_cursor(&mut self, delta: isize) {
        match self.focus {
            FocusPane::Categories => {
                let len = Category::ALL.len();
                let next = (self.selected_cat_idx as isize + delta).clamp(0, (len - 1) as isize) as usize;
                if next != self.selected_cat_idx {
                    self.selected_cat_idx = next;
                    self.cat_state.select(Some(next));
                    self.nav_stack.clear();
                    self.item_state.select(Some(0));
                }
            }
            FocusPane::Items => {
                let len = if self.nav_stack.is_empty() && self.current_category() == Category::System {
                    self.tree.as_ref().map(|t| t.system_hints.len()).unwrap_or(0)
                } else {
                    self.visible_nodes().len()
                };
                if len == 0 {
                    self.item_state.select(None);
                    return;
                }
                let curr = self.item_state.selected().unwrap_or(0) as isize;
                let next = (curr + delta).clamp(0, (len - 1) as isize) as usize;
                self.item_state.select(Some(next));
            }
        }
    }

    fn jump_edge(&mut self, top: bool) {
        match self.focus {
            FocusPane::Categories => {
                let idx = if top { 0 } else { Category::ALL.len() - 1 };
                self.select_category(idx);
                self.focus = FocusPane::Categories;
            }
            FocusPane::Items => {
                let len = self.visible_nodes().len();
                if len == 0 {
                    return;
                }
                self.item_state.select(Some(if top { 0 } else { len - 1 }));
            }
        }
    }

    fn enter_selection(&mut self) {
        if self.focus == FocusPane::Categories {
            self.focus = FocusPane::Items;
            self.item_state.select(Some(0));
            return;
        }
        let visible = self.visible_nodes();
        let Some(id) = self.selected_node(&visible) else {
            return;
        };
        if self.tree.as_ref().is_some_and(|tree| tree.node(id).is_dir) {
            self.nav_stack.push(id);
            self.search_query.clear();
            self.item_state.select(Some(0));
        }
    }

    fn loading_folder(&self) -> bool {
        self.listing
            .as_ref()
            .is_some_and(|active| active.rx.is_some())
    }

    fn poll_listing(&mut self) -> bool {
        let Some((tree, &id)) = self.tree.as_ref().zip(self.nav_stack.last()) else {
            self.listing = None;
            return false;
        };
        let node = tree.node(id);
        if !node.needs_listing()
            || (self.scanning.is_some() && node.summarized)
            || self.is_in_flight(tree, id)
        {
            self.listing = None;
            return false;
        }
        let Some(active) = self
            .listing
            .as_mut()
            .filter(|active| active.path == node.path)
        else {
            self.listing = FolderRequest::new(tree, id).map(ActiveListing::start);
            return true;
        };
        let Some(rx) = &active.rx else { return false };
        let rows = match rx.try_recv() {
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(mpsc::TryRecvError::Disconnected) => {
                active.rx = None;
                self.set_flash(
                    "Could not read this folder".into(),
                    true,
                    Duration::from_secs(3),
                );
                return true;
            }
            Ok(rows) => rows,
        };
        self.listing = None;
        let selected = self.selected_node(&self.visible_nodes());
        if let Some(tree) = &mut self.tree {
            add_listing(tree, id, rows);
        }
        let visible = self.visible_nodes();
        if let Some(index) = selected.and_then(|id| visible.iter().position(|&other| id == other)) {
            self.item_state.select(Some(index));
        } else {
            self.clamp_item_selection(visible.len());
        }
        true
    }

    fn go_back(&mut self) {
        if !self.search_query.is_empty() {
            self.search_query.clear();
            self.item_state.select(Some(0));
            return;
        }
        if self.focus == FocusPane::Items {
            let min_depth = usize::from(self.tree.as_ref().is_some_and(|t| t.single_path_mode));
            if self.nav_stack.len() > min_depth {
                let popped = self.nav_stack.pop();
                let visible = self.visible_nodes();
                let idx = popped
                    .and_then(|pid| visible.iter().position(|&id| id == pid))
                    .unwrap_or(0);
                self.item_state.select(Some(idx));
            } else if !self.tree.as_ref().is_some_and(|t| t.single_path_mode) {
                self.focus = FocusPane::Categories;
            }
        }
    }

    fn toggle_mark_current(&mut self, advance: bool) {
        if self.focus != FocusPane::Items {
            return;
        }
        let visible = self.visible_nodes();
        let Some(id) = self.selected_node(&visible) else {
            return;
        };
        let Some(tree) = &self.tree else {
            return;
        };
        let node = tree.node(id);
        if !node.verdict.is_deletable() {
            self.set_flash(
                format!("Locked: {} ({})", node.name, node.reason),
                true,
                Duration::from_secs(3),
            );
            return;
        }
        if self.marked.remove(&id).is_none() {
            self.marked.insert(id, Mark::Plain);
        }
        if advance && let Some(curr) = self.item_state.selected() && curr + 1 < visible.len() {
            self.item_state.select(Some(curr + 1));
        }
    }

    fn mark_all_visible_reclaimable(&mut self) {
        if self.focus != FocusPane::Items {
            return;
        }
        let visible = self.visible_nodes();
        let Some(tree) = &self.tree else {
            return;
        };
        let xdg = XdgDirs::from_home(tree.home_path.clone());
        let mut added = 0usize;
        let mut skipped_sessions = 0usize;
        for id in visible {
            let n = tree.node(id);
            if bulk_candidate(tree, id, &xdg) {
                if let std::collections::hash_map::Entry::Vacant(entry) = self.marked.entry(id) {
                    entry.insert(Mark::Bulk);
                    added += 1;
                }
            } else if n.verdict == Verdict::Llm && n.verdict.is_deletable() {
                skipped_sessions += 1;
            }
        }
        let msg = if skipped_sessions > 0 {
            format!(
                "Marked {added} reclaimable item(s) · skipped {skipped_sessions} agent session/worktree item(s) · [x] review"
            )
        } else {
            format!("Marked {added} reclaimable item(s) · press [x] to review & delete")
        };
        self.set_flash(msg, false, Duration::from_secs(3));
    }

    fn open_batch_confirm(&mut self) {
        if self.deletes_wait_for_scan() {
            return;
        }
        let Some(tree) = &self.tree else {
            return;
        };
        let ids = self.review_targets(tree);
        let plan = plan_delete(tree, &ids, DeleteMode::Smart, self.opts.dry_run);
        if plan.items.is_empty() {
            self.set_flash(
                "No items marked — press [Space] or [m] to mark, or [D / Alt+d] to delete immediately".to_string(),
                false,
                Duration::from_secs(3),
            );
            return;
        }
        self.overlay = Overlay::ConfirmBatch {
            smart: plan.items.iter().map(|item| (item.id, item.action)).collect(),
            plan,
            excluded: HashSet::new(),
            cursor: 0,
        };
    }

    fn delete_highlighted_now(&mut self, mode: DeleteMode) {
        if self.focus != FocusPane::Items {
            return;
        }
        let visible = self.visible_nodes();
        let Some(id) = self.selected_node(&visible) else {
            return;
        };
        let Some(tree) = &self.tree else { return };
        let node = tree.node(id);
        let name = node.name.clone();
        if !node.verdict.is_deletable() {
            let reason = &node.reason;
            self.set_flash(
                format!("Refused: {name} is protected ({reason})"),
                true,
                Duration::from_secs(4),
            );
            return;
        }

        let plan = plan_delete(tree, &[id], mode, self.opts.dry_run);
        self.start_delete(plan, Some(name));
    }

    fn apply_delete_feedback(&mut self, summary: &DeleteSummary, single_name: Option<&str>) {
        let prefix = if summary.dry_run { "[DRY-RUN] " } else { "" };
        if summary.cancelled {
            self.set_flash(
                format!(
                    "{prefix}Cancelled after removing {} file(s) — press [r] to rescan",
                    format::count(summary.files_removed)
                ),
                true,
                Duration::from_secs(5),
            );
            return;
        }
        if !summary.errors.is_empty() {
            self.set_flash(
                format!("{prefix}Delete error: {}", summary.errors[0]),
                true,
                Duration::from_secs(5),
            );
            return;
        }
        if summary.deleted_count == 0 {
            if summary.protected_skipped > 0 {
                self.set_flash(
                    "Skipped protected system/credential item(s)".to_string(),
                    true,
                    Duration::from_secs(3),
                );
            }
            return;
        }
        let mut parts = Vec::new();
        if summary.permanent_count > 0 {
            parts.push(format!("Deleted {}", format::bytes(summary.permanent_bytes)));
        }
        if summary.shared_bytes > 0 {
            parts.push(format!(
                "{} still linked elsewhere",
                format::bytes(summary.shared_bytes)
            ));
        }
        if summary.trashed_count > 0 {
            parts.push(format!("Trashed {}", format::bytes(summary.trashed_bytes)));
        }
        if let Some(delta) = summary.free_space_change {
            let sign = if delta < 0 { "-" } else { "+" };
            parts.push(format!("Free space {sign}{}", format::bytes(delta.unsigned_abs() as u64)));
        }
        if let Some(name) = single_name {
            parts.push(name.to_string());
        }
        self.set_flash(format!("{prefix}{}", parts.join(" · ")), false, Duration::from_secs(5));
    }

    fn jump_to_culprit(&mut self) {
        if self.focus != FocusPane::Items {
            return;
        }
        let visible = self.visible_nodes();
        let Some(id) = self.selected_node(&visible) else {
            return;
        };
        let culprit = self
            .tree
            .as_ref()
            .and_then(|t| t.find_culprit(id, is_whole_unit));
        let Some(c) = culprit else {
            self.set_flash("No deeper single culprit (>50%)".to_string(), false, Duration::from_secs(2));
            return;
        };
        let Some(target_id) = c.node_id else {
            return;
        };
        let parent_id = self.tree.as_ref().and_then(|t| t.node(target_id).parent);
        if let Some(pid) = parent_id {
            if self.nav_stack.last().copied() != Some(pid) {
                self.nav_stack.push(pid);
            }
            let next_visible = self.visible_nodes();
            let pos = next_visible.iter().position(|&nid| nid == target_id).unwrap_or(0);
            self.item_state.select(Some(pos));
            self.set_flash(
                format!("Jumped to culprit: {} ({})", c.relative, format::bytes(c.size)),
                false,
                Duration::from_secs(3),
            );
        }
    }
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

const SCAN_RESULT_CHECK: Duration = Duration::from_millis(5);
const PARTIAL_TREE_INTERVAL: Duration = Duration::from_millis(300);
const SIDEBAR_WIDTH: u16 = 28;
const WIDEST_ITEMS_PANE: u16 = 98;
const NARROWEST_DETAILS_PANE: u16 = 40;

pub fn run(opts: TuiOptions) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut app = App::new(opts);

    while !app.should_quit {
        app.poll_scan();
        app.poll_delete();
        app.poll_listing();
        if let Some(updated) = app.theme_watcher.poll_reload() {
            app.theme = updated;
        }
        app.tick = app.tick.wrapping_add(1);
        terminal.draw(|frame| draw_ui(frame, &mut app))?;

        let frame_ms = if app.scanning.is_some() || app.deleting.is_some() {
            50
        } else {
            150
        };
        let next_frame = Instant::now() + Duration::from_millis(frame_ms);
        loop {
            let until_frame = next_frame.saturating_duration_since(Instant::now());
            let wait = if app.scanning.is_some() || app.loading_folder() {
                until_frame.min(SCAN_RESULT_CHECK)
            } else {
                until_frame
            };
            if event::poll(wait)? {
                if let Event::Key(key) = event::read()? {
                    app.handle_key(key);
                }
                break;
            }
            if app.poll_scan()
                || (app.loading_folder() && app.poll_listing())
                || Instant::now() >= next_frame
            {
                break;
            }
        }
    }

    if !app.opts.dry_run {
        app.opts.preferences.save_sort(app.sort)?;
    }
    Ok(())
}

fn selection_label(selection: Selection) -> String {
    let size = format::bytes(selection.size);
    if selection.shared == 0 {
        size
    } else {
        format!("{size}, {} shared", format::bytes(selection.shared))
    }
}

fn draw_ui(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    if app.tree.is_none() {
        draw_scanning(frame, area, app);
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(8),
            Constraint::Length(2),
            Constraint::Length(1),
        ])
        .split(area);

    draw_header(frame, chunks[0], app);
    let visible = app.visible_nodes();

    let show_sidebar = !app.tree.as_ref().is_some_and(|t| t.single_path_mode)
        && (area.width >= 92 || app.focus == FocusPane::Categories);

    let sidebar_width = if show_sidebar { SIDEBAR_WIDTH } else { 0 };
    let details_width = chunks[1]
        .width
        .saturating_sub(sidebar_width + WIDEST_ITEMS_PANE);
    if details_width >= NARROWEST_DETAILS_PANE {
        let [sidebar, items, details] = Layout::horizontal([
            Constraint::Length(sidebar_width),
            Constraint::Length(WIDEST_ITEMS_PANE),
            Constraint::Length(details_width),
        ])
        .areas(chunks[1]);
        if show_sidebar {
            draw_categories(frame, sidebar, app);
        }
        draw_items(frame, items, app, &visible);
        draw_details(frame, details, app, &visible);
    } else if show_sidebar {
        let split = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(SIDEBAR_WIDTH), Constraint::Min(30)])
            .split(chunks[1]);
        draw_categories(frame, split[0], app);
        draw_items(frame, split[1], app, &visible);
    } else {
        draw_items(frame, chunks[1], app, &visible);
    }

    draw_detail_bar(frame, chunks[2], app, &visible);
    draw_footer(frame, chunks[3], app);

    if app.quit_after_delete && app.deleting.is_some() {
        draw_deleting_modal(frame, area, app);
    } else {
        match &app.overlay {
            Overlay::Help => draw_help_modal(frame, area, &app.theme),
            Overlay::ConfirmBatch { plan, excluded, cursor, .. } => draw_confirm_modal(frame, area, app, plan, excluded, *cursor),
            Overlay::None => {}
        }
    }
}

fn draw_deleting_modal(frame: &mut Frame, area: Rect, app: &App) {
    const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let Some(active) = &app.deleting else {
        return;
    };
    let t = &app.theme;
    let spin = SPINNER[app.tick % SPINNER.len()];
    let snap = active.progress.snapshot();
    let title = if app.opts.dry_run {
        " Deleting (DRY-RUN) "
    } else {
        " Deleting "
    };
    let status = if snap.cancelled {
        "Cancelling cleanup..."
    } else {
        "Finishing background cleanup before exit..."
    };
    let target = truncate_middle(&snap.current_target, 54);
    let lines = vec![
        Line::from(vec![
            Span::styled(format!(" {spin} "), Style::default().fg(t.bright_red).add_modifier(Modifier::BOLD)),
            Span::styled(status, Style::default().fg(t.fg).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(""),
        Line::from(Span::styled(format!("   Target: {target}"), Style::default().fg(t.fg_file))),
        Line::from(Span::styled(
            format!(
                "   Items: {} / {}   Files removed: {}   Elapsed: {}",
                snap.items_done,
                snap.items_total,
                format::count(snap.files_removed),
                format::duration(snap.elapsed),
            ),
            Style::default().fg(t.fg_file),
        )),
        Line::from(""),
        Line::from(Span::styled("   Press Esc or q to cancel & quit now", Style::default().fg(t.fg_muted))),
    ];
    let modal = centered_rect(68, 9, area);
    frame.render_widget(Clear, modal);
    let p = Paragraph::new(lines).style(t.modal_style()).block(
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(t.bright_red)),
    );
    frame.render_widget(p, modal);
}

fn draw_scanning(frame: &mut Frame, area: Rect, app: &App) {
    const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let t = &app.theme;
    let spin = SPINNER[app.tick % SPINNER.len()];
    let snap = app
        .scanning
        .as_ref()
        .map(|s| s.progress.snapshot());
    let (files, dirs, bytes, elapsed) = match snap {
        Some(s) => (
            format::count(s.files),
            format::count(s.dirs),
            format::bytes(s.bytes),
            format::duration(s.elapsed),
        ),
        None => ("0".into(), "0".into(), "0 B".into(), "0ms".into()),
    };
    let box_area = centered_rect(60, 9, area);
    let lines = vec![
        Line::from(vec![
            Span::styled(format!(" {spin} "), Style::default().fg(t.accent).add_modifier(Modifier::BOLD)),
            Span::styled("Scanning filesystem in parallel...", Style::default().fg(t.fg).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(""),
        Line::from(Span::styled(format!("   Files: {files}   Dirs: {dirs}   Size: {bytes}"), Style::default().fg(t.fg_file))),
        Line::from(Span::styled(format!("   Elapsed: {elapsed}"), Style::default().fg(t.fg_file))),
        Line::from(""),
        Line::from(Span::styled("   Press q or Esc to cancel", Style::default().fg(t.fg_muted))),
    ];
    let p = Paragraph::new(lines).style(t.modal_style()).block(
        Block::default()
            .title(" scour ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(t.border_active)),
    );
    frame.render_widget(p, box_area);
}

fn draw_header(frame: &mut Frame, area: Rect, app: &App) {
    let Some(tree) = &app.tree else {
        return;
    };
    let t = &app.theme;
    if let Some(active) = &app.deleting {
        const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        let spin = SPINNER[app.tick % SPINNER.len()];
        let snap = active.progress.snapshot();
        let queued = app.delete_queue.len();
        let q_text = if queued > 0 {
            format!(" (+{queued} queued)")
        } else {
            String::new()
        };
        let line = Line::from(vec![
            Span::styled(
                format!(
                    " {spin} Cleaning {} ({}/{} · {} files · {}){q_text} ",
                    truncate_middle(&snap.current_target, 26),
                    snap.items_done,
                    snap.items_total,
                    format::count(snap.files_removed),
                    format::duration(snap.elapsed),
                ),
                Style::default().fg(t.badge_fg).bg(t.bright_red).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  keep browsing or mark more · [Ctrl+x] cancel clean",
                Style::default().fg(t.fg_file),
            ),
        ]);
        frame.render_widget(Paragraph::new(line), area);
        return;
    }

    let (marked_count, marked_bytes) = app.marked_stats();
    let total = tree.disk.total_bytes;
    let used = tree.disk.used_bytes;
    let avail = tree.disk.available_bytes;
    let pct = if total > 0 {
        (used as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    let mut top_spans = vec![
        Span::styled(" scour ", Style::default().fg(t.badge_fg).bg(t.accent).add_modifier(Modifier::BOLD)),
        Span::styled(
            format!(
                " {} · {} files {}",
                shorten_home(&tree.scan_path, &tree.home_path),
                format::count(tree.node(tree.root).file_count),
                if app.growing {
                    "so far".to_string()
                } else {
                    format!("in {}", format::duration(tree.elapsed))
                },
            ),
            Style::default().fg(t.fg),
        ),
    ];
    if app.scanning.is_some() {
        top_spans.push(Span::styled(
            match app.scan_percent() {
                Some(percent) => format!("  [SCANNING {percent}%]"),
                None => "  [SCANNING...]".to_string(),
            },
            Style::default().fg(t.yellow).add_modifier(Modifier::BOLD),
        ));
    }
    if app.opts.dry_run {
        top_spans.push(Span::styled(
            "  [DRY-RUN]",
            Style::default().fg(t.badge_fg).bg(t.yellow).add_modifier(Modifier::BOLD),
        ));
    }
    if let Some(active) = &app.deleting {
        const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        let spin = SPINNER[app.tick % SPINNER.len()];
        let snap = active.progress.snapshot();
        let queued = app.delete_queue.len();
        let q_suffix = if queued > 0 {
            format!(" +{queued} queued")
        } else {
            String::new()
        };
        top_spans.push(Span::styled(
            format!(
                "  [{spin} CLEANING {} files · {}{q_suffix}]",
                format::count(snap.files_removed),
                truncate_middle(&snap.current_target, 22),
            ),
            Style::default().fg(t.badge_fg).bg(t.bright_red).add_modifier(Modifier::BOLD),
        ));
    }
    if marked_count > 0 {
        top_spans.push(Span::styled(
            format!("  [MARKED: {marked_count} · {}]", selection_label(marked_bytes)),
            Style::default().fg(t.badge_fg).bg(t.bright_red).add_modifier(Modifier::BOLD),
        ));
    }

    let bar_width = area.width.saturating_sub(42).clamp(16, 60) as usize;
    let mut bar_spans = Vec::new();
    if total > 0 {
        let segments = [
            Category::Llm,
            Category::Caches,
            Category::Dev,
            Category::Trash,
            Category::Apps,
            Category::Home,
            Category::System,
        ];
        let mut used_cols = 0usize;
        let max_used_cols = ((pct / 100.0) * bar_width as f64).round().clamp(0.0, bar_width as f64) as usize;
        for cat in segments {
            let sz = tree.category_size(cat);
            if sz == 0 || used_cols >= max_used_cols {
                continue;
            }
            let cols = ((sz as f64 / total as f64) * bar_width as f64).round() as usize;
            let cols = cols.min(max_used_cols - used_cols);
            if cols > 0 {
                bar_spans.push(Span::styled("█".repeat(cols), Style::default().fg(t.category_color(cat))));
                used_cols += cols;
            }
        }
        if used_cols < max_used_cols {
            bar_spans.push(Span::styled(
                "█".repeat(max_used_cols - used_cols),
                Style::default().fg(t.fg_muted),
            ));
            used_cols = max_used_cols;
        }
        if used_cols < bar_width {
            bar_spans.push(Span::styled(
                "░".repeat(bar_width - used_cols),
                Style::default().fg(t.fg_muted),
            ));
        }
        let free_color = if avail < 20 * 1024 * 1024 * 1024 {
            t.red
        } else if avail < 60 * 1024 * 1024 * 1024 {
            t.yellow
        } else {
            t.green
        };
        bar_spans.push(Span::styled(
            format!(
                "  {} / {} ({:.0}%) · ",
                format::bytes(used),
                format::bytes(total),
                pct,
            ),
            Style::default().fg(t.fg_file),
        ));
        bar_spans.push(Span::styled(
            format!("{} free", format::bytes(avail)),
            Style::default().fg(free_color).add_modifier(Modifier::BOLD),
        ));
    }

    let reclaimable = tree.quick_clean_total();
    bar_spans.push(Span::styled("  │ ", Style::default().fg(t.fg_muted)));
    bar_spans.push(Span::styled(
        format!("Reclaimable: {}", format::bytes(reclaimable)),
        Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
    ));

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(t.border_inactive));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    frame.render_widget(Paragraph::new(vec![Line::from(top_spans), Line::from(bar_spans)]), inner);
}

fn draw_categories(frame: &mut Frame, area: Rect, app: &mut App) {
    let Some(tree) = &app.tree else {
        return;
    };
    let t = &app.theme;
    let items: Vec<ListItem> = Category::ALL
        .iter()
        .enumerate()
        .map(|(i, &cat)| {
            let size = if cat == Category::QuickClean {
                tree.quick_clean_total()
            } else {
                tree.category_size(cat)
            };
            let dot_color = t.category_color(cat);
            let line = Line::from(vec![
                Span::styled(format!("{} ", i + 1), Style::default().fg(t.fg_muted)),
                Span::styled("● ", Style::default().fg(dot_color)),
                Span::styled(format!("{:<12} ", cat.label()), Style::default().fg(t.fg)),
                Span::styled(
                    format!("{:>9}", format::bytes(size)),
                    Style::default().fg(if size > 0 { t.fg } else { t.fg_muted }),
                ),
            ]);
            ListItem::new(line)
        })
        .collect();

    let border_color = if app.focus == FocusPane::Categories {
        t.border_active
    } else {
        t.border_inactive
    };
    let list = List::new(items)
        .block(
            Block::default()
                .title(" Categories ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(border_color)),
        )
        .highlight_style(
            Style::default()
                .bg(t.selection_bg)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, area, &mut app.cat_state);
}

fn draw_items(frame: &mut Frame, area: Rect, app: &mut App, visible: &[NodeId]) {
    let Some(tree) = &app.tree else {
        return;
    };
    let t = &app.theme;
    let border_color = if app.focus == FocusPane::Items {
        t.border_active
    } else {
        t.border_inactive
    };

    let title = if let Some(&dir_id) = app.nav_stack.last() {
        let p = shorten_home(&tree.node(dir_id).path, &tree.home_path);
        format!(
            " {p}/  [sort:{} filter:{}] ",
            app.sort.label(),
            app.filter.label()
        )
    } else {
        let cat = app.current_category();
        format!(
            " {} — {}  [sort:{} filter:{}] ",
            cat.label(),
            cat.subtitle(),
            app.sort.label(),
            app.filter.label(),
        )
    };

    if app.nav_stack.is_empty() && app.current_category() == Category::System {
        let rows: Vec<ListItem> = if tree.system_hints.is_empty() {
            vec![ListItem::new(Line::from(Span::styled(
                "  No readable system hint paths (or --no-system was used).",
                Style::default().fg(t.fg_muted),
            )))]
        } else {
            tree.system_hints
                .iter()
                .map(|h| {
                    ListItem::new(Line::from(vec![
                        Span::styled("  LOCK  ", Style::default().fg(t.red)),
                        Span::styled(
                            format!("{:>10}  ", format::bytes(h.size)),
                            Style::default().fg(t.yellow),
                        ),
                        Span::styled(format!("{:<28} ", h.path.display()), Style::default().fg(t.fg)),
                        Span::styled(h.reason.clone(), Style::default().fg(t.fg_muted)),
                    ]))
                })
                .collect()
        };
        let list = List::new(rows)
            .block(
                Block::default()
                    .title(title)
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(border_color)),
            )
            .highlight_style(Style::default().bg(t.selection_bg));
        frame.render_stateful_widget(list, area, &mut app.item_state);
        return;
    }

    let max_size = visible
        .iter()
        .map(|&id| tree.node(id).size)
        .max()
        .unwrap_or(1)
        .max(1);
    let name_width = area.width.saturating_sub(42).clamp(16, 56) as usize;
    let show_full_rel = app.nav_stack.is_empty() && app.current_category() == Category::QuickClean;
    let window = ListWindow::around(
        visible.len(),
        area.height.saturating_sub(2) as usize,
        app.item_state.selected(),
        app.item_state.offset(),
    );

    let rows: Vec<ListItem> = if visible.is_empty() {
        vec![ListItem::new(Line::from(Span::styled(
            if app.loading_folder() {
                "  Loading folder…  h/Esc to go back"
            } else if app.listing.is_some() {
                "  Could not read folder. Press h/Esc to go back."
            } else if app.scanning.is_some()
                && app
                    .nav_stack
                    .last()
                    .is_some_and(|&id| tree.node(id).summarized)
            {
                "  Waiting for scan…  h/Esc to go back"
            } else {
                "  (empty — press h/Esc to go back or f to clear filter)"
            },
            Style::default().fg(t.fg_muted),
        )))]
    } else {
        visible[window.first..window.end]
            .iter()
            .map(|&id| {
                let n = tree.node(id);
                let is_marked = app.marked.contains_key(&id);
                let mark_span = if !n.verdict.is_deletable() {
                    Span::styled("  · ", Style::default().fg(t.fg_muted))
                } else if is_marked {
                    Span::styled(" [×]", Style::default().fg(t.bright_red).add_modifier(Modifier::BOLD))
                } else {
                    Span::styled(" [ ]", Style::default().fg(t.fg_muted))
                };

                let size_str = format!("{:>9}", format::bytes(n.size));
                let size_color = size_color(t, n.size);
                let bar = if n.shared.bytes() == 0 {
                    size_bar(n.size, max_size)
                } else {
                    " shared ".to_string()
                };

                let raw_name = if show_full_rel {
                    shorten_home(&n.path, &tree.home_path)
                } else {
                    n.name.clone()
                };
                let display_name = if n.is_dir {
                    format!("{raw_name}/")
                } else {
                    raw_name
                };
                let truncated = truncate_middle(&display_name, name_width);

                let tag = n.verdict.tag();
                let tag_style = t.verdict_style(n.verdict);
                let age = format::short_age(n.mtime_secs, tree.now_secs);

                let name_style = if is_marked {
                    Style::default().fg(t.bright_red).add_modifier(Modifier::BOLD)
                } else if n.is_dir {
                    Style::default().fg(t.fg)
                } else {
                    Style::default().fg(t.fg_file)
                };

                ListItem::new(Line::from(vec![
                    mark_span,
                    Span::raw(" "),
                    Span::styled(size_str, Style::default().fg(size_color)),
                    Span::raw(" "),
                    Span::styled(bar, Style::default().fg(t.verdict_color(n.verdict))),
                    Span::raw(" "),
                    Span::styled(format!("{truncated:<name_width$}"), name_style),
                    Span::raw(" "),
                    Span::styled(format!("{tag:<6}"), tag_style),
                    Span::raw(" "),
                    Span::styled(format!("{age:>5}"), Style::default().fg(t.fg_muted)),
                ]))
            })
            .collect()
    };

    let list = List::new(rows)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(border_color)),
        )
        .highlight_style(
            Style::default()
                .bg(t.selection_bg)
                .add_modifier(Modifier::BOLD),
        );
    if visible.is_empty() {
        frame.render_stateful_widget(list, area, &mut app.item_state);
        return;
    }
    let mut window_state = ListState::default().with_selected(window.selected.map(|row| row - window.first));
    frame.render_stateful_widget(list, area, &mut window_state);
    app.item_state.select(window.selected);
    *app.item_state.offset_mut() = window.first;
}

fn size_color(t: &Theme, size: u64) -> Color {
    if size >= 1024 * 1024 * 1024 {
        t.bright_red
    } else if size >= 100 * 1024 * 1024 {
        t.yellow
    } else {
        t.fg
    }
}

fn size_bar(size: u64, largest: u64) -> String {
    let bar_cols = 8usize;
    let filled = ((size as f64 / largest as f64) * bar_cols as f64)
        .round()
        .clamp(0.0, bar_cols as f64) as usize;
    format!("{}{}", "▪".repeat(filled), "·".repeat(bar_cols - filled))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ListWindow {
    first: usize,
    end: usize,
    selected: Option<usize>,
}

impl ListWindow {
    fn around(len: usize, height: usize, selected: Option<usize>, offset: usize) -> Self {
        let Some(last) = len.checked_sub(1) else {
            return Self {
                first: 0,
                end: 0,
                selected: None,
            };
        };
        let selected = selected.map(|row| row.min(last));
        let mut first = offset.min(last);
        if let Some(row) = selected {
            if row >= first + height {
                first = (row + 1).saturating_sub(height);
            }
            first = first.min(row);
        }
        Self {
            first,
            end: (first + height).min(len),
            selected,
        }
    }
}

fn draw_details(frame: &mut Frame, area: Rect, app: &App, visible: &[NodeId]) {
    let Some(tree) = &app.tree else {
        return;
    };
    let t = &app.theme;
    let block = Block::default()
        .title(" Details ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(t.border_inactive));
    let Some(id) = app.selected_node(visible) else {
        frame.render_widget(block, area);
        return;
    };
    let node = tree.node(id);
    let muted = Style::default().fg(t.fg_muted);
    let width = area.width.saturating_sub(4) as usize;
    let fact = |label: &str, value: Span<'static>| {
        Line::from(vec![Span::styled(format!(" {label:<8}"), muted), value])
    };
    let path = shorten_home(&node.path, &tree.home_path);
    let age = match format::short_age(node.mtime_secs, tree.now_secs) {
        age if age == "today" => age,
        age => format!("{age} ago"),
    };
    let mut lines = vec![
        Line::from(Span::styled(
            format!(" {}", truncate_middle(&path, width)),
            Style::default().fg(t.fg).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        fact("Size", Span::styled(format::bytes(node.size), Style::default().fg(t.fg))),
        fact("Files", Span::styled(format::count(node.file_count), Style::default().fg(t.fg))),
        fact("Changed", Span::styled(age, Style::default().fg(t.fg))),
    ];
    if node.shared.bytes() > 0 {
        lines.push(fact(
            "Shared",
            Span::styled(
                format::bytes(node.shared.bytes()),
                Style::default().fg(t.yellow),
            ),
        ));
    }
    if !node.reason.is_empty() {
        lines.push(fact("Why", Span::styled(node.reason.clone(), t.verdict_style(node.verdict))));
    }
    if let Some(culprit) = tree.find_culprit(id, is_whole_unit) {
        lines.push(fact(
            "Culprit",
            Span::styled(
                format!("{}  {} ({}%)", culprit.relative, format::bytes(culprit.size), culprit.share_pct),
                Style::default().fg(t.yellow),
            ),
        ));
    }
    if node.is_dir {
        lines.push(Line::from(""));
        let room = (area.height as usize).saturating_sub(lines.len() + 3);
        let inside: Vec<&crate::model::Node> = node
            .children
            .iter()
            .map(|&child| tree.node(child))
            .filter(|child| !app.is_in_flight(tree, child.id))
            .take(room)
            .collect();
        let folded = node.summarized || node.partial_files;
        if let Some(largest) = inside.first().map(|child| child.size.max(1)) {
            let heading = if folded {
                " Inside · Enter lists all files"
            } else {
                " Largest inside"
            };
            lines.push(Line::from(Span::styled(heading, muted)));
            let room_for_columns = width >= 49;
            let name_width = if room_for_columns {
                (width - 33).min(56)
            } else {
                width.saturating_sub(20)
            };
            lines.extend(inside.iter().map(|child| {
                let slash = if child.is_dir { "/" } else { "" };
                let name = truncate_middle(&format!("{}{slash}", child.name), name_width);
                let age = format::short_age(child.mtime_secs, tree.now_secs);
                let mut row = vec![
                    Span::styled(
                        format!(" {:>9} ", format::bytes(child.size)),
                        Style::default().fg(size_color(t, child.size)),
                    ),
                    Span::styled(
                        size_bar(child.size, largest),
                        Style::default().fg(t.verdict_color(child.verdict)),
                    ),
                    Span::styled(
                        format!(" {name:<name_width$} "),
                        Style::default().fg(if child.is_dir { t.fg } else { t.fg_file }),
                    ),
                ];
                if room_for_columns {
                    row.push(Span::styled(
                        format!("{:<6} ", child.verdict.tag()),
                        t.verdict_style(child.verdict),
                    ));
                    row.push(Span::styled(format!("{age:>5}"), muted));
                }
                Line::from(row)
            }));
        } else {
            let state = if folded {
                " Enter lists what is inside"
            } else {
                " Nothing inside"
            };
            lines.push(Line::from(Span::styled(state, muted)));
        }
    }
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    needle.is_empty()
        || haystack
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

fn draw_detail_bar(frame: &mut Frame, area: Rect, app: &App, visible: &[NodeId]) {
    let Some(tree) = &app.tree else {
        return;
    };
    let t = &app.theme;

    let line1 = if let Some(flash) = app.active_flash() {
        let style = if flash.is_error {
            Style::default().fg(t.bright_red).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(t.bright_green).add_modifier(Modifier::BOLD)
        };
        Line::from(Span::styled(format!(" {}", flash.text), style))
    } else if app.focus == FocusPane::Items && !(app.nav_stack.is_empty() && app.current_category() == Category::System) {
        if let Some(id) = app.selected_node(visible) {
            let n = tree.node(id);
            let short = shorten_home(&n.path, &tree.home_path);
            let mut spans = vec![
                Span::styled(format!(" {short}"), Style::default().fg(t.fg)),
                Span::styled(
                    format!(" ({} files)", format::count(n.file_count)),
                    Style::default().fg(t.fg_muted),
                ),
            ];
            if !n.reason.is_empty() {
                spans.push(Span::styled(" · ", Style::default().fg(t.fg_muted)));
                spans.push(Span::styled(n.reason.clone(), t.verdict_style(n.verdict)));
            }
            Line::from(spans)
        } else {
            Line::from("")
        }
    } else {
        let cat = app.current_category();
        Line::from(Span::styled(
            format!(" {}: {}", cat.label(), cat.subtitle()),
            Style::default().fg(t.fg_file),
        ))
    };

    let line2 = if app.focus == FocusPane::Items && !(app.nav_stack.is_empty() && app.current_category() == Category::System) {
        if let Some(id) = app.selected_node(visible) {
            if let Some(c) = tree.find_culprit(id, is_whole_unit) {
                Line::from(vec![
                    Span::styled(" └ Culprit: ", Style::default().fg(t.yellow)),
                    Span::styled(c.relative, Style::default().fg(t.fg).add_modifier(Modifier::BOLD)),
                    Span::styled(format!("  {} ({}%)", format::bytes(c.size), c.share_pct), Style::default().fg(t.fg_file)),
                    Span::raw("  "),
                    Span::styled("[g] jump straight there", Style::default().fg(t.accent)),
                ])
            } else {
                let n = tree.node(id);
                if n.verdict.is_deletable() {
                    let act = if effective_action(tree, id, DeleteMode::Smart) == EffectiveAction::Permanent {
                        "permanent delete"
                    } else {
                        "move to Trash (Shift+Del for permanent)"
                    };
                    Line::from(Span::styled(
                        format!("   D / Alt+d: {act}"),
                        Style::default().fg(t.fg_muted),
                    ))
                } else {
                    Line::from(Span::styled(
                        "   Protected item — press Enter to open and inspect cleanable items inside",
                        Style::default().fg(t.fg_muted),
                    ))
                }
            }
        } else {
            Line::from("")
        }
    } else {
        Line::from("")
    };

    frame.render_widget(Paragraph::new(vec![line1, line2]), area);
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &App) {
    let t = &app.theme;
    if app.search_active {
        let p = Paragraph::new(Line::from(vec![
            Span::styled(" / ", Style::default().fg(t.badge_fg).bg(t.accent).add_modifier(Modifier::BOLD)),
            Span::styled(format!(" {}_", app.search_query), Style::default().fg(t.fg)),
            Span::styled("   [Enter] apply  [Esc] clear", Style::default().fg(t.fg_muted)),
        ]));
        frame.render_widget(p, area);
        return;
    }

    if let Some(input) = &app.age_input {
        let preview = match parse_age_days(input) {
            Some(days) => {
                let ids = app.age_matches(days).ids;
                let selection = app.tree.as_ref().map_or_else(Selection::default, |tree| {
                    app.selection(tree, collapse_nested(tree, &ids))
                });
                Span::styled(
                    format!("   {} item(s) · {}", ids.len(), selection_label(selection)),
                    Style::default().fg(t.fg),
                )
            }
            None => Span::styled("   type days, like 30, 2w, 3mo or 1y", Style::default().fg(t.yellow)),
        };
        let p = Paragraph::new(Line::from(vec![
            Span::styled(" o ", Style::default().fg(t.badge_fg).bg(t.accent).add_modifier(Modifier::BOLD)),
            Span::styled(format!(" Mark caches and builds untouched for at least: {input}_"), Style::default().fg(t.fg)),
            preview,
            Span::styled("   [Enter] mark  [Esc] cancel", Style::default().fg(t.fg_muted)),
        ]));
        frame.render_widget(p, area);
        return;
    }

    if let Some(active) = &app.deleting {
        const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        let spin = SPINNER[app.tick % SPINNER.len()];
        let snap = active.progress.snapshot();
        let queued = app.delete_queue.len();
        let q_text = if queued > 0 {
            format!(" (+{queued} queued)")
        } else {
            String::new()
        };
        let line = Line::from(vec![
            Span::styled(
                format!(
                    " {spin} Cleaning {} ({}/{} · {} files · {}){q_text} ",
                    truncate_middle(&snap.current_target, 26),
                    snap.items_done,
                    snap.items_total,
                    format::count(snap.files_removed),
                    format::duration(snap.elapsed),
                ),
                Style::default().fg(t.badge_fg).bg(t.bright_red).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  keep browsing or mark more · [Ctrl+x] cancel clean",
                Style::default().fg(t.fg_file),
            ),
        ]);
        frame.render_widget(Paragraph::new(line), area);
        return;
    }

    let (marked_count, marked_bytes) = app.marked_stats();
    let line = if marked_count > 0 {
        Line::from(vec![
            Span::styled(
                format!(" {marked_count} marked ({}) ", selection_label(marked_bytes)),
                Style::default().fg(t.badge_fg).bg(t.bright_red).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  [x] review & delete  [u] clear marks  [Space] toggle  [D/Alt+d] delete now  [?] help",
                Style::default().fg(t.fg_file),
            ),
        ])
    } else {
        let label = Style::default().fg(t.fg_file);
        Line::from(vec![
            Span::styled(" [Space/m]", Style::default().fg(t.accent)),
            Span::styled(" mark ", label),
            Span::styled("[M]", Style::default().fg(t.accent)),
            Span::styled(" mark reclaimable ", label),
            Span::styled("[o]", Style::default().fg(t.accent)),
            Span::styled(" mark by age ", label),
            Span::styled("[x]", Style::default().fg(t.accent)),
            Span::styled(" delete marked ", label),
            Span::styled("[D/Alt+d]", Style::default().fg(t.bright_red)),
            Span::styled(" delete now ", label),
            Span::styled("[g]", Style::default().fg(t.yellow)),
            Span::styled(" culprit ", label),
            Span::styled("[f]", Style::default().fg(t.accent)),
            Span::styled(" filter ", label),
            Span::styled("[/]", Style::default().fg(t.accent)),
            Span::styled(" search ", label),
            Span::styled("[?]", Style::default().fg(t.accent)),
            Span::styled(" help ", label),
            Span::styled("[q]", Style::default().fg(t.accent)),
            Span::styled(" quit", label),
        ])
    };
    frame.render_widget(Paragraph::new(line), area);
}

fn draw_confirm_modal(
    frame: &mut Frame,
    area: Rect,
    app: &App,
    plan: &DeletePlan,
    excluded: &HashSet<NodeId>,
    cursor: usize,
) {
    let Some(tree) = &app.tree else { return };
    let t = &app.theme;
    let count = plan.items.len();
    let selected = |action| {
        plan.items
            .iter()
            .filter(move |row| row.action == action && !excluded.contains(&row.id))
            .map(|row| row.id)
    };
    let deleted = app.selection(tree, selected(EffectiveAction::Permanent).collect());
    let shared = deleted.shared;
    let permanent = deleted.reclaimable();
    let trash = app
        .selection(tree, selected(EffectiveAction::Trash).collect())
        .size;
    let overhead = 6 + u16::from(shared > 0);
    let modal = centered_rect(
        100,
        (count.min(30) as u16 + overhead).min(area.height),
        area,
    );
    let height = modal.height.saturating_sub(overhead) as usize;
    let start = cursor.saturating_sub(height / 2).min(count.saturating_sub(height));
    let title = if plan.dry_run { " DRY RUN " } else { " Review deletions " };
    let mut lines = vec![
        Line::from(format!(" {}/{}   {} selected", cursor + 1, count, count - excluded.len())),
        Line::from(vec![
            Span::styled(format!(" Permanent {}  ", format::bytes(permanent)), Style::default().fg(t.bright_red)),
            Span::styled(format!("Trash {}", format::bytes(trash)), Style::default().fg(t.yellow)),
        ]),
    ];
    if shared > 0 {
        lines.push(Line::from(format!(
            " {} still linked elsewhere",
            format::bytes(shared)
        )));
    }
    for (index, row) in plan.items.iter().enumerate().skip(start).take(height) {
        let (tag, color) = if excluded.contains(&row.id) {
            ("SKIP ", t.fg_muted)
        } else if row.action == EffectiveAction::Permanent {
            ("PERM ", t.bright_red)
        } else {
            ("TRASH", t.yellow)
        };
        let pointer = if index == cursor { ">" } else { " " };
        let path = shorten_home(&row.path, &tree.home_path);
        let mut line = Line::from(vec![
            Span::styled(format!("{pointer} {tag} "), Style::default().fg(color)),
            Span::raw(format!("{:>9}  ", format::bytes(tree.node(row.id).size))),
            Span::raw(truncate_middle(&path, modal.width.saturating_sub(21) as usize)),
        ]);
        if index == cursor {
            line = line.style(Style::default().add_modifier(Modifier::REVERSED));
        }
        lines.push(line);
    }
    lines.push(Line::from(" ↑↓ Move  Space Skip/restore  g Group  All: p Permanent  t Trash  a Smart"));
    lines.push(Line::from(" Enter/y Confirm  Esc Cancel  P/T/A Selected row"));
    frame.render_widget(Clear, modal);
    frame.render_widget(Paragraph::new(lines).style(t.modal_style()).block(
        Block::default().title(title).borders(Borders::ALL)
            .border_style(Style::default().fg(t.bright_red))
    ), modal);
}

fn draw_help_modal(frame: &mut Frame, area: Rect, t: &Theme) {
    let title = match &t.name {
        Some(name) if t.is_omarchy => format!(" scour — Keybindings (Omarchy: {name}) "),
        _ => " scour — Keybindings ".to_string(),
    };
    let lines = vec![
        Line::from(Span::styled(" Navigation", Style::default().fg(t.accent).add_modifier(Modifier::BOLD))),
        Line::from("  j/k or ↑/↓        Move cursor          PgUp/PgDn, Ctrl+u/d  Page"),
        Line::from("  Enter / l / →     Open folder/cat      h / ← / Esc / Bksp   Go up"),
        Line::from("  Tab               Switch pane          1-9                  Jump to category"),
        Line::from("  g                 Jump to biggest culprit (>50% child)"),
        Line::from("  /                 Live search          f / s                Filter / Sort"),
        Line::from("  r                 Rescan disk          q / Ctrl+c           Quit"),
        Line::from(""),
        Line::from(Span::styled(" Marking & Deletion", Style::default().fg(t.bright_red).add_modifier(Modifier::BOLD))),
        Line::from("  Space             Toggle mark & move down"),
        Line::from("  m                 Toggle mark in place"),
        Line::from("  M (Shift+m)       Mark visible caches & junk (skips agent sessions/worktrees)"),
        Line::from("  o                 Mark caches and builds untouched for N days (30, 2w, 3mo, 1y)"),
        Line::from("  u                 Clear all marks"),
        Line::from("  x                 Review & delete all marked items"),
        Line::from("  D / Alt+d         Delete highlighted item RIGHT AWAY (non-blocking)"),
        Line::from("  Shift+Del / Alt+D Permanent delete RIGHT AWAY (bypasses Trash)"),
        Line::from("  Ctrl+x            Cancel background cleanup in progress"),
        Line::from(""),
        Line::from(Span::styled(" Safety", Style::default().fg(t.green).add_modifier(Modifier::BOLD))),
        Line::from("  Caches, builds and Trash delete permanently. Sessions go to Trash."),
        Line::from("  Regular files move to Trash by default. Credentials, SSH, GPG & OS dirs are locked."),
        Line::from(""),
        Line::from(Span::styled(" Press Esc, Enter, or ? to close", Style::default().fg(t.fg_muted))),
    ];
    let modal = centered_rect(78, lines.len() as u16 + 2, area);
    frame.render_widget(Clear, modal);
    let p = Paragraph::new(lines).style(t.modal_style()).block(
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(t.border_active)),
    );
    frame.render_widget(p, modal);
}

fn centered_rect(max_w: u16, height: u16, area: Rect) -> Rect {
    let w = max_w.min(area.width.saturating_sub(2));
    let h = height.min(area.height.saturating_sub(2));
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect { x, y, width: w, height: h }
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return chars.into_iter().take(max_chars).collect();
    }
    let head = (max_chars - 1) / 2;
    let tail = max_chars - 1 - head;
    let mut out = String::with_capacity(max_chars + 3);
    for c in &chars[..head] {
        out.push(*c);
    }
    out.push('…');
    for c in &chars[chars.len() - tail..] {
        out.push(*c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::scanner::expand_summarized_node;
    use ratatui::backend::TestBackend;

    fn xorshift(seed: u64) -> impl FnMut() -> u64 {
        let mut state = seed;
        move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        }
    }

    #[test]
    fn list_window_scrolls_like_the_ratatui_list() {
        let mut next = xorshift(0x9E37_79B9_7F4A_7C15);
        for _ in 0..2_000 {
            let len = 1 + (next() % 40) as usize;
            let height = 1 + (next() % 12) as usize;
            let selected = (!next().is_multiple_of(4)).then(|| (next() % 50) as usize);
            let offset = (next() % 50) as usize;

            let mut state = ListState::default().with_selected(selected).with_offset(offset);
            let mut terminal = Terminal::new(TestBackend::new(10, height as u16)).unwrap();
            terminal
                .draw(|frame| {
                    let items = (0..len).map(|row| ListItem::new(row.to_string()));
                    frame.render_stateful_widget(List::new(items), frame.area(), &mut state);
                })
                .unwrap();

            let window = ListWindow::around(len, height, selected, offset);
            assert_eq!(
                (window.first, window.selected),
                (state.offset(), state.selected()),
                "len={len} height={height} selected={selected:?} offset={offset}"
            );
            assert_eq!(window.end, (window.first + height).min(len));
        }
    }

    #[test]
    fn list_window_of_an_empty_list_selects_nothing() {
        let window = ListWindow::around(0, 10, Some(3), 7);
        assert_eq!((window.first, window.end, window.selected), (0, 0, None));
    }

    #[test]
    fn search_matches_exactly_what_lowercasing_both_sides_matches() {
        const ALPHABET: [char; 7] = ['a', 'A', 'b', 'B', 'é', '/', '.'];
        let mut next = xorshift(0x2545_F491_4F6C_DD1D);
        let mut word = |max_len: u64| -> String {
            (0..next() % (max_len + 1))
                .map(|_| ALPHABET[(next() % ALPHABET.len() as u64) as usize])
                .collect()
        };
        for _ in 0..20_000 {
            let haystack = word(12);
            let needle = word(3);
            assert_eq!(
                contains_ignore_ascii_case(&haystack, &needle),
                haystack.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()),
                "haystack={haystack:?} needle={needle:?}"
            );
        }
    }

    #[cfg(unix)]
    fn scan_now(dir: &std::path::Path) -> DirTree {
        crate::scanner::scan(
            &ScanOptions {
                path: Some(dir.to_path_buf()),
                include_system: false,
            },
            Arc::new(ScanProgress::new()),
        )
    }

    #[cfg(unix)]
    fn expect_news(app: &mut App) -> mpsc::Sender<ScanNews> {
        if let Some(running) = &app.scanning {
            running.progress.cancel();
        }
        let (tx, rx) = mpsc::channel();
        app.scanning = Some(ActiveScan {
            progress: Arc::new(ScanProgress::new()),
            rx,
        });
        tx
    }

    #[cfg(unix)]
    fn app_awaiting_news(
        dir: &std::path::Path,
        dry_run: bool,
    ) -> (App, mpsc::Sender<ScanNews>) {
        let mut app = App::new(TuiOptions {
            preferences: Preferences::default(),
            scan: ScanOptions {
                path: Some(dir.to_path_buf()),
                include_system: false,
            },
            initial_category: None,
            dry_run,
        });
        let news = expect_news(&mut app);
        (app, news)
    }

    #[cfg(unix)]
    fn land_fresh_scan(app: &mut App, news: &mpsc::Sender<ScanNews>, dir: &std::path::Path) {
        news.send(ScanNews::Complete(scan_now(dir))).unwrap();
        assert!(app.poll_scan());
        finish_scan(app);
    }

    #[cfg(unix)]
    fn finish_scan(app: &mut App) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.scanning.is_some() {
            assert!(Instant::now() < deadline, "rescan timed out");
            app.poll_scan();
            thread::yield_now();
        }
        finish_listing(app);
        assert!(!app.poll_scan());
    }

    #[cfg(unix)]
    fn finish_listing(app: &mut App) {
        let deadline = Instant::now() + Duration::from_secs(5);
        app.poll_listing();
        while app.loading_folder() {
            assert!(Instant::now() < deadline, "listing timed out");
            app.poll_listing();
            thread::yield_now();
        }
    }

    #[cfg(unix)]
    fn app_showing(dir: &std::path::Path) -> App {
        let (mut app, news) = app_awaiting_news(dir, true);
        land_fresh_scan(&mut app, &news, dir);
        app
    }

    #[cfg(unix)]
    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
        finish_listing(app);
    }

    #[cfg(unix)]
    fn screen(app: &mut App) -> String {
        screen_of_width(app, 400)
    }

    #[cfg(unix)]
    fn screen_of_width(app: &mut App, width: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, 30)).unwrap();
        terminal.draw(|frame| draw_ui(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        (0..buffer.area.height)
            .map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>() + "\n")
            .collect()
    }

    #[cfg(unix)]
    fn paths(app: &App, ids: impl IntoIterator<Item = NodeId>) -> Vec<PathBuf> {
        let tree = app.tree.as_ref().expect("shown tree");
        let mut paths: Vec<PathBuf> = ids.into_iter().map(|id| tree.node(id).path.clone()).collect();
        paths.sort();
        paths
    }

    #[cfg(unix)]
    fn flash_text(app: &App) -> &str {
        app.active_flash().map_or("", |flash| flash.text.as_str())
    }

    #[cfg(unix)]
    fn files_scanned(app: &App, files: u64) {
        let running = app.scanning.as_ref().expect("scan still running");
        running.progress.files.store(files, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(unix)]
    #[test]
    fn rescan_keeps_the_last_result_on_screen_and_deleting_waits_for_it() {
        let tmp = crate::testdir::TestDir::new("tui-rescan");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(root.join("node_modules")).unwrap();
        std::fs::write(root.join("node_modules/dep.js"), vec![b'x'; 9_000]).unwrap();
        std::fs::write(root.join("notes.txt"), b"n").unwrap();
        let mut app = app_showing(&root);
        let news = expect_news(&mut app);

        files_scanned(&app, 1);
        let shown = screen(&mut app);
        assert!(shown.contains("2 files in ") && shown.contains("  [SCANNING 50%]"), "{shown}");
        files_scanned(&app, 7);
        assert!(screen(&mut app).contains("[SCANNING 99%]"));

        std::fs::remove_file(root.join("notes.txt")).unwrap();
        news.send(ScanNews::Partial(scan_now(&root))).unwrap();
        assert!(app.poll_scan());
        assert!(screen(&mut app).contains("notes.txt"));

        press(&mut app, KeyCode::Char('D'));
        assert!(app.deleting.is_none());
        assert_eq!(flash_text(&app), "Still scanning (99%) — deleting unlocks when the scan ends");
        press(&mut app, KeyCode::Char('m'));
        assert_eq!(paths(&app, app.marked.keys().copied()), [root.join("node_modules")]);
        app.flash = None;
        press(&mut app, KeyCode::Char('x'));
        assert!(matches!(app.overlay, Overlay::None));
        assert_eq!(flash_text(&app), "Still scanning (99%) — deleting unlocks when the scan ends");

        land_fresh_scan(&mut app, &news, &root);
        assert!(app.scanning.is_none());
        let shown = screen(&mut app);
        assert!(!shown.contains("SCANNING") && !shown.contains("notes.txt"), "{shown}");
        assert_eq!(paths(&app, app.marked.keys().copied()), [root.join("node_modules")]);
        press(&mut app, KeyCode::Char('x'));
        assert!(matches!(app.overlay, Overlay::ConfirmBatch { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn first_scan_shows_what_it_has_found_so_far_and_deleting_waits_for_it() {
        let tmp = crate::testdir::TestDir::new("tui-partial");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::write(root.join("early.bin"), vec![b'e'; 9_000]).unwrap();
        let (mut app, news) = app_awaiting_news(&root, true);
        assert!(!screen(&mut app).contains("early.bin"));

        news.send(ScanNews::Partial(scan_now(&root))).unwrap();
        assert!(app.poll_scan());
        files_scanned(&app, 1);
        let shown = screen(&mut app);
        assert!(shown.contains("1 files so far  [SCANNING...]"), "{shown}");
        assert!(shown.contains("early.bin"));
        press(&mut app, KeyCode::Char('D'));
        assert!(app.deleting.is_none());
        assert_eq!(flash_text(&app), "Still scanning — deleting unlocks when the scan ends");

        std::fs::write(root.join("late.bin"), vec![b'l'; 90_000]).unwrap();
        news.send(ScanNews::Partial(scan_now(&root))).unwrap();
        assert!(app.poll_scan());
        let shown = screen(&mut app);
        assert!(shown.contains("2 files so far  [SCANNING...]"), "{shown}");
        assert!(shown.contains("late.bin"));

        land_fresh_scan(&mut app, &news, &root);
        let shown = screen(&mut app);
        assert!(!shown.contains("so far") && !shown.contains("SCANNING"), "{shown}");
        assert!(flash_text(&app).starts_with("Scanned 2 files in "));
    }

    #[cfg(unix)]
    #[test]
    fn selection_follows_the_largest_item_until_a_key_is_pressed() {
        let tmp = crate::testdir::TestDir::new("tui-steer");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::write(root.join("first.bin"), vec![b'f'; 9_000]).unwrap();
        let (mut app, news) = app_awaiting_news(&root, true);
        let selected = |app: &App| {
            let visible = app.visible_nodes();
            paths(app, app.selected_node(&visible))
        };
        let grow = |app: &mut App, name: &str, bytes: usize| {
            std::fs::write(root.join(name), vec![b'g'; bytes]).unwrap();
            news.send(ScanNews::Partial(scan_now(&root))).unwrap();
            assert!(app.poll_scan());
        };

        grow(&mut app, "second.bin", 90_000);
        assert_eq!(selected(&app), [root.join("second.bin")]);
        grow(&mut app, "third.bin", 900_000);
        assert_eq!(selected(&app), [root.join("third.bin")]);

        press(&mut app, KeyCode::Down);
        assert_eq!(selected(&app), [root.join("second.bin")]);
        grow(&mut app, "fourth.bin", 9_000_000);
        assert_eq!(selected(&app), [root.join("second.bin")]);
    }

    #[cfg(unix)]
    fn land_partial_scan(app: &mut App, news: &mpsc::Sender<ScanNews>, dir: &std::path::Path) {
        news.send(ScanNews::Partial(scan_now(dir))).unwrap();
        assert!(app.poll_scan());
    }

    #[cfg(unix)]
    #[test]
    fn a_summarized_folder_waits_for_the_scan_and_opens_automatically() {
        let tmp = crate::testdir::TestDir::new("tui-wait");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let modules = root.join("node_modules");
        std::fs::create_dir(&modules).unwrap();
        std::fs::write(modules.join("dep.js"), b"d").unwrap();
        let (mut app, news) = app_awaiting_news(&root, true);
        land_partial_scan(&mut app, &news, &root);
        press(&mut app, KeyCode::Enter);
        assert!(screen(&mut app).contains("Waiting for scan"));
        assert!(app.listing.is_none());
        land_partial_scan(&mut app, &news, &root);
        assert!(screen(&mut app).contains("Waiting for scan"));
        land_fresh_scan(&mut app, &news, &root);
        assert_eq!(paths(&app, app.visible_nodes()), [modules.join("dep.js")]);
    }

    #[cfg(unix)]
    #[test]
    fn backing_out_drops_the_pending_or_running_folder() {
        let tmp = crate::testdir::TestDir::new("tui-cancel-listing");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let modules = root.join("node_modules");
        std::fs::create_dir(&modules).unwrap();
        std::fs::write(modules.join("dep.js"), b"d").unwrap();
        let (mut app, news) = app_awaiting_news(&root, true);
        land_partial_scan(&mut app, &news, &root);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Left);
        land_fresh_scan(&mut app, &news, &root);
        assert!(app.listing.is_none());
        assert_eq!(paths(&app, app.visible_nodes()), [modules.clone()]);

        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        app.poll_listing();
        assert!(screen(&mut app).contains("Loading folder"));
        let progress = Arc::clone(&app.listing.as_ref().unwrap().progress);
        press(&mut app, KeyCode::Left);
        assert!(progress.is_cancelled());
        assert_eq!(paths(&app, app.visible_nodes()), [modules.clone()]);
        press(&mut app, KeyCode::Enter);
        assert_eq!(paths(&app, app.visible_nodes()), [modules.join("dep.js")]);
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_folder_waits_for_a_retry() {
        let tmp = crate::testdir::TestDir::new("tui-retry-listing");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let modules = root.join("node_modules");
        std::fs::create_dir(&modules).unwrap();
        let mut app = app_showing(&root);
        std::fs::remove_dir(&modules).unwrap();
        press(&mut app, KeyCode::Enter);
        assert!(screen(&mut app).contains("Could not read folder"));
        assert!(!app.poll_listing());
        std::fs::create_dir(&modules).unwrap();
        std::fs::write(modules.join("retry.js"), b"d").unwrap();
        press(&mut app, KeyCode::Left);
        press(&mut app, KeyCode::Enter);
        assert_eq!(paths(&app, app.visible_nodes()), [modules.join("retry.js")]);
    }

    #[cfg(unix)]
    #[test]
    fn rescan_follows_navigation_and_marks_made_while_restoring_another_folder() {
        let tmp = crate::testdir::TestDir::new("tui-moving-while-restoring");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let first = root.join("a/node_modules");
        let second = root.join("b/node_modules");
        for dir in [&first, &second] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("index.js"), b"d").unwrap();
        }
        let mut app = app_showing(&root);
        for dir in [&second, &first] {
            let tree = app.tree.as_ref().unwrap();
            let parent = tree.find(dir.parent().unwrap()).unwrap();
            app.nav_stack = vec![tree.root, parent];
            press(&mut app, KeyCode::Enter);
            assert_eq!(paths(&app, app.visible_nodes()), [dir.join("index.js")]);
        }
        let news = expect_news(&mut app);
        news.send(ScanNews::Complete(scan_now(&root))).unwrap();
        assert!(app.poll_scan());
        assert!(app.scanning.is_some());
        let tree = app.tree.as_ref().unwrap();
        app.nav_stack = vec![tree.root, tree.find(&root.join("b")).unwrap()];
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('m'));
        assert_eq!(
            paths(&app, app.marked.keys().copied()),
            [second.join("index.js")]
        );
        finish_scan(&mut app);
        assert_eq!(paths(&app, app.visible_nodes()), [second.join("index.js")]);
        assert_eq!(
            paths(&app, app.marked.keys().copied()),
            [second.join("index.js")]
        );
    }

    #[cfg(unix)]
    fn show_listed_modules(app: &mut App, news: &mpsc::Sender<ScanNews>, root: &std::path::Path) {
        let modules = root.join("node_modules");
        let mut tree = scan_now(root);
        let id = tree.find(&modules).unwrap();
        expand_summarized_node(&mut tree, id);
        let pkg = tree.find(&modules.join("pkg")).unwrap();
        expand_summarized_node(&mut tree, pkg);
        news.send(ScanNews::Partial(tree)).unwrap();
        assert!(app.poll_scan());
    }

    #[cfg(unix)]
    #[test]
    fn open_folders_keep_their_listing_until_the_scan_ends() {
        let tmp = crate::testdir::TestDir::new("tui-partial-open");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let modules = root.join("node_modules");
        std::fs::create_dir_all(modules.join("pkg")).unwrap();
        std::fs::write(modules.join("pkg/index.js"), vec![b'x'; 9_000]).unwrap();
        std::fs::write(modules.join("dep.js"), b"d").unwrap();
        let (mut app, news) = app_awaiting_news(&root, true);
        show_listed_modules(&mut app, &news, &root);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        assert_eq!(paths(&app, app.visible_nodes()), [modules.join("pkg/index.js")]);

        std::fs::remove_file(modules.join("dep.js")).unwrap();
        land_partial_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.visible_nodes()), [modules.join("pkg/index.js")]);
        press(&mut app, KeyCode::Left);
        assert_eq!(paths(&app, app.visible_nodes()), [modules.join("dep.js"), modules.join("pkg")]);

        land_fresh_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.visible_nodes()), [modules.join("pkg")]);
    }

    #[cfg(unix)]
    #[test]
    fn marks_inside_a_folder_that_was_left_stay_until_the_scan_ends() {
        let tmp = crate::testdir::TestDir::new("tui-partial-marks");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let modules = root.join("node_modules");
        std::fs::create_dir_all(modules.join("pkg")).unwrap();
        std::fs::write(modules.join("pkg/index.js"), vec![b'x'; 9_000]).unwrap();
        std::fs::write(modules.join("dep.js"), b"d").unwrap();
        let (mut app, news) = app_awaiting_news(&root, true);
        show_listed_modules(&mut app, &news, &root);
        for key in [KeyCode::Enter, KeyCode::Char('m'), KeyCode::Down, KeyCode::Char('m'), KeyCode::Left] {
            press(&mut app, key);
        }
        let marked = [modules.join("dep.js"), modules.join("pkg")];
        assert_eq!(paths(&app, app.marked.keys().copied()), marked);

        std::fs::remove_file(modules.join("dep.js")).unwrap();
        land_partial_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.marked.keys().copied()), marked);
        assert_eq!(flash_text(&app), "");

        land_fresh_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.marked.keys().copied()), [modules.join("pkg")]);
        assert!(flash_text(&app).ends_with(" · 1 marked item(s) no longer exist"), "{}", flash_text(&app));
    }

    #[cfg(unix)]
    #[test]
    fn open_folder_keeps_the_files_its_first_listing_left_out() {
        let tmp = crate::testdir::TestDir::new("tui-partial-files");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let work = root.join("proj/work");
        std::fs::create_dir_all(work.join("cache")).unwrap();
        std::fs::write(work.join("cache/blob"), vec![b'x'; 9_000]).unwrap();
        for (name, size) in [("a.txt", 32_000), ("b.txt", 1_000), ("c.txt", 500)] {
            std::fs::write(work.join(name), vec![b'x'; size]).unwrap();
        }
        let (mut app, news) = app_awaiting_news(&root, true);
        land_partial_scan(&mut app, &news, &root);
        press(&mut app, KeyCode::Enter);
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(paths(&app, app.visible_nodes()), [work.join("cache")]);
        finish_listing(&mut app);
        let visible = app.visible_nodes();
        assert_eq!(
            paths(&app, app.selected_node(&visible)),
            [work.join("cache")]
        );
        let listed = paths(&app, app.visible_nodes());
        assert_eq!(listed, ["a.txt", "b.txt", "c.txt", "cache"].map(|name| work.join(name)));

        land_partial_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.visible_nodes()), listed);
    }

    #[cfg(unix)]
    #[test]
    fn first_scan_is_not_restarted_and_keeps_its_marks() {
        let tmp = crate::testdir::TestDir::new("tui-restart-marks");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let late = root.join("late");
        std::fs::create_dir(&late).unwrap();
        std::fs::write(late.join("big.bin"), vec![b'x'; 90_000]).unwrap();
        std::fs::write(root.join("early.txt"), b"e").unwrap();
        let (mut app, news) = app_awaiting_news(&root, true);
        land_partial_scan(&mut app, &news, &root);
        press(&mut app, KeyCode::Char('m'));
        assert_eq!(paths(&app, app.marked.keys().copied()), [late.as_path()]);

        press(&mut app, KeyCode::Char('r'));

        assert_eq!(flash_text(&app), "Already scanning — rescan when this scan ends");
        land_fresh_scan(&mut app, &news, &root);
        assert_eq!(paths(&app, app.marked.keys().copied()), [late]);
    }

    #[cfg(unix)]
    fn project_folder(root: &std::path::Path) {
        std::fs::create_dir_all(root.join("proj/src/deep")).unwrap();
        std::fs::write(root.join("proj/src/deep/lib.rs"), vec![b'l'; 4_000]).unwrap();
        std::fs::write(root.join("proj/src/main.rs"), vec![b'm'; 9_000]).unwrap();
        std::fs::write(root.join("proj/notes.txt"), vec![b'n'; 2_000]).unwrap();
        std::fs::write(root.join("small.txt"), b"s").unwrap();
        let three_days_ago = std::time::SystemTime::now() - Duration::from_secs(3 * 86_400 + 3_600);
        let small = std::fs::File::options().write(true).open(root.join("small.txt")).unwrap();
        small.set_modified(three_days_ago).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn wide_terminal_describes_the_selected_row_beside_the_list() {
        let tmp = crate::testdir::TestDir::new("tui-details");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        project_folder(&root);
        let mut app = app_showing(&root);
        let narrow = screen_of_width(&mut app, 137);
        assert!(!narrow.contains("Details") && !narrow.contains("notes.txt"), "{narrow}");

        std::fs::remove_file(root.join("proj/notes.txt")).unwrap();
        let wide = screen_of_width(&mut app, 138);

        assert!(wide.contains(" Details "), "{wide}");
        assert!(wide.contains(" Files   3") && wide.contains(" Culprit src/"), "{wide}");
        assert!(wide.contains(" Changed today  "), "{wide}");
        let inside = wide.split_once(" Largest inside").expect("listed folder").1;
        assert!(inside.find("src/") < inside.find("notes.txt"), "{wide}");
        let age_shown = |screen: &str| {
            let inside = screen.split_once(" Largest inside").expect("listed folder").1;
            inside.lines().find(|line| line.contains("src/")).is_some_and(|row| row.contains("today"))
        };
        assert!(!age_shown(&wide), "{wide}");
        assert!(age_shown(&screen_of_width(&mut app, 151)));

        let notes = app.tree.as_ref().and_then(|tree| tree.find(&root.join("proj/notes.txt")));
        app.in_flight_delete.insert(notes.expect("listed file"));
        assert!(!screen_of_width(&mut app, 138).contains("notes.txt"));

        press(&mut app, KeyCode::Down);
        let wide = screen_of_width(&mut app, 138);
        assert!(wide.contains(" Files   1") && !wide.contains("nside"), "{wide}");
        assert!(wide.contains(" Changed 3d ago"), "{wide}");
    }

    #[cfg(unix)]
    #[test]
    fn details_give_the_reason_for_the_verdict() {
        let tmp = crate::testdir::TestDir::new("tui-details-why");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(root.join("node_modules")).unwrap();
        std::fs::write(root.join("node_modules/dep.js"), vec![b'x'; 9_000]).unwrap();
        let mut app = app_showing(&root);
        let tree = app.tree.as_ref().expect("shown tree");
        let modules = tree.find(&root.join("node_modules")).expect("scanned folder");
        let reason = tree.node(modules).reason.clone();
        assert!(!reason.is_empty());

        let shown = screen_of_width(&mut app, 300);

        assert!(shown.contains(&format!(" Why     {reason}")), "{shown}");
        let path = format!("││ {} ", root.join("node_modules").display());
        assert!(shown.contains(&path), "{shown}");
        assert!(shown.contains(" Enter lists what is inside"), "{shown}");
    }

    #[cfg(unix)]
    #[test]
    fn details_say_when_a_folder_is_not_fully_listed_yet() {
        let tmp = crate::testdir::TestDir::new("tui-details-folded");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        project_folder(&root);
        std::fs::create_dir(root.join("proj/empty")).unwrap();
        let mut app = app_showing(&root);
        press(&mut app, KeyCode::Enter);
        let shown = screen_of_width(&mut app, 138);
        assert!(shown.contains(" Inside · Enter lists all files"), "{shown}");
        assert!(shown.contains("deep/") && !shown.contains("main.rs"), "{shown}");

        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Down);
        let shown = screen_of_width(&mut app, 138);
        assert!(shown.contains(" Enter lists what is inside") && !shown.contains("lib.rs"), "{shown}");

        press(&mut app, KeyCode::Left);
        let shown = screen_of_width(&mut app, 138);
        assert!(shown.contains(" Largest inside") && shown.contains("main.rs"), "{shown}");

        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        let shown = screen_of_width(&mut app, 138);
        assert!(shown.contains(" Nothing inside"), "{shown}");
    }

    #[cfg(unix)]
    #[test]
    fn first_view_opens_quick_clean_as_soon_as_the_scan_finds_something_for_it() {
        let tmp = crate::testdir::TestDir::new("tui-first-view");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(root.join("node_modules")).unwrap();
        std::fs::write(root.join("node_modules/dep.js"), vec![b'x'; 9_000]).unwrap();
        let (mut app, news) = app_awaiting_news(&root, true);
        let home_scan = |quick_clean: bool| {
            let mut tree = scan_now(&root);
            tree.single_path_mode = false;
            if !quick_clean {
                tree.quick_clean.clear();
            }
            assert_eq!(tree.category_items(Category::QuickClean).is_empty(), !quick_clean);
            tree
        };

        news.send(ScanNews::Partial(home_scan(false))).unwrap();
        assert!(app.poll_scan());
        assert_eq!(app.selected_cat_idx, 1);
        news.send(ScanNews::Partial(home_scan(true))).unwrap();
        assert!(app.poll_scan());
        assert_eq!(app.selected_cat_idx, 0);
        assert_eq!(app.cat_state.selected(), Some(0));
    }

    #[cfg(unix)]
    #[test]
    fn fresh_scan_keeps_the_open_folder_the_selection_and_the_marks() {
        let tmp = crate::testdir::TestDir::new("tui-place");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let src = root.join("proj/src");
        std::fs::create_dir_all(&src).unwrap();
        for (name, size) in [("a.txt", 30_000), ("b.txt", 20_000), ("c.txt", 10_000), ("d.txt", 5_000)] {
            std::fs::write(src.join(name), vec![b'x'; size]).unwrap();
        }
        std::fs::write(root.join("other.txt"), b"o").unwrap();
        let mut app = app_showing(&root);
        let selected = |app: &App| {
            let visible = app.visible_nodes();
            paths(app, app.selected_node(&visible))
        };

        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        for key in [KeyCode::Down, KeyCode::Down, KeyCode::Char('m'), KeyCode::Down, KeyCode::Char('m'), KeyCode::Up, KeyCode::Up] {
            press(&mut app, key);
        }
        assert_eq!(selected(&app), [src.join("b.txt")]);
        assert_eq!(paths(&app, app.marked.keys().copied()), [src.join("c.txt"), src.join("d.txt")]);

        std::fs::write(src.join("b.txt"), vec![b'x'; 60_000]).unwrap();
        std::fs::remove_file(src.join("d.txt")).unwrap();
        let news = expect_news(&mut app);
        land_fresh_scan(&mut app, &news, &root);

        let open_folders: Vec<PathBuf> = {
            let tree = app.tree.as_ref().unwrap();
            app.nav_stack.iter().map(|&id| tree.node(id).path.clone()).collect()
        };
        assert_eq!(open_folders, [root.clone(), root.join("proj"), src.clone()]);
        assert_eq!(app.item_state.selected(), Some(0));
        assert_eq!(selected(&app), [src.join("b.txt")]);
        assert_eq!(paths(&app, app.marked.keys().copied()), [src.join("c.txt")]);
        assert!(flash_text(&app).ends_with(" · 1 marked item(s) no longer exist"), "{}", flash_text(&app));

        std::fs::remove_dir_all(&src).unwrap();
        let news = expect_news(&mut app);
        land_fresh_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.nav_stack.iter().copied()), [root.clone(), root.join("proj")]);
        assert!(app.marked.is_empty());
        assert_eq!(app.item_state.selected(), None);

        std::fs::remove_dir(root.join("proj")).unwrap();
        std::fs::write(root.join("proj"), b"now a file").unwrap();
        let news = expect_news(&mut app);
        land_fresh_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.nav_stack.iter().copied()), [root]);
    }

    #[cfg(unix)]
    #[test]
    fn fresh_scan_reopens_a_summarized_folder_that_was_open() {
        let tmp = crate::testdir::TestDir::new("tui-reopen");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        std::fs::write(root.join("node_modules/pkg/index.js"), vec![b'x'; 9_000]).unwrap();
        std::fs::write(root.join("node_modules/dep.js"), b"d").unwrap();
        let mut app = app_showing(&root);
        press(&mut app, KeyCode::Enter);
        let listed = paths(&app, app.visible_nodes());
        assert_eq!(listed, [root.join("node_modules/dep.js"), root.join("node_modules/pkg")]);

        let news = expect_news(&mut app);
        land_fresh_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.visible_nodes()), listed);
    }

    #[cfg(unix)]
    #[test]
    fn fresh_scan_keeps_marks_inside_a_summarized_folder_that_was_left() {
        let tmp = crate::testdir::TestDir::new("tui-marks-left");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let modules = root.join("node_modules");
        std::fs::create_dir_all(modules.join("pkg")).unwrap();
        std::fs::write(modules.join("pkg/index.js"), vec![b'x'; 9_000]).unwrap();
        std::fs::write(modules.join("dep.js"), b"d").unwrap();
        let mut app = app_showing(&root);
        for key in [KeyCode::Enter, KeyCode::Char('m'), KeyCode::Down, KeyCode::Char('m'), KeyCode::Left] {
            press(&mut app, key);
        }
        assert_eq!(paths(&app, app.nav_stack.iter().copied()), [root.as_path()]);
        assert_eq!(paths(&app, app.marked.keys().copied()), [modules.join("dep.js"), modules.join("pkg")]);

        std::fs::remove_file(modules.join("dep.js")).unwrap();
        let news = expect_news(&mut app);
        land_fresh_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.marked.keys().copied()), [modules.join("pkg")]);
        assert!(flash_text(&app).ends_with(" · 1 marked item(s) no longer exist"), "{}", flash_text(&app));
    }

    #[cfg(unix)]
    #[test]
    fn fresh_scan_finds_a_mark_without_listing_the_omitted_files_of_its_folder() {
        let tmp = crate::testdir::TestDir::new("tui-marks-partial");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let work = root.join("proj/work");
        std::fs::create_dir_all(work.join("cache")).unwrap();
        std::fs::write(work.join("cache/blob"), vec![b'x'; 9_000]).unwrap();
        for (name, size) in [("a.txt", 2_000), ("b.txt", 1_000), ("c.txt", 500)] {
            std::fs::write(work.join(name), vec![b'x'; size]).unwrap();
        }
        let partial = |app: &App| {
            let tree = app.tree.as_ref().expect("shown tree");
            tree.node(tree.find(&work).expect("work folder")).partial_files
        };
        let mut app = app_showing(&root);
        assert!(partial(&app));
        for key in [KeyCode::Enter, KeyCode::Enter, KeyCode::Char('m'), KeyCode::Left, KeyCode::Left] {
            press(&mut app, key);
        }
        assert_eq!(paths(&app, app.nav_stack.iter().copied()), [root.as_path()]);
        assert_eq!(paths(&app, app.marked.keys().copied()), [work.join("cache")]);

        let news = expect_news(&mut app);
        land_fresh_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.marked.keys().copied()), [work.join("cache")]);
        assert!(partial(&app));
    }

    #[cfg(unix)]
    #[test]
    fn fresh_scan_keeps_a_category_view_of_a_folder_scan() {
        let tmp = crate::testdir::TestDir::new("tui-category-view");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        for (project, size) in [("big", 9_000), ("small", 4_000)] {
            std::fs::create_dir_all(root.join(project).join("node_modules")).unwrap();
            std::fs::write(root.join(project).join("node_modules/dep.js"), vec![b'x'; size]).unwrap();
        }
        let mut app = app_showing(&root);
        press(&mut app, KeyCode::Char('1'));
        press(&mut app, KeyCode::Down);
        let selected = |app: &App| {
            let visible = app.visible_nodes();
            paths(app, app.selected_node(&visible))
        };
        assert_eq!(paths(&app, app.visible_nodes()), [root.join("big/node_modules"), root.join("small/node_modules")]);
        assert_eq!(selected(&app), [root.join("small/node_modules")]);

        let news = expect_news(&mut app);
        land_fresh_scan(&mut app, &news, &root);

        assert!(app.nav_stack.is_empty());
        assert_eq!(app.current_category(), Category::QuickClean);
        assert_eq!(selected(&app), [root.join("small/node_modules")]);
    }

    #[cfg(unix)]
    #[test]
    fn fresh_scan_lists_a_scanned_folder_that_became_a_file() {
        let tmp = crate::testdir::TestDir::new("tui-root-file");
        let root = std::fs::canonicalize(tmp.path()).unwrap().join("scanned");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("notes.txt"), b"n").unwrap();
        let mut app = app_showing(&root);

        std::fs::remove_dir_all(&root).unwrap();
        std::fs::write(&root, b"now a file").unwrap();
        let news = expect_news(&mut app);
        land_fresh_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.nav_stack.iter().copied()), [root]);
    }

    #[cfg(unix)]
    #[test]
    fn search_and_name_sort_ignore_letter_case() {
        let tmp = crate::testdir::TestDir::new("tui-search");
        for name in ["Alpha.TXT", "beta.txt", "GAMMA.txt"] {
            std::fs::write(tmp.path().join(name), b"x").unwrap();
        }
        std::fs::create_dir(tmp.path().join("node_modules")).unwrap();
        std::fs::write(tmp.path().join("node_modules/dep.js"), b"x").unwrap();
        let mut app = app_showing(tmp.path());
        let names = |app: &App| -> Vec<String> {
            let tree = app.tree.as_ref().expect("scanned tree");
            app.visible_nodes()
                .iter()
                .map(|&id| tree.node(id).name.clone())
                .collect()
        };

        app.search_query = "ALPHA".to_string();
        assert_eq!(names(&app), ["Alpha.TXT"]);
        app.search_query = "TUI-SEARCH".to_string();
        assert_eq!(names(&app).len(), 4);
        app.search_query = "REBUILDS".to_string();
        assert_eq!(names(&app), ["node_modules"]);

        app.search_query.clear();
        app.sort = SortMode::Name;
        assert_eq!(names(&app), ["Alpha.TXT", "beta.txt", "GAMMA.txt", "node_modules"]);
    }

    #[cfg(unix)]
    #[test]
    fn long_folder_draws_only_the_rows_around_the_selection() {
        let tmp = crate::testdir::TestDir::new("tui-window");
        for i in 0..300 {
            std::fs::write(tmp.path().join(format!("item_{i:03}")), b"x").unwrap();
        }
        let mut app = app_showing(tmp.path());
        press(&mut app, KeyCode::Char('s'));
        press(&mut app, KeyCode::Char('s'));
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        let mut rows_drawn = |app: &mut App| -> Vec<String> {
            terminal.draw(|frame| draw_ui(frame, app)).unwrap();
            let buffer = terminal.backend().buffer();
            (0..buffer.area.height)
                .map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect())
                .collect()
        };
        let shows = |rows: &[String], name: &str| rows.iter().any(|row| row.contains(name));

        let top = rows_drawn(&mut app);
        assert!(shows(&top, "item_000"));
        assert!(shows(&top, "item_020"));
        assert!(!shows(&top, "item_021"));

        for _ in 0..250 {
            press(&mut app, KeyCode::Down);
        }
        let scrolled = rows_drawn(&mut app);
        assert!(shows(&scrolled, "item_230"));
        assert!(shows(&scrolled, "item_250"));
        assert!(!shows(&scrolled, "item_229"));
        assert!(!shows(&scrolled, "item_251"));

        for _ in 0..5 {
            press(&mut app, KeyCode::Up);
        }
        let nudged = rows_drawn(&mut app);
        assert!(shows(&nudged, "item_230"));
        assert!(shows(&nudged, "item_250"));
        assert_eq!(app.item_state.selected(), Some(245));

        press(&mut app, KeyCode::Home);
        let home = rows_drawn(&mut app);
        assert!(shows(&home, "item_000"));
        assert!(!shows(&home, "item_230"));
    }

    #[cfg(unix)]
    #[test]
    fn fresh_scan_keeps_a_folder_opened_by_a_culprit_jump_past_a_summarized_folder() {
        let tmp = crate::testdir::TestDir::new("tui-culprit-place");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let modules = root.join("node_modules");
        let core = modules.join("pkg/core");
        std::fs::create_dir_all(&core).unwrap();
        std::fs::write(core.join("big.bin"), vec![b'x'; 90_000]).unwrap();
        std::fs::write(modules.join("pkg/small.txt"), b"s").unwrap();
        let mut app = app_showing(&root);
        for key in [KeyCode::Enter, KeyCode::Enter, KeyCode::Enter, KeyCode::Left, KeyCode::Left, KeyCode::Char('g')] {
            press(&mut app, key);
        }
        let open = [root.clone(), modules.clone(), core.clone()];
        assert_eq!(paths(&app, app.nav_stack.iter().copied()), open);

        let news = expect_news(&mut app);
        land_fresh_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.nav_stack.iter().copied()), open);
        assert_eq!(paths(&app, app.visible_nodes()), [core.join("big.bin")]);
    }

    #[cfg(unix)]
    #[test]
    fn fresh_scan_drops_the_mark_of_a_file_that_became_a_folder() {
        let tmp = crate::testdir::TestDir::new("tui-mark-kind");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let thing = root.join("thing");
        std::fs::write(&thing, vec![b'x'; 9_000]).unwrap();
        std::fs::write(root.join("other.txt"), b"o").unwrap();
        let mut app = app_showing(&root);
        press(&mut app, KeyCode::Char('m'));
        assert_eq!(paths(&app, app.marked.keys().copied()), std::slice::from_ref(&thing));

        std::fs::remove_file(&thing).unwrap();
        std::fs::create_dir(&thing).unwrap();
        std::fs::write(thing.join("inside.bin"), vec![b'x'; 9_000]).unwrap();
        let news = expect_news(&mut app);
        land_fresh_scan(&mut app, &news, &root);

        assert!(app.marked.is_empty());
        assert!(flash_text(&app).ends_with(" · 1 marked item(s) no longer exist"), "{}", flash_text(&app));
    }

    #[cfg(unix)]
    #[test]
    fn complete_result_lands_ahead_of_partial_results_still_queued() {
        let tmp = crate::testdir::TestDir::new("tui-backlog");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::write(root.join("file.bin"), vec![b'x'; 9_000]).unwrap();
        let (mut app, news) = app_awaiting_news(&root, true);
        news.send(ScanNews::Partial(scan_now(&root))).unwrap();
        news.send(ScanNews::Partial(scan_now(&root))).unwrap();
        news.send(ScanNews::Complete(scan_now(&root))).unwrap();

        assert!(app.poll_scan());

        assert!(app.scanning.is_none());
        assert!(!app.growing);
    }

    #[test]
    fn age_input_reads_days_weeks_months_and_years() {
        for (input, days) in [("30", Some(30)), ("30d", Some(30)), (" 7D ", Some(7)), ("2w", Some(14)), ("3mo", Some(90)), ("1y", Some(365))] {
            assert_eq!(parse_age_days(input), days, "{input:?}");
        }
        for input in ["", "0", "d", "1m", "-3", "3 weeks", "99999999999999999999", "101y"] {
            assert_eq!(parse_age_days(input), None, "{input:?}");
        }
    }

    #[cfg(unix)]
    fn untouched_for(path: &std::path::Path, days: u64) {
        let when = std::time::SystemTime::now() - Duration::from_secs(days * 86_400 + 3_600);
        std::fs::File::open(path).unwrap().set_modified(when).unwrap();
    }

    #[cfg(unix)]
    fn type_age(app: &mut App, input: &str) {
        press(app, KeyCode::Char('o'));
        for _ in 0..app.age_input.as_ref().map_or(0, String::len) {
            press(app, KeyCode::Backspace);
        }
        for c in input.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    #[cfg(unix)]
    #[test]
    fn o_marks_the_visible_items_untouched_for_the_days_typed() {
        let tmp = crate::testdir::TestDir::new("tui-age-mark");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        for dir in ["node_modules", ".next"] {
            std::fs::create_dir(root.join(dir)).unwrap();
        }
        for (file, days) in [("old.bin", 40), ("new.bin", 0), ("node_modules/a.bin", 40), (".next/old.bin", 40), (".next/new.bin", 0)] {
            std::fs::write(root.join(file), vec![b'x'; 9_000]).unwrap();
            untouched_for(&root.join(file), days);
        }
        for dir in ["node_modules", ".next"] {
            untouched_for(&root.join(dir), 40);
        }
        let mut app = app_showing(&root);

        type_age(&mut app, "5 weeks");
        assert!(screen(&mut app).contains("at least: 5 weeks_   type days, like 30, 2w, 3mo or 1y"));
        press(&mut app, KeyCode::Enter);
        assert!(app.age_input.is_some() && app.marked.is_empty());

        type_age(&mut app, "30");
        assert!(screen(&mut app).contains("Mark caches and builds untouched for at least: 30_   1 item(s) · "));
        press(&mut app, KeyCode::Enter);

        assert!(app.age_input.is_none());
        assert_eq!(paths(&app, app.marked.keys().copied()), [root.join("node_modules")]);
        assert_eq!(flash_text(&app), "Marked 1 item(s) untouched for 30+ days · press [x] to review & delete");
        type_age(&mut app, "");
        assert!(screen(&mut app).contains("at least: _"));
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('o'));
        assert_eq!(app.age_input.as_deref(), Some("30"));
    }

    #[cfg(unix)]
    #[test]
    fn scan_unmarks_an_age_mark_whose_folder_changed_but_keeps_a_hand_mark() {
        let tmp = crate::testdir::TestDir::new("tui-age-recheck");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        for (dir, bytes) in [("keep", 90_000), ("node_modules", 9_000)] {
            std::fs::create_dir(root.join(dir)).unwrap();
            let file = root.join(dir).join("a.bin");
            std::fs::write(&file, vec![b'x'; bytes]).unwrap();
            untouched_for(&file, 40);
            untouched_for(&root.join(dir), 40);
        }
        let (mut app, news) = app_awaiting_news(&root, true);
        land_partial_scan(&mut app, &news, &root);
        press(&mut app, KeyCode::Char('m'));
        type_age(&mut app, "30");
        press(&mut app, KeyCode::Enter);
        assert_eq!(paths(&app, app.marked.keys().copied()), [root.join("keep"), root.join("node_modules")]);

        for dir in ["keep", "node_modules"] {
            std::fs::write(root.join(dir).join("new.bin"), b"n").unwrap();
        }
        land_partial_scan(&mut app, &news, &root);
        land_fresh_scan(&mut app, &news, &root);

        assert_eq!(paths(&app, app.marked.keys().copied()), [root.join("keep")]);
        assert!(flash_text(&app).ends_with(" · unmarked 1 item(s) changed since marking"), "{}", flash_text(&app));
    }

    #[cfg(unix)]
    #[test]
    fn review_warns_only_when_a_link_will_remain() {
        let tmp = crate::testdir::TestDir::new("link-review");
        std::fs::write(tmp.path().join("one"), vec![1; 32768]).unwrap();
        std::fs::hard_link(tmp.path().join("one"), tmp.path().join("two")).unwrap();
        let mut app = app_showing(tmp.path());
        assert!(screen_of_width(&mut app, 90).contains(" shared "));
        press(&mut app, KeyCode::Char(' '));
        assert!(screen_of_width(&mut app, 120).contains(" shared)"));
        for key in [' ', 'x', 'p'] {
            press(&mut app, KeyCode::Char(key));
        }
        assert!(!screen_of_width(&mut app, 90).contains("still linked"));
        press(&mut app, KeyCode::Char(' '));
        let shown = screen_of_width(&mut app, 90);
        assert!(
            shown.contains("still linked") && shown.contains("Permanent 0 B"),
            "{shown}"
        );
        press(&mut app, KeyCode::Enter);
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.deleting.is_some() {
            assert!(Instant::now() < deadline);
            app.poll_delete();
            std::thread::yield_now();
        }
        assert!(
            flash_text(&app).contains("still linked"),
            "{}",
            flash_text(&app)
        );
    }

    #[cfg(unix)]
    #[test]
    fn review_skips_children_of_a_folder_being_deleted() {
        let tmp = crate::testdir::TestDir::new("review-in-flight");
        std::fs::create_dir(tmp.path().join("parent")).unwrap();
        std::fs::write(tmp.path().join("parent/child"), b"item").unwrap();
        for direct in [true, false] {
            let mut app = app_showing(tmp.path());
            press(&mut app, KeyCode::Enter);
            press(&mut app, KeyCode::Char('m'));
            assert_eq!(app.marked_stats().0, 1);
            press(&mut app, KeyCode::Left);
            if direct {
                press(&mut app, KeyCode::Char('D'));
            } else {
                press(&mut app, KeyCode::Char('m'));
                press(&mut app, KeyCode::Char('x'));
                press(&mut app, KeyCode::Enter);
            }
            assert!(app.deleting.is_some());
            press(&mut app, KeyCode::Char('x'));
            assert!(matches!(app.overlay, Overlay::None));
            assert_eq!(app.marked_stats(), (0, Selection::default()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn review_skipping_every_row_unmarks_with_feedback() {
        let tmp = crate::testdir::TestDir::new("review-empty");
        std::fs::write(tmp.path().join("keep"), b"item").unwrap();
        let mut app = app_showing(tmp.path());
        press(&mut app, KeyCode::Char('m'));
        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Enter);
        assert!(app.deleting.is_none() && app.marked.is_empty());
        assert_eq!(flash_text(&app), "All items skipped · nothing deleted");
    }

    #[cfg(unix)]
    #[test]
    fn review_reaches_the_last_row_and_executes_only_included_actions() {
        let tmp = crate::testdir::TestDir::new("review");
        for i in 1..=35 {
            std::fs::write(tmp.path().join(format!("row-{i:02}")), vec![1; i * 4096]).unwrap();
        }
        let mut app = app_showing(tmp.path());
        for _ in 1..=35 {
            press(&mut app, KeyCode::Char(' '));
        }
        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::End);
        let shown = screen_of_width(&mut app, 76);
        assert!(shown.contains("35/35") && shown.contains("row-01"), "{shown}");
        press(&mut app, KeyCode::Char('p'));
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.marked.len(), 35);
        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::End);
        press(&mut app, KeyCode::Char('P'));
        press(&mut app, KeyCode::Up);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Char('g'));
        assert!(screen_of_width(&mut app, 76).contains("34 selected"));
        press(&mut app, KeyCode::Enter);
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.deleting.is_some() {
            assert!(Instant::now() < deadline);
            app.poll_delete();
            std::thread::yield_now();
        }
        assert_eq!(paths(&app, app.visible_nodes()), [tmp.path().canonicalize().unwrap().join("row-02")]);
        let smallest = app.tree.as_ref().unwrap().nodes.iter().find(|n| n.name == "row-01").unwrap();
        assert!(flash_text(&app).contains(&format!("Deleted {} · Trashed", format::bytes(smallest.size))));
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 35);
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_storage_inside_build_output_survives_bulk_and_direct_cleanup() {
        let tmp = crate::testdir::TestDir::new("snapshot-lock");
        let root = tmp.path().canonicalize().unwrap();
        let state = root.join("node_modules/state/scour");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("snapshot.json"), b"baseline").unwrap();
        let (mut app, news) = app_awaiting_news(&root, true);
        app.opts.preferences.protect_snapshots(&state);
        land_fresh_scan(&mut app, &news, &root);
        assert!(app.tree.as_ref().unwrap().quick_clean.is_empty());
        press(&mut app, KeyCode::Char('M'));
        assert!(app.marked.is_empty());
        press(&mut app, KeyCode::Char('D'));
        assert!(app.deleting.is_none());
        assert!(flash_text(&app).contains("protected"));
    }

    #[cfg(unix)]
    #[test]
    fn preferences_limit_both_bulk_keys_and_remember_the_sort() {
        let tmp = crate::testdir::TestDir::new("prefs");
        let root = tmp.path().canonicalize().unwrap();
        let config = root.join("config.toml");
        std::fs::write(&config, "min_age_days = 7\nmin_bytes = 8192\nremember_sort = true\nsort = 'name'").unwrap();
        for (dir, age, bytes) in [(".next", 40, 32768), (".nuxt", 40, 10), (".turbo", 1, 65536)] {
            let folder = root.join(dir);
            std::fs::create_dir(&folder).unwrap();
            std::fs::write(folder.join("data"), vec![1; bytes]).unwrap();
            untouched_for(&folder.join("data"), age);
            untouched_for(&folder, age);
        }
        let (mut app, news) = app_awaiting_news(&root, true);
        app.opts.preferences = Preferences::load(&config, &root).unwrap();
        land_fresh_scan(&mut app, &news, &root);
        press(&mut app, KeyCode::Char('M'));
        assert_eq!(paths(&app, app.marked.keys().copied()), [root.join(".next")]);
        press(&mut app, KeyCode::Char('u'));
        type_age(&mut app, "1");
        press(&mut app, KeyCode::Enter);
        assert_eq!(paths(&app, app.marked.keys().copied()), [root.join(".next")]);
        app.opts.preferences.save_sort(SortMode::Age).unwrap();
        assert_eq!(Preferences::load(&config, &root).unwrap().sort, SortMode::Age);
    }
}
