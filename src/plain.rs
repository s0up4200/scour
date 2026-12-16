use crate::classify::is_atomic_culprit;
use crate::format::{self, shorten_home};
use crate::model::{Category, DirTree, DiskStats, SystemHint, Verdict};
use crate::theme::Theme;
use ratatui::style::Color;
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy)]
pub struct PlainOptions {
    pub focus: Option<Category>,
    pub top: usize,
    pub color: bool,
}

#[derive(Serialize)]
struct JsonReport {
    scan_path: PathBuf,
    elapsed_ms: u128,
    files_scanned: u64,
    disk: DiskStats,
    reclaimable_bytes: u64,
    categories: Vec<JsonCategory>,
    quick_clean: Vec<JsonItem>,
    system_hints: Vec<SystemHint>,
}

#[derive(Serialize)]
struct JsonCategory {
    category: Category,
    label: &'static str,
    bytes: u64,
    item_count: usize,
}

#[derive(Serialize)]
struct JsonItem {
    path: PathBuf,
    size: u64,
    shared_bytes: u64,
    verdict: Verdict,
    reason: String,
    age: String,
}

pub fn render_json(tree: &DirTree, opts: PlainOptions) -> Result<String, serde_json::Error> {
    let categories: Vec<JsonCategory> = Category::DISJOINT
        .iter()
        .map(|&cat| {
            let count = if cat == Category::System {
                tree.system_hints.len()
            } else {
                tree.category_items(cat).len()
            };
            JsonCategory {
                category: cat,
                label: cat.label(),
                bytes: tree.category_size(cat),
                item_count: count,
            }
        })
        .collect();

    let source_ids = match opts.focus {
        Some(cat) => tree.category_items(cat),
        None => tree.category_items(Category::QuickClean),
    };

    let quick_clean: Vec<JsonItem> = source_ids
        .into_iter()
        .take(opts.top)
        .map(|id| {
            let n = tree.node(id);
            JsonItem {
                path: n.path.clone(),
                size: n.size,
                shared_bytes: n.shared.bytes(),
                verdict: n.verdict,
                reason: n.reason.clone(),
                age: format::short_age(n.mtime_secs, tree.now_secs),
            }
        })
        .collect();

    let report = JsonReport {
        scan_path: tree.scan_path.clone(),
        elapsed_ms: tree.elapsed.as_millis(),
        files_scanned: tree.node(tree.root).file_count,
        disk: tree.disk,
        reclaimable_bytes: tree.quick_clean_total(),
        categories,
        quick_clean,
        system_hints: tree.system_hints.clone(),
    };

    serde_json::to_string_pretty(&report)
}

pub fn print_plain(tree: &DirTree, opts: PlainOptions) {
    use std::io::Write;
    let out = render_plain(tree, opts);
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(out.as_bytes());
}

fn render_plain(tree: &DirTree, opts: PlainOptions) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(4096);
    let theme = Theme::detect();
    let c = Ansi::new(opts.color, &theme);
    let total = tree.disk.total_bytes;
    let used = tree.disk.used_bytes;
    let avail = tree.disk.available_bytes;
    let pct = if total > 0 {
        (used as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    let _ = writeln!(
        out,
        "{}scour{}  {}  {}({} files in {}){}",
        c.accent_bold,
        c.reset,
        shorten_home(&tree.scan_path, &tree.home_path),
        c.dim,
        format::count(tree.node(tree.root).file_count),
        format::duration(tree.elapsed),
        c.reset,
    );

    if total > 0 {
        let bar_w = 40usize;
        let filled = ((pct / 100.0) * bar_w as f64).round().clamp(0.0, bar_w as f64) as usize;
        let bar_color = if pct >= 85.0 {
            &c.red
        } else if pct >= 70.0 {
            &c.yellow
        } else {
            &c.green
        };
        let _ = writeln!(
            out,
            "{}{}{}{}{}  {} / {} ({:.0}%) · {}{} free{}",
            bar_color,
            "█".repeat(filled),
            c.dim,
            "░".repeat(bar_w - filled),
            c.reset,
            format::bytes(used),
            format::bytes(total),
            pct,
            c.green,
            format::bytes(avail),
            c.reset,
        );
    }

    let reclaimable = tree.quick_clean_total();
    let _ = writeln!(
        out,
        "{}Reclaimable (LLM + Caches + Build Junk):{} {}{}{}\n",
        c.bold,
        c.reset,
        c.cyan,
        format::bytes(reclaimable),
        c.reset,
    );

    let _ = writeln!(out, "{}Categories{}", c.bold, c.reset);
    for &cat in &Category::DISJOINT {
        let sz = tree.category_size(cat);
        if sz == 0 {
            continue;
        }
        let _ = writeln!(
            out,
            "  {:<15} {:>10}  {}{}{}",
            cat.label(),
            format::bytes(sz),
            c.dim,
            cat.subtitle(),
            c.reset,
        );
    }

    let focus = opts.focus.unwrap_or(Category::QuickClean);
    let items = tree.category_items(focus);
    let _ = writeln!(
        out,
        "\n{}Top {} ({}){}",
        c.bold,
        focus.label(),
        items.len(),
        c.reset
    );

    if items.is_empty() {
        let _ = writeln!(out, "  {}Nothing found.{}", c.dim, c.reset);
    } else {
        for id in items.into_iter().take(opts.top) {
            let n = tree.node(id);
            let rel = shorten_home(&n.path, &tree.home_path);
            let display = if n.is_dir { format!("{rel}/") } else { rel };
            let display = match n.shared.bytes() {
                0 => display,
                shared => format!("{display} ({} shared)", format::bytes(shared)),
            };
            let tag = n.verdict.tag();
            let tag_color = match n.verdict {
                Verdict::Llm => &c.magenta,
                Verdict::Cache => &c.cyan,
                Verdict::Junk => &c.yellow,
                Verdict::Unused => &c.dim,
                Verdict::System | Verdict::Protected => &c.red,
                Verdict::Yours => &c.reset,
            };
            let age = format::short_age(n.mtime_secs, tree.now_secs);
            let _ = writeln!(
                out,
                "  {:>10}  {}{:<6}{}  {:<42}  {:>5}  {}{}{}",
                format::bytes(n.size),
                tag_color,
                tag,
                c.reset,
                display,
                age,
                c.dim,
                n.reason,
                c.reset,
            );
            if focus != Category::QuickClean
                && let Some(culprit) = tree.find_culprit(id, is_atomic_culprit)
            {
                let _ = writeln!(
                    out,
                    "              {}└ mostly in {}  {} ({}%){}",
                    c.dim,
                    culprit.relative,
                    format::bytes(culprit.size),
                    culprit.share_pct,
                    c.reset,
                );
            }
        }
    }

    if !tree.system_hints.is_empty() && opts.focus.is_none() {
        let _ = writeln!(out, "\n{}System hints (read-only){}", c.bold, c.reset);
        for hint in tree.system_hints.iter().take(6) {
            let _ = writeln!(
                out,
                "  {:>10}  {:<28}  {}{}{}",
                format::bytes(hint.size),
                hint.path.display(),
                c.dim,
                hint.reason,
                c.reset,
            );
        }
    }
    out
}

struct Ansi {
    bold: String,
    accent_bold: String,
    dim: String,
    red: String,
    green: String,
    yellow: String,
    cyan: String,
    magenta: String,
    reset: String,
}

impl Ansi {
    fn new(enabled: bool, theme: &Theme) -> Self {
        if !enabled {
            return Self {
                bold: String::new(),
                accent_bold: String::new(),
                dim: String::new(),
                red: String::new(),
                green: String::new(),
                yellow: String::new(),
                cyan: String::new(),
                magenta: String::new(),
                reset: String::new(),
            };
        }
        if theme.is_omarchy {
            return Self {
                bold: "\x1b[1m".to_string(),
                accent_bold: format!("\x1b[1m{}", fg_code(theme.accent, "\x1b[1m")),
                dim: fg_code(theme.fg_muted, "\x1b[2m"),
                red: fg_code(theme.red, "\x1b[31m"),
                green: fg_code(theme.green, "\x1b[32m"),
                yellow: fg_code(theme.yellow, "\x1b[33m"),
                cyan: fg_code(theme.cyan, "\x1b[36m"),
                magenta: fg_code(theme.magenta, "\x1b[35m"),
                reset: "\x1b[0m".to_string(),
            };
        }
        Self {
            bold: "\x1b[1m".to_string(),
            accent_bold: "\x1b[1m".to_string(),
            dim: "\x1b[2m".to_string(),
            red: "\x1b[31m".to_string(),
            green: "\x1b[32m".to_string(),
            yellow: "\x1b[33m".to_string(),
            cyan: "\x1b[36m".to_string(),
            magenta: "\x1b[35m".to_string(),
            reset: "\x1b[0m".to_string(),
        }
    }
}

fn fg_code(color: Color, fallback: &str) -> String {
    match color {
        Color::Rgb(r, g, b) => format!("\x1b[38;2;{r};{g};{b}m"),
        _ => fallback.to_string(),
    }
}
