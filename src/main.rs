#![forbid(unsafe_code)]

use clap::Parser;
use scour::model::{Category, ScanProgress};
use scour::plain::{self, PlainOptions};
use scour::scanner::{ScanOptions, scan};
use scour::tui::{self, TuiOptions};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(
    name = "scour",
    version,
    about = "Fast safe-Rust disk analyzer & cleaner for caches and LLM leftovers"
)]
struct Cli {
    #[arg(value_name = "PATH", help = "Optional directory to scan instead of $HOME")]
    path: Option<PathBuf>,

    #[arg(short = 'p', long = "plain", help = "Print a concise CLI summary and exit")]
    plain: bool,

    #[arg(long = "json", help = "Print the summary as JSON and exit")]
    json: bool,

    #[arg(short = 'n', long = "dry-run", help = "Simulate deletions without touching disk")]
    dry_run: bool,

    #[arg(long, conflicts_with_all = ["llm", "caches"], help = "Compare with the last --changes scan and save this one unless --dry-run")]
    changes: bool,

    #[arg(long, conflicts_with_all = ["changes", "llm", "caches"], help = "Review inactive builds, caches and sessions, plus Git worktrees for an explicit repository")]
    developer: bool,

    #[arg(long = "llm", help = "Focus on LLM & agent leftovers")]
    llm: bool,

    #[arg(long = "caches", help = "Focus on caches")]
    caches: bool,

    #[arg(long = "no-system", help = "Skip scanning read-only system hint paths")]
    no_system: bool,

    #[arg(long = "top", default_value_t = 20, help = "Number of rows shown in --plain/--json")]
    top: usize,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let preferences = match scour::preferences::Preferences::detect() {
        Ok(prefs) => prefs,
        Err(err) => {
            eprintln!("scour: cannot load cleanup preferences: {err}");
            return ExitCode::FAILURE;
        }
    };
    let focus = if cli.llm {
        Some(Category::Llm)
    } else if cli.caches {
        Some(Category::Caches)
    } else {
        None
    };

    let scan_opts = ScanOptions {
        path: cli.path,
        include_system: !cli.no_system,
    };

    if cli.developer {
        let with_git = scan_opts.path.is_some();
        let mut tree = scan(&ScanOptions { include_system: false, ..scan_opts }, Arc::new(ScanProgress::new()));
        tree.apply_preferences(preferences);
        let output = scour::developer::inspect(&tree, with_git)
            .and_then(|report| if cli.json {
                Ok(serde_json::to_string_pretty(&report)?)
            } else {
                Ok(report.plain())
            });
        return print_report(output);
    }
    if cli.changes {
        let state = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| scour::disk::XdgDirs::detect().home.join(".local/state"))
            .join("scour");
        let output = scour::changes::compare(&scan_opts, &state, cli.dry_run, cli.top)
            .and_then(|report| {
                if cli.json {
                    Ok(serde_json::to_string_pretty(&report)?)
                } else {
                    Ok(report.plain())
                }
            });
        return print_report(output);
    }

    if cli.json || cli.plain || !std::io::stdout().is_terminal() {
        let progress = Arc::new(ScanProgress::new());
        let mut tree = scan(&scan_opts, progress);
        tree.apply_preferences(preferences);
        let opts = PlainOptions {
            focus,
            top: cli.top,
            color: std::io::stdout().is_terminal(),
        };
        if cli.json {
            match plain::render_json(&tree, opts) {
                Ok(text) => {
                    use std::io::Write;
                    let _ = writeln!(std::io::stdout(), "{text}");
                }
                Err(err) => {
                    eprintln!("scour: json error: {err}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            plain::print_plain(&tree, opts);
        }
        return ExitCode::SUCCESS;
    }

    let tui_opts = TuiOptions {
        preferences,
        scan: scan_opts,
        initial_category: focus,
        dry_run: cli.dry_run,
    };

    if let Err(err) = tui::run(tui_opts) {
        eprintln!("scour: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn print_report(output: std::io::Result<String>) -> ExitCode {
    use std::io::Write;
    match output.and_then(|text| writeln!(std::io::stdout(), "{text}")) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("scour: {err}");
            ExitCode::FAILURE
        }
    }
}
