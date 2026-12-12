use crate::format::{bytes, short_age};
use crate::model::{DirTree, Verdict};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, Read};
use std::path::{Path, PathBuf};

#[derive(Serialize)]
pub struct Item {
    #[serde(serialize_with = "serialize_path")]
    pub path: PathBuf,
    pub size: u64,
    pub reason: String,
}

#[derive(Serialize)]
pub struct Sessions {
    pub agent: &'static str,
    pub project: String,
    pub latest: i64,
    pub count: usize,
    pub file_bytes: u64,
}

#[derive(Serialize)]
pub struct Report {
    pub worktrees: Vec<crate::worktrees::Worktree>,
    pub idle_builds: Vec<Item>,
    pub orphan_caches: Vec<Item>,
    pub sessions: Vec<Sessions>,
    pub scanned_at: i64,
    pub skipped: u64,
}

pub(crate) fn serialize_path<S: serde::Serializer>(
    path: &Path,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&path.to_string_lossy())
}

fn display(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

impl Report {
    pub fn plain(&self) -> String {
        let mut out = String::from("Developer review · no files selected\n");
        for (label, items) in [
            ("Inactive builds", &self.idle_builds),
            ("Possible orphan caches", &self.orphan_caches),
        ] {
            let _ = writeln!(out, "\n{label} ({})", items.len());
            for item in items {
                let _ = writeln!(
                    out,
                    "  {:>10}  {} · {}",
                    bytes(item.size),
                    display(&item.path.to_string_lossy()),
                    item.reason
                );
            }
        }
        let _ = writeln!(out, "\nSessions by project ({})", self.sessions.len());
        for group in &self.sessions {
            let _ = writeln!(
                out,
                "  {:>10}  {}  {} · {} {} · {}",
                bytes(group.file_bytes),
                group.agent,
                display(&group.project),
                group.count,
                if group.count == 1 { "file" } else { "files" },
                short_age(group.latest, self.scanned_at)
            );
        }
        if !self.worktrees.is_empty() {
            out.push_str("\nGit worktrees · compared with the first checkout\n");
            for (index, row) in self.worktrees.iter().enumerate() {
                let merged = match row.merged {
                    Some(true) => "merged",
                    Some(false) => "unmerged",
                    None if index == 0 => "base",
                    None => "merge unknown",
                };
                let status = match row.dirty {
                    Some(true) => "local changes",
                    Some(false) => "clean (excluding submodules)",
                    None if row.prunable => "prunable",
                    None => "status unknown",
                };
                let branch = row.branch.as_deref().unwrap_or("detached");
                let lock = if row.locked { " · locked" } else { "" };
                let _ = writeln!(
                    out,
                    "  {} · {} · {merged} · {status}{lock}",
                    display(&row.path.to_string_lossy()),
                    display(branch)
                );
            }
        }
        if self.skipped != 0 {
            let _ = writeln!(
                out,
                "\nIncomplete report · {} entries skipped",
                self.skipped
            );
        }
        out
    }
}

fn codex_project(path: &Path) -> Option<String> {
    let mut options = fs::File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut header = String::new();
    io::BufReader::new(file.take(65536))
        .read_line(&mut header)
        .ok()?;
    let data: serde_json::Value = serde_json::from_str(&header).ok()?;
    if data["type"] != "session_meta" {
        return None;
    }
    Some(data["payload"]["cwd"].as_str()?.to_owned())
}

fn sessions(root: &Path, skipped: &mut u64) -> Vec<Sessions> {
    let mut groups = BTreeMap::new();
    #[cfg(unix)]
    let on_device = |path: &Path| {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(root)
            .and_then(|base| fs::symlink_metadata(path).map(|child| base.dev() == child.dev()))
            .unwrap_or(false)
    };
    #[cfg(not(unix))]
    let on_device = |_: &Path| true;
    for (agent, dir, depth) in [
        ("Claude", ".claude/projects", 1),
        ("Codex", ".codex/sessions", 3),
        ("Codex", ".codex/archived_sessions", 3),
    ] {
        let base = root.join(dir);
        if base
            .parent()
            .is_some_and(|p| p.is_symlink() || !on_device(p))
            || base.is_symlink()
            || !on_device(&base)
            || !base.is_dir()
        {
            continue;
        }
        let mut stack = vec![(base, depth)];
        while let Some((folder, remaining)) = stack.pop() {
            let Ok(entries) = fs::read_dir(&folder) else {
                *skipped += 1;
                continue;
            };
            for entry in entries {
                let Ok(entry) = entry else {
                    *skipped += 1;
                    continue;
                };
                let Ok(meta) = entry.metadata() else {
                    *skipped += 1;
                    continue;
                };
                let path = entry.path();
                if meta.is_dir() && remaining > 0 && on_device(&path) {
                    stack.push((path, remaining - 1));
                    continue;
                }
                if !meta.is_file() || path.extension().is_none_or(|x| x != "jsonl") {
                    continue;
                }
                let project = if agent == "Claude" {
                    folder
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                } else {
                    codex_project(&path).unwrap_or_else(|| "Unknown project".into())
                };
                let group = groups.entry((agent, project.clone())).or_insert(Sessions {
                    agent,
                    project,
                    latest: 0,
                    count: 0,
                    file_bytes: 0,
                });
                group.count += 1;
                group.file_bytes = group.file_bytes.saturating_add(meta.len());
                if let Ok(time) = meta.modified()
                    && let Ok(age) = time.duration_since(std::time::UNIX_EPOCH)
                {
                    group.latest = group.latest.max(age.as_secs() as i64);
                }
            }
        }
    }
    let mut result: Vec<_> = groups.into_values().collect();
    result.sort_by_key(|s| std::cmp::Reverse(s.latest));
    result
}

fn python_caches(folder: &Path, report: &mut Report) {
    let Some(parent) = folder.parent() else {
        return;
    };
    let Ok(entries) = fs::read_dir(folder) else {
        report.skipped += 1;
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some((module, suffix)) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.rsplit_once(".cpython-"))
        else {
            continue;
        };
        if module.is_empty()
            || !suffix.ends_with(".pyc")
            || !matches!(parent.join(format!("{module}.py")).try_exists(), Ok(false))
        {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
        {
            report.orphan_caches.push(Item {
                path,
                size: meta.len(),
                reason: "Source .py file missing".into(),
            });
        }
    }
}

fn missing_tool(name: &str, search: &std::ffi::OsStr) -> Option<&'static str> {
    let command = match name {
        "go-build" => "go",
        "uv" => "uv",
        "pnpm" => "pnpm",
        "nvim" => "nvim",
        "zig" => "zig",
        _ => return None,
    };
    let mut paths = std::env::split_paths(search).peekable();
    if paths.peek().is_none()
        || paths.any(|p| !p.is_absolute() || !matches!(p.join(command).try_exists(), Ok(false)))
    {
        return None;
    }
    Some(command)
}

pub fn inspect(tree: &DirTree, check_git: bool) -> io::Result<Report> {
    if !tree.scan_path.is_dir() {
        return Err(io::Error::other("developer reports need a directory"));
    }
    let mut report = Report {
        worktrees: if check_git && tree.scan_path.join(".git").exists() {
            crate::worktrees::list(&tree.scan_path)?
        } else {
            Vec::new()
        },
        idle_builds: Vec::new(),
        orphan_caches: Vec::new(),
        sessions: Vec::new(),
        scanned_at: tree.now_secs,
        skipped: tree.skipped_entries,
    };
    report.sessions = sessions(&tree.scan_path, &mut report.skipped);
    let cache = crate::disk::XdgDirs::from_home(tree.home_path.clone()).cache;
    let search = std::env::var_os("PATH");
    for node in &tree.nodes {
        if !node.is_dir || node.is_symlink || node.verdict == Verdict::Protected {
            continue;
        }
        if node.path.parent() == Some(cache.as_path())
            && let Some(tool) = search.as_deref().and_then(|p| missing_tool(&node.name, p))
        {
            report.orphan_caches.push(Item {
                path: node.path.clone(),
                size: node.size,
                reason: format!("{tool} missing from PATH"),
            });
        }
        if node.name == "__pycache__" {
            python_caches(&node.path, &mut report);
        }
        if node.verdict == Verdict::Junk
            && matches!(
                node.name.as_str(),
                "node_modules" | "target" | ".next" | ".nuxt" | ".turbo"
            )
            && let Some(parent) = node.parent
        {
            let last = tree.node(parent).mtime_secs;
            if last > 0 && last <= tree.now_secs - 30 * 86400 {
                report.idle_builds.push(Item {
                    path: node.path.clone(),
                    size: node.size,
                    reason: format!("Project last changed {}", short_age(last, tree.now_secs)),
                });
            }
        }
    }
    for items in [&mut report.idle_builds, &mut report.orphan_caches] {
        items.sort_by_key(|i| std::cmp::Reverse(i.size));
    }
    Ok(report)
}
