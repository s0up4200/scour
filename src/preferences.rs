use crate::classify::{SystemTier, classify_path_with, is_bulk_mark_safe, is_deletable, system_tier};
use crate::disk::XdgDirs;
use crate::model::{DirTree, Node, Verdict};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SortMode {
    #[default]
    Size,
    Age,
    Name,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    exclude: Vec<PathBuf>,
    not_system: Vec<PathBuf>,
    pub sort: SortMode,
    pub remember_sort: bool,
    min_age_days: u32,
    min_bytes: u64,
    #[serde(skip)]
    sort_path: PathBuf,
}

fn normalize_paths(raw: Vec<PathBuf>, home: &Path, field: &str) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::with_capacity(raw.len());
    for path in raw {
        let path = match path.strip_prefix("~") {
            Ok(rel) => home.join(rel),
            Err(_) => path,
        };
        if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Use absolute paths or ~/ paths without .. in {field}"),
            ));
        }
        for ancestor in path.ancestors() {
            let real = match ancestor.canonicalize() {
                Ok(real) => real,
                Err(e) if e.kind() == io::ErrorKind::NotFound && !ancestor.is_symlink() => {
                    continue;
                }
                Err(e) => return Err(e),
            };
            if real != ancestor {
                out.push(real.join(path.strip_prefix(ancestor).unwrap()));
            }
            break;
        }
        out.push(path);
    }
    Ok(out)
}

pub fn snapshot_dir(home: &Path) -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".local/state"))
        .join("scour")
}

impl Preferences {
    pub(crate) fn protect_snapshots(&mut self, state: &Path) {
        if let Ok(real) = state.canonicalize() {
            if real != state {
                self.exclude.push(state.to_owned());
            }
            self.exclude.push(real);
        }
    }

    pub fn detect() -> io::Result<Self> {
        let dirs = XdgDirs::detect();
        let mut prefs = Self::load(&dirs.config.join("scour/config.toml"), &dirs.home)?;
        prefs.protect_snapshots(&snapshot_dir(&dirs.home));
        Ok(prefs)
    }

    pub fn load(config: &Path, home: &Path) -> io::Result<Self> {
        let text = match fs::read_to_string(config) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !config.is_symlink() => {
                return Ok(Self::default());
            }
            Err(e) => return Err(e),
        };
        let mut prefs: Self = toml::from_str(&text).map_err(io::Error::other)?;
        prefs.exclude = normalize_paths(std::mem::take(&mut prefs.exclude), home, "exclude")?;
        prefs.not_system =
            normalize_paths(std::mem::take(&mut prefs.not_system), home, "not_system")?;
        if prefs
            .not_system
            .iter()
            .any(|p| system_tier(p) == Some(SystemTier::HardProtected))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Use a specific subfolder outside OS-critical directories in not_system",
            ));
        }
        prefs.sort_path = config.with_file_name("last-sort.json");
        if prefs.remember_sort
            && let Ok(data) = fs::read(&prefs.sort_path)
            && let Ok(sort) = serde_json::from_slice(&data)
        {
            prefs.sort = sort;
        }
        Ok(prefs)
    }

    pub fn save_sort(&self, sort: SortMode) -> io::Result<()> {
        if self.remember_sort && self.sort != sort {
            write_private(&self.sort_path, &serde_json::to_vec(&sort)?)?;
        }
        Ok(())
    }

    pub(crate) fn permits_bulk(&self, node: &Node, now: i64) -> bool {
        node.size >= self.min_bytes
            && (self.min_age_days == 0
                || (node.mtime_secs > 0
                    && node.mtime_secs <= now - i64::from(self.min_age_days) * 86400))
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        self.exclude
            .iter()
            .any(|p| path.starts_with(p) || p.starts_with(path))
    }

    pub fn is_not_system(&self, path: &Path) -> bool {
        self.not_system.iter().any(|p| path.starts_with(p))
    }

    pub fn blocks_delete(&self, path: &Path, is_symlink: bool, xdg: &XdgDirs) -> bool {
        self.is_excluded(path) || !is_deletable(path, is_symlink, xdg, self.is_not_system(path))
    }

    pub fn allows_bulk_mark(&self, path: &Path, verdict: Verdict, xdg: &XdgDirs) -> bool {
        !self.is_excluded(path) && is_bulk_mark_safe(path, verdict, xdg, self.is_not_system(path))
    }

    pub(crate) fn reclassify_allowed(&self, nodes: &mut [Node], xdg: &XdgDirs, now_secs: i64) {
        if self.not_system.is_empty() {
            return;
        }
        for node in nodes {
            if self.is_not_system(&node.path) {
                let c = classify_path_with(
                    &node.path,
                    node.is_dir,
                    node.is_symlink,
                    node.mtime_secs,
                    now_secs,
                    xdg,
                    true,
                );
                node.verdict = c.verdict;
                node.reason = c.reason;
            }
        }
    }

    pub(crate) fn protect(&self, nodes: &mut [Node]) {
        if self.exclude.is_empty() {
            return;
        }
        for node in nodes {
            if self.is_excluded(&node.path) {
                node.verdict = Verdict::Protected;
                node.reason = "Locked by cleanup preferences".into();
            }
        }
    }
}

impl DirTree {
    pub(crate) fn refresh_quick_clean(&mut self, xdg: &XdgDirs) {
        self.totals.take();
        self.quick_clean =
            crate::scanner::collect_quick_clean(&self.nodes, self.root, xdg, &self.preferences);
        self.quick_clean.retain(|id| {
            let node = &self.nodes[id.0];
            node.verdict.is_deletable() && self.preferences.permits_bulk(node, self.now_secs)
        });
    }

    pub fn apply_preferences(&mut self, prefs: Preferences) {
        self.totals.take();
        let has_not_system = !prefs.not_system.is_empty();
        let has_exclude = !prefs.exclude.is_empty();
        if has_not_system || (self.single_path_mode && has_exclude) {
            let xdg = XdgDirs::from_home(self.home_path.clone());
            prefs.reclassify_allowed(&mut self.nodes, &xdg, self.now_secs);
            prefs.protect(&mut self.nodes);
            if self.single_path_mode {
                self.category_roots = crate::scanner::build_category_roots(
                    &self.nodes,
                    self.root,
                    self.single_path_mode,
                    &xdg,
                );
            }
            self.preferences = prefs;
            if has_not_system {
                self.refresh_quick_clean(&xdg);
                return;
            }
        } else {
            prefs.protect(&mut self.nodes);
            self.preferences = prefs;
        }
        self.quick_clean.retain(|id| {
            let node = &self.nodes[id.0];
            node.verdict.is_deletable() && self.preferences.permits_bulk(node, self.now_secs)
        });
    }
}

pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let result = file
        .write_all(contents)
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
