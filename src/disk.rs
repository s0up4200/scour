use crate::model::DiskStats;
use std::env;
use std::path::{Path, PathBuf};
#[cfg(not(unix))]
use std::process::Command;

#[derive(Debug, Clone)]
pub struct XdgDirs {
    pub home: PathBuf,
    pub cache: PathBuf,
    pub data: PathBuf,
    pub config: PathBuf,
    pub trash_files: PathBuf,
    pub mac_trash: PathBuf,
    pub library: PathBuf,
    pub library_caches: PathBuf,
    pub downloads: PathBuf,
}

impl XdgDirs {
    pub fn detect() -> Self {
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        Self::from_home(home)
    }

    pub fn from_home(home: PathBuf) -> Self {
        let home = std::fs::canonicalize(&home).unwrap_or(home);
        let env_abs = |key: &str, fallback: PathBuf| -> PathBuf {
            env::var_os(key)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
                .unwrap_or(fallback)
        };
        let cache = env_abs("XDG_CACHE_HOME", home.join(".cache"));
        let data = env_abs("XDG_DATA_HOME", home.join(".local/share"));
        let config = env_abs("XDG_CONFIG_HOME", home.join(".config"));
        let mac_trash = home.join(".Trash");
        let trash_files = if cfg!(target_os = "macos") {
            mac_trash.clone()
        } else {
            data.join("Trash/files")
        };
        let library = home.join("Library");
        let library_caches = library.join("Caches");
        let downloads = home.join("Downloads");
        Self {
            home,
            cache,
            data,
            config,
            trash_files,
            mac_trash,
            library,
            library_caches,
            downloads,
        }
    }
}

#[cfg(unix)]
pub fn query_disk_stats(path: &Path) -> DiskStats {
    let Ok(stat) = rustix::fs::statvfs(path) else {
        return DiskStats::default();
    };
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize
    } else {
        stat.f_bsize
    };
    let total_bytes = stat.f_blocks.saturating_mul(frsize);
    let free_bytes = stat.f_bfree.saturating_mul(frsize);
    let available_bytes = stat.f_bavail.saturating_mul(frsize);
    let used_bytes = total_bytes.saturating_sub(free_bytes);
    DiskStats {
        total_bytes,
        used_bytes,
        available_bytes,
    }
}

#[cfg(not(unix))]
pub fn query_disk_stats(path: &Path) -> DiskStats {
    if let Some(stats) = run_df_bytes(path) {
        return stats;
    }
    if let Some(stats) = run_df_posix(path) {
        return stats;
    }
    DiskStats::default()
}

#[cfg(not(unix))]
fn run_df_bytes(path: &Path) -> Option<DiskStats> {
    let out = Command::new("df")
        .arg("-B1")
        .arg("--output=size,used,avail")
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let line = text.lines().nth(1)?;
    let mut nums = line
        .split_whitespace()
        .filter_map(|tok| tok.parse::<u64>().ok());
    let total_bytes = nums.next()?;
    let used_bytes = nums.next()?;
    let available_bytes = nums.next()?;
    Some(DiskStats {
        total_bytes,
        used_bytes,
        available_bytes,
    })
}

#[cfg(not(unix))]
fn run_df_posix(path: &Path) -> Option<DiskStats> {
    let out = Command::new("df").arg("-Pk").arg(path).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let line = text.lines().nth(1)?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 4 {
        return None;
    }
    let total_bytes = fields[1].parse::<u64>().ok()?.saturating_mul(1024);
    let used_bytes = fields[2].parse::<u64>().ok()?.saturating_mul(1024);
    let available_bytes = fields[3].parse::<u64>().ok()?.saturating_mul(1024);
    Some(DiskStats {
        total_bytes,
        used_bytes,
        available_bytes,
    })
}
