use serde::Serialize;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Serialize, Default)]
pub struct Worktree {
    #[serde(serialize_with = "crate::developer::serialize_path")]
    pub path: PathBuf,
    pub branch: Option<String>,
    pub merged: Option<bool>,
    pub dirty: Option<bool>,
    pub locked: bool,
    pub prunable: bool,
}

fn git(path: &Path, args: &[&str]) -> io::Result<(Option<i32>, Vec<u8>)> {
    let mut command = Command::new("git");
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("GIT_") {
            command.env_remove(name);
        }
    }
    let mut child = command
        .current_dir(path)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        stdout.take(4 * 1024 * 1024).read_to_end(&mut output)?;
        Ok::<_, io::Error>(output)
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait()?
            && reader.is_finished()
        {
            let bytes = reader
                .join()
                .map_err(|_| io::Error::other("Git output failed"))??;
            if bytes.len() == 4 * 1024 * 1024 {
                return Err(io::Error::other("Git output too large"));
            }
            return Ok((status.code(), bytes));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "Git timed out"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn dirty(path: &Path) -> Option<bool> {
    if !path.join(".git").exists() {
        return None;
    }
    let (code, _) = git(
        path,
        &["config", "--get-regexp", r"^filter\..*\.(clean|process)$"],
    )
    .ok()?;
    if code != Some(1) {
        return None;
    }
    let (code, output) = git(
        path,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=normal",
            "--ignore-submodules=all",
        ],
    )
    .ok()?;
    (code == Some(0)).then_some(!output.is_empty())
}

pub fn list(repo: &Path) -> io::Result<Vec<Worktree>> {
    let (code, bytes) = git(repo, &["worktree", "list", "--porcelain", "-z"])?;
    if code != Some(0) || !bytes.ends_with(b"\0\0") {
        return Err(io::Error::other("could not list Git worktrees"));
    }
    let mut fields = bytes[..bytes.len() - 1].split(|&b| b == 0);
    let mut result = Vec::new();
    let mut base = None;
    while let Some(first) = fields.next() {
        let path = first
            .strip_prefix(b"worktree ")
            .ok_or_else(|| io::Error::other("missing Git worktree path"))?;
        #[cfg(unix)]
        let path = {
            use std::os::unix::ffi::OsStrExt;
            PathBuf::from(std::ffi::OsStr::from_bytes(path))
        };
        #[cfg(not(unix))]
        let path = PathBuf::from(std::str::from_utf8(path).map_err(io::Error::other)?);
        let mut row = Worktree {
            path,
            ..Worktree::default()
        };
        let mut head = None;
        for field in fields.by_ref().take_while(|f| !f.is_empty()) {
            let mut parts = field.splitn(2, |&b| b == b' ');
            let key = parts.next().unwrap();
            let value = parts.next().unwrap_or_default();
            match key {
                b"branch" => {
                    row.branch = Some(
                        String::from_utf8_lossy(
                            value.strip_prefix(b"refs/heads/").unwrap_or(value),
                        )
                        .into_owned(),
                    )
                }
                b"HEAD"
                    if matches!(value.len(), 40 | 64)
                        && value.iter().all(u8::is_ascii_hexdigit) =>
                {
                    head = std::str::from_utf8(value).ok()
                }
                b"locked" => row.locked = true,
                b"prunable" => row.prunable = true,
                _ => {}
            }
        }
        if !row.path.is_absolute() {
            return Err(io::Error::other("invalid Git worktree path"));
        }
        if result.is_empty() {
            base = head;
        } else if let (Some(tip), Some(main)) = (head, base) {
            row.merged = match git(repo, &["merge-base", "--is-ancestor", tip, main]) {
                Ok((Some(0), _)) => Some(true),
                Ok((Some(1), _)) => Some(false),
                _ => None,
            };
        }
        if !row.prunable {
            row.dirty = dirty(&row.path);
        }
        result.push(row);
    }
    Ok(result)
}
