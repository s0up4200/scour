use serde::Serialize;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Serialize, Default)]
pub struct Worktree {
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
    let text = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
    let mut result = Vec::new();
    let mut base = None;
    for record in text.split("\0\0").filter(|s| !s.is_empty()) {
        let mut row = Worktree::default();
        let mut head = None;
        for field in record.split('\0') {
            let (key, value) = field.split_once(' ').unwrap_or((field, ""));
            match key {
                "worktree" => row.path = value.into(),
                "branch" => row.branch = Some(value.trim_start_matches("refs/heads/").into()),
                "HEAD"
                    if matches!(value.len(), 40 | 64)
                        && value.bytes().all(|b| b.is_ascii_hexdigit()) =>
                {
                    head = Some(value)
                }
                "locked" => row.locked = true,
                "prunable" => row.prunable = true,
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
