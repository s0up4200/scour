use crate::disk::XdgDirs;
use crate::model::{Category, Verdict};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Classification {
    pub verdict: Verdict,
    pub reason: String,
}

const DAY_SECS: i64 = 86_400;

const SYSTEM_TOP_DIRS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/nix", "/opt", "/proc",
    "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var",
];

const SENSITIVE_HOME_DIRS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".password-store",
    ".age",
    ".aws",
    ".kube",
    ".config",
    ".local",
    ".local/share",
    ".local/share/keyrings",
    ".local/share/pki",
    ".pki",
    ".cache",
    ".config/chromium",
    ".config/google-chrome",
    ".config/BraveSoftware",
    ".config/vivaldi",
    ".mozilla",
    ".config/1Password",
];

const AGENT_CONTAINERS: &[&str] = &[
    ".claude",
    ".codex",
    ".t3",
    ".gemini",
    ".grok",
    ".cursor",
    ".hermes",
    ".pi",
    ".agents",
    ".ollama",
    ".lmstudio",
    ".continue",
    ".aider",
    ".windsurf",
];

const PROTECTED_AGENT_FILES: &[&str] = &[
    "auth.json",
    ".credentials.json",
    "credentials.json",
    ".claude.json",
    "settings.json",
    "config.toml",
    "config.json",
    "hooks.json",
    "service.env",
    "usage-host-id",
    "agent_id",
    "installation_id",
    "claude.md",
    "agents.md",
    "mcp.json",
    "keybindings.json",
];

const PROTECTED_AGENT_SUBDIRS: &[&str] = &[
    "skills",
    "hooks",
    "themes",
    "plugins",
    "config",
    "bin",
    "dev-mods",
];

const BUILD_CACHE_NAMES: &[&str] = &[
    ".next",
    ".nuxt",
    ".turbo",
    ".parcel-cache",
    ".svelte-kit",
    ".angular",
    ".expo",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".gradle",
    ".dart_tool",
    ".zig-cache",
    "zig-cache",
    ".vite",
    ".eslintcache",
    ".sass-cache",
    ".terraform",
];

const LLM_CACHE_PREFIXES: &[&str] = &[
    "agent-scratch",
    "agent-",
    "claude-",
    "cursor-",
    "opencode",
    "huggingface",
    "lm-studio",
    "lmstudio",
    "ollama",
    "torch",
    "transformers",
    "whisper",
    "vllm",
    "llama.cpp",
    "mlx",
    "triton",
    "ms-playwright",
    "puppeteer",
    "chromium-headless",
    "lm-rig",
    "qui-rig",
    "qui-mutation",
    "papercut",
    "command-guard-test.",
    "antigravity",
    "codex",
    "gemini",
    "grok",
    "superwhisper",
];

const DEV_HOME_DIRS: &[&str] = &[
    ".cargo",
    ".rustup",
    "go",
    ".bun",
    ".deno",
    ".nvm",
    ".pyenv",
    ".rbenv",
    ".gem",
    ".gradle",
    ".m2",
    ".dotnet",
    ".nuget",
    ".docker",
    ".vscode",
    ".vscode-server",
    ".zed_server",
    ".android",
    "Android",
    ".conda",
    "miniconda3",
    "anaconda3",
    ".ghcup",
    ".stack",
    ".opam",
    ".sdkman",
    ".pub-cache",
    ".yarn",
    ".local/share/mise",
    ".local/share/zed",
];

const INSTALLER_EXTS: &[&str] = &["dmg", "pkg", "mpkg", "iso", "xip", "deb", "rpm", "msi", "appimage"];
const ARCHIVE_EXTS: &[&str] = &["zip", "tar", "gz", "tgz", "rar", "7z", "bz2", "xz", "zst"];

pub fn is_bulk_mark_safe(path: &Path, verdict: Verdict, xdg: &XdgDirs) -> bool {
    if !verdict.is_deletable() || is_protected(path, xdg) {
        return false;
    }
    match verdict {
        Verdict::Cache | Verdict::Junk => true,
        Verdict::Llm => {
            if path.starts_with(&xdg.cache) {
                return true;
            }
            if let Ok(rel) = path.strip_prefix(&xdg.home) {
                let s = rel.to_string_lossy();
                if s == ".t3/caches"
                    || s.starts_with(".t3/caches/")
                    || s == ".claude/cache"
                    || s.starts_with(".claude/cache/")
                    || s == ".codex/cache"
                    || s == ".codex/tmp"
                    || s.starts_with(".claude.json.tmp")
                {
                    return true;
                }
            }
            false
        }
        Verdict::Unused | Verdict::System | Verdict::Protected | Verdict::Yours => false,
    }
}

pub fn is_whole_unit(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if lower == "node_modules"
        || lower == "target"
        || lower == ".venv"
        || lower == "venv"
        || lower == ".git"
        || lower == "pods"
        || BUILD_CACHE_NAMES.contains(&lower.as_str())
    {
        return true;
    }
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some("app" | "framework" | "bundle" | "xcarchive" | "sparsebundle")
    )
}

pub fn is_installer_name(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    INSTALLER_EXTS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

pub fn is_opaque_fast_sum(path: &Path, xdg: &XdgDirs) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "node_modules" | ".git" | ".venv" | "venv" | "pods"
    ) || BUILD_CACHE_NAMES.contains(&lower.as_str())
    {
        return true;
    }
    if lower == "target" && is_rust_target(path) {
        return true;
    }
    if let Ok(rel) = path.strip_prefix(&xdg.cache) {
        let mut comps = rel.components();
        if comps.next().is_some() && comps.next().is_none() {
            return true;
        }
    }
    if let Ok(rel) = path.strip_prefix(&xdg.trash_files) {
        let mut comps = rel.components();
        if comps.next().is_some() && comps.next().is_none() {
            return true;
        }
    }
    if let Ok(rel) = path.strip_prefix(&xdg.home) {
        let mut comps = rel.components();
        if let Some(first) = comps.next() {
            let first_str = first.as_os_str().to_string_lossy();
            if is_agent_container_name(&first_str) {
                if let Some(second) = comps.next() {
                    let second_str = second.as_os_str().to_string_lossy();
                    if first_str == ".t3" {
                        if second_str == "userdata" {
                            if let Some(third) = comps.next() {
                                let third_str = third.as_os_str().to_string_lossy();
                                if third_str == "logs" && comps.next().is_none() {
                                    return true;
                                }
                                if third_str == "providers" && (lower == "brain" || lower == "logs") {
                                    return true;
                                }
                            }
                            return false;
                        }
                        if comps.next().is_none() {
                            return matches!(
                                second_str.as_ref(),
                                "caches" | "scratch" | "worktrees" | "logs"
                            );
                        }
                    } else if comps.next().is_none() {
                        return true;
                    }
                }
            }
        }
        let s = rel.to_string_lossy();
        if matches!(
            s.as_ref(),
            ".local/share/pnpm/store"
                | ".local/share/uv/cache"
                | ".local/share/vitest"
                | ".local/share/mise"
                | ".local/share/zed"
                | ".local/share/nvim"
                | ".local/share/containers"
                | ".local/share/flatpak"
                | ".bun/install/cache"
                | ".npm/_cacache"
                | ".cargo/registry/cache"
                | ".cargo/registry/src"
                | ".cargo/git/checkouts"
                | ".rustup/toolchains"
                | ".mozilla"
                | ".config/chromium"
                | ".config/google-chrome"
                | ".config/BraveSoftware"
                | ".config/vivaldi"
                | ".ssh"
                | ".gnupg"
        ) {
            return true;
        }
        if let Some(mod_rel) = s.strip_prefix("go/pkg/mod/")
            && !mod_rel.is_empty()
            && !mod_rel.contains('/')
        {
            return true;
        }
    }
    false
}

pub fn is_agent_container_name(name: &str) -> bool {
    AGENT_CONTAINERS.contains(&name) || name.starts_with(".claude-")
}

pub fn is_protected(path: &Path, xdg: &XdgDirs) -> bool {
    let path_str = path.to_string_lossy();
    if SYSTEM_TOP_DIRS.contains(&path_str.as_ref()) {
        return true;
    }
    if path == xdg.home || path == xdg.cache || path == xdg.data || path == xdg.config {
        return true;
    }
    if path == xdg.downloads || path == xdg.trash_files || path == xdg.data.join("Trash") {
        return true;
    }
    for prefix in ["/usr", "/etc", "/var", "/opt", "/boot", "/nix", "/proc", "/sys", "/dev", "/run", "/root"] {
        if path == Path::new(prefix) || path.starts_with(prefix) {
            return true;
        }
    }
    if let Ok(rel) = path.strip_prefix(&xdg.home) {
        let rel_str = rel.to_string_lossy();
        for &sensitive in SENSITIVE_HOME_DIRS {
            if rel_str == sensitive || rel.starts_with(sensitive) {
                if sensitive == ".cache" || sensitive == ".local" || sensitive == ".local/share" || sensitive == ".config" {
                    if rel_str == sensitive {
                        return true;
                    }
                } else {
                    return true;
                }
            }
        }
        let mut comps = rel.components();
        if let Some(first) = comps.next() {
            let first_str = first.as_os_str().to_string_lossy();
            if is_agent_container_name(&first_str) {
                let Some(second) = comps.next() else {
                    return true;
                };
                let second_lower = second.as_os_str().to_string_lossy().to_ascii_lowercase();
                if PROTECTED_AGENT_FILES.contains(&second_lower.as_str())
                    || PROTECTED_AGENT_SUBDIRS.contains(&second_lower.as_str())
                {
                    return true;
                }
                if second_lower == "userdata" && comps.next().is_none() {
                    return true;
                }
            }
        }
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if PROTECTED_AGENT_FILES.contains(&lower.as_str()) && is_inside_agent_dir(path, &xdg.home) {
            return true;
        }
    }
    false
}

fn is_inside_agent_dir(path: &Path, home: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(home) else {
        return false;
    };
    let Some(first) = rel.components().next() else {
        return false;
    };
    is_agent_container_name(&first.as_os_str().to_string_lossy())
}

pub fn is_llm_cache_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if LLM_CACHE_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    if lower.ends_with(".log")
        && (lower.contains("agent")
            || lower.contains("gate")
            || lower.contains("prepush")
            || lower.contains("precommit")
            || lower.contains("build")
            || lower.contains("check")
            || lower.contains("test"))
    {
        return true;
    }
    false
}

pub fn category_for_top_home_entry(path: &Path, xdg: &XdgDirs) -> Category {
    if path == xdg.trash_files || path.starts_with(&xdg.trash_files) {
        return Category::Trash;
    }
    if path == xdg.downloads || path.starts_with(&xdg.downloads) {
        return Category::Downloads;
    }
    if path.starts_with(&xdg.cache) {
        if let Ok(rel) = path.strip_prefix(&xdg.cache)
            && let Some(first) = rel.components().next()
            && is_llm_cache_entry(&first.as_os_str().to_string_lossy())
        {
            return Category::Llm;
        }
        return Category::Caches;
    }
    if let Ok(rel) = path.strip_prefix(&xdg.home) {
        let rel_str = rel.to_string_lossy();
        if let Some(first) = rel.components().next() {
            let first_str = first.as_os_str().to_string_lossy();
            if is_agent_container_name(&first_str) {
                return Category::Llm;
            }
            if first_str == ".npm" {
                return Category::Caches;
            }
            if DEV_HOME_DIRS.contains(&first_str.as_ref())
                || DEV_HOME_DIRS.iter().any(|d| rel_str == *d || rel.starts_with(d))
            {
                return Category::Dev;
            }
        }
        if rel_str == ".local/share/pnpm"
            || rel_str == ".local/share/uv"
            || rel_str == ".local/share/vitest"
        {
            return Category::Caches;
        }
        if rel_str == ".local/share/opencode" || rel_str == ".local/share/superwhisper" {
            return Category::Llm;
        }
    }
    if path.starts_with(&xdg.data) || path.starts_with(&xdg.config) {
        return Category::Apps;
    }
    Category::Home
}

pub fn classify_path(
    path: &Path,
    is_dir: bool,
    is_symlink: bool,
    mtime_secs: i64,
    now_secs: i64,
    xdg: &XdgDirs,
) -> Classification {
    let path_str = path.to_string_lossy();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let lower = name.to_ascii_lowercase();

    if let Some(reason) = system_reason(&path_str) {
        return Classification {
            verdict: Verdict::System,
            reason: reason.to_string(),
        };
    }

    if is_protected(path, xdg) {
        let reason = if is_inside_agent_dir(path, &xdg.home) {
            "agent config, credentials or skills · kept safe"
        } else if path_str.contains(".ssh") || path_str.contains(".gnupg") || path_str.contains("keyrings") {
            "keys & credentials · never deleted"
        } else if path_str.contains("chromium") || path_str.contains("mozilla") || path_str.contains("google-chrome") {
            "browser profile · kept safe"
        } else if is_agent_container_name(name) {
            "agent home · open to clean sessions & scratch inside"
        } else {
            "protected folder · open to inspect items inside"
        };
        return Classification {
            verdict: Verdict::Protected,
            reason: reason.to_string(),
        };
    }

    if is_symlink && is_inside_agent_dir(path, &xdg.home) {
        return Classification {
            verdict: Verdict::Protected,
            reason: "agent config symlink · kept safe".to_string(),
        };
    }

    if path.starts_with(&xdg.trash_files) {
        return Classification {
            verdict: Verdict::Junk,
            reason: "in Trash · permanent delete frees space now".to_string(),
        };
    }

    if let Some(llm) = classify_llm(path, is_dir, xdg) {
        return llm;
    }

    if let Some(cache) = classify_cache(path, &lower, xdg) {
        return cache;
    }

    if lower == "node_modules" && is_dir {
        return Classification {
            verdict: Verdict::Junk,
            reason: "JS dependencies · rebuilds with npm/pnpm/bun install".to_string(),
        };
    }
    if lower == "target" && is_dir && is_rust_target(path) {
        return Classification {
            verdict: Verdict::Junk,
            reason: "Rust build artifacts · rebuilds with cargo build".to_string(),
        };
    }
    if BUILD_CACHE_NAMES.contains(&lower.as_str()) && is_dir {
        return Classification {
            verdict: Verdict::Junk,
            reason: "build cache · regenerates on next build".to_string(),
        };
    }
    if (lower == ".venv" || lower == "venv") && is_dir {
        return Classification {
            verdict: Verdict::Unused,
            reason: "Python virtualenv · recreate with uv/pip".to_string(),
        };
    }
    if matches!(lower.as_str(), "dist" | "build" | "out") && is_dir && path.parent().is_some_and(|p| p != xdg.home) {
        return Classification {
            verdict: Verdict::Unused,
            reason: "build output · rebuilds from source".to_string(),
        };
    }

    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let ext_l = ext.to_ascii_lowercase();
        if INSTALLER_EXTS.contains(&ext_l.as_str()) {
            return Classification {
                verdict: Verdict::Junk,
                reason: "installer image · not needed after install".to_string(),
            };
        }
        if ARCHIVE_EXTS.contains(&ext_l.as_str()) && path.starts_with(&xdg.downloads) {
            return Classification {
                verdict: Verdict::Unused,
                reason: "downloaded archive".to_string(),
            };
        }
    }

    if path_str.contains("/.docker") {
        return Classification {
            verdict: Verdict::System,
            reason: "Docker data · shrink with docker system prune".to_string(),
        };
    }

    if mtime_secs > 0 && now_secs > 0 {
        let age_secs = now_secs.saturating_sub(mtime_secs);
        if age_secs > 180 * DAY_SECS && path.starts_with(&xdg.downloads) {
            return Classification {
                verdict: Verdict::Unused,
                reason: "stale download (6+ months untouched)".to_string(),
            };
        }
        if age_secs > 365 * DAY_SECS {
            return Classification {
                verdict: Verdict::Unused,
                reason: "untouched for over a year".to_string(),
            };
        }
    }

    Classification {
        verdict: Verdict::Yours,
        reason: String::new(),
    }
}

fn classify_llm(path: &Path, is_dir: bool, xdg: &XdgDirs) -> Option<Classification> {
    if let Ok(rel) = path.strip_prefix(&xdg.cache) {
        let first = rel.components().next()?.as_os_str().to_string_lossy();
        let lower = first.to_ascii_lowercase();
        if lower.starts_with("agent-scratch") || lower.starts_with("agent-") {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "agent scratch & logs · safe to delete".to_string(),
            });
        }
        if lower.starts_with("claude-") {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "Claude CLI cache & temp files · regenerates".to_string(),
            });
        }
        if lower.starts_with("cursor-") {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "Cursor compile cache · regenerates".to_string(),
            });
        }
        if lower == "huggingface" || lower == "transformers" || lower == "torch" || lower == "whisper" || lower == "vllm" || lower == "llama.cpp" || lower == "mlx" || lower == "triton" {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "ML/LLM model weights cache · re-downloads on demand".to_string(),
            });
        }
        if lower == "ms-playwright" || lower == "puppeteer" || lower == "chromium-headless" {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "headless browser cache for agents/tests · re-installs".to_string(),
            });
        }
        if lower == "lm-rig" || lower == "qui-rig" || lower == "qui-mutation" || lower == "papercut" || lower.starts_with("command-guard-test.") {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "agent test rig / temp artifact · safe to delete".to_string(),
            });
        }
        if is_llm_cache_entry(&first) {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "agent/build log or LLM cache · safe to delete".to_string(),
            });
        }
    }

    let rel = path.strip_prefix(&xdg.home).ok()?;
    let mut comps = rel.components();
    let first = comps.next()?.as_os_str().to_string_lossy();
    let second = comps.next().map(|c| c.as_os_str().to_string_lossy().into_owned());

    if first == ".ollama" {
        if second.as_deref() == Some("models") || path.to_string_lossy().contains("/.ollama/models") {
            return Some(Classification {
                verdict: Verdict::System,
                reason: "Ollama models · remove cleanly with `ollama rm`".to_string(),
            });
        }
        return Some(Classification {
            verdict: Verdict::Llm,
            reason: "Ollama runtime data".to_string(),
        });
    }

    if first == ".claude" || first.starts_with(".claude-") {
        let s = second.as_deref()?.to_ascii_lowercase();
        if matches!(
            s.as_str(),
            "projects" | "session-env" | "sessions" | "shell-snapshots" | "backups" | "cache" | "debug" | "todos" | "file-history" | "paste-cache" | "statsig" | "telemetry"
        ) {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "Claude Code session transcripts, snapshots or cache".to_string(),
            });
        }
        if s.starts_with(".claude.json.tmp") {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "stale Claude temp file · safe to delete".to_string(),
            });
        }
    }

    if first.starts_with(".claude.json.tmp") {
        return Some(Classification {
            verdict: Verdict::Llm,
            reason: "stale Claude temp file · safe to delete".to_string(),
        });
    }

    if first == ".codex" {
        let s = second.as_deref()?.to_ascii_lowercase();
        if matches!(
            s.as_str(),
            "archived_sessions" | "sessions" | "cache" | "tmp" | "log" | "shell_snapshots"
        ) || (s.starts_with("logs_") && s.ends_with(".sqlite"))
            || (s.starts_with("thread_history_") && s.ends_with(".sqlite"))
            || s == "models_cache.json"
        {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "Codex sessions, logs or cache · safe to prune".to_string(),
            });
        }
    }

    if first == ".t3" {
        let s = second.as_deref()?.to_ascii_lowercase();
        if s == "scratch" {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "T3 Code scratch workspaces · safe to clear old ones".to_string(),
            });
        }
        if s == "caches" {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "T3 Code cache · rebuilds automatically".to_string(),
            });
        }
        if s == "worktrees" {
            return Some(Classification {
                verdict: Verdict::Unused,
                reason: "T3 Code git worktrees · remove finished ones with git worktree remove".to_string(),
            });
        }
        if s == "userdata" {
            let p_str = path.to_string_lossy();
            if p_str.contains("/brain/") || p_str.ends_with("/brain") || p_str.contains("/logs") || p_str.contains("/scratch") {
                return Some(Classification {
                    verdict: Verdict::Llm,
                    reason: "T3 Code agent conversation logs & artifacts".to_string(),
                });
            }
        }
    }

    if first == ".gemini" {
        let s = second.as_deref()?.to_ascii_lowercase();
        if s == "tmp" || s == "cache" || s == "logs" || (s == "antigravity-cli" && is_dir) {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "Gemini / Antigravity CLI state & logs".to_string(),
            });
        }
    }

    if first == ".grok" {
        let s = second.as_deref()?.to_ascii_lowercase();
        if matches!(s.as_str(), "downloads" | "bundled" | "logs" | "cache") {
            return Some(Classification {
                verdict: Verdict::Llm,
                reason: "Grok CLI downloads or bundled cache".to_string(),
            });
        }
    }

    if first == ".lmstudio" && second.as_deref() == Some("models") {
        return Some(Classification {
            verdict: Verdict::Llm,
            reason: "LM Studio local model weights".to_string(),
        });
    }

    if first == ".cursor" || first == ".windsurf" || first == ".hermes" || first == ".pi" {
        if let Some(s) = second.as_deref() {
            let sl = s.to_ascii_lowercase();
            if matches!(sl.as_str(), "cache" | "cacheddata" | "logs" | "tmp" | "sessions" | "extensions") {
                return Some(Classification {
                    verdict: Verdict::Llm,
                    reason: "AI editor/agent cache or logs".to_string(),
                });
            }
        }
    }

    None
}

fn classify_cache(path: &Path, lower: &str, xdg: &XdgDirs) -> Option<Classification> {
    if path.starts_with(&xdg.cache) {
        let reason = match lower {
            "go-build" | "go-mod" => "Go build/module cache · rebuilds automatically",
            "uv" | "pip" => "Python package cache · safe to clear",
            "pnpm" | "bun" | ".bun" | "yarn" | "npm" | "node-compile-cache" => "JS runtime/package cache · rebuilds automatically",
            "mesa_shader_cache" | "mesa_shader_cache_db" | "nvidia" => "GPU shader cache · rebuilds on launch",
            "chromium" | "mozilla" | "google-chrome" | "bravesoftware" | "vivaldi" => "browser cache · safe to clear",
            "golangci-lint" | "staticcheck" | "goimports" | "tree-sitter" | "prek" | "mise" | "starship" => "dev tool cache · rebuilds on demand",
            "zed" | "nvim" => "editor cache · rebuilds on launch",
            "fontconfig" | "gtk-3.0" | "glycin" | "imagemagick" => "desktop/graphics cache · safe to clear",
            _ if lower.ends_with("-target") => "redirected Rust target cache · rebuilds with cargo",
            _ if lower.ends_with(".log") || lower.ends_with(".bak") || lower.starts_with("tmp.") => "stale log or temp file in ~/.cache",
            _ => "cache · apps rebuild it when needed",
        };
        return Some(Classification {
            verdict: Verdict::Cache,
            reason: reason.to_string(),
        });
    }

    if let Ok(rel) = path.strip_prefix(&xdg.home) {
        let s = rel.to_string_lossy();
        if s == ".npm/_cacache" || s == ".npm" {
            return Some(Classification {
                verdict: Verdict::Cache,
                reason: "npm package cache · safe to clear".to_string(),
            });
        }
        if s == ".bun/install/cache" {
            return Some(Classification {
                verdict: Verdict::Cache,
                reason: "bun package cache · safe to clear".to_string(),
            });
        }
        if s == ".cargo/registry/cache" || s == ".cargo/registry/src" || s == ".cargo/git/checkouts" {
            return Some(Classification {
                verdict: Verdict::Cache,
                reason: "Cargo downloaded crate cache · re-fetches on build".to_string(),
            });
        }
        if s == "go/pkg/mod/cache" {
            return Some(Classification {
                verdict: Verdict::Cache,
                reason: "Go module download cache · re-fetches on build".to_string(),
            });
        }
        if s == ".local/share/pnpm/store" || s == ".local/share/uv/cache" || s == ".local/share/vitest" {
            return Some(Classification {
                verdict: Verdict::Cache,
                reason: "package manager store/cache · rebuilds on install".to_string(),
            });
        }
    }

    None
}

fn is_rust_target(path: &Path) -> bool {
    if path.join("CACHEDIR.TAG").exists() || path.join("debug").exists() || path.join("release").exists() {
        return true;
    }
    path.parent().is_some_and(|p| p.join("Cargo.toml").exists())
}

pub fn system_reason(path: &str) -> Option<&'static str> {
    if path.starts_with("/var/cache/pacman") {
        return Some("pacman cache · shrink with `sudo paccache -rk1`");
    }
    if path.starts_with("/var/cache/apt") {
        return Some("apt cache · shrink with `sudo apt clean`");
    }
    if path.starts_with("/var/cache/dnf") || path.starts_with("/var/cache/libdnf5") {
        return Some("dnf cache · shrink with `sudo dnf clean all`");
    }
    if path.starts_with("/var/log/journal") {
        return Some("systemd journal · shrink with `sudo journalctl --vacuum-size=500M`");
    }
    if path.starts_with("/var/lib/systemd/coredump") {
        return Some("crash dumps · inspect with `coredumpctl`");
    }
    if path.starts_with("/var/lib/docker") {
        return Some("Docker images & volumes · shrink with `docker system prune`");
    }
    if path.starts_with("/var/lib/containers") {
        return Some("Podman images · shrink with `podman system prune`");
    }
    if path.starts_with("/var/lib/flatpak") {
        return Some("Flatpak apps · prune with `flatpak uninstall --unused`");
    }
    if path.starts_with("/var/lib/snapd") {
        return Some("Snap packages · remove old revisions with `snap`");
    }
    if path.starts_with("/usr") || path.starts_with("/opt") {
        return Some("installed packages · manage via system package manager");
    }
    if path.starts_with("/boot") {
        return Some("boot & kernel files · managed by OS");
    }
    None
}

pub fn system_hint_targets() -> &'static [&'static str] {
    &[
        "/var/cache/pacman/pkg",
        "/var/cache/apt/archives",
        "/var/cache/dnf",
        "/var/log/journal",
        "/var/lib/systemd/coredump",
        "/var/lib/docker",
        "/var/lib/containers",
        "/var/lib/flatpak",
        "/var/lib/snapd",
        "/opt",
    ]
}
