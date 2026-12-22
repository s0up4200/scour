#![forbid(unsafe_code)]

use scour::classify::{
    HomeBucketPolicy, Protection, QuickCleanPolicy, SystemTier, TraversalPolicy, TraversalScope,
    classify_path, classify_path_with, home_bucket_policy, is_atomic_culprit, is_bulk_mark_safe,
    is_deletable, protection, quick_clean_policy, system_hint_targets, system_reason, system_tier,
    traversal_policy,
};
use scour::delete::{DeleteMode, plan_delete};
use scour::disk::XdgDirs;
use scour::model::{Category, ScanProgress, Verdict};
use scour::preferences::Preferences;
use scour::scanner::{ScanOptions, scan};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const NOW: i64 = 1_750_000_000;
const CREDENTIALS: &str = "keys & credentials · never deleted";
const PRIVATE_APP: &str = "private app data · kept safe";
const BROWSER: &str = "browser profile · kept safe";
const CONTAINER: &str = "protected folder · open to inspect items inside";
const AGENT_HOME: &str = "agent home · open to inspect caches, sessions & scratch inside";
const MODEL_HOME: &str = "local model home · open to inspect models inside";
const AGENT_CONFIG: &str = "agent config, credentials or skills · kept safe";
const AGENT_LINK: &str = "agent config symlink · kept safe";
const MACOS_PRIVACY: &str = "macOS sandbox / TCC-protected data · kept safe";
const TOOL_MANAGED: &str = "installed by a tool or app · remove it with that tool";
const DNF: &str = "dnf cache · shrink with `sudo dnf clean all`";

fn dirs(home: &str, trash_files: &str) -> XdgDirs {
    let home = PathBuf::from(home);
    XdgDirs {
        cache: home.join(".cache"),
        data: home.join(".local/share"),
        config: home.join(".config"),
        trash_files: home.join(trash_files),
        mac_trash: home.join(".Trash"),
        library: home.join("Library"),
        library_caches: home.join("Library/Caches"),
        downloads: home.join("Downloads"),
        home,
    }
}

fn linux(home: &str) -> XdgDirs {
    dirs(home, ".local/share/Trash/files")
}

fn macos(home: &str) -> XdgDirs {
    dirs(home, ".Trash")
}

#[derive(Debug, PartialEq)]
struct Seen {
    verdict: Verdict,
    reason: String,
    bulk: bool,
    quick: QuickCleanPolicy,
}

fn seen(xdg: &XdgDirs, path: &Path, is_dir: bool) -> Seen {
    let c = classify_path(path, is_dir, false, NOW, NOW, xdg);
    Seen {
        bulk: is_bulk_mark_safe(path, c.verdict, xdg, false),
        quick: quick_clean_policy(path, xdg),
        verdict: c.verdict,
        reason: c.reason,
    }
}

fn at(xdg: &XdgDirs, rel: &str) -> PathBuf {
    xdg.home.join(rel)
}

fn scope(depth: usize, browsing: bool) -> TraversalScope<'static> {
    TraversalScope {
        depth,
        exclude: None,
        browsing,
    }
}

fn assert_locked(xdg: &XdgDirs, path: &Path, expected: Protection) {
    assert_eq!(protection(path, xdg, false), expected, "{}", path.display());
    let c = classify_path(path, true, false, NOW, NOW, xdg);
    assert_eq!(
        (c.verdict, c.reason.as_str()),
        (Verdict::Protected, expected.reason().unwrap()),
        "{}",
        path.display()
    );
    assert!(!is_deletable(path, false, xdg, false), "{}", path.display());
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "scour-policy-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(fs::canonicalize(&path).unwrap())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scan_path(path: &Path) -> scour::model::DirTree {
    scan(
        &ScanOptions {
            path: Some(path.to_path_buf()),
            include_system: false,
        },
        Arc::new(ScanProgress::new()),
    )
}

#[test]
fn tool_managed_folders_keep_installed_dependencies_out_of_quick_clean_and_bulk_marks() {
    let xdg = macos("/Users/alice");
    let tool_roots = [
        ".t3/tools",
        ".t3/runtime",
        ".t3/speech",
        "Library/pnpm/global",
        "Library/pnpm/.tools",
        ".local/share/pnpm/global",
        ".nvm",
        ".bun/install/global",
        ".vscode/extensions",
        ".cursor/extensions",
        ".local/share/mise",
        ".local/share/uv/python",
        ".local/share/nvim",
        ".local/share/zed",
        ".rustup/toolchains",
        ".asdf/installs",
        ".volta/tools",
        ".fnm",
        ".local/share/fnm",
        ".config/yarn/global",
        ".local/share/yarn/global",
        ".config/coc/extensions",
        ".local/share/code-server/extensions",
        ".vscode-server",
        ".vscode-server-insiders",
        "Library/Application Support/Code",
        "Library/Application Support/Slack",
    ];
    for root in tool_roots {
        for inner in [
            "",
            "pkg/node_modules",
            "pkg/.next",
            "pkg/.venv",
            "pkg/dist",
            "pkg/.gradle",
        ] {
            let path = at(&xdg, root).join(inner);
            assert_eq!(
                seen(&xdg, &path, true),
                Seen {
                    verdict: Verdict::Yours,
                    reason: TOOL_MANAGED.into(),
                    bulk: false,
                    quick: QuickCleanPolicy::ExcludeSubtree,
                },
                "{}",
                path.display()
            );
        }
        let installer = at(&xdg, root).join("pkg/setup.dmg");
        assert_eq!(
            seen(&xdg, &installer, false).verdict,
            Verdict::Yours,
            "{root}"
        );
    }

    for store in [
        "Library/pnpm/store",
        "Library/pnpm/store/v3/files/00/abc",
        ".local/share/pnpm/store",
        ".local/share/pnpm/store/v3",
        ".bun/install/cache",
        ".local/share/uv/cache",
    ] {
        let s = seen(&xdg, &at(&xdg, store), true);
        assert_eq!(
            (s.verdict, s.bulk, s.quick),
            (
                Verdict::Cache,
                true,
                QuickCleanPolicy::CandidateIfReclaimable
            ),
            "{store}"
        );
    }

    let project = seen(&xdg, &at(&xdg, "projects/app/node_modules"), true);
    assert_eq!(
        (project.verdict, project.bulk, project.quick),
        (
            Verdict::Junk,
            true,
            QuickCleanPolicy::CandidateIfReclaimable
        )
    );
}

#[test]
fn desktop_ai_app_caches_bulk_mark_while_logs_and_vm_bundles_stay_manual() {
    let xdg = macos("/Users/alice");
    let support = at(&xdg, "Library/Application Support");
    for app in [
        "Claude",
        "Cursor",
        "t3code",
        "t3code-nightly",
        "CURSOR",
        "T3Code-Nightly",
    ] {
        for cache in [
            "Cache",
            "Code Cache",
            "CachedData",
            "GPUCache",
            "DawnGraphiteCache",
            "DawnWebGPUCache",
            "gpucache",
            "CODE CACHE",
        ] {
            let dir = support.join(app).join(cache);
            for path in [dir.clone(), dir.join("Cache_Data/f_000001")] {
                let s = seen(&xdg, &path, true);
                assert_eq!(
                    (s.verdict, s.bulk, s.quick),
                    (Verdict::Llm, true, QuickCleanPolicy::CandidateIfReclaimable),
                    "{}",
                    path.display()
                );
            }
            assert_eq!(
                traversal_policy(&dir, &xdg, scope(4, true)),
                TraversalPolicy::OpaqueFastSum,
                "{}",
                dir.display()
            );
        }
        for near_miss in ["CacheStorage", "Cache_Data", "GPUCacheOld"] {
            let path = support.join(app).join(near_miss);
            let s = seen(&xdg, &path, true);
            assert_ne!(s.verdict, Verdict::Llm, "{}", path.display());
            assert!(!s.bulk, "{}", path.display());
        }
        for logs in [
            support.join(app).join("Logs"),
            support.join(app).join("Logs/main.log"),
        ] {
            let s = seen(&xdg, &logs, true);
            assert_eq!(
                (s.verdict, s.bulk, s.quick),
                (Verdict::Llm, false, QuickCleanPolicy::ExcludeSubtree),
                "{}",
                logs.display()
            );
        }
        assert_ne!(
            traversal_policy(&support.join(app).join("Logs"), &xdg, scope(4, true)),
            TraversalPolicy::OpaqueFastSum
        );
        assert_eq!(
            quick_clean_policy(&support.join(app), &xdg),
            QuickCleanPolicy::DescendContainer,
            "{app}"
        );
    }

    let vm = support.join("Claude/vm_bundles");
    for path in [vm.clone(), vm.join("claudevm.bundle/rootfs.img")] {
        let s = seen(&xdg, &path, true);
        assert_eq!(
            (s.verdict, s.bulk, s.quick),
            (Verdict::Unused, false, QuickCleanPolicy::ExcludeSubtree),
            "{}",
            path.display()
        );
    }
    assert_eq!(
        traversal_policy(&vm, &xdg, scope(4, true)),
        TraversalPolicy::OpaqueFastSum
    );
}

#[test]
fn locks_carry_the_reason_of_the_rule_that_matched() {
    for xdg in [macos("/Users/Archie"), linux("/home/zen")] {
        for rel in [
            ".ssh",
            ".ssh/id_ed25519",
            ".gnupg",
            ".aws",
            ".aws/credentials",
            ".kube/config",
            ".age",
            ".password-store",
            ".pki",
            ".local/share/pki",
            ".local/share/keyrings",
            ".npmrc",
            ".cloudflared",
            ".docker/config.json",
            ".config/gh",
            ".config/op",
            ".config/superpowers",
            ".config/1Password",
            ".local/share/opencode/auth.json",
            "Library/Keychains",
            "Library/Keychains/login.keychain-db",
            "Library/Application Support/1Password",
            "Library/Application Support/@trezor",
            "Library/Application Support/Trezor",
            ".claude.json",
            ".claude.json.backup.1234",
        ] {
            assert_locked(
                &xdg,
                &at(&xdg, rel),
                Protection::EntireSubtree {
                    reason: CREDENTIALS,
                },
            );
        }
        for rel in [
            "Library/Application Support/Signal",
            "Library/Application Support/Proton Mail/Local Storage",
        ] {
            assert_locked(
                &xdg,
                &at(&xdg, rel),
                Protection::EntireSubtree {
                    reason: PRIVATE_APP,
                },
            );
        }
        for rel in [
            ".config/chromium",
            ".config/google-chrome/Default",
            ".mozilla",
            "Library/Safari",
            "Library/Application Support/Google/Chrome",
            "Library/Application Support/Arc",
            "Library/Application Support/zen",
        ] {
            assert_locked(
                &xdg,
                &at(&xdg, rel),
                Protection::EntireSubtree { reason: BROWSER },
            );
        }
        for rel in [
            "",
            ".cache",
            ".config",
            ".local",
            ".local/share",
            "Downloads",
            "Library",
            "Library/Caches",
            "Library/Application Support",
            "Library/Preferences",
        ] {
            assert_locked(
                &xdg,
                &at(&xdg, rel),
                Protection::ExactContainerOnly { reason: CONTAINER },
            );
        }
        for rel in [
            ".claude",
            ".codex",
            ".t3",
            ".cursor",
            ".agents",
            ".claude-work",
        ] {
            assert_locked(
                &xdg,
                &at(&xdg, rel),
                Protection::ExactContainerOnly { reason: AGENT_HOME },
            );
        }
        for rel in [".ollama", ".lmstudio"] {
            assert_locked(
                &xdg,
                &at(&xdg, rel),
                Protection::ExactContainerOnly { reason: MODEL_HOME },
            );
        }
        for rel in [
            ".claude/.credentials.json",
            ".claude/settings.json",
            ".claude/CLAUDE.md",
            ".claude/skills/review/SKILL.md",
            ".codex/auth.json",
            ".codex/AGENTS.md",
            ".t3/statev2.sqlite",
            ".t3/service.env",
            ".t3/userdata/settings.json",
            ".gemini/oauth_creds.json",
            ".grok/auth.json",
            ".cursor/skills-cursor",
            ".pi/agent/settings.json",
            ".pi/Agent/auth.json",
            ".t3/USERDATA/statev2.sqlite",
            ".t3/UserData/settings.json",
            ".pi/agent/skills/omarchy",
            ".pi/agent/extensions/omarchy",
        ] {
            assert_locked(
                &xdg,
                &at(&xdg, rel),
                Protection::EntireSubtree {
                    reason: AGENT_CONFIG,
                },
            );
        }
        for rel in [
            ".config/foo",
            ".cache/go-build",
            "Library/Preferences/com.example.plist",
            ".claude/projects",
            "Documents/Archive",
        ] {
            assert_eq!(
                protection(&at(&xdg, rel), &xdg, false),
                Protection::Unprotected,
                "{rel}"
            );
        }
    }
}

#[test]
fn system_paths_share_one_table_for_reasons_locks_overrides_and_hints() {
    let xdg = linux("/home/tester");
    for hard in [
        "/",
        "/etc",
        "/etc/app",
        "/boot/efi",
        "/var",
        "/var/",
        "/usr",
        "/usr/.",
        "/opt",
        "/System/Library",
        "/private/etc/hosts",
        "/var/folders",
        "/home",
    ] {
        assert_eq!(
            system_tier(Path::new(hard)),
            Some(SystemTier::HardProtected),
            "{hard}"
        );
    }
    for overridable in [
        "/usr/bin",
        "/usr/local/src",
        "/var/lib/docker",
        "/var/cache/libdnf5",
        "/opt/homebrew",
        "/Library/Caches",
        "/nix/store",
        "/Applications/Firefox.app",
        "/root/.ssh",
        "/private/var/vm",
    ] {
        assert_eq!(
            system_tier(Path::new(overridable)),
            Some(SystemTier::Overridable),
            "{overridable}"
        );
    }
    for free in [
        "/var/folders/ab/cd/T",
        "/private/var/folders/x",
        "/opt/git",
        "/private/tmp/scour-test",
        "/usr2/repo",
        "/bootleg",
        "/home/tester",
        "/Users/alice",
    ] {
        assert_eq!(system_tier(Path::new(free)), None, "{free}");
        assert_eq!(
            protection(Path::new(free), &xdg, false).is_locked(),
            free == "/home/tester",
            "{free}"
        );
    }

    for (path, verdict) in [
        ("/opt", Verdict::System),
        ("/opt/homebrew", Verdict::System),
        ("/opt/homebrew/Cellar/git", Verdict::System),
        ("/usr/bin", Verdict::System),
        ("/var/cache/pacman/pkg", Verdict::System),
        ("/var/cache/libdnf5/repo.solv", Verdict::System),
        ("/etc/fstab", Verdict::Protected),
        ("/Applications/Safari.app", Verdict::Protected),
        ("/Library/Application Support/Arc", Verdict::Protected),
    ] {
        let p = Path::new(path);
        assert!(protection(p, &xdg, false).is_locked(), "{path}");
        assert_eq!(
            classify_path(p, true, false, NOW, NOW, &xdg).verdict,
            verdict,
            "{path}"
        );
        assert!(!is_deletable(p, false, &xdg, false), "{path}");
    }
    assert_eq!(
        protection(Path::new("/opt"), &xdg, false),
        Protection::ExactContainerOnly {
            reason: "installed packages · manage via system package manager"
        }
    );
    assert_eq!(
        protection(Path::new("/var/cache/libdnf5"), &xdg, false),
        Protection::EntireSubtree { reason: DNF }
    );
    assert_ne!(
        classify_path(
            Path::new("/Applications/Safari.app"),
            true,
            false,
            NOW,
            NOW,
            &xdg
        )
        .reason,
        BROWSER
    );

    let opt_repo = Path::new("/opt/git/repo");
    assert_eq!(
        classify_path(opt_repo, true, false, NOW, NOW, &xdg).verdict,
        Verdict::Yours
    );
    for boundary in [
        "/opt/git/repo/node_modules",
        "/usr2/repo/node_modules",
        "/bootleg/repo/node_modules",
    ] {
        let p = Path::new(boundary);
        assert!(!protection(p, &xdg, false).is_locked(), "{boundary}");
        let c = classify_path(p, true, false, NOW, NOW, &xdg);
        assert_eq!(c.verdict, Verdict::Junk, "{boundary}");
        assert!(is_bulk_mark_safe(p, c.verdict, &xdg, false), "{boundary}");
    }

    let dnf = Path::new("/var/cache/libdnf5/repo");
    assert_eq!(protection(dnf, &xdg, true), Protection::Unprotected);
    assert_eq!(
        classify_path_with(dnf, true, false, NOW, NOW, &xdg, true).verdict,
        Verdict::Yours
    );
    assert!(is_deletable(dnf, false, &xdg, true));
    let etc = Path::new("/etc/app");
    assert!(protection(etc, &xdg, true).is_locked());
    assert!(!is_deletable(etc, false, &xdg, true));

    assert_eq!(system_reason("/var/cache/libdnf5"), Some(DNF));
    assert_eq!(system_reason("/var/cache/dnf"), Some(DNF));
    assert_eq!(system_reason("/var/folders/x"), None);
    let targets = system_hint_targets();
    for target in targets {
        assert!(system_reason(target).is_some(), "{target}");
        assert!(system_tier(Path::new(target)).is_some(), "{target}");
    }
    if cfg!(target_os = "macos") {
        assert!(targets.contains(&"/opt/homebrew"));
        assert!(!targets.contains(&"/var/cache/libdnf5"));
    } else {
        assert!(targets.contains(&"/var/cache/libdnf5"));
        assert!(targets.contains(&"/var/cache/dnf"));
        assert!(targets.contains(&"/opt"));
        assert!(!targets.contains(&"/opt/homebrew"));
    }
}

#[test]
fn not_system_validation_rejects_hard_protected_roots_only() {
    let tmp = TempDir::new("not-system-tiers");
    let home = tmp.0.join("home");
    fs::create_dir_all(&home).unwrap();
    let config = tmp.0.join("config.toml");
    for rejected in [
        "/",
        "/var",
        "/opt",
        "/usr",
        "/etc/app",
        "/boot/efi",
        "/System/Library",
        "/var/folders",
    ] {
        fs::write(&config, format!("not_system = [{rejected:?}]\n")).unwrap();
        assert!(Preferences::load(&config, &home).is_err(), "{rejected}");
    }
    for accepted in [
        "/var/git",
        "/usr/local/src",
        "/opt/homebrew/var",
        "/var/cache/libdnf5",
        "/var/folders/ab",
    ] {
        fs::write(&config, format!("not_system = [{accepted:?}]\n")).unwrap();
        assert!(Preferences::load(&config, &home).is_ok(), "{accepted}");
    }
}

#[test]
fn photos_libraries_are_never_opened_wherever_they_live() {
    let xdg = macos("/Users/alice");
    for path in [
        at(&xdg, "Pictures/Photos Library.photoslibrary"),
        at(&xdg, "Pictures/Photos Library.photoslibrary/database"),
        PathBuf::from("/Volumes/External/Photos Library.photoslibrary"),
        PathBuf::from("/Volumes/External/Archive/Old.PHOTOSLIBRARY/originals"),
    ] {
        for depth in [0, 1, 3] {
            assert_eq!(
                traversal_policy(&path, &xdg, scope(depth, true)),
                TraversalPolicy::SkipTcc,
                "{}",
                path.display()
            );
        }
        assert_eq!(
            protection(&path, &xdg, false),
            Protection::EntireSubtree {
                reason: MACOS_PRIVACY
            },
            "{}",
            path.display()
        );
        assert_eq!(
            quick_clean_policy(&path, &xdg),
            QuickCleanPolicy::ExcludeSubtree
        );
    }
    for rel in [
        "Library/Containers",
        "Library/Group Containers/group.com.apple.notes",
        "Library/Safari",
        "Library/Caches/Safari",
        "Library/Application Support/AddressBook",
        "Library/Developer/CoreDevice",
    ] {
        assert_eq!(
            traversal_policy(&at(&xdg, rel), &xdg, scope(2, true)),
            TraversalPolicy::SkipTcc,
            "{rel}"
        );
    }
    for path in [
        at(&xdg, "Library/Caches"),
        at(&xdg, "Library/Caches/go-build"),
        PathBuf::from("/Volumes/External/photos"),
    ] {
        assert_ne!(
            traversal_policy(&path, &xdg, scope(2, true)),
            TraversalPolicy::SkipTcc,
            "{}",
            path.display()
        );
    }
}

#[test]
fn home_level_build_caches_and_npm_stay_whole_while_their_caches_clean() {
    let xdg = linux("/home/alice");
    for rel in [".gradle", ".expo", ".next"] {
        let s = seen(&xdg, &at(&xdg, rel), true);
        assert_ne!(s.verdict, Verdict::Junk, "{rel}");
        assert!(!s.bulk, "{rel}");
        let inside = seen(&xdg, &at(&xdg, "projects/app").join(rel), true);
        assert_eq!(
            (inside.verdict, inside.bulk),
            (Verdict::Junk, true),
            "{rel}"
        );
    }
    let gradle_props = seen(&xdg, &at(&xdg, ".gradle/gradle.properties"), false);
    assert!(!gradle_props.bulk);

    let npm = seen(&xdg, &at(&xdg, ".npm"), true);
    assert_eq!(
        (npm.verdict, npm.bulk, npm.quick),
        (Verdict::Yours, false, QuickCleanPolicy::DescendContainer)
    );
    let npm_reason = npm.reason;
    for rel in [".npm/_cacache", ".npm/_cacache/content-v2/sha512/ab"] {
        let s = seen(&xdg, &at(&xdg, rel), true);
        assert_eq!(
            (s.verdict, s.bulk, s.quick),
            (
                Verdict::Cache,
                true,
                QuickCleanPolicy::CandidateIfReclaimable
            ),
            "{rel}"
        );
    }
    let stale_npm = classify_path(&at(&xdg, ".npm"), true, false, 0, NOW, &xdg);
    assert_eq!(
        (stale_npm.verdict, stale_npm.reason.as_str()),
        (Verdict::Yours, npm_reason.as_str())
    );
    for rel in [
        ".npm/_logs",
        ".npm/_npx/42c4/node_modules",
        ".npm/_npx/42c4/node_modules/typescript",
    ] {
        let s = seen(&xdg, &at(&xdg, rel), true);
        assert_eq!(
            (s.verdict, s.bulk, s.quick),
            (Verdict::Yours, false, QuickCleanPolicy::ExcludeSubtree),
            "{rel}"
        );
        assert_ne!(s.reason, npm_reason, "{rel}");
    }
}

#[test]
fn files_inside_leaf_cache_folders_inherit_the_folder_rule() {
    let xdg = macos("/Users/alice");
    for (leaf, verdict) in [
        ("Library/Developer/Xcode/DerivedData", Verdict::Junk),
        ("Library/Application Support/Claude/Cache", Verdict::Llm),
        (".cargo/registry/cache", Verdict::Cache),
        (".cargo/git/checkouts", Verdict::Cache),
        ("go/pkg/mod/cache", Verdict::Cache),
        ("Library/pnpm/store", Verdict::Cache),
        (".local/share/pnpm/store", Verdict::Cache),
        (".codex/cache", Verdict::Llm),
        (".claude/cache", Verdict::Llm),
        (".t3/caches", Verdict::Llm),
        ("Library/Caches/Homebrew", Verdict::Cache),
        (".cache/huggingface/hub", Verdict::Llm),
    ] {
        let root = seen(&xdg, &at(&xdg, leaf), true);
        assert_eq!((root.verdict, root.bulk), (verdict, true), "{leaf}");
        for inner in [
            "App-abc/Build/Intermediates",
            "index.crates.io-1949cf8c6b5b557f/serde-1.0.0.crate",
        ] {
            let path = at(&xdg, leaf).join(inner);
            let s = seen(&xdg, &path, !inner.ends_with(".crate"));
            assert_eq!(
                (s.verdict, s.reason, s.bulk),
                (verdict, root.reason.clone(), true),
                "{}",
                path.display()
            );
        }
    }
}

#[test]
fn rules_anchor_to_xdg_folders_and_home_instead_of_matching_names() {
    let mut xdg = linux("/home/alice");
    xdg.config = PathBuf::from("/srv/alice-config");
    xdg.data = PathBuf::from("/srv/alice-data");
    xdg.trash_files = xdg.data.join("Trash/files");
    for path in [
        "/srv/alice-config/gh",
        "/srv/alice-config/op/config.json",
        "/srv/alice-data/keyrings",
        "/srv/alice-data/opencode/auth.json",
    ] {
        assert_locked(
            &xdg,
            Path::new(path),
            Protection::EntireSubtree {
                reason: CREDENTIALS,
            },
        );
    }
    assert_locked(
        &xdg,
        Path::new("/srv/alice-config/chromium"),
        Protection::EntireSubtree { reason: BROWSER },
    );
    for rel in [
        ".config/gh",
        ".config/gh/hosts.yml",
        ".local/share/keyrings/login.keyring",
        ".local/share/opencode/auth.json",
    ] {
        assert_locked(
            &xdg,
            &at(&xdg, rel),
            Protection::EntireSubtree {
                reason: CREDENTIALS,
            },
        );
    }
    let mut slashed = linux("/home/alice");
    slashed.home = PathBuf::from("/home/alice/");
    for xdg in [linux("/home/alice"), slashed] {
        for path in [
            "/home/alice/.ssh",
            "/home/alice//.ssh/id_ed25519",
            "/home/alice/./.aws/credentials",
            "/home/alice/.config/gh/",
        ] {
            assert_locked(
                &xdg,
                Path::new(path),
                Protection::EntireSubtree {
                    reason: CREDENTIALS,
                },
            );
        }
    }
    let mut cache_in_config = linux("/home/alice");
    cache_in_config.cache = at(&cache_in_config, ".config");
    let gh = at(&cache_in_config, ".config/gh");
    assert_locked(
        &cache_in_config,
        &gh,
        Protection::EntireSubtree {
            reason: CREDENTIALS,
        },
    );
    assert!(!is_bulk_mark_safe(
        &gh,
        Verdict::Cache,
        &cache_in_config,
        false
    ));
    let store = seen(&xdg, Path::new("/srv/alice-data/pnpm/store"), true);
    assert_eq!((store.verdict, store.bulk), (Verdict::Cache, true));
    let vitest = seen(&xdg, Path::new("/srv/alice-data/vitest"), true);
    assert_eq!((vitest.verdict, vitest.bulk), (Verdict::Cache, true));
    for tool in [
        "/srv/alice-data/pnpm/global/5/node_modules",
        "/srv/alice-data/uv/python/cpython-3.12/lib",
        "/srv/alice-data/mise/installs/node/node_modules",
        "/srv/alice-data/zed/node/node_modules",
    ] {
        assert_eq!(
            seen(&xdg, Path::new(tool), true).reason,
            TOOL_MANAGED,
            "{tool}"
        );
    }
    let home_pnpm = seen(
        &xdg,
        &at(&xdg, ".local/share/pnpm/global/5/node_modules"),
        true,
    );
    assert_eq!(home_pnpm.verdict, Verdict::Junk);

    let xdg = linux("/home/alice");
    let docker = seen(&xdg, &at(&xdg, ".docker"), true);
    assert_eq!(docker.verdict, Verdict::System);
    assert_eq!(
        seen(&xdg, &at(&xdg, ".docker/buildx/instances"), true).verdict,
        Verdict::System
    );
    for repo_local in [
        "projects/app/.docker",
        "projects/app/.docker/compose.yml",
        "projects/app/.dockerignore",
    ] {
        assert_eq!(
            seen(&xdg, &at(&xdg, repo_local), false).verdict,
            Verdict::Yours,
            "{repo_local}"
        );
    }

    let t3_logs = "T3 Code agent conversation logs & artifacts";
    for rel in [
        ".t3/userdata/logs",
        ".t3/userdata/logs/server.log",
        ".t3/userdata/providers/codex/brain/x.md",
    ] {
        let s = seen(&xdg, &at(&xdg, rel), true);
        assert_eq!(
            (s.verdict, s.reason.as_str()),
            (Verdict::Llm, t3_logs),
            "{rel}"
        );
    }
    for rel in [
        ".t3/userdata/logs-backup",
        ".t3/userdata/logs-backup/old.log",
        ".t3/userdata/attachments/logs.txt",
    ] {
        assert_ne!(
            seen(&xdg, &at(&xdg, rel), true).verdict,
            Verdict::Llm,
            "{rel}"
        );
    }

    for rel in [
        "projects/app/.claude",
        "projects/app/.cursor",
        "projects/app/.codex",
        "projects/app/.agents",
    ] {
        let path = at(&xdg, rel);
        assert_eq!(
            protection(&path, &xdg, false),
            Protection::Unprotected,
            "{rel}"
        );
        assert_eq!(
            quick_clean_policy(&path, &xdg),
            QuickCleanPolicy::CandidateIfReclaimable,
            "{rel}"
        );
        assert_eq!(
            traversal_policy(&path, &xdg, scope(3, true)),
            TraversalPolicy::Normal,
            "{rel}"
        );
        let settings = path.join("settings.json");
        assert_eq!(
            protection(&settings, &xdg, false),
            Protection::Unprotected,
            "{rel}"
        );
    }
    assert_eq!(
        quick_clean_policy(&at(&xdg, ".claude"), &xdg),
        QuickCleanPolicy::DescendContainer
    );
    assert_eq!(
        traversal_policy(&at(&xdg, ".claude"), &xdg, scope(1, true)),
        TraversalPolicy::KeepAllFiles
    );
}

#[test]
fn agent_credentials_lock_at_the_agent_root_but_not_inside_scratch_or_worktrees() {
    let xdg = linux("/home/alice");
    for rel in [
        ".t3/scratch/qui/config.json",
        ".t3/scratch/qui/settings.json",
        ".t3/scratch/qui/CLAUDE.md",
        ".t3/scratch/qui/AGENTS.md",
        ".t3/worktrees/qui/t3-1/AGENTS.md",
        ".t3/worktrees/qui/t3-1/.claude/settings.json",
        ".claude/projects/-home-alice-qui/settings.json",
        ".codex/worktrees/abc/config.toml",
        ".t3/caches/repo/auth.json",
    ] {
        let path = at(&xdg, rel);
        assert_eq!(
            protection(&path, &xdg, false),
            Protection::Unprotected,
            "{rel}"
        );
        for is_symlink in [false, true] {
            let c = classify_path(&path, false, is_symlink, NOW, NOW, &xdg);
            assert!(c.verdict.is_deletable(), "{rel}");
            assert!(is_deletable(&path, is_symlink, &xdg, false), "{rel}");
        }
    }
    let bin = at(&xdg, ".t3/scratch/qui/node_modules/.bin/tsc");
    assert_eq!(
        classify_path(&bin, false, true, NOW, NOW, &xdg).verdict,
        Verdict::Llm
    );

    for rel in [
        ".claude/CLAUDE.md",
        ".claude/commands",
        ".codex/rules",
        ".t3/userdata/browser",
        ".pi/agent/extensions",
    ] {
        let path = at(&xdg, rel);
        let c = classify_path(&path, false, true, NOW, NOW, &xdg);
        assert_eq!(c.verdict, Verdict::Protected, "{rel}");
        assert!(!is_deletable(&path, true, &xdg, false), "{rel}");
    }
    let link = classify_path(&at(&xdg, ".claude/commands"), false, true, NOW, NOW, &xdg);
    assert_eq!(link.reason, AGENT_LINK);
    assert_ne!(
        classify_path(
            &at(&xdg, ".claude/commands/review.md"),
            false,
            true,
            NOW,
            NOW,
            &xdg
        )
        .verdict,
        Verdict::Protected
    );
}

#[test]
fn agent_session_and_cache_rules_keep_their_bulk_mark_split() {
    let xdg = linux("/fake/home/alice");
    for (rel, bulk) in [
        (".cache/agent-scratch", false),
        (".cache/AGENT-scratch/nested", false),
        (".cache/claude-cli-nodejs", true),
        (".cache/huggingface/hub", true),
        (".cache/ms-playwright", true),
        (".cache/codex-runtimes", true),
        (".cache/t3code-updater", true),
        (".claude/projects", false),
        (".claude/session-env", false),
        (".claude-2/backups", false),
        (".codex/archived_sessions", false),
        (".codex/logs_2.sqlite", false),
        (".codex/.tmp", true),
        (".claude.json.tmp.1234", true),
        (".t3/scratch", false),
        (".t3/caches", true),
        (".grok/downloads", false),
        (".vibetunnel/log.txt", false),
    ] {
        let s = seen(&xdg, &at(&xdg, rel), true);
        assert_eq!((s.verdict, s.bulk), (Verdict::Llm, bulk), "{rel}");
    }
    for rel in [
        ".t3/worktrees",
        ".t3/worktrees/qui/wt-1",
        ".codex/worktrees",
    ] {
        let s = seen(&xdg, &at(&xdg, rel), true);
        assert_eq!((s.verdict, s.bulk), (Verdict::Unused, false), "{rel}");
    }
    for rel in [".cache/go-build", ".cache/uv", ".cache/mesa_shader_cache"] {
        let s = seen(&xdg, &at(&xdg, rel), true);
        assert_eq!((s.verdict, s.bulk), (Verdict::Cache, true), "{rel}");
    }
    let trashed = seen(
        &xdg,
        &at(&xdg, ".local/share/Trash/files/old-archive"),
        true,
    );
    assert_eq!((trashed.verdict, trashed.bulk), (Verdict::Junk, false));
    assert!(!is_bulk_mark_safe(
        &at(&xdg, "Documents"),
        Verdict::Yours,
        &xdg,
        false
    ));
    assert!(!is_bulk_mark_safe(
        &at(&xdg, ".claude/.credentials.json"),
        Verdict::Protected,
        &xdg,
        false
    ));
    let ollama = seen(&xdg, &at(&xdg, ".ollama/models"), true);
    assert_eq!(ollama.verdict, Verdict::System);
    let lmstudio = seen(&xdg, &at(&xdg, ".lmstudio/models/qwen"), true);
    assert_eq!((lmstudio.verdict, lmstudio.bulk), (Verdict::Llm, false));
}

#[test]
fn macos_library_rules_cover_xcode_simulators_and_logs() {
    let xdg = macos("/Users/alice");
    for (rel, verdict, bulk) in [
        ("Library/Caches/go-build", Verdict::Cache, true),
        ("Library/Caches/Homebrew", Verdict::Cache, true),
        ("Library/Caches/claude-cli-nodejs", Verdict::Llm, true),
        ("Library/Caches/t3code-updater", Verdict::Llm, true),
        ("Library/Logs/CreativeCloud", Verdict::Cache, true),
        ("Library/Developer/Xcode/DerivedData", Verdict::Junk, true),
        (
            "Library/Developer/Xcode/iOS DeviceSupport",
            Verdict::Cache,
            true,
        ),
        (
            "Library/Developer/CoreSimulator/Caches",
            Verdict::Cache,
            true,
        ),
        ("Library/Developer/Xcode/Archives", Verdict::Unused, false),
        (
            "Library/Developer/CoreSimulator/Devices",
            Verdict::System,
            false,
        ),
        (".Trash/old-archive", Verdict::Junk, false),
    ] {
        let s = seen(&xdg, &at(&xdg, rel), true);
        assert_eq!((s.verdict, s.bulk), (verdict, bulk), "{rel}");
    }
    for (rel, expected) in [
        ("Library/pnpm/global", TraversalPolicy::OpaqueFastSum),
        ("Library/pnpm/.tools", TraversalPolicy::OpaqueFastSum),
        (
            "Library/pnpm/package-manager-store",
            TraversalPolicy::OpaqueFastSum,
        ),
        (".local/share/pnpm/global", TraversalPolicy::OpaqueFastSum),
        (".t3/runtime", TraversalPolicy::OpaqueFastSum),
        (".t3/tools", TraversalPolicy::OpaqueFastSum),
        (
            "Library/Application Support/Zed",
            TraversalPolicy::OpaqueFastSum,
        ),
        (
            "Library/Application Support/Claude",
            TraversalPolicy::Normal,
        ),
        (
            "Library/Application Support/Google",
            TraversalPolicy::Normal,
        ),
        (
            "Library/Logs/DiagnosticReports",
            TraversalPolicy::OpaqueFastSum,
        ),
        ("Library/Logs", TraversalPolicy::KeepAllFiles),
    ] {
        assert_eq!(
            traversal_policy(&at(&xdg, rel), &xdg, scope(3, false)),
            expected,
            "{rel}"
        );
    }
}

#[test]
fn traversal_keeps_two_listed_cache_levels_only_while_browsing() {
    let xdg = linux("/home/alice");
    let entry = at(&xdg, ".cache/pip");
    let level = entry.join("http-v2");
    let deeper = level.join("a");
    assert_eq!(
        traversal_policy(&xdg.home, &xdg, scope(0, true)),
        TraversalPolicy::KeepAllFiles
    );
    assert_eq!(
        traversal_policy(&xdg.cache, &xdg, scope(1, true)),
        TraversalPolicy::KeepAllFiles
    );
    assert_eq!(
        traversal_policy(&entry, &xdg, scope(2, true)),
        TraversalPolicy::Normal
    );
    assert_eq!(
        traversal_policy(&level, &xdg, scope(3, true)),
        TraversalPolicy::CacheListing
    );
    assert_eq!(
        traversal_policy(&level, &xdg, scope(3, false)),
        TraversalPolicy::OpaqueFastSum
    );
    assert_eq!(
        traversal_policy(&deeper, &xdg, scope(4, true)),
        TraversalPolicy::OpaqueFastSum
    );
    assert_eq!(
        traversal_policy(&deeper, &xdg, scope(0, true)),
        TraversalPolicy::KeepAllFiles
    );
    let modules = at(&xdg, ".cache/pip/node_modules");
    assert_eq!(
        traversal_policy(&modules, &xdg, scope(3, true)),
        TraversalPolicy::OpaqueFastSum
    );

    let ssh = at(&xdg, ".ssh");
    assert_eq!(
        traversal_policy(&ssh, &xdg, scope(1, false)),
        TraversalPolicy::OpaqueFastSum
    );
    let keep = ssh.join("keep");
    let excluded = TraversalScope {
        depth: 1,
        exclude: Some(&keep),
        browsing: false,
    };
    assert_eq!(
        traversal_policy(&ssh, &xdg, excluded),
        TraversalPolicy::KeepAllFiles
    );
    assert_eq!(
        traversal_policy(&at(&xdg, "projects/app"), &xdg, scope(2, true)),
        TraversalPolicy::Normal
    );
}

#[test]
fn quick_clean_descends_containers_and_skips_locked_or_tool_managed_subtrees() {
    let xdg = macos("/Users/alice");
    for rel in [
        "",
        ".cache",
        ".local",
        ".local/share",
        ".config",
        "Library",
        "Library/Caches",
        "Library/Logs",
        "Library/Application Support",
        "Library/Developer",
        "Library/Developer/Xcode",
        "Library/Developer/CoreSimulator",
        "Library/pnpm",
        "Library/Application Support/Claude",
        "Library/Application Support/Cursor",
        "Library/Application Support/t3code-dev",
        ".claude",
        ".t3",
        ".t3/userdata",
        ".t3/userdata/providers",
        ".npm",
        ".Trash",
    ] {
        assert_eq!(
            quick_clean_policy(&at(&xdg, rel), &xdg),
            QuickCleanPolicy::DescendContainer,
            "{rel}"
        );
    }
    for rel in [
        ".ssh",
        "Library/Keychains",
        "Library/Containers",
        ".claude/skills",
        ".nvm",
        "Library/pnpm/global",
        "Library/Application Support/Slack",
    ] {
        assert_eq!(
            quick_clean_policy(&at(&xdg, rel), &xdg),
            QuickCleanPolicy::ExcludeSubtree,
            "{rel}"
        );
    }
    for rel in [
        ".cache/go-build",
        "projects",
        "Library/Logs/CreativeCloud",
        ".t3/caches",
    ] {
        assert_eq!(
            quick_clean_policy(&at(&xdg, rel), &xdg),
            QuickCleanPolicy::CandidateIfReclaimable,
            "{rel}"
        );
    }
}

#[test]
fn home_buckets_unpack_shared_folders_and_trash() {
    let xdg = linux("/home/alice");
    for (rel, expected) in [
        (".cache", HomeBucketPolicy::UnpackChildren),
        (".local", HomeBucketPolicy::UnpackChildren),
        (".local/share", HomeBucketPolicy::UnpackChildren),
        (".local/share/Trash", HomeBucketPolicy::UnpackChildren),
        (
            ".local/share/Trash/files",
            HomeBucketPolicy::UnpackTrashChildren,
        ),
        (".Trash", HomeBucketPolicy::UnpackTrashChildren),
        ("Library", HomeBucketPolicy::UnpackChildren),
        ("Library/Caches", HomeBucketPolicy::UnpackChildren),
        ("Library/Logs", HomeBucketPolicy::UnpackChildren),
        (
            "Library/Application Support",
            HomeBucketPolicy::UnpackChildren,
        ),
        (".local/bin", HomeBucketPolicy::Bucket(Category::Apps)),
        (".local/state", HomeBucketPolicy::Bucket(Category::Apps)),
        (
            ".local/share/opencode",
            HomeBucketPolicy::Bucket(Category::Llm),
        ),
        (".local/share/mise", HomeBucketPolicy::Bucket(Category::Dev)),
        (
            ".local/share/pnpm",
            HomeBucketPolicy::Bucket(Category::Caches),
        ),
        (
            ".cache/huggingface",
            HomeBucketPolicy::Bucket(Category::Llm),
        ),
        (
            ".cache/go-build",
            HomeBucketPolicy::Bucket(Category::Caches),
        ),
        (".claude", HomeBucketPolicy::Bucket(Category::Llm)),
        (".npm", HomeBucketPolicy::Bucket(Category::Caches)),
        (".cargo", HomeBucketPolicy::Bucket(Category::Dev)),
        ("Downloads", HomeBucketPolicy::Bucket(Category::Downloads)),
        ("Library/Developer", HomeBucketPolicy::Bucket(Category::Dev)),
        (
            "Library/Application Support/Claude",
            HomeBucketPolicy::Bucket(Category::Llm),
        ),
        (
            "Library/Application Support/Slack",
            HomeBucketPolicy::Bucket(Category::Apps),
        ),
        (".config", HomeBucketPolicy::Bucket(Category::Apps)),
        ("projects", HomeBucketPolicy::Bucket(Category::Home)),
    ] {
        assert_eq!(home_bucket_policy(&at(&xdg, rel), &xdg), expected, "{rel}");
    }
}

#[test]
fn delete_planner_refuses_every_non_deletable_path_even_with_a_stale_verdict() {
    let tmp = TempDir::new("backstop");
    fs::write(tmp.0.join("item"), b"x").unwrap();
    let mut tree = scan_path(&tmp.0);
    let item = tree.node(tree.root).children[0];
    tree.home_path = tmp.0.clone();
    let xdg = XdgDirs::from_home(tmp.0.clone());
    let refused = [
        ".ollama/models/blobs",
        "Library/Developer/CoreSimulator/Devices/ABC",
        ".docker",
        ".docker/buildx",
        ".ssh/id_ed25519",
        ".claude/settings.json",
        "Library/Keychains",
    ];
    for rel in refused {
        let path = tmp.0.join(rel);
        assert!(tree.preferences.blocks_delete(&path, false, &xdg), "{rel}");
        tree.nodes[item.0].path = path;
        tree.nodes[item.0].verdict = Verdict::Junk;
        let plan = plan_delete(&tree, &[item], DeleteMode::Permanent, true);
        assert_eq!((plan.protected_skipped, plan.items.len()), (1, 0), "{rel}");
    }
    for rel in [
        "projects/app/node_modules",
        ".cache/go-build",
        ".ollama/history",
    ] {
        let path = tmp.0.join(rel);
        assert!(!tree.preferences.blocks_delete(&path, false, &xdg), "{rel}");
        tree.nodes[item.0].path = path;
        let plan = plan_delete(&tree, &[item], DeleteMode::Permanent, true);
        assert_eq!((plan.protected_skipped, plan.items.len()), (0, 1), "{rel}");
    }
    let link = tmp.0.join(".claude/commands");
    assert!(!tree.preferences.blocks_delete(&link, false, &xdg));
    assert!(tree.preferences.blocks_delete(&link, true, &xdg));
    tree.nodes[item.0].path = link;
    tree.nodes[item.0].is_symlink = true;
    let plan = plan_delete(&tree, &[item], DeleteMode::Permanent, true);
    assert_eq!(plan.protected_skipped, 1);
}

#[test]
fn culprit_jump_stops_at_rust_targets_but_descends_into_other_target_folders() {
    let tmp = TempDir::new("culprit");
    let other = tmp.0.join("data/target/nested");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("big.bin"), vec![b'g'; 1_500_000]).unwrap();
    fs::write(tmp.0.join("data/small.txt"), b"x").unwrap();
    assert!(!is_atomic_culprit(&tmp.0.join("data/target")));
    let tree = scan_path(&tmp.0);
    let culprit = tree
        .find_culprit(tree.root, is_atomic_culprit)
        .expect("culprit");
    assert_eq!(culprit.relative, "data/target/nested/big.bin");

    let tmp = TempDir::new("culprit-rust");
    let debug = tmp.0.join("crate/target/debug");
    fs::create_dir_all(&debug).unwrap();
    fs::write(tmp.0.join("crate/Cargo.toml"), b"[package]\n").unwrap();
    fs::write(debug.join("big.bin"), vec![b'g'; 1_500_000]).unwrap();
    assert!(is_atomic_culprit(&tmp.0.join("crate/target")));
    let tree = scan_path(&tmp.0);
    let culprit = tree
        .find_culprit(tree.root, is_atomic_culprit)
        .expect("culprit");
    assert_eq!(culprit.relative, "crate/target/");

    for unit in [
        "node_modules",
        ".venv",
        ".git",
        "Foo.app",
        "Build.xcarchive",
        ".gradle",
    ] {
        assert!(is_atomic_culprit(&tmp.0.join("x").join(unit)), "{unit}");
    }
    for plain in ["dist", "src", "target"] {
        assert!(!is_atomic_culprit(&tmp.0.join("x").join(plain)), "{plain}");
    }
}

#[test]
fn hugging_face_downloads_clean_while_its_login_and_settings_stay() {
    for (xdg, root) in [
        (linux("/home/alice"), ".cache/huggingface"),
        (macos("/Users/alice"), ".cache/huggingface"),
    ] {
        let home = at(&xdg, root);
        assert!(!is_deletable(&home, false, &xdg, false));
        assert_eq!(
            quick_clean_policy(&home, &xdg),
            QuickCleanPolicy::DescendContainer
        );
        for login in ["token", "stored_tokens"] {
            assert_locked(
                &xdg,
                &home.join(login),
                Protection::EntireSubtree {
                    reason: CREDENTIALS,
                },
            );
        }
        for downloads in ["hub", "xet", "datasets", "assets", "modules"] {
            let s = seen(&xdg, &home.join(downloads), true);
            assert_eq!((s.verdict, s.bulk), (Verdict::Llm, true), "{downloads}");
        }
        for kept in ["accelerate", "accelerate/default_config.yaml", "unknown"] {
            let s = seen(&xdg, &home.join(kept), false);
            assert_eq!(
                (s.verdict, s.bulk, s.quick),
                (Verdict::Yours, false, QuickCleanPolicy::ExcludeSubtree),
                "{kept}"
            );
        }
    }
    let mut moved = linux("/home/alice");
    moved.cache = PathBuf::from("/srv/alice-cache");
    assert_locked(
        &moved,
        Path::new("/srv/alice-cache/huggingface/token"),
        Protection::EntireSubtree {
            reason: CREDENTIALS,
        },
    );
}

#[test]
fn rclone_cache_with_pending_uploads_is_never_bulk_cleaned() {
    let mac = macos("/Users/alice");
    let linux = linux("/home/alice");
    for (xdg, root) in [(&linux, ".cache/rclone"), (&mac, "Library/Caches/rclone")] {
        for inner in ["", "vfs/drive/draft.docx", "vfsMeta/drive", "bisync"] {
            let s = seen(xdg, &at(xdg, root).join(inner), true);
            assert_eq!(
                (s.verdict, s.bulk, s.quick),
                (Verdict::Unused, false, QuickCleanPolicy::ExcludeSubtree),
                "{root}/{inner}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn global_npm_packages_stay_while_project_dependencies_clean() {
    let tmp = TempDir::new("npm-prefix");
    let xdg = linux(tmp.0.to_str().unwrap());
    for (dir, has_manifest) in [
        (".npm-global/lib", false),
        (".local/lib", false),
        ("tools/node-22/lib", false),
        ("projects/app", true),
        ("projects/app/packages/lib", true),
    ] {
        fs::create_dir_all(at(&xdg, dir).join("node_modules/pkg/node_modules/dep")).unwrap();
        fs::write(
            at(&xdg, dir).join("node_modules/pkg/node_modules/dep/index.js"),
            vec![b'x'; 8192],
        )
        .unwrap();
        if has_manifest {
            fs::write(at(&xdg, dir).join("package.json"), b"{}").unwrap();
        }
        for modules in ["node_modules", "node_modules/pkg/node_modules"] {
            let s = seen(&xdg, &at(&xdg, dir).join(modules), true);
            let expected = if has_manifest {
                (Verdict::Junk, true, QuickCleanPolicy::CandidateIfReclaimable)
            } else {
                (Verdict::Yours, false, QuickCleanPolicy::ExcludeSubtree)
            };
            assert_eq!((s.verdict, s.bulk, s.quick), expected, "{dir}/{modules}");
        }
    }
    assert_eq!(
        seen(&xdg, &at(&xdg, "projects/app/lib/other"), true).verdict,
        Verdict::Yours
    );
}

#[cfg(unix)]
#[test]
fn quick_clean_lists_only_downloads_and_project_dependencies() {
    let tmp = TempDir::new("quick-clean-logins");
    let home = &tmp.0;
    for rel in [
        ".cache/huggingface/hub/models--a/blobs/weights",
        ".cache/huggingface/token",
        ".cache/huggingface/stored_tokens",
        ".cache/huggingface/accelerate/default_config.yaml",
        ".cache/rclone/vfs/drive/draft.docx",
        ".npm-global/lib/node_modules/typescript/index.js",
        ".volta/tools/image/node/24/lib/node_modules/npm/index.js",
        ".config/yarn/global/node_modules/typescript/index.js",
        ".vscode-server/bin/abc/node_modules/pkg/index.js",
        "projects/app/node_modules/pkg/index.js",
    ] {
        let path = home.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![b'x'; 8192]).unwrap();
    }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_scour"))
        .args(["--json", "--no-system"])
        .env_clear()
        .env("HOME", home)
        .output()
        .unwrap();
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut listed: Vec<_> = report["quick_clean"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            let path = Path::new(item["path"].as_str().unwrap());
            path.strip_prefix(home).unwrap().to_path_buf()
        })
        .collect();
    listed.sort();
    assert_eq!(
        listed,
        [
            PathBuf::from(".cache/huggingface/hub"),
            PathBuf::from("projects/app/node_modules"),
        ]
    );
}
