#![forbid(unsafe_code)]

use ratatui::style::Color;
use scour::classify::{classify_path, is_bulk_mark_safe, is_opaque_fast_sum, is_protected, is_tcc_skip_dir, is_whole_unit};
use scour::delete::{DeleteMode, DeleteProgress, EffectiveAction, collapse_nested, delete_nodes, effective_action, execute_delete_plan, plan_delete, remove_dir_parallel};
use scour::disk::XdgDirs;
use scour::model::{Category, DirTree, DiskStats, Node, NodeId, ScanProgress, Verdict};
use scour::preferences::Preferences;
use scour::scanner::{ScanOptions, expand_summarized_node, scan};
use scour::theme::{Theme, parse_hex_color};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = format!(
            "scour-test-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    #[cfg(unix)]
    fn on_build_disk(label: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("scour-test-{}-{}", label, std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir on the build disk");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        make_tree_writable(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn make_tree_writable(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if let Ok(ft) = entry.file_type() {
            if ft.is_dir() && !ft.is_symlink() {
                make_tree_writable(&p);
            } else if !ft.is_symlink() {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
            }
        }
    }
}

#[test]
fn llm_and_cache_classification_protects_credentials() {
    let home = PathBuf::from("/fake/home/alice");
    let xdg = XdgDirs::from_home(home.clone());
    let now = 1_700_000_000;

    let llm_cases = [
        ".cache/agent-scratch",
        ".cache/claude-cli-nodejs",
        ".cache/huggingface",
        ".cache/ms-playwright",
        ".claude/projects",
        ".claude/session-env",
        ".claude-2/backups",
        ".codex/archived_sessions",
        ".codex/logs_2.sqlite",
        ".t3/scratch",
        ".t3/caches",
        ".grok/downloads",
    ];
    for rel in llm_cases {
        let p = home.join(rel);
        let c = classify_path(&p, true, false, now, now, &xdg);
        assert_eq!(c.verdict, Verdict::Llm, "expected Llm for {rel}");
        assert!(c.verdict.is_deletable(), "expected deletable for {rel}");
        assert_eq!(is_bulk_mark_safe(&p, c.verdict, &xdg), matches!(rel, ".cache/claude-cli-nodejs" | ".cache/huggingface" | ".cache/ms-playwright" | ".t3/caches"), "{rel}");
    }

    let wt = classify_path(&home.join(".t3/worktrees"), true, false, now, now, &xdg);
    assert_eq!(wt.verdict, Verdict::Unused);
    assert!(!wt.verdict.is_reclaimable());


    let cache_cases = [
        ".cache/go-build",
        ".cache/uv",
        ".cache/mesa_shader_cache",
        ".cargo/registry/cache",
        "go/pkg/mod/cache",
        ".npm/_cacache",
    ];
    for rel in cache_cases {
        let p = home.join(rel);
        let c = classify_path(&p, true, false, now, now, &xdg);
        assert_eq!(c.verdict, Verdict::Cache, "expected Cache for {rel}");
        assert!(c.verdict.is_deletable());
    }

    let protected_cases = [
        home.join(".ssh"),
        home.join(".ssh/id_ed25519"),
        home.join(".gnupg"),
        home.join(".local/share/keyrings"),
        home.join(".claude"),
        home.join(".claude/.credentials.json"),
        home.join(".claude/settings.json"),
        home.join(".claude/CLAUDE.md"),
        home.join(".claude/skills"),
        home.join(".codex/auth.json"),
        home.join(".codex/AGENTS.md"),
        home.join(".t3/service.env"),
        home.join(".config/chromium"),
        PathBuf::from("/usr/bin"),
        PathBuf::from("/etc/fstab"),
        PathBuf::from("/var/cache/pacman/pkg"),
    ];
    for p in protected_cases {
        assert!(is_protected(&p, &xdg), "expected protected for {}", p.display());
        let c = classify_path(&p, true, false, now, now, &xdg);
        assert!(!c.verdict.is_deletable(), "expected non-deletable for {}", p.display());
    }
}

#[test]
fn scanner_handles_culprits_hardlinks_and_symlink_loops() {
    let tmp = TempDir::new("scan");
    let repo = tmp.path().join("project");
    let nm = repo.join("node_modules");
    fs::create_dir_all(&nm).unwrap();
    fs::write(repo.join("README.md"), vec![b'a'; 1024]).unwrap();

    let big_file = nm.join("bundle.bin");
    fs::write(&big_file, vec![b'b'; 200_000]).unwrap();
    let hardlink = nm.join("bundle-link.bin");
    fs::hard_link(&big_file, &hardlink).unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(tmp.path(), repo.join("loop-to-root")).unwrap();

    let tree = scan(
        &ScanOptions {
            path: Some(tmp.path().to_path_buf()),
            include_system: false,
        },
        Arc::new(ScanProgress::new()),
    );

    let root_size = tree.node(tree.root).size;
    assert!(root_size >= 200_000 && root_size < 350_000, "unexpected size {root_size} (hardlink or symlink loop counted?)");

    let culprit = tree
        .find_culprit(tree.root, is_whole_unit)
        .expect("should find node_modules culprit");
    assert_eq!(culprit.relative, "project/node_modules/");
    assert_eq!(culprit.verdict, Verdict::Junk);
    assert!(culprit.share_pct >= 90);
}

#[cfg(unix)]
#[test]
fn scanner_counts_zero_block_sparse_files_by_allocated_size() {
    use std::os::unix::fs::MetadataExt;

    const APPARENT: u64 = 1 << 30;
    const ALLOCATED_CEILING: u64 = 1 << 20;
    let tmp = TempDir::new("sparse");
    let nm = tmp.path().join("node_modules");
    fs::create_dir_all(&nm).unwrap();
    let sparse = nm.join("sparse.bin");
    fs::File::create(&sparse).unwrap().set_len(APPARENT).unwrap();
    let meta = fs::metadata(&sparse).unwrap();
    assert_eq!(meta.len(), APPARENT);
    assert_eq!(meta.blocks(), 0, "filesystem did not create a zero-block sparse file");

    let scan_path = |path: &Path| {
        scan(
            &ScanOptions {
                path: Some(path.to_path_buf()),
                include_system: false,
            },
            Arc::new(ScanProgress::new()),
        )
    };

    let file_tree = scan_path(&sparse);
    let file_size = file_tree.node(file_tree.root).size;
    assert!(file_size < ALLOCATED_CEILING, "scanning the file itself counted {file_size} bytes");

    let mut tree = scan_path(tmp.path());
    let root_size = tree.node(tree.root).size;
    assert!(root_size < ALLOCATED_CEILING, "scanning the directory counted {root_size} bytes");

    let nm_id = tree.nodes.iter().find(|n| n.name == "node_modules").expect("node_modules node").id;
    assert!(tree.node(nm_id).summarized);
    expand_summarized_node(&mut tree, nm_id);
    let expanded = tree.nodes.iter().find(|n| n.name == "sparse.bin").expect("expanded sparse.bin node");
    assert!(expanded.size < ALLOCATED_CEILING, "expanding node_modules counted {} bytes", expanded.size);
}

#[test]
fn delete_engine_collapses_nested_respects_dry_run_and_updates_tree() {
    let tmp = TempDir::new("delete");
    let cache_dir = tmp.path().join("node_modules");
    let sub_dir = cache_dir.join("pkg");
    let keep_file = tmp.path().join("keep.txt");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::write(sub_dir.join("a.bin"), vec![1u8; 65_536]).unwrap();
    fs::write(cache_dir.join("b.bin"), vec![2u8; 32_768]).unwrap();
    fs::write(&keep_file, vec![3u8; 8_192]).unwrap();

    let mut tree = scan(
        &ScanOptions {
            path: Some(tmp.path().to_path_buf()),
            include_system: false,
        },
        Arc::new(ScanProgress::new()),
    );

    let nm_id = tree
        .nodes
        .iter()
        .find(|n| n.name == "node_modules")
        .expect("node_modules node")
        .id;
    assert!(tree.node(nm_id).summarized);
    expand_summarized_node(&mut tree, nm_id);
    assert!(!tree.node(nm_id).summarized);
    let pkg_id = tree
        .nodes
        .iter()
        .find(|n| n.name == "pkg")
        .expect("pkg node after expand")
        .id;
    let keep_id = tree
        .nodes
        .iter()
        .find(|n| n.name == "keep.txt")
        .expect("keep node")
        .id;

    let collapsed = collapse_nested(&tree, &[nm_id, pkg_id]);
    assert_eq!(collapsed, vec![nm_id]);

    let empty_res = delete_nodes(&mut tree, &[], DeleteMode::Permanent, false);
    assert_eq!(empty_res.deleted_count, 0);
    assert_eq!(empty_res.permanent_bytes, 0);

    let mut dry_tree = tree.clone();
    let original_root = dry_tree.node(dry_tree.root).size;
    let nm_size = dry_tree.node(nm_id).size;
    let keep_size = dry_tree.node(keep_id).size;

    let dry_res = delete_nodes(&mut dry_tree, &[nm_id, pkg_id], DeleteMode::Smart, true);
    assert_eq!(dry_res.deleted_count, 1);
    assert_eq!(dry_res.permanent_bytes, nm_size);
    assert!(cache_dir.exists(), "dry-run must not delete files on disk");
    assert_eq!(dry_tree.node(dry_tree.root).size, original_root - nm_size);

    let mut mixed = tree.clone();
    let result = delete_nodes(&mut mixed, &[nm_id, keep_id], DeleteMode::Smart, true);
    assert_eq!(result.permanent_bytes, nm_size);
    assert_eq!(result.trashed_bytes, keep_size);
    assert_eq!(result.free_space_change, None);
    assert_eq!(mixed.disk.available_bytes, tree.disk.available_bytes + nm_size);
    assert!(keep_file.exists());

    for rel in [".codex/sessions", ".claude/projects", ".t3/scratch"] {
        let mut history = tree.clone();
        history.home_path = tree.scan_path.clone();
        history.nodes[keep_id.0].path = history.home_path.join(rel);
        history.nodes[keep_id.0].verdict = Verdict::Llm;
        let result = delete_nodes(&mut history, &[keep_id], DeleteMode::Smart, true);
        assert_eq!(result.trashed_bytes, keep_size, "{rel}");
        assert_eq!(result.permanent_bytes, 0);
        assert_eq!(history.disk.available_bytes, tree.disk.available_bytes);
    }

    let real_res = delete_nodes(&mut tree, &[nm_id, pkg_id], DeleteMode::Smart, false);
    assert_eq!(real_res.deleted_count, 1);
    assert_eq!(real_res.permanent_count, 1);
    assert_eq!(real_res.permanent_bytes, nm_size);
    assert!(real_res.free_space_change.is_some());
    assert!(!cache_dir.exists(), "real delete must remove directory");
    assert!(keep_file.exists(), "unmarked sibling must stay intact");
    assert_eq!(tree.node(tree.root).size, keep_size);
}

#[test]
fn delete_engine_refuses_protected_agent_credentials() {
    let tmp = TempDir::new("protect");
    let claude = tmp.path().join(".claude");
    fs::create_dir_all(&claude).unwrap();
    let creds = claude.join(".credentials.json");
    fs::write(&creds, b"{\"secret\":true}").unwrap();

    let mut tree = scan(
        &ScanOptions {
            path: Some(tmp.path().to_path_buf()),
            include_system: false,
        },
        Arc::new(ScanProgress::new()),
    );
    tree.home_path = tmp.path().to_path_buf();

    let creds_id = tree
        .nodes
        .iter()
        .find(|n| n.name == ".credentials.json")
        .expect("creds node")
        .id;

    let res = delete_nodes(&mut tree, &[creds_id], DeleteMode::Permanent, false);
    assert_eq!(res.deleted_count, 0);
    assert_eq!(res.protected_skipped, 1);
    assert!(creds.exists(), "protected credential file must never be deleted");
}

#[test]
fn omarchy_theme_parses_dark_and_light_palettes_and_falls_back_cleanly() {
    let dark_toml = r##"
mode = "dark"
accent = "#7aa2f7"
selection = "#292e42"
muted = "#414868"
background = "#1a1b26"
darker_background = "#0e0e14"
foreground = "#a9b1d6"
dark_foreground = "#565f89"
bright_foreground = "#c0caf5"
red = "#f7768e"
bright_red = "#ff7a93"
cyan = "#449dab"
magenta = "#ad8ee6"
"##;
    let dark = Theme::from_omarchy_toml(dark_toml, Some("tokyo-night".to_string()))
        .expect("parse dark omarchy theme");
    assert!(dark.is_omarchy);
    assert_eq!(dark.name.as_deref(), Some("tokyo-night"));
    assert_eq!(dark.accent, Color::Rgb(0x7a, 0xa2, 0xf7));
    assert_eq!(dark.border_active, Color::Rgb(0x7a, 0xa2, 0xf7));
    assert_eq!(dark.selection_bg, Color::Rgb(0x29, 0x2e, 0x42));
    assert_eq!(dark.modal_bg, Color::Rgb(0x0e, 0x0e, 0x14));
    assert_eq!(dark.badge_fg, Color::Rgb(0x1a, 0x1b, 0x26));
    assert_eq!(dark.fg, Color::Rgb(0xc0, 0xca, 0xf5));
    assert_eq!(dark.bright_red, Color::Rgb(0xff, 0x7a, 0x93));

    let light_toml = r##"
mode = "light"
accent = "#1e66f5"
selection = "#ccd0da"
muted = "#acb0be"
background = "#eff1f5"
darker_background = "#d7d8dc"
foreground = "#4c4f69"
dark_foreground = "#9ca0b0"
bright_foreground = "#4c4f69"
"##;
    let light = Theme::from_omarchy_toml(light_toml, Some("catppuccin-latte".to_string()))
        .expect("parse light omarchy theme");
    assert!(light.is_omarchy);
    assert_eq!(light.badge_fg, Color::Rgb(0xef, 0xf1, 0xf5));
    assert_eq!(light.fg, Color::Rgb(0x4c, 0x4f, 0x69));
    assert_eq!(light.selection_bg, Color::Rgb(0xcc, 0xd0, 0xda));

    assert!(Theme::from_omarchy_toml("not valid = [toml", None).is_none());
    assert_eq!(parse_hex_color("#0db9d7"), Some(Color::Rgb(0x0d, 0xb9, 0xd7)));
    assert_eq!(parse_hex_color("0db9d7"), Some(Color::Rgb(0x0d, 0xb9, 0xd7)));
    assert_eq!(parse_hex_color("#fff"), None);
    assert_eq!(parse_hex_color("#zzzzzz"), None);

    let default = Theme::default_palette();
    assert!(!default.is_omarchy);
    assert_eq!(default.accent, Color::Cyan);
}

#[test]
fn parallel_delete_handles_symlinks_safely_and_supports_cancellation() {
    let tmp = TempDir::new("par-del");
    let outside = tmp.path().join("outside-keep");
    fs::create_dir_all(&outside).unwrap();
    let outside_file = outside.join("important.txt");
    fs::write(&outside_file, b"keep me").unwrap();

    let victim = tmp.path().join("node_modules");
    for d in 0..4 {
        let sub = victim.join(format!("pkg-{d}"));
        fs::create_dir_all(&sub).unwrap();
        for f in 0..32 {
            fs::write(sub.join(format!("f-{f}.js")), b"data").unwrap();
        }
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, victim.join("link-to-outside")).unwrap();

    let progress = DeleteProgress::new(1);
    remove_dir_parallel(&victim, &progress).expect("parallel delete succeeds");
    assert!(!victim.exists());
    assert!(outside_file.exists(), "symlink target must never be deleted");
    assert!(progress.snapshot().files_removed >= 128);

    let cancel_dir = tmp.path().join("cancel-target");
    fs::create_dir_all(&cancel_dir).unwrap();
    fs::write(cancel_dir.join("a.txt"), b"hello").unwrap();
    let tree = scan(
        &ScanOptions {
            path: Some(tmp.path().to_path_buf()),
            include_system: false,
        },
        Arc::new(ScanProgress::new()),
    );
    let cancel_id = tree
        .nodes
        .iter()
        .find(|n| n.name == "cancel-target")
        .unwrap()
        .id;
    let plan = plan_delete(&tree, &[cancel_id], DeleteMode::Permanent, false);
    let cancel_progress = DeleteProgress::new(plan.items.len());
    cancel_progress.cancel();
    let outcome = execute_delete_plan(&plan, &cancel_progress);
    assert!(outcome.cancelled);
    assert!(outcome.succeeded.is_empty());
    assert!(cancel_dir.exists(), "cancelled delete must not remove files");
}

#[test]
fn agent_scratch_variants_need_explicit_selection_and_default_to_trash() {
    let tmp = TempDir::new("agent-caches");
    fs::write(tmp.path().join("item"), b"cache").unwrap();
    let mut tree = scan_path(tmp.path());
    let item = tree.node(tree.root).children[0];
    tree.home_path = tree.scan_path.clone();
    let mut xdg = XdgDirs::from_home(tree.home_path.clone());
    xdg.cache = tree.home_path.join(".cache");
    for root in [&xdg.cache, &xdg.library_caches] {
        for name in ["agent-scratch-2", "agent-foo", "AGENT-scratch", "Agent-Demo/nested"] {
            let path = root.join(name);
            let verdict = classify_path(&path, true, false, 1, 1, &xdg).verdict;
            assert_eq!(verdict, Verdict::Llm);
            tree.nodes[item.0].path = path.clone();
            tree.nodes[item.0].verdict = verdict;
            let plan = plan_delete(&tree, &[item], DeleteMode::Smart, true);
            assert_eq!(plan.items[0].action, scour::delete::EffectiveAction::Trash, "{path:?}");
            assert!(!is_bulk_mark_safe(&path, verdict, &xdg), "{path:?}");
        }
    }
}

#[test]
fn bulk_mark_includes_caches_and_junk_but_skips_agent_sessions_and_worktrees() {
    let home = PathBuf::from("/fake/home/alice");
    let xdg = XdgDirs::from_home(home.clone());

    assert!(is_bulk_mark_safe(&home.join(".cache/go-build"), Verdict::Cache, &xdg));
    assert!(!is_bulk_mark_safe(&home.join(".cache/agent-scratch"), Verdict::Llm, &xdg));
    assert!(is_bulk_mark_safe(&home.join(".t3/caches"), Verdict::Llm, &xdg));
    assert!(is_bulk_mark_safe(&home.join("repo/node_modules"), Verdict::Junk, &xdg));

    assert!(!is_bulk_mark_safe(&home.join(".t3/worktrees"), Verdict::Unused, &xdg));
    assert!(!is_bulk_mark_safe(&home.join(".t3/worktrees/qui/wt-1"), Verdict::Unused, &xdg));
    assert!(!is_bulk_mark_safe(&home.join(".t3/scratch"), Verdict::Llm, &xdg));
    assert!(!is_bulk_mark_safe(&home.join(".claude/projects"), Verdict::Llm, &xdg));
    assert!(!is_bulk_mark_safe(&home.join(".codex/archived_sessions"), Verdict::Llm, &xdg));
    assert!(!is_bulk_mark_safe(&home.join("Documents"), Verdict::Yours, &xdg));
    assert!(!is_bulk_mark_safe(&home.join(".claude/.credentials.json"), Verdict::Protected, &xdg));
}

#[test]
fn fast_scanner_keeps_deep_installers_and_culprits_and_expands_partial_files() {
    let tmp = TempDir::new("partial-files");
    let deep = tmp.path().join("a/b/c");
    fs::create_dir_all(&deep).unwrap();
    for i in 0..20 {
        fs::write(deep.join(format!("small_{i:02}.txt")), vec![b'x'; 256]).unwrap();
    }
    fs::write(deep.join("installer.deb"), vec![b'd'; 4096]).unwrap();
    fs::write(deep.join("giant.bin"), vec![b'g'; 1_500_000]).unwrap();

    let mut tree = scan(
        &ScanOptions {
            path: Some(tmp.path().to_path_buf()),
            include_system: false,
        },
        Arc::new(ScanProgress::new()),
    );

    assert_eq!(tree.node(tree.root).file_count, 22);
    let c_id = tree.nodes.iter().find(|n| n.name == "c").expect("c dir").id;
    assert_eq!(tree.node(c_id).file_count, 22);
    assert!(tree.node(c_id).partial_files);
    assert!(tree.nodes.iter().any(|n| n.name == "installer.deb"));
    assert!(tree.nodes.iter().any(|n| n.name == "giant.bin"));

    let culprit = tree
        .find_culprit(tree.root, is_whole_unit)
        .expect("should find giant.bin culprit");
    assert_eq!(culprit.relative, "a/b/c/giant.bin");

    expand_summarized_node(&mut tree, c_id);
    assert!(!tree.node(c_id).partial_files);
    assert_eq!(tree.node(c_id).children.len(), 22);
}

#[test]
fn fast_delete_removes_readonly_dirs_and_parallel_targets() {
    let tmp = TempDir::new("readonly-del");
    let target_a = tmp.path().join("target_a");
    let target_b = tmp.path().join("target_b");
    let ro_sub = target_a.join("mod_cache/sub");
    fs::create_dir_all(&ro_sub).unwrap();
    fs::create_dir_all(&target_b).unwrap();
    let ro_file = ro_sub.join("pkg.zip");
    fs::write(&ro_file, vec![1u8; 4096]).unwrap();
    for i in 0..32 {
        fs::write(target_b.join(format!("f_{i}.dat")), vec![2u8; 1024]).unwrap();
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o555)).unwrap();
    }

    let mut tree = scan(
        &ScanOptions {
            path: Some(tmp.path().to_path_buf()),
            include_system: false,
        },
        Arc::new(ScanProgress::new()),
    );
    let id_a = tree.nodes.iter().find(|n| n.name == "target_a").unwrap().id;
    let id_b = tree.nodes.iter().find(|n| n.name == "target_b").unwrap().id;

    let res = delete_nodes(&mut tree, &[id_a, id_b], DeleteMode::Permanent, false);
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
    assert_eq!(res.deleted_count, 2);
    assert!(res.files_removed >= 33);
    assert!(!target_a.exists());
    assert!(!target_b.exists());
}

#[test]
fn macos_paths_classification_locks_and_tcc_skips() {
    let home = PathBuf::from("/Users/alice");
    let xdg = XdgDirs::from_home(home.clone());
    let now = 1_700_000_000;

    let llm_cases = [
        "Library/Caches/claude-cli-nodejs",
        "Library/Caches/ms-playwright",
        "Library/Caches/t3code-updater",
        "Library/Application Support/Claude/Cache",
        "Library/Application Support/Cursor/CachedData",
        ".cache/codex-runtimes",
        ".codex/.tmp",
        ".claude.json.tmp.1234",
        ".vibetunnel/log.txt",
    ];
    for rel in llm_cases {
        let p = home.join(rel);
        let c = classify_path(&p, true, false, now, now, &xdg);
        assert_eq!(c.verdict, Verdict::Llm, "expected Llm for {rel}");
        assert!(c.verdict.is_deletable());
    }

    let cache_or_junk = [
        ("Library/Caches/go-build", Verdict::Cache),
        ("Library/Caches/Homebrew", Verdict::Cache),
        ("Library/pnpm/store", Verdict::Cache),
        ("Library/Logs/CreativeCloud", Verdict::Cache),
        ("Library/Developer/Xcode/DerivedData", Verdict::Junk),
        (".Trash/old-archive", Verdict::Junk),
    ];
    for (rel, expected) in cache_or_junk {
        let p = home.join(rel);
        let c = classify_path(&p, true, false, now, now, &xdg);
        assert_eq!(c.verdict, expected, "unexpected verdict for {rel}");
        assert_eq!(is_bulk_mark_safe(&p, c.verdict, &xdg), !rel.starts_with(".Trash"));
    }

    let vm = classify_path(
        &home.join("Library/Application Support/Claude/vm_bundles"),
        true,
        false,
        now,
        now,
        &xdg,
    );
    assert_eq!(vm.verdict, Verdict::Unused);
    assert!(!is_bulk_mark_safe(
        &home.join("Library/Application Support/Claude/vm_bundles"),
        vm.verdict,
        &xdg
    ));

    let codex_wt = classify_path(&home.join(".codex/worktrees"), true, false, now, now, &xdg);
    assert_eq!(codex_wt.verdict, Verdict::Unused);
    assert!(!codex_wt.verdict.is_reclaimable());

    let sim = classify_path(
        &home.join("Library/Developer/CoreSimulator/Devices"),
        true,
        false,
        now,
        now,
        &xdg,
    );
    assert_eq!(sim.verdict, Verdict::System);
    assert!(!sim.verdict.is_deletable());

    let locked = [
        "Library",
        "Library/Caches",
        "Library/Keychains",
        "Library/Safari",
        "Library/Containers",
        "Library/Group Containers",
        "Library/Application Support/1Password",
        "Library/Application Support/Signal",
        "Library/Application Support/Proton Mail",
        "Library/Application Support/@trezor",
        "Library/Application Support/Arc",
        "Library/Application Support/zen",
        "Library/Caches/Safari",
        "Pictures/Photos Library.photoslibrary",
        ".claude.json",
        ".claude.json.backup.1234",
        ".t3/statev2.sqlite",
        ".gemini/oauth_creds.json",
        ".grok/auth.json",
        ".local/share/opencode/auth.json",
        ".cursor/skills-cursor",
        ".config/gh",
        ".config/op",
        ".npmrc",
        ".cloudflared",
        ".docker/config.json",
    ];
    for rel in locked {
        let p = home.join(rel);
        assert!(is_protected(&p, &xdg), "expected protected for {rel}");
        let c = classify_path(&p, true, false, now, now, &xdg);
        assert!(!c.verdict.is_deletable(), "expected non-deletable for {rel}");
    }

    let cursor_ext = classify_path(&home.join(".cursor/extensions"), true, false, now, now, &xdg);
    assert_eq!(cursor_ext.verdict, Verdict::Yours);
    assert!(!cursor_ext.verdict.is_reclaimable());

    assert!(!is_protected(&PathBuf::from("/private/var/folders/ab/cd/T/scour-test"), &xdg));
    assert!(!is_protected(&PathBuf::from("/private/tmp/scour-test"), &xdg));
    assert!(is_protected(&PathBuf::from("/private/var/vm"), &xdg));
    assert!(is_protected(&PathBuf::from("/private/etc/hosts"), &xdg));

    assert!(is_tcc_skip_dir(&home.join("Library/Containers"), &xdg));
    assert!(is_tcc_skip_dir(&home.join("Library/Group Containers"), &xdg));
    assert!(is_tcc_skip_dir(&home.join("Library/Safari"), &xdg));
    assert!(is_tcc_skip_dir(&home.join("Library/Caches/Safari"), &xdg));
    assert!(is_tcc_skip_dir(&home.join("Pictures/Photos Library.photoslibrary"), &xdg));
    assert!(!is_tcc_skip_dir(&home.join("Library/Caches"), &xdg));
    assert!(!is_tcc_skip_dir(&home.join("Library/Caches/go-build"), &xdg));

    assert!(is_opaque_fast_sum(&home.join("Library/pnpm/global"), &xdg));
    assert!(is_opaque_fast_sum(&home.join("Library/pnpm/.tools"), &xdg));
    assert!(is_opaque_fast_sum(&home.join("Library/pnpm/package-manager-store"), &xdg));
    assert!(is_opaque_fast_sum(&home.join(".local/share/pnpm/global"), &xdg));
    assert!(is_opaque_fast_sum(&home.join(".t3/runtime"), &xdg));
    assert!(is_opaque_fast_sum(&home.join(".t3/tools"), &xdg));
    assert!(is_opaque_fast_sum(&home.join("Library/Application Support/Zed"), &xdg));
    assert!(!is_opaque_fast_sum(&home.join("Library/Application Support/Claude"), &xdg));
    assert!(!is_opaque_fast_sum(&home.join("Library/Application Support/Google"), &xdg));
}

#[cfg(unix)]
fn scan_path(path: &Path) -> scour::model::DirTree {
    scan(
        &ScanOptions {
            path: Some(path.to_path_buf()),
            include_system: false,
        },
        Arc::new(ScanProgress::new()),
    )
}

#[cfg(unix)]
#[test]
fn deleting_inside_a_folder_keeps_the_folders_above_it_largest_first() {
    let tmp = TempDir::new("delete-order");
    let root = fs::canonicalize(tmp.path()).unwrap();
    for (file, bytes) in [("top/a/heavy/data", 90_000), ("top/a/light/data", 10_000), ("top/b/data", 50_000)] {
        fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
        fs::write(root.join(file), vec![b'x'; bytes]).unwrap();
    }
    let mut tree = scan_path(&root);
    let top = tree.find(&root.join("top")).expect("scanned folder");
    let names = |tree: &scour::model::DirTree| -> Vec<String> {
        let children = tree.node(top).children.iter();
        children.map(|id| tree.node(*id).name.clone()).collect()
    };
    assert_eq!(names(&tree), ["a", "b"]);

    let heavy = tree.find(&root.join("top/a/heavy")).expect("scanned folder");
    tree.mark_node_deleted(heavy);

    assert_eq!(names(&tree), ["b", "a"]);
    assert_eq!(tree.find(&root.join("top/a/heavy")), None);
}

#[cfg(unix)]
fn allocated_bytes(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).expect("stat test file").blocks() * 512
}

#[cfg(unix)]
#[test]
fn quick_clean_keeps_both_folders_sharing_hardlinks_and_counts_the_data_once() {
    let tmp = TempDir::new("shared-clean");
    let root = fs::canonicalize(tmp.path()).unwrap();
    let folders = [root.join("a/node_modules"), root.join("b/node_modules")];
    for folder in &folders {
        fs::create_dir_all(folder.join("pkg")).unwrap();
    }
    let file = folders[0].join("pkg/big");
    fs::write(&file, vec![1; 300_000]).unwrap();
    fs::hard_link(&file, folders[1].join("pkg/big")).unwrap();
    let bytes = allocated_bytes(&file);
    assert!(bytes > 0);
    for _ in 0..4 {
        let tree = scan_path(&root);
        let rows = tree.category_items(Category::QuickClean);
        assert_eq!(
            rows.iter()
                .map(|&id| &tree.node(id).path)
                .collect::<Vec<_>>(),
            folders.iter().collect::<Vec<_>>()
        );
        assert_eq!(tree.node(tree.root).size, bytes);
        assert_eq!(tree.quick_clean_total(), bytes);
        assert_eq!(tree.category_size(Category::Home), bytes);
        for id in rows {
            assert_eq!(tree.node(id).size, bytes);
            assert_eq!(tree.node(id).shared.bytes(), bytes);
        }
    }
}

#[cfg(unix)]
#[test]
fn reports_separate_shared_bytes_from_reclaimable_bytes_even_for_links_outside_the_scan() {
    let tmp = TempDir::new("other-link");
    let root = tmp.path().join("scan");
    let modules = root.join("node_modules");
    fs::create_dir_all(&modules).unwrap();
    let file = modules.join("internal");
    let kept = tmp.path().join("kept");
    fs::write(&file, vec![1; 32768]).unwrap();
    fs::write(&kept, vec![1; 65536]).unwrap();
    fs::hard_link(&kept, modules.join("linked")).unwrap();
    let output = |mode: &str| {
        let run = std::process::Command::new(env!("CARGO_BIN_EXE_scour"))
            .arg(mode)
            .arg(&root)
            .env("HOME", tmp.path())
            .output()
            .unwrap();
        assert!(run.status.success(), "{:?}", run.stderr);
        String::from_utf8(run.stdout).unwrap()
    };
    let report: serde_json::Value = serde_json::from_str(&output("--json")).unwrap();
    assert_eq!(report["reclaimable_bytes"], allocated_bytes(&file));
    assert_eq!(
        report["quick_clean"][0]["shared_bytes"],
        allocated_bytes(&kept)
    );
    assert_eq!(
        report["quick_clean"][0]["size"],
        allocated_bytes(&file) + allocated_bytes(&kept)
    );
    assert!(output("--plain").contains("shared"));
}

#[cfg(unix)]
#[test]
fn shared_data_stays_until_the_last_link_is_deleted() {
    let tmp = TempDir::new("shared-delete");
    let root = fs::canonicalize(tmp.path()).unwrap();
    let first = root.join("a/node_modules");
    let last = root.join("b/node_modules");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&last).unwrap();
    let file = first.join("lib");
    fs::write(&file, vec![1; 32768]).unwrap();
    fs::hard_link(&file, first.join("second")).unwrap();
    fs::hard_link(&file, last.join("third")).unwrap();
    let bytes = allocated_bytes(&file);
    let mut tree = scan_path(&root);
    let a = tree.find(&first).unwrap();
    let b = tree.find(&last).unwrap();
    let available = tree.disk.available_bytes;
    let mut both = tree.clone();
    let summary = delete_nodes(&mut both, &[a, b], DeleteMode::Permanent, true);
    assert_eq!(summary.permanent_bytes, bytes);
    assert_eq!(both.node(both.root).size, 0);
    let summary = delete_nodes(&mut tree, &[a], DeleteMode::Permanent, true);
    assert_eq!(summary.permanent_bytes, 0);
    assert_eq!(tree.disk.available_bytes, available);
    assert_eq!(tree.node(tree.root).size, bytes);
    assert_eq!(tree.node(b).shared.bytes(), 0);
    assert_eq!(tree.quick_clean_total(), bytes);
    let summary = delete_nodes(&mut tree, &[b], DeleteMode::Permanent, true);
    assert_eq!(summary.permanent_bytes, bytes);
    assert_eq!(tree.node(tree.root).size, 0);
}

#[cfg(unix)]
#[test]
fn trash_keeps_a_link_alive_when_the_other_link_is_deleted_from_an_expanded_folder() {
    let tmp = TempDir::new("shared-trash");
    let root = fs::canonicalize(tmp.path()).unwrap();
    let modules = root.join("node_modules");
    fs::create_dir_all(&modules).unwrap();
    let file = modules.join("one");
    fs::write(&file, vec![1; 32768]).unwrap();
    fs::hard_link(&file, modules.join("two")).unwrap();
    let bytes = allocated_bytes(&file);
    let mut tree = scan_path(&root);
    let parent = tree.find(&modules).unwrap();
    assert!(tree.node(parent).summarized);
    assert_eq!(tree.quick_clean_total(), bytes);
    expand_summarized_node(&mut tree, parent);
    let [one, two] = ["one", "two"].map(|name| tree.find(&modules.join(name)).unwrap());
    let trash = delete_nodes(&mut tree, &[one], DeleteMode::Trash, true);
    assert_eq!(trash.trashed_bytes, bytes);
    assert_eq!(tree.node(parent).shared.bytes(), bytes);
    assert_eq!(tree.quick_clean_total(), 0);
    let deleted = delete_nodes(&mut tree, &[two], DeleteMode::Permanent, true);
    assert_eq!(deleted.permanent_bytes, 0);
    assert_eq!(deleted.shared_bytes, bytes);
    assert_eq!(tree.node(tree.root).size, 0);
    assert_eq!(fs::read_dir(modules).unwrap().count(), 2);
}

#[cfg(unix)]
#[test]
fn nested_hardlink_shows_shared_bytes_and_keeps_the_mtime_without_inflating_the_parent() {
    const FAR_FUTURE_SECS: u64 = 4_000_000_000;
    let tmp = TempDir::new("hardlink-later");
    let nested = tmp.path().join("holder/nested");
    fs::create_dir_all(&nested).unwrap();
    let original = tmp.path().join("holder/original.bin");
    fs::write(&original, vec![b'h'; 300_000]).unwrap();
    fs::hard_link(&original, nested.join("link.bin")).unwrap();
    fs::File::options()
        .write(true)
        .open(&original)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(FAR_FUTURE_SECS))
        .unwrap();

    let tree = scan_path(tmp.path());

    let named = |name: &str| tree.nodes.iter().find(|n| n.name == name).expect("scanned node");
    assert_eq!(tree.node(tree.root).size, allocated_bytes(&original));
    assert_eq!(named("holder").file_count, 2);
    assert_eq!(named("nested").file_count, 1);
    assert_eq!(named("nested").size, allocated_bytes(&original));
    assert_eq!(named("nested").shared.bytes(), allocated_bytes(&original));
    assert_eq!(named("holder").shared.bytes(), 0);
    assert_eq!(named("nested").mtime_secs, FAR_FUTURE_SECS as i64);
}

#[cfg(unix)]
#[test]
fn crowded_directory_keeps_its_installer_and_the_first_of_its_largest_files() {
    let tmp = TempDir::new("crowded");
    let crowded = tmp.path().join("a/b/crowded");
    fs::create_dir_all(&crowded).unwrap();
    let fillers = |range: std::ops::Range<usize>| {
        for i in range {
            fs::write(crowded.join(format!("filler_{i:04}.txt")), b"x").unwrap();
        }
    };
    fillers(0..150);
    fs::write(crowded.join("twin_one.bin"), vec![b'1'; 1_500_000]).unwrap();
    fillers(150..300);
    fs::write(crowded.join("setup.deb"), vec![b'd'; 4096]).unwrap();
    fillers(300..450);
    fs::write(crowded.join("twin_two.bin"), vec![b'2'; 1_500_000]).unwrap();
    fillers(450..600);
    let listed: Vec<PathBuf> = fs::read_dir(&crowded).unwrap().flatten().map(|e| e.path()).collect();
    let expected_bytes: u64 = listed.iter().map(|path| allocated_bytes(path)).sum();

    let mut tree = scan_path(tmp.path());

    let crowded_id = tree.nodes.iter().find(|n| n.name == "crowded").expect("crowded dir").id;
    let node = tree.node(crowded_id);
    assert_eq!(node.file_count, 603);
    assert_eq!(node.size, expected_bytes);
    assert!(node.partial_files);
    let mut kept: Vec<&str> = node.children.iter().map(|&id| tree.node(id).name.as_str()).collect();
    kept.sort_unstable();
    let twins: Vec<&str> = kept.iter().copied().filter(|name| name.starts_with("twin_")).collect();
    assert_eq!(kept.len(), 2);
    assert_eq!(kept[0], "setup.deb");
    assert_eq!(twins.len(), 1);
    #[cfg(target_os = "linux")]
    {
        let first_twin = listed
            .iter()
            .filter_map(|path| path.file_name()?.to_str())
            .find(|name| name.starts_with("twin_"))
            .unwrap();
        assert_eq!(twins[0], first_twin);
    }

    expand_summarized_node(&mut tree, crowded_id);
    assert!(!tree.node(crowded_id).partial_files);
    assert_eq!(tree.node(crowded_id).children.len(), 603);
}

#[cfg(unix)]
#[test]
fn crowded_summarized_directory_counts_every_file() {
    let tmp = TempDir::new("crowded-sum");
    let modules = tmp.path().join("app/node_modules");
    fs::create_dir_all(modules.join("pkg")).unwrap();
    let mut expected_bytes = 0;
    for i in 0..700usize {
        let file = modules.join(format!("f{i:04}.js"));
        fs::write(&file, vec![b'j'; 100 + i * 20]).unwrap();
        expected_bytes += allocated_bytes(&file);
    }
    fs::write(modules.join("pkg/index.js"), b"x").unwrap();
    expected_bytes += allocated_bytes(&modules.join("pkg/index.js"));

    let tree = scan_path(tmp.path());

    let node = tree.nodes.iter().find(|n| n.name == "node_modules").expect("node_modules node");
    assert!(node.summarized);
    assert_eq!(node.file_count, 701);
    assert_eq!(node.size, expected_bytes);
}

#[cfg(unix)]
mod generated_trees {
    use super::*;
    use scour::model::{DirTree, NodeId};
    use scour::scanner::{LiveUpdates, scan_live};
    use std::sync::Mutex;
    use std::time::Duration;
    use std::collections::{BTreeMap, HashSet};
    use std::os::unix::fs::MetadataExt;

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, bound: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % bound
        }
    }

    fn grow(dir: &Path, rng: &mut Rng, depth: usize, regular_files: &mut Vec<PathBuf>) {
        let file_count = [0, 1, 7, 140, 300][rng.below(5) as usize];
        for i in 0..file_count {
            let path = dir.join(format!("f{i}"));
            match rng.below(12) {
                0 if !regular_files.is_empty() => {
                    let first_link = &regular_files[rng.below(regular_files.len() as u64) as usize];
                    fs::hard_link(first_link, &path).unwrap();
                }
                1 => std::os::unix::fs::symlink("f0", &path).unwrap(),
                _ => {
                    fs::write(&path, vec![b'x'; rng.below(9_000) as usize]).unwrap();
                    regular_files.push(path);
                }
            }
        }
        if depth == 3 {
            return;
        }
        for i in 0..rng.below(4) {
            let name = match rng.below(6) {
                0 => "node_modules".to_string(),
                1 => ".git".to_string(),
                _ => format!("d{i}"),
            };
            let sub = dir.join(name);
            if fs::create_dir(&sub).is_ok() {
                grow(&sub, rng, depth + 1, regular_files);
            }
        }
    }

    #[derive(Default)]
    struct PlainWalk {
        files_under: BTreeMap<PathBuf, u64>,
        bytes: u64,
        counted_links: HashSet<(u64, u64)>,
    }

    impl PlainWalk {
        fn visit(&mut self, dir: &Path, summed: bool, xdg: &XdgDirs) -> u64 {
            let mut files = 0;
            for entry in fs::read_dir(dir).unwrap().flatten() {
                let meta = entry.metadata().unwrap();
                let path = entry.path();
                if meta.is_dir() {
                    files += self.visit(&path, summed || is_opaque_fast_sum(&path, xdg), xdg);
                    continue;
                }
                files += 1;
                let counted = if meta.file_type().is_symlink() {
                    !summed
                } else {
                    meta.nlink() <= 1 || self.counted_links.insert((meta.dev(), meta.ino()))
                };
                if counted {
                    self.bytes += meta.blocks() * 512;
                }
            }
            self.files_under.insert(dir.to_path_buf(), files);
            files
        }
    }

    #[test]
    fn scan_agrees_with_a_plain_recursive_walk() {
        let xdg = XdgDirs::detect();
        for seed in 1..=8u64 {
            let tmp = TempDir::on_build_disk(&format!("generated-{seed}"));
            let root = fs::canonicalize(tmp.path()).unwrap();
            grow(&root, &mut Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)), 0, &mut Vec::new());
            let mut plain = PlainWalk::default();
            plain.visit(&root, false, &xdg);

            let tree = scan_path(&root);

            assert_eq!(tree.node(tree.root).size, plain.bytes, "seed {seed}: total bytes");
            assert_eq!(tree.skipped_entries, 0, "seed {seed}: skipped entries");
            let dirs: Vec<_> = tree.nodes.iter().filter(|n| n.is_dir).collect();
            assert!(!dirs.is_empty());
            for node in dirs {
                assert_eq!(
                    Some(&node.file_count),
                    plain.files_under.get(&node.path),
                    "seed {seed}: files under {}",
                    node.path.display()
                );
            }
        }
    }

    fn picture(tree: &DirTree) -> String {
        let path_of = |id: &NodeId| tree.node(*id).path.clone();
        let live = |id: &&NodeId| !tree.node(**id).deleted;
        let mut entries: Vec<String> = tree
            .nodes
            .iter()
            .filter(|node| !node.deleted)
            .map(|node| {
                let mut children: Vec<PathBuf> = node.children.iter().filter(live).map(path_of).collect();
                children.sort();
                format!(
                    "{:?} {:?} in {:?}: {} bytes, {} shared, {} files, dir {}, symlink {}, mtime {}, {:?} {:?} {:?}, summarized {}, partial {}, holds {:?}",
                    node.path,
                    node.name,
                    node.parent.as_ref().map(path_of),
                    node.size,
                    node.shared.bytes(),
                    node.file_count,
                    node.is_dir,
                    node.is_symlink,
                    node.mtime_secs,
                    node.category,
                    node.verdict,
                    node.reason,
                    node.summarized,
                    node.partial_files,
                    children,
                )
            })
            .collect();
        entries.sort();
        let sorted = |ids: &[NodeId]| {
            let mut paths: Vec<PathBuf> = ids.iter().filter(live).map(path_of).collect();
            paths.sort();
            paths
        };
        let roots: Vec<_> = tree
            .category_roots
            .iter()
            .map(|(category, ids)| (category, sorted(ids)))
            .collect();
        let quick_clean = sorted(&tree.quick_clean);
        format!(
            "{entries:#?}\n{roots:?}\n{quick_clean:?}\n{:?}",
            (
                &tree.scan_path,
                &tree.home_path,
                tree.single_path_mode,
                tree.skipped_entries,
                &tree.system_hints,
            )
        )
    }

    #[test]
    fn listing_carried_over_from_an_earlier_tree_equals_one_read_from_disk() {
        for seed in 1..=8u64 {
            let tmp = TempDir::new(&format!("adopt-{seed}"));
            let root = fs::canonicalize(tmp.path()).unwrap().join("scanned");
            fs::create_dir(&root).unwrap();
            grow(&root, &mut Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)), 0, &mut Vec::new());
            fs::create_dir_all(root.join("app/node_modules/pkg")).unwrap();
            fs::write(root.join("app/node_modules/pkg/index.js"), vec![b'j'; 5_000]).unwrap();
            let opts = ScanOptions {
                path: Some(root.clone()),
                include_system: false,
            };
            let fresh = || scan(&opts, Arc::new(ScanProgress::new()));
            let (mut earlier, mut carried, mut read) = (fresh(), fresh(), fresh());
            let mut folded: Vec<PathBuf> = earlier
                .nodes
                .iter()
                .filter(|node| node.is_dir && (node.summarized || node.partial_files))
                .map(|node| node.path.clone())
                .collect();
            folded.push(root.join("app/node_modules/pkg"));
            assert!(folded.len() > 1, "seed {seed}");

            for path in &folded {
                if let Some(id) = carried.find(path) {
                    carried.adopt_listing(id, &earlier);
                }
            }
            assert!(picture(&carried) == picture(&read), "seed {seed}: a folded folder was carried over");
            for path in &folded {
                let id = earlier.find_listing(path, expand_summarized_node).expect("folded folder");
                expand_summarized_node(&mut earlier, id);
            }
            for path in &folded {
                let id = carried.find_listing(path, |tree, id| tree.adopt_listing(id, &earlier));
                carried.adopt_listing(id.expect("folded folder"), &earlier);
                let id = read.find(path).expect("folded folder");
                expand_summarized_node(&mut read, id);
            }

            for node in &carried.nodes {
                let sizes: Vec<u64> = node.children.iter().map(|id| carried.node(*id).size).collect();
                assert!(sizes.is_sorted_by(|a, b| a >= b), "seed {seed}: {}", node.path.display());
            }
            let (carried, read) = (picture(&carried), picture(&read));
            let differing = carried.lines().zip(read.lines()).find(|(a, b)| a != b);
            assert!(carried == read, "seed {seed}: {differing:#?}");
        }
    }

    #[test]
    fn scan_with_partial_trees_ends_with_the_tree_of_a_plain_scan() {
        for seed in 1..=8u64 {
            let tmp = TempDir::new(&format!("live-{seed}"));
            let root = fs::canonicalize(tmp.path()).unwrap().join("scanned");
            fs::create_dir(&root).unwrap();
            grow(&root, &mut Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)), 0, &mut Vec::new());
            fs::create_dir_all(root.join("app/node_modules")).unwrap();
            fs::write(root.join("app/node_modules/dep.js"), vec![b'j'; 5_000]).unwrap();
            let opts = ScanOptions {
                path: Some(root.clone()),
                include_system: false,
            };

            let plain = scan(&opts, Arc::new(ScanProgress::new()));
            assert!(!plain.quick_clean.is_empty(), "seed {seed}");
            let partials = Mutex::new(Vec::new());
            let show = |tree: DirTree| partials.lock().unwrap().push(tree);
            let live = LiveUpdates {
                every: Duration::ZERO,
                show: &show,
            };
            let mut tree = scan_live(&opts, Arc::new(ScanProgress::new()), Some(live));
            let (with_partials, without) = (picture(&tree), picture(&plain));
            let differing = with_partials.lines().zip(without.lines()).find(|(a, b)| a != b);
            assert!(with_partials == without, "seed {seed}: {differing:#?}");

            for partial in partials.into_inner().unwrap() {
                assert_eq!(partial.node(partial.root).path, root, "seed {seed}");
                for node in &partial.nodes {
                    let Some(id) = partial.find(&node.path) else {
                        continue;
                    };
                    assert_eq!(id, node.id, "seed {seed}: {}", node.path.display());
                    let scanned = tree.find(&node.path).map(|id| tree.node(id));
                    let scanned = scanned.unwrap_or_else(|| panic!("seed {seed}: {}", node.path.display()));
                    assert!(node.size <= scanned.size, "seed {seed}: {}", node.path.display());
                    assert!(node.file_count <= scanned.file_count, "seed {seed}: {}", node.path.display());
                }
            }

            for node in &tree.nodes {
                assert_eq!(tree.find(&node.path), Some(node.id), "seed {seed}: {}", node.path.display());
            }
            let folded = tree.nodes.iter().find(|n| n.is_dir && (n.summarized || n.partial_files));
            if let Some(id) = folded.map(|node| node.id) {
                expand_summarized_node(&mut tree, id);
            }
            let top = tree.node(tree.root).children.clone();
            let doomed: Vec<NodeId> = top
                .last()
                .into_iter()
                .chain(top.first().and_then(|first| tree.node(*first).children.first()))
                .copied()
                .collect();
            for &id in &doomed {
                tree.mark_node_deleted(id);
            }
            for &id in &doomed {
                assert_eq!(tree.find(&tree.node(id).path), None);
            }
            assert_eq!(tree.find(tmp.path()), None);
        }
    }
}

#[cfg(unix)]
#[test]
fn cleanup_preferences_lock_real_parents_of_missing_paths_under_symlinks() {
    use scour::preferences::Preferences;
    let tmp = TempDir::new("missing-exclusion");
    let home = tmp.path().canonicalize().unwrap();
    let modules = home.join("node_modules");
    fs::create_dir(&modules).unwrap();
    fs::write(modules.join("other"), b"keep").unwrap();
    std::os::unix::fs::symlink(&modules, home.join("alias")).unwrap();
    let config = home.join("config.toml");
    fs::write(&config, "exclude = ['~/alias/not-yet/keep']").unwrap();
    let mut tree = scan_path(&home);
    let id = tree.find(&modules).unwrap();
    assert!(tree.quick_clean.contains(&id));
    tree.apply_preferences(Preferences::load(&config, &home).unwrap());
    assert!(!tree.quick_clean.contains(&id));
    assert!(plan_delete(&tree, &[id], DeleteMode::Permanent, false).items.is_empty());
    expand_summarized_node(&mut tree, id);
    let other = tree.find(&modules.join("other")).unwrap();
    assert_eq!(plan_delete(&tree, &[other], DeleteMode::Smart, false).items.len(), 1);
}

#[test]
fn cleanup_preferences_lock_excluded_paths_and_parents_even_after_expansion() {
    use scour::preferences::Preferences;
    let tmp = TempDir::new("preferences");
    let home = tmp.path().canonicalize().unwrap();
    let config = home.join("config.toml");
    let modules = home.join("node_modules");
    for name in ["keep", "keeper"] {
        fs::create_dir_all(modules.join(name)).unwrap();
        fs::write(modules.join(name).join("item"), b"keep").unwrap();
    }
    let mut tree = scan_path(&home);
    let id = tree.find(&modules).unwrap();
    assert!(tree.quick_clean.contains(&id));
    fs::write(&config, "exclude = ['~/node_modules/keep']").unwrap();
    tree.apply_preferences(Preferences::load(&config, &home).unwrap());
    assert!(!tree.quick_clean.contains(&id));
    expand_summarized_node(&mut tree, id);
    let keep = tree.find(&modules.join("keep")).unwrap();
    let sibling = tree.find(&modules.join("keeper")).unwrap();
    for mode in [DeleteMode::Smart, DeleteMode::Permanent, DeleteMode::Trash] {
        assert!(plan_delete(&tree, &[id], mode, false).items.is_empty());
        assert!(plan_delete(&tree, &[keep], mode, false).items.is_empty());
        assert_eq!(plan_delete(&tree, &[sibling], mode, false).items.len(), 1);
    }
    for bad in ["exlude = ['~/x']", "exclude = ['../x']", "exclude = ['~/one/../two']", "sort = 'bad'"] {
        fs::write(&config, bad).unwrap();
        assert!(Preferences::load(&config, &home).is_err(), "{bad}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn scan_changes_preserve_distinct_raw_folder_names_and_scan_roots() {
    use scour::changes::compare;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let home = TempDir::new("raw-paths");
    let root = home.path().join(OsStr::from_bytes(b"root-\xff"));
    let state = home.path().join("state");
    let opts = ScanOptions {
        path: Some(root.clone()),
        include_system: false,
    };
    let names: Vec<_> = (0x80..=0xff)
        .map(|byte| OsStr::from_bytes(&[b'd', b'i', b'r', b'-', byte]).to_owned())
        .collect();
    for name in names
        .iter()
        .map(|name| name.as_os_str())
        .chain([OsStr::new("dir-�")])
    {
        fs::create_dir_all(root.join(name)).unwrap();
        fs::write(root.join(name).join("file"), vec![1; 8192]).unwrap();
    }
    let first = compare(&opts, &state, false, 20).unwrap();
    let json = serde_json::to_value(&first).unwrap();
    assert_eq!(
        json["root"],
        serde_json::to_value(first.root.as_os_str()).unwrap()
    );
    assert!(
        compare(&opts, &state, false, 20)
            .unwrap()
            .changes
            .is_empty()
    );
    for name in &names {
        fs::remove_dir_all(root.join(name)).unwrap();
    }
    let removed = compare(&opts, &state, false, names.len()).unwrap();
    assert_eq!(removed.changes.len(), names.len());
    for name in &names {
        assert!(
            removed
                .changes
                .iter()
                .any(|change| change.path == Path::new(name) && change.delta_bytes < 0)
        );
    }
    let json = serde_json::to_value(&removed).unwrap();
    assert_ne!(json["changes"][0]["path"], json["changes"][1]["path"]);
    assert!(removed.plain().contains(r"dir-\xfe"));
    assert!(removed.plain().contains(r"dir-\xff"));
}

#[cfg(unix)]
#[test]
fn scan_changes_count_hardlinked_data_once_without_assigning_it_to_a_racing_folder() {
    use scour::changes::compare;
    let home = TempDir::new("shared");
    let root = home.path().join("projects");
    let state = home.path().join("state");
    let opts = ScanOptions {
        path: Some(root.clone()),
        include_system: false,
    };
    for folder in ["a", "b", "node_modules"] {
        fs::create_dir_all(root.join(folder)).unwrap();
    }
    compare(&opts, &state, false, 20).unwrap();
    let original = root.join("a/file");
    fs::write(&original, vec![1; 32768]).unwrap();
    fs::hard_link(&original, root.join("b/link")).unwrap();
    fs::hard_link(&original, root.join("node_modules/link")).unwrap();
    let added = compare(&opts, &state, false, 20).unwrap();
    let bytes = allocated_bytes(&original);
    assert_eq!(added.delta_bytes, i128::from(bytes));
    assert!(added.changes.is_empty());
    assert_eq!(added.shared_delta_bytes, Some(i128::from(bytes)));
    assert!(added.plain().contains("Shared hard links"));
    let normal = scan_path(&root);
    assert_eq!(normal.node(normal.root).size, bytes);
    for _ in 0..8 {
        let same = compare(&opts, &state, false, 20).unwrap();
        assert_eq!(same.delta_bytes, 0);
        assert!(same.changes.is_empty());
    }
    fs::write(&original, vec![2; 131072]).unwrap();
    let growth = compare(&opts, &state, true, 20).unwrap();
    assert_eq!(
        growth.delta_bytes,
        i128::from(allocated_bytes(&original)) - i128::from(bytes)
    );
    assert!(growth.changes.is_empty());
    assert_eq!(growth.shared_delta_bytes, Some(growth.delta_bytes));
    let path = fs::read_dir(&state)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|f| f.extension().is_some_and(|x| x == "json"))
        .unwrap();
    let mut legacy: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    legacy.as_object_mut().unwrap().remove("shared_bytes");
    legacy["sizes"]["a"] = bytes.into();
    fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    let migrated = compare(&opts, &state, false, 20).unwrap();
    assert_eq!(migrated.delta_bytes, growth.delta_bytes);
    assert_eq!(migrated.shared_delta_bytes, None);
    assert!(migrated.changes.is_empty());
}

#[cfg(unix)]
#[test]
fn scan_changes_ignore_intentional_privacy_skips_but_keep_the_last_complete_scan() {
    use std::os::unix::fs::PermissionsExt;
    let home = TempDir::new("privacy-skip");
    let compare = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_scour"))
            .args(["--changes", "--json"])
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env("XDG_STATE_HOME", home.path().join("state"))
            .output()
            .unwrap()
    };
    fs::create_dir_all(home.path().join("Library/Mail")).unwrap();
    let first = compare();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    fs::write(home.path().join("Library/Mail/private"), vec![1; 8192]).unwrap();
    let next = compare();
    assert!(next.status.success());
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&next.stdout).unwrap()["delta_bytes"], 0);
    let unavailable = home.path().join("unavailable");
    fs::create_dir(&unavailable).unwrap();
    fs::set_permissions(&unavailable, fs::Permissions::from_mode(0)).unwrap();
    if fs::read_dir(&unavailable).is_err() {
        fs::write(home.path().join("visible"), vec![1; 8192]).unwrap();
        let failed = compare();
        assert!(!failed.status.success());
        assert!(String::from_utf8_lossy(&failed.stderr).contains("incomplete scan"));
        fs::set_permissions(&unavailable, fs::Permissions::from_mode(0o700)).unwrap();
        let resumed = compare();
        assert!(resumed.status.success());
        let report: serde_json::Value = serde_json::from_slice(&resumed.stdout).unwrap();
        assert!(report["delta_bytes"].as_i64().unwrap() > 0);
    }
}

#[test]
fn scan_changes_ignore_snapshot_storage_under_an_opaque_parent() {
    use scour::changes::compare;
    let home = TempDir::new("opaque-state");
    let cache = home.path().join("node_modules");
    let state = cache.join("state/scour");
    let opts = ScanOptions { path: Some(home.path().into()), include_system: false };
    compare(&opts, &state, false, 20).unwrap();
    let next = compare(&opts, &state, false, 20).unwrap();
    assert_eq!(next.delta_bytes, 0);
    assert!(next.changes.is_empty());
    fs::write(cache.join("sibling"), vec![1; 8192]).unwrap();
    let growth = compare(&opts, &state, true, 20).unwrap();
    assert_eq!(growth.changes.len(), 1);
    assert_eq!(growth.changes[0].path, Path::new("node_modules"));
    assert!(growth.delta_bytes > 0);
}

#[test]
fn scan_changes_reconcile_growth_removal_and_dry_runs_without_advancing_on_errors() {
    use scour::changes::compare;
    let tmp = TempDir::new("changes");
    let root = tmp.path().join("projects");
    let state = tmp.path().join("state");
    for name in ["repo", "gone", ".cache/clang", ".t3/worktrees"] {
        fs::create_dir_all(root.join(name)).unwrap();
        fs::write(root.join(name).join("file"), vec![1; 8192]).unwrap();
    }
    let opts = ScanOptions { path: Some(root.clone()), include_system: false };
    let first = compare(&opts, &state, false, 20).unwrap();
    assert!(first.previous.is_none());
    fs::remove_dir_all(root.join("gone")).unwrap();
    fs::write(root.join(".cache/clang/file"), vec![1; 131072]).unwrap();
    fs::write(root.join("repo/new"), vec![1; 32768]).unwrap();
    let preview = compare(&opts, &state, true, 1).unwrap();
    assert_eq!(preview.changes.len(), 1);
    assert_eq!(preview.changes[0].path, Path::new(".cache/clang"));
    let next = compare(&opts, &state, false, 20).unwrap();
    assert_eq!(next.delta_bytes, preview.delta_bytes);
    assert_eq!(next.changes.len(), 3);
    assert_eq!(next.changes.iter().map(|c| c.delta_bytes).sum::<i128>(), next.delta_bytes);
    assert!(next.changes.iter().any(|c| c.path == Path::new("gone") && c.delta_bytes < 0));
    assert!(compare(&opts, &state, false, 20).unwrap().changes.is_empty());
    let file = fs::read_dir(&state).unwrap().flatten().map(|e| e.path())
        .find(|f| f.extension().is_some_and(|x| x == "json")).unwrap();
    fs::write(&file, b"{").unwrap();
    assert!(compare(&opts, &state, false, 20).is_err());
    assert_eq!(fs::read(file).unwrap(), b"{");
}

#[test]
fn scan_changes_total_matches_disk_usage_delta_over_many_snapshots() {
    use scour::changes::compare;
    let tmp = TempDir::new("change-series");
    let root = tmp.path().canonicalize().unwrap();
    let state = root.join(".local/state/scour");
    let opts = ScanOptions { path: Some(root.clone()), include_system: false };
    let mut previous = 0i128;
    compare(&opts, &state, false, 20).unwrap();
    for i in 1..=32 {
        let dir = root.join(format!(".cache/{}", i % 7));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("data"), vec![1; ((i * 13) % 17) * 4096]).unwrap();
        let tree = scan_path(&root);
        let now = i128::from(tree.node(tree.find(&root.join(".cache")).unwrap()).size);
        let report = compare(&opts, &state, false, i % 3).unwrap();
        assert_eq!(report.delta_bytes, now - previous, "step {i}");
        previous = now;
    }
}

#[cfg(unix)]
#[test]
fn developer_report_groups_sessions_and_distinguishes_active_projects_and_orphan_caches() {
    use scour::developer::inspect;
    let tmp = TempDir::new("developer");
    let root = tmp.path().canonicalize().unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(40 * 86400);
    for project in ["idle", "active"] {
        let path = root.join(project);
        fs::create_dir_all(path.join("node_modules")).unwrap();
        fs::write(path.join("node_modules/data"), vec![1; 8192]).unwrap();
        for entry in ["node_modules/data", "node_modules", ""] {
            fs::File::open(path.join(entry))
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
    }
    fs::write(root.join("active/source"), b"new").unwrap();
    for dir in [
        ".claude/projects/project-a",
        ".codex/sessions/2026/12",
        "src/__pycache__",
    ] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    for i in 1..=2 {
        fs::write(
            root.join(format!(".claude/projects/project-a/{i}.jsonl")),
            b"private text",
        )
        .unwrap();
        fs::write(
            root.join(format!(".codex/sessions/2026/12/rollout-{i}.jsonl")),
            b"{\"type\":\"session_meta\",\"payload\":{\"cwd\":\"/project-b\"}}\nprivate text",
        )
        .unwrap();
    }
    for name in ["present", "missing"] {
        fs::write(
            root.join(format!("src/__pycache__/{name}.cpython-312.pyc")),
            b"cache",
        )
        .unwrap();
    }
    fs::write(root.join("src/present.py"), b"source").unwrap();
    std::os::unix::fs::symlink(
        root.join(".claude/projects"),
        root.join(".codex/archived_sessions"),
    )
    .unwrap();
    let tree = scan_path(&root);
    let report = inspect(&tree, false).unwrap();
    assert_eq!(report.idle_builds.len(), 1);
    assert!(report.idle_builds[0].path.ends_with("idle/node_modules"));
    assert_eq!(report.orphan_caches.len(), 1);
    assert!(
        report.orphan_caches[0]
            .path
            .ends_with("missing.cpython-312.pyc")
    );
    assert_eq!(report.sessions.len(), 2);
    assert!(report.sessions.iter().all(|s| s.count == 2 && s.latest > 0));
    let text = report.plain();
    assert!(text.contains("project-a") && text.contains("/project-b"));
    assert!(!text.contains("private text"));
    assert!(root.join("idle/node_modules/data").exists());
}

#[cfg(unix)]
#[test]
fn developer_report_keeps_native_git_paths_and_displays_non_utf8_names() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = TempDir::new("git-bytes");
    let raw_path = tmp
        .path()
        .canonicalize()
        .unwrap()
        .join(std::ffi::OsStr::from_bytes(b"repo-\xff"));
    let repo = match fs::create_dir(&raw_path) {
        Ok(()) => raw_path.clone(),
        Err(err) if err.raw_os_error() == Some(rustix::io::Errno::ILSEQ.raw_os_error()) => {
            raw_path.with_file_name("repo-東京")
        }
        Err(err) => panic!("create test repository: {err}"),
    };
    let cache = repo.join("__pycache__");
    fs::create_dir_all(&cache).unwrap();
    assert!(
        std::process::Command::new("git")
            .current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .args(["init", "-q", "-b", "trunk"])
            .status()
            .unwrap()
            .success()
    );
    fs::write(repo.join("local"), b"unsaved").unwrap();
    fs::write(cache.join("gone.cpython-312.pyc"), b"cache").unwrap();
    let mut report = scour::developer::inspect(&scan_path(&repo), true).unwrap();
    assert_eq!(report.worktrees[0].path, repo);
    assert_eq!(report.worktrees[0].dirty, Some(true));
    let orphan = &mut report.orphan_caches[0].path;
    let relative = orphan.strip_prefix(&repo).unwrap();
    if repo != raw_path {
        *orphan = raw_path.join(relative);
        report.worktrees[0].path = raw_path;
    }
    assert!(report.plain().contains("repo-�"));
    let json = serde_json::to_value(&report).unwrap();
    assert!(
        json["worktrees"][0]["path"]
            .as_str()
            .unwrap()
            .ends_with("repo-�")
    );
    assert!(
        json["orphan_caches"][0]["path"]
            .as_str()
            .unwrap()
            .contains("repo-�")
    );
}

#[test]
fn developer_report_separates_merge_status_from_unsaved_work_and_missing_checkouts() {
    use scour::developer::inspect;
    use std::io::Write;
    use std::process::{Command, Stdio};
    let tmp = TempDir::new("worktrees");
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let git = || {
        let mut cmd = Command::new("git");
        cmd.current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .args(["-c", "core.hooksPath=/dev/null"]);
        cmd
    };
    assert!(
        git()
            .args(["init", "-q", "-b", "trunk"])
            .status()
            .unwrap()
            .success()
    );
    let mut import = git()
        .args(["fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    import.stdin.take().unwrap().write_all(b"commit refs/heads/trunk\ncommitter Fixture <fixture@example.invalid> 1700000000 +0000\ndata 4\ntest\n\ncommit refs/heads/topic\ncommitter Fixture <fixture@example.invalid> 1700000001 +0000\ndata 5\nahead\nfrom refs/heads/trunk\n\ndone\n").unwrap();
    assert!(import.wait().unwrap().success());
    for args in [
        vec!["worktree", "add", "-q", "-b", "finished", "../has space"],
        vec!["worktree", "add", "-q", "../other", "topic"],
        vec!["worktree", "add", "-q", "-b", "old", "../gone"],
    ] {
        assert!(git().args(args).status().unwrap().success());
    }
    fs::write(tmp.path().join("has space/local"), b"unsaved").unwrap();
    fs::rename(tmp.path().join("gone"), tmp.path().join("moved")).unwrap();
    let tree = scan_path(&repo);
    assert!(inspect(&tree, false).unwrap().worktrees.is_empty());
    let report = inspect(&tree, true).unwrap();
    let row = |name| {
        report
            .worktrees
            .iter()
            .find(|r| r.path.ends_with(name))
            .unwrap()
    };
    assert_eq!(row("has space").merged, Some(true));
    assert_eq!(row("has space").dirty, Some(true));
    assert_eq!(row("other").merged, Some(false));
    assert_eq!(row("other").dirty, Some(false));
    assert!(row("gone").prunable);
    assert_eq!(row("gone").dirty, None);
    assert_eq!(
        fs::read(tmp.path().join("has space/local")).unwrap(),
        b"unsaved"
    );
    assert!(
        git()
            .args(["config", "--local", "filter.fixture.clean", "false"])
            .status()
            .unwrap()
            .success()
    );
    let guarded = inspect(&tree, true).unwrap();
    assert!(guarded.worktrees.iter().all(|row| row.dirty.is_none()));
}

#[test]
fn batch_updates_match_individual_removals_for_nested_and_sibling_targets() {
    let tmp = TempDir::new("batch-tree");
    let root = tmp.path().canonicalize().unwrap();
    for i in 0..8 {
        for j in 0..8 {
            let folder = root.join(format!("project-{i}/build-{j}"));
            fs::create_dir_all(&folder).unwrap();
            fs::write(folder.join("data"), vec![1; (i + j + 1) * 4096]).unwrap();
        }
    }
    let tree = scan_path(&root);
    let mut seed = 8585u64;
    for _ in 0..100 {
        let mut targets = Vec::new();
        for n in &tree.nodes {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            if n.is_dir && n.id != tree.root && seed >> 62 == 0 {
                targets.push(n.id);
            }
        }
        let mut one = tree.clone();
        let mut batch = tree.clone();
        let mut total = 0;
        for id in collapse_nested(&one, &targets) {
            total += one.mark_node_deleted(id);
        }
        let result = delete_nodes(&mut batch, &targets, DeleteMode::Permanent, true);
        assert_eq!(total, result.permanent_bytes);
        for (a, b) in one.nodes.iter().zip(&batch.nodes) {
            assert_eq!((a.deleted, a.size, a.file_count), (b.deleted, b.size, b.file_count));
            if b.deleted { continue; }
            let mut expected = a.children.clone();
            let mut actual = b.children.clone();
            expected.sort_unstable_by_key(|id| id.0);
            actual.sort_unstable_by_key(|id| id.0);
            assert_eq!(actual, expected);
            assert!(b.children.windows(2).all(|pair| batch.node(pair[0]).size >= batch.node(pair[1]).size));
        }
    }
}

#[test]
fn opt_subfolders_classify_normally_while_opt_and_homebrew_stay_locked() {
    let xdg = XdgDirs::from_home(PathBuf::from("/home/tester"));
    let now = 1_750_000_000i64;

    for locked in ["/opt", "/opt/homebrew", "/opt/homebrew/Cellar/git"] {
        let p = Path::new(locked);
        assert!(is_protected(p, &xdg), "expected protected for {locked}");
        let c = classify_path(p, true, false, now, now, &xdg);
        assert_eq!(c.verdict, Verdict::System, "expected System for {locked}");
    }

    let opt_git = Path::new("/opt/git/repo");
    assert!(!is_protected(opt_git, &xdg));
    assert_eq!(
        classify_path(opt_git, true, false, now, now, &xdg).verdict,
        Verdict::Yours
    );

    let opt_nm = Path::new("/opt/git/repo/node_modules");
    assert!(!is_protected(opt_nm, &xdg));
    let nm_class = classify_path(opt_nm, true, false, now, now, &xdg);
    assert_eq!(nm_class.verdict, Verdict::Junk);
    assert!(is_bulk_mark_safe(opt_nm, nm_class.verdict, &xdg));

    for boundary in ["/usr2/repo/node_modules", "/bootleg/repo/node_modules"] {
        let p = Path::new(boundary);
        assert!(!is_protected(p, &xdg), "should not lock {boundary}");
        assert_eq!(
            classify_path(p, true, false, now, now, &xdg).verdict,
            Verdict::Junk,
            "should classify {boundary} as Junk"
        );
    }
}

#[test]
fn not_system_reclassifies_subfolders_and_keeps_excludes_and_os_roots_locked() {
    let tmp = TempDir::new("not-system");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let xdg = XdgDirs::from_home(home.clone());
    let now = 1_750_000_000i64;

    let config = tmp.path().join("config.toml");
    for rejected in [
        "/",
        "/var",
        "/var/",
        "/opt",
        "/opt/",
        "/usr",
        "/usr/",
        "/usr/.",
        "/etc/app",
        "/boot/efi",
    ] {
        fs::write(&config, format!("not_system = [{rejected:?}]\n")).unwrap();
        assert!(
            Preferences::load(&config, &home).is_err(),
            "expected not_system = [{rejected:?}] to be rejected"
        );
    }

    #[cfg(unix)]
    {
        let sneaky = tmp.path().join("etc-link");
        std::os::unix::fs::symlink("/etc", &sneaky).unwrap();
        fs::write(&config, format!("not_system = [{:?}]\n", sneaky.display().to_string())).unwrap();
        assert!(
            Preferences::load(&config, &home).is_err(),
            "symlink to /etc in not_system must be rejected"
        );
    }

    fs::write(
        &config,
        "not_system = [\"/var/git\", \"/usr/local/src\"]\nexclude = [\"/var/git/keep\"]\n",
    )
    .unwrap();
    let prefs = Preferences::load(&config, &home).unwrap();
    assert!(prefs.is_not_system(Path::new("/var/git/repo/node_modules")));
    assert!(prefs.is_not_system(Path::new("/usr/local/src/app/node_modules")));
    assert!(!prefs.is_protected(Path::new("/var/git/repo/node_modules"), &xdg));
    assert!(!prefs.is_protected(Path::new("/usr/local/src/app/node_modules"), &xdg));
    assert!(prefs.is_protected(Path::new("/var/git/keep"), &xdg));
    assert!(prefs.is_protected(Path::new("/var/git"), &xdg));
    assert!(prefs.is_protected(Path::new("/var/lib/docker"), &xdg));
    assert!(prefs.is_protected(&xdg.home.join(".ssh"), &xdg));

    let make_node = |id: usize, parent: Option<usize>, path: &str, name: &str, size: u64, children: Vec<usize>| {
        let p = PathBuf::from(path);
        let c = classify_path(&p, true, false, now, now, &xdg);
        Node {
            shared: Default::default(),
            id: NodeId(id),
            parent: parent.map(NodeId),
            name: name.to_string(),
            path: p,
            size,
            file_count: 10,
            mtime_secs: now,
            is_dir: true,
            is_symlink: false,
            summarized: false,
            partial_files: false,
            verdict: c.verdict,
            category: Category::Home,
            reason: c.reason,
            children: children.into_iter().map(NodeId).collect(),
            deleted: false,
        }
    };

    let mut tree = DirTree {
        totals: Default::default(),
        preferences: Preferences::default(),
        root: NodeId(0),
        scan_path: PathBuf::from("/var/git"),
        home_path: xdg.home.clone(),
        single_path_mode: true,
        nodes: vec![
            make_node(0, None, "/var/git", "git", 5000, vec![1, 3, 5]),
            make_node(1, Some(0), "/var/git/repo", "repo", 2000, vec![2]),
            make_node(2, Some(1), "/var/git/repo/node_modules", "node_modules", 2000, vec![]),
            make_node(3, Some(0), "/var/git/keep", "keep", 1000, vec![4]),
            make_node(4, Some(3), "/var/git/keep/node_modules", "node_modules", 1000, vec![]),
            make_node(5, Some(0), "/usr/local/src/app/node_modules", "node_modules", 2000, vec![]),
        ],
        category_roots: Vec::new(),
        quick_clean: Vec::new(),
        system_hints: Vec::new(),
        disk: DiskStats::default(),
        elapsed: std::time::Duration::ZERO,
        skipped_entries: 0,
        now_secs: now,
    };

    assert_eq!(tree.node(NodeId(2)).verdict, Verdict::Protected);
    assert_eq!(tree.node(NodeId(5)).verdict, Verdict::System);
    tree.category_roots = vec![
        (Category::Home, vec![NodeId(1), NodeId(3)]),
        (Category::Dev, vec![]),
        (Category::System, vec![NodeId(5)]),
    ];
    tree.apply_preferences(prefs);

    assert_eq!(tree.node(NodeId(0)).verdict, Verdict::Protected);
    assert_eq!(tree.node(NodeId(1)).verdict, Verdict::Yours);
    assert_eq!(tree.node(NodeId(2)).verdict, Verdict::Junk);
    assert_eq!(tree.node(NodeId(3)).verdict, Verdict::Protected);
    assert_eq!(tree.node(NodeId(4)).verdict, Verdict::Protected);
    assert_eq!(tree.node(NodeId(5)).verdict, Verdict::Junk);
    assert_eq!(tree.quick_clean, vec![NodeId(5), NodeId(2)]);
    assert_eq!(tree.category_items(Category::Dev), &[NodeId(5)]);
    assert!(tree.category_items(Category::System).is_empty());
    assert_eq!(tree.category_items(Category::Home), &[NodeId(1), NodeId(3)]);
    assert_eq!(
        effective_action(&tree, NodeId(2), DeleteMode::Smart),
        EffectiveAction::Permanent
    );
    assert_eq!(
        effective_action(&tree, NodeId(5), DeleteMode::Smart),
        EffectiveAction::Permanent
    );

    let plan = plan_delete(&tree, &[NodeId(2), NodeId(4), NodeId(5)], DeleteMode::Smart, true);
    assert_eq!(plan.protected_skipped, 1);
    assert_eq!(plan.items.len(), 2);
    assert!(plan.items.iter().all(|item| item.action == EffectiveAction::Permanent));
}

#[cfg(unix)]
#[test]
fn expanded_folder_deletion_handles_external_and_internal_hardlinks_together() {
    let tmp = TempDir::new("expand-ext-and-int-links");
    let outside = tmp.path().join("outside");
    let scan_root = tmp.path().join("scan");
    let nm = scan_root.join("node_modules");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(nm.join("ext_pkg")).unwrap();
    fs::create_dir_all(nm.join("int_a")).unwrap();
    fs::create_dir_all(nm.join("int_b")).unwrap();

    // External-only hardlink (other link outside scanned folder -> single_seen in scan)
    let ext_src = outside.join("ext.bin");
    fs::write(&ext_src, vec![1u8; 65536]).unwrap();
    fs::hard_link(&ext_src, nm.join("ext_pkg/ext.bin")).unwrap();

    // Internal hardlink (both links inside node_modules -> multi_seen in scan, drops at node_modules)
    let int_src = nm.join("int_a/int.bin");
    fs::write(&int_src, vec![2u8; 32768]).unwrap();
    fs::hard_link(&int_src, nm.join("int_b/int.bin")).unwrap();

    let mut tree = scan_path(&scan_root);
    let nm_id = tree.find(&nm).expect("node_modules");
    let ext_size = tree.node(nm_id).shared.bytes();
    let total_size = tree.node(nm_id).size;
    assert!(ext_size >= 65536, "external link must be marked shared");
    assert!(
        total_size >= ext_size + 32768,
        "node_modules size must include internal link once plus external link"
    );

    expand_summarized_node(&mut tree, nm_id);
    let ext_pkg = tree.find(&nm.join("ext_pkg")).expect("ext_pkg");
    let int_a = tree.find(&nm.join("int_a")).expect("int_a");
    let int_b = tree.find(&nm.join("int_b")).expect("int_b");
    assert_eq!(tree.node(ext_pkg).shared.bytes(), ext_size);
    assert!(tree.node(int_a).shared.bytes() >= 32768);
    assert!(tree.node(int_b).shared.bytes() >= 32768);

    // Deleting ext_pkg must subtract ext_size from node_modules and scan_root, leaving int_a/int_b intact.
    let freed_ext = tree.mark_node_deleted(ext_pkg);
    assert_eq!(freed_ext, 0);
    assert_eq!(tree.node(nm_id).shared.bytes(), 0);
    assert_eq!(tree.node(nm_id).size, total_size - ext_size);
    assert_eq!(tree.node(tree.root).shared.bytes(), 0);
    assert_eq!(tree.node(tree.root).size, total_size - ext_size);

    // Deleting int_a permanently frees 0 bytes and drops int_b's shared marker (last remaining link).
    let freed_int_a = tree.mark_node_deleted(int_a);
    assert_eq!(freed_int_a, 0);
    assert_eq!(tree.node(int_b).shared.bytes(), 0);
    assert_eq!(tree.node(nm_id).size, total_size - ext_size);
}
