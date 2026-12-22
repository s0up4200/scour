use crate::disk::XdgDirs;
use crate::model::{Category, Verdict};
use std::path::{Component, Components, Path};
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct Classification {
    pub verdict: Verdict,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    Unprotected,
    ExactContainerOnly { reason: &'static str },
    EntireSubtree { reason: &'static str },
}

impl Protection {
    pub fn is_locked(self) -> bool {
        !matches!(self, Protection::Unprotected)
    }

    pub fn reason(self) -> Option<&'static str> {
        match self {
            Protection::Unprotected => None,
            Protection::ExactContainerOnly { reason } | Protection::EntireSubtree { reason } => {
                Some(reason)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemTier {
    HardProtected,
    Overridable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraversalPolicy {
    SkipTcc,
    OpaqueFastSum,
    CacheListing,
    KeepAllFiles,
    Normal,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TraversalScope<'a> {
    pub depth: usize,
    pub exclude: Option<&'a Path>,
    pub browsing: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickCleanPolicy {
    ExcludeSubtree,
    DescendContainer,
    CandidateIfReclaimable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeBucketPolicy {
    UnpackChildren,
    UnpackTrashChildren,
    Bucket(Category),
}

const DAY_SECS: i64 = 86_400;

const CONTAINER: &str = "protected folder · open to inspect items inside";
const SYSTEM_FILES: &str = "system folder · managed by OS";
const PACKAGES: &str = "installed packages · manage via system package manager";
const DNF: &str = "dnf cache · shrink with `sudo dnf clean all`";
const CREDENTIALS: &str = "keys & credentials · never deleted";
const PRIVATE_APP: &str = "private app data · kept safe";
const BROWSER: &str = "browser profile · kept safe";
const MACOS_PRIVACY: &str = "macOS sandbox / TCC-protected data · kept safe";
const ICLOUD: &str = "iCloud Drive files · kept safe";
const AGENT_HOME: &str = "agent home · open to inspect caches, sessions & scratch inside";
const MODEL_HOME: &str = "local model home · open to inspect models inside";
const AGENT_CONFIG: &str = "agent config, credentials or skills · kept safe";
const AGENT_LINK: &str = "agent config symlink · kept safe";
const IN_TRASH: &str = "in Trash · permanent delete frees space now";
const TOOL_MANAGED: &str = "installed by a tool or app · remove it with that tool";
const CLAUDE_SESSIONS: &str = "Claude Code session transcripts, snapshots or cache";
const CLAUDE_TEMP: &str = "stale Claude temp file · safe to delete";
const CODEX: &str = "Codex sessions, logs or cache";
const T3_CACHE: &str = "T3 Code updater/app cache · regenerates";
const TEST_RIG: &str = "agent test rig / temp artifact · safe to delete";
const XCODE_CACHE: &str = "Xcode / Simulator cache · re-downloads on demand";
const ANDROID: &str = "Android SDK / emulator AVDs · manage via Android Studio";
const PACKAGE_STORE: &str = "package manager store/cache · rebuilds on install";
const MODEL_CACHE: &str = "ML/LLM model weights cache · re-downloads on demand";
const HUGGING_FACE: &str = "Hugging Face home · open to clean models and datasets inside";
const CARGO: &str = "Cargo downloaded crate cache · re-fetches on build";

const AGENT_HOMES: &[&str] = &[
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
    ".vibetunnel",
];

const AGENT_FILES: &[&str] = &[
    "auth.json",
    "oauth_creds.json",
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
    "statev2.sqlite",
    "statev2.sqlite-wal",
    "statev2.sqlite-shm",
    "state.sqlite",
];

const AGENT_DIRS: &[&str] = &[
    "skills",
    "skills-cursor",
    "hooks",
    "themes",
    "plugins",
    "config",
    "bin",
    "dev-mods",
];

const MACOS_PRIVATE_LIBRARY: &[&str] = &[
    "Cookies",
    "Mail",
    "Messages",
    "Calendars",
    "Contacts",
    "HomeKit",
    "Accounts",
    "IdentityServices",
    "Containers",
    "Group Containers",
    "Daemon Containers",
    "Biome",
    "Suggestions",
    "Photos",
    "Sharing",
    "StatusKit",
    "Weather",
    "Trial",
    "IntelligencePlatform",
    "DuetExpertCenter",
    "Autosave Information",
    "PersonalizationPortrait",
];

const MACOS_PRIVATE_APP_SUPPORT: &[&str] = &[
    "discord",
    "AddressBook",
    "CallHistoryDB",
    "CallHistoryTransactions",
    "Knowledge",
    "FileProvider",
    "CloudDocs",
    "com.apple.sharedfilelist",
];

const ELECTRON_CACHES: &[&str] = &[
    "cache",
    "code cache",
    "cacheddata",
    "gpucache",
    "dawngraphitecache",
    "dawnwebgpucache",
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
    "t3code",
    "com.t3",
];

const LLM_LOG_WORDS: &[&str] = &[
    "agent",
    "gate",
    "prepush",
    "precommit",
    "build",
    "check",
    "test",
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
];

const INSTALLER_EXTS: &[&str] = &[
    "dmg", "pkg", "mpkg", "iso", "xip", "deb", "rpm", "msi", "appimage",
];
const ARCHIVE_EXTS: &[&str] = &["zip", "tar", "gz", "tgz", "rar", "7z", "bz2", "xz", "zst"];
const BUNDLE_EXTS: &[&str] = &["app", "framework", "bundle", "xcarchive", "sparsebundle"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Exact,
    Subtree,
}

#[derive(Clone, Copy)]
enum Anchor {
    Home,
    Config,
    Data,
    Cache,
    TrashFiles,
    MacTrash,
}

const HOME: Anchor = Anchor::Home;
const CONFIG: Anchor = Anchor::Config;
const DATA: Anchor = Anchor::Data;
const CACHE: Anchor = Anchor::Cache;
const TRASH_FILES: Anchor = Anchor::TrashFiles;
const MAC_TRASH: Anchor = Anchor::MacTrash;

#[derive(Clone, Copy)]
enum Seg {
    At(&'static str),
    Ci(&'static str),
    Prefix(&'static str),
    PrefixCi(&'static str),
    OneOf(&'static [&'static str]),
    OneOfCi(&'static [&'static str]),
    Any,
    Deep,
    Name(fn(&[u8]) -> bool),
}

use Seg::{Any, At, Ci, Deep, Name, OneOf, OneOfCi, Prefix, PrefixCi};

const AGENT: Seg = Name(is_agent_home);
const CLAUDE_HOME: Seg = Name(is_claude_home);
const DESKTOP_AI_APP: Seg = Name(is_desktop_ai_app);

impl Seg {
    fn accepts(self, name: &[u8]) -> bool {
        match self {
            At(lit) => name == lit.as_bytes(),
            Ci(lit) => name.eq_ignore_ascii_case(lit.as_bytes()),
            Prefix(prefix) => name.starts_with(prefix.as_bytes()),
            PrefixCi(prefix) => starts_with_ci(name, prefix),
            OneOf(set) => set.iter().any(|s| name == s.as_bytes()),
            OneOfCi(set) => set.iter().any(|s| name.eq_ignore_ascii_case(s.as_bytes())),
            Any | Deep => true,
            Name(test) => test(name),
        }
    }

    fn may_lead(self, first: Option<&[u8]>) -> bool {
        match self {
            Deep => true,
            At(lit) => first == lit.split('/').next().map(str::as_bytes),
            seg => first.is_some_and(|name| seg.accepts(name)),
        }
    }
}

fn next_name<'a>(comps: &mut Components<'a>) -> Option<&'a [u8]> {
    match comps.next()? {
        Component::Normal(name) => Some(name.as_encoded_bytes()),
        _ => None,
    }
}

fn seg_match(pattern: &[Seg], mut comps: Components<'_>, scope: Scope) -> bool {
    for (i, &seg) in pattern.iter().enumerate() {
        match seg {
            Deep => {
                let rest = &pattern[i + 1..];
                loop {
                    if seg_match(rest, comps.clone(), scope) {
                        return true;
                    }
                    if next_name(&mut comps).is_none() {
                        return false;
                    }
                }
            }
            At(lit) => {
                for part in lit.split('/') {
                    if next_name(&mut comps) != Some(part.as_bytes()) {
                        return false;
                    }
                }
            }
            seg => {
                if !next_name(&mut comps).is_some_and(|name| seg.accepts(name)) {
                    return false;
                }
            }
        }
    }
    scope == Scope::Subtree || comps.next().is_none()
}

fn is_plain(bytes: &[u8]) -> bool {
    cfg!(unix)
        && match bytes {
            [b'/'] => true,
            [b'/', rest @ ..] => rest
                .split(|&byte| byte == b'/')
                .all(|name| !name.is_empty() && name != b"."),
            _ => false,
        }
}

fn strip<'p>(path: &'p Path, path_is_plain: bool, anchor: &Path) -> Option<&'p Path> {
    let (bytes, prefix) = (
        path.as_os_str().as_encoded_bytes(),
        anchor.as_os_str().as_encoded_bytes(),
    );
    let at_boundary = bytes.starts_with(prefix)
        && (bytes.len() == prefix.len() || prefix == b"/" || bytes[prefix.len()] == b'/');
    if path_is_plain && !at_boundary && is_plain(prefix) {
        return None;
    }
    path.strip_prefix(anchor).ok()
}

const ANCHORS: [Anchor; 6] = [HOME, CONFIG, DATA, CACHE, TRASH_FILES, MAC_TRASH];

struct Rels<'p> {
    home: Option<&'p Path>,
    config: Option<&'p Path>,
    data: Option<&'p Path>,
    cache: Option<&'p Path>,
    trash_files: Option<&'p Path>,
    mac_trash: Option<&'p Path>,
    firsts: [Option<&'p [u8]>; ANCHORS.len()],
}

impl<'p> Rels<'p> {
    fn of(path: &'p Path, xdg: &XdgDirs) -> Self {
        let plain = is_plain(path.as_os_str().as_encoded_bytes());
        let mut rels = Self {
            home: strip(path, plain, &xdg.home),
            config: strip(path, plain, &xdg.config),
            data: strip(path, plain, &xdg.data),
            cache: strip(path, plain, &xdg.cache)
                .or_else(|| strip(path, plain, &xdg.library_caches)),
            trash_files: strip(path, plain, &xdg.trash_files),
            mac_trash: strip(path, plain, &xdg.mac_trash),
            firsts: [None; ANCHORS.len()],
        };
        for anchor in ANCHORS {
            rels.firsts[anchor as usize] = rels
                .at(anchor)
                .and_then(|rel| next_name(&mut rel.components()));
        }
        rels
    }

    fn at(&self, anchor: Anchor) -> Option<&'p Path> {
        match anchor {
            Anchor::Home => self.home,
            Anchor::Config => self.config,
            Anchor::Data => self.data,
            Anchor::Cache => self.cache,
            Anchor::TrashFiles => self.trash_files,
            Anchor::MacTrash => self.mac_trash,
        }
    }

    fn hits(&self, anchor: Anchor, pattern: &[Seg], scope: Scope) -> bool {
        let Some(rel) = self.at(anchor) else {
            return false;
        };
        pattern
            .first()
            .is_none_or(|seg| seg.may_lead(self.firsts[anchor as usize]))
            && seg_match(pattern, rel.components(), scope)
    }

    fn in_trash(&self) -> bool {
        self.trash_files.is_some() || self.mac_trash.is_some()
    }
}

#[derive(Clone, Copy)]
enum HintOs {
    Mac,
    Linux,
}

impl HintOs {
    fn is_current(self) -> bool {
        match self {
            HintOs::Mac => cfg!(target_os = "macos"),
            HintOs::Linux => !cfg!(target_os = "macos"),
        }
    }
}

struct SystemPath {
    root: &'static str,
    scope: Scope,
    tier: Option<SystemTier>,
    reason: Option<&'static str>,
    hint: Option<(HintOs, &'static str)>,
}

const fn hard(root: &'static str) -> SystemPath {
    SystemPath {
        root,
        scope: Scope::Subtree,
        tier: Some(SystemTier::HardProtected),
        reason: None,
        hint: None,
    }
}

const fn hard_root(root: &'static str) -> SystemPath {
    SystemPath {
        scope: Scope::Exact,
        ..hard(root)
    }
}

const fn overridable(root: &'static str) -> SystemPath {
    SystemPath {
        tier: Some(SystemTier::Overridable),
        ..hard(root)
    }
}

const fn carve_out(root: &'static str) -> SystemPath {
    SystemPath {
        tier: None,
        ..hard(root)
    }
}

impl SystemPath {
    const fn because(self, reason: &'static str) -> Self {
        Self {
            reason: Some(reason),
            ..self
        }
    }

    const fn hint(self, os: HintOs, target: &'static str) -> Self {
        Self {
            hint: Some((os, target)),
            ..self
        }
    }

    fn matches(&self, head: &RootHead) -> bool {
        let mut depth = 0;
        for part in self.root.split('/').filter(|part| !part.is_empty()) {
            if head.names.get(depth).copied().flatten() != Some(part.as_bytes()) {
                return false;
            }
            depth += 1;
        }
        self.scope == Scope::Subtree || (head.len == depth && !head.more)
    }

    fn protection(&self) -> Protection {
        match self.scope {
            Scope::Exact => Protection::ExactContainerOnly {
                reason: self.reason.unwrap_or(CONTAINER),
            },
            Scope::Subtree => Protection::EntireSubtree {
                reason: self.reason.unwrap_or(SYSTEM_FILES),
            },
        }
    }
}

const SYSTEM: &[SystemPath] = &[
    overridable("/opt/homebrew")
        .because("Homebrew cellar & packages · clean with `brew cleanup`")
        .hint(HintOs::Mac, "/opt/homebrew"),
    overridable("/Library/Developer")
        .because("Xcode & command-line tools · manage via Xcode")
        .hint(HintOs::Mac, "/Library/Developer"),
    overridable("/Library/Caches")
        .because("macOS system caches · managed by OS")
        .hint(HintOs::Mac, "/Library/Caches"),
    overridable("/Library/Logs")
        .because("macOS system logs")
        .hint(HintOs::Mac, "/Library/Logs"),
    overridable("/Library/Updates")
        .because("macOS software updates · managed by OS")
        .hint(HintOs::Mac, "/Library/Updates"),
    overridable("/private/var/vm")
        .because("macOS swap & sleep image · managed by OS")
        .hint(HintOs::Mac, "/private/var/vm"),
    overridable("/private/var/log")
        .because("macOS system logs")
        .hint(HintOs::Mac, "/private/var/log"),
    hard("/System").because("macOS sealed system volume · read-only"),
    overridable("/var/cache/pacman")
        .because("pacman cache · shrink with `sudo paccache -rk1`")
        .hint(HintOs::Linux, "/var/cache/pacman/pkg"),
    overridable("/var/cache/apt")
        .because("apt cache · shrink with `sudo apt clean`")
        .hint(HintOs::Linux, "/var/cache/apt/archives"),
    overridable("/var/cache/dnf")
        .because(DNF)
        .hint(HintOs::Linux, "/var/cache/dnf"),
    overridable("/var/cache/libdnf5")
        .because(DNF)
        .hint(HintOs::Linux, "/var/cache/libdnf5"),
    overridable("/var/log/journal")
        .because("systemd journal · shrink with `sudo journalctl --vacuum-size=500M`")
        .hint(HintOs::Linux, "/var/log/journal"),
    overridable("/var/lib/systemd/coredump")
        .because("crash dumps · inspect with `coredumpctl`")
        .hint(HintOs::Linux, "/var/lib/systemd/coredump"),
    overridable("/var/lib/docker")
        .because("Docker images & volumes · shrink with `docker system prune`")
        .hint(HintOs::Linux, "/var/lib/docker"),
    overridable("/var/lib/containers")
        .because("Podman images · shrink with `podman system prune`")
        .hint(HintOs::Linux, "/var/lib/containers"),
    overridable("/var/lib/flatpak")
        .because("Flatpak apps · prune with `flatpak uninstall --unused`")
        .hint(HintOs::Linux, "/var/lib/flatpak"),
    overridable("/var/lib/snapd")
        .because("Snap packages · remove old revisions with `snap`")
        .hint(HintOs::Linux, "/var/lib/snapd"),
    hard_root("/opt")
        .because(PACKAGES)
        .hint(HintOs::Linux, "/opt"),
    hard_root("/usr").because(PACKAGES),
    hard("/boot").because("boot & kernel files · managed by OS"),
    hard("/etc"),
    hard("/proc"),
    hard("/sys"),
    hard("/dev"),
    hard("/run"),
    hard("/private/etc"),
    hard_root("/var/folders"),
    carve_out("/var/folders"),
    hard_root("/private/var/folders"),
    carve_out("/private/var/folders"),
    hard_root("/var"),
    hard_root("/private/var"),
    hard_root("/nix"),
    hard_root("/root"),
    hard_root("/Library"),
    hard_root("/Applications"),
    overridable("/usr").because(PACKAGES),
    overridable("/var"),
    overridable("/private/var"),
    overridable("/nix"),
    overridable("/root"),
    overridable("/Library"),
    overridable("/Applications"),
    hard_root("/"),
    hard_root("/Users"),
    hard_root("/Volumes"),
    hard_root("/bin"),
    hard_root("/home"),
    hard_root("/lib"),
    hard_root("/lib64"),
    hard_root("/private"),
    hard_root("/private/tmp"),
    hard_root("/sbin"),
    hard_root("/srv"),
    hard_root("/tmp"),
];

const ROOT_HEAD: usize = 5;

const fn root_depth(root: &str) -> usize {
    let bytes = root.as_bytes();
    let (mut depth, mut i) = (0, 0);
    while i < bytes.len() {
        if bytes[i] == b'/' {
            depth += 1;
        }
        i += 1;
    }
    depth
}

const _: () = {
    let mut i = 0;
    while i < SYSTEM.len() {
        assert!(root_depth(SYSTEM[i].root) < ROOT_HEAD);
        i += 1;
    }
};

struct RootHead<'p> {
    names: [Option<&'p [u8]>; ROOT_HEAD],
    len: usize,
    more: bool,
}

impl<'p> RootHead<'p> {
    fn of(path: &'p Path) -> Option<Self> {
        let mut comps = path.components();
        if comps.next() != Some(Component::RootDir) {
            return None;
        }
        let mut head = RootHead {
            names: [None; ROOT_HEAD],
            len: 0,
            more: false,
        };
        for comp in comps {
            if head.len == ROOT_HEAD {
                head.more = true;
                break;
            }
            let Component::Normal(name) = comp else {
                head.more = true;
                break;
            };
            head.names[head.len] = Some(name.as_encoded_bytes());
            head.len += 1;
        }
        Some(head)
    }
}

fn system_path(path: &Path) -> Option<&'static SystemPath> {
    let head = RootHead::of(path)?;
    SYSTEM.iter().find(|entry| entry.matches(&head))
}

fn system_lock(path: &Path, allow_system: bool) -> Option<&'static SystemPath> {
    let entry = system_path(path)?;
    match entry.tier? {
        SystemTier::HardProtected => Some(entry),
        SystemTier::Overridable => (!allow_system).then_some(entry),
    }
}

struct Lock {
    at: Anchor,
    path: &'static [Seg],
    scope: Scope,
    reason: &'static str,
    fast_sum: bool,
    tcc: bool,
}

const fn subtree(at: Anchor, path: &'static [Seg], reason: &'static str) -> Lock {
    Lock {
        at,
        path,
        scope: Scope::Subtree,
        reason,
        fast_sum: false,
        tcc: false,
    }
}

const fn container(at: Anchor, path: &'static [Seg], reason: &'static str) -> Lock {
    Lock {
        scope: Scope::Exact,
        ..subtree(at, path, reason)
    }
}

impl Lock {
    const fn fast(self) -> Self {
        Self {
            fast_sum: true,
            ..self
        }
    }

    const fn tcc(self) -> Self {
        Self { tcc: true, ..self }
    }

    fn protection(&self) -> Protection {
        match self.scope {
            Scope::Exact => Protection::ExactContainerOnly {
                reason: self.reason,
            },
            Scope::Subtree => Protection::EntireSubtree {
                reason: self.reason,
            },
        }
    }
}

const LOCKS: &[Lock] = &[
    subtree(HOME, &[At(".ssh")], CREDENTIALS).fast(),
    subtree(HOME, &[At(".gnupg")], CREDENTIALS).fast(),
    subtree(
        HOME,
        &[OneOf(&[
            ".password-store",
            ".age",
            ".aws",
            ".kube",
            ".cloudflared",
            ".npmrc",
            ".pki",
            ".claude.json",
        ])],
        CREDENTIALS,
    ),
    subtree(HOME, &[Prefix(".claude.json.backup")], CREDENTIALS),
    subtree(HOME, &[At(".docker/config.json")], CREDENTIALS),
    subtree(HOME, &[At("Library/Keychains")], CREDENTIALS),
    subtree(
        HOME,
        &[
            At("Library/Application Support"),
            OneOf(&["1Password", "@trezor", "Trezor"]),
        ],
        CREDENTIALS,
    ),
    subtree(CONFIG, &[OneOf(&["gh", "op", "1Password"])], CREDENTIALS),
    subtree(CONFIG, &[At("superpowers")], CREDENTIALS).fast(),
    subtree(DATA, &[OneOf(&["keyrings", "pki"])], CREDENTIALS),
    subtree(DATA, &[At("opencode/auth.json")], CREDENTIALS),
    subtree(
        CACHE,
        &[At("huggingface"), OneOf(&["token", "stored_tokens"])],
        CREDENTIALS,
    ),
    subtree(
        HOME,
        &[
            At("Library/Application Support"),
            OneOf(&["Signal", "Proton Mail"]),
        ],
        PRIVATE_APP,
    ),
    subtree(
        CONFIG,
        &[OneOf(&[
            "chromium",
            "google-chrome",
            "BraveSoftware",
            "vivaldi",
        ])],
        BROWSER,
    )
    .fast(),
    subtree(HOME, &[At(".mozilla")], BROWSER).fast(),
    subtree(HOME, &[At("Library/Safari")], BROWSER).tcc(),
    subtree(
        HOME,
        &[At("Library/Caches"), OneOf(&["Safari", "com.apple.Safari"])],
        BROWSER,
    )
    .tcc(),
    subtree(
        HOME,
        &[At("Library/Application Support/Google/Chrome")],
        BROWSER,
    )
    .tcc(),
    subtree(
        HOME,
        &[
            At("Library/Application Support"),
            OneOf(&["Microsoft Edge", "BraveSoftware", "Firefox"]),
        ],
        BROWSER,
    )
    .tcc(),
    subtree(
        HOME,
        &[At("Library/Application Support"), OneOf(&["Arc", "zen"])],
        BROWSER,
    ),
    subtree(HOME, &[At("Library/Mobile Documents")], ICLOUD),
    subtree(
        HOME,
        &[At("Library"), OneOf(MACOS_PRIVATE_LIBRARY)],
        MACOS_PRIVACY,
    )
    .tcc(),
    subtree(HOME, &[At("Library/Developer/CoreDevice")], MACOS_PRIVACY).tcc(),
    subtree(
        HOME,
        &[
            At("Library/Application Support"),
            OneOf(MACOS_PRIVATE_APP_SUPPORT),
        ],
        MACOS_PRIVACY,
    )
    .tcc(),
    subtree(
        HOME,
        &[
            At("Library/Caches"),
            OneOf(&["HomeKit", "FindMy", "CloudKit", "FamilyCircle"]),
        ],
        MACOS_PRIVACY,
    )
    .tcc(),
    container(HOME, &[], CONTAINER),
    container(CACHE, &[], CONTAINER),
    container(CACHE, &[At("huggingface")], HUGGING_FACE),
    container(CONFIG, &[], CONTAINER),
    container(DATA, &[], CONTAINER),
    container(DATA, &[At("Trash")], CONTAINER),
    container(TRASH_FILES, &[], CONTAINER),
    container(MAC_TRASH, &[], CONTAINER),
    container(
        HOME,
        &[OneOf(&[
            "Downloads",
            ".cache",
            ".local",
            ".config",
            "Library",
        ])],
        CONTAINER,
    ),
    container(HOME, &[At(".local/share")], CONTAINER),
    container(
        HOME,
        &[
            At("Library"),
            OneOf(&[
                "Caches",
                "Application Support",
                "Developer",
                "Logs",
                "Preferences",
            ]),
        ],
        CONTAINER,
    ),
    container(HOME, &[OneOf(&[".ollama", ".lmstudio"])], MODEL_HOME),
    container(HOME, &[AGENT], AGENT_HOME),
    container(HOME, &[AGENT, Ci("userdata")], CONTAINER),
    subtree(HOME, &[AGENT, OneOfCi(AGENT_FILES)], AGENT_CONFIG),
    subtree(HOME, &[AGENT, OneOfCi(AGENT_DIRS)], AGENT_CONFIG),
    subtree(
        HOME,
        &[At(".t3"), Ci("userdata"), OneOfCi(AGENT_FILES)],
        AGENT_CONFIG,
    ),
    subtree(
        HOME,
        &[At(".pi"), Ci("agent"), OneOfCi(AGENT_FILES)],
        AGENT_CONFIG,
    ),
    subtree(
        HOME,
        &[At(".pi"), Ci("agent"), OneOfCi(AGENT_DIRS)],
        AGENT_CONFIG,
    ),
    subtree(
        HOME,
        &[At(".pi"), Ci("agent"), Ci("extensions")],
        AGENT_CONFIG,
    ),
];

const AGENT_LINKS: &[&[Seg]] = &[
    &[AGENT, Any],
    &[At(".t3"), Ci("userdata"), Any],
    &[At(".pi"), Ci("agent"), Any],
];

fn is_photos_library(path: &Path) -> bool {
    path.as_os_str()
        .as_encoded_bytes()
        .split(|&byte| std::path::is_separator(char::from(byte)))
        .any(|name| ends_with_ci(name, ".photoslibrary"))
}

fn user_lock(path: &Path, rels: &Rels) -> Option<Protection> {
    if is_photos_library(path) {
        return Some(Protection::EntireSubtree {
            reason: MACOS_PRIVACY,
        });
    }
    let default_config = rels.home.and_then(|rel| rel.strip_prefix(".config").ok());
    let default_data = rels
        .home
        .and_then(|rel| rel.strip_prefix(".local/share").ok());
    LOCKS
        .iter()
        .find(|lock| {
            let default_root = match lock.at {
                Anchor::Config => default_config,
                Anchor::Data => default_data,
                _ => None,
            };
            rels.hits(lock.at, lock.path, lock.scope)
                || default_root
                    .is_some_and(|rel| seg_match(lock.path, rel.components(), lock.scope))
        })
        .map(Lock::protection)
}

fn is_tcc_skip(path: &Path, home_rel: Option<&Path>) -> bool {
    is_photos_library(path)
        || home_rel.is_some_and(|rel| {
            let first = next_name(&mut rel.components());
            LOCKS.iter().any(|lock| {
                lock.tcc
                    && matches!(lock.at, Anchor::Home)
                    && lock.path.first().is_none_or(|seg| seg.may_lead(first))
                    && seg_match(lock.path, rel.components(), Scope::Subtree)
            })
        })
}

struct Rule {
    at: Anchor,
    path: &'static [Seg],
    scope: Scope,
    verdict: Verdict,
    reason: &'static str,
    bulk: bool,
    quick: QuickCleanPolicy,
    fast_sum: bool,
}

const fn rule(at: Anchor, path: &'static [Seg], verdict: Verdict, reason: &'static str) -> Rule {
    Rule {
        at,
        path,
        scope: Scope::Subtree,
        verdict,
        reason,
        bulk: matches!(verdict, Verdict::Cache | Verdict::Junk),
        quick: QuickCleanPolicy::CandidateIfReclaimable,
        fast_sum: false,
    }
}

const fn tool_managed(at: Anchor, path: &'static [Seg]) -> Rule {
    rule(at, path, Verdict::Yours, TOOL_MANAGED).manual_only()
}

impl Rule {
    const fn exact(self) -> Self {
        Self {
            scope: Scope::Exact,
            ..self
        }
    }

    const fn bulk(self) -> Self {
        Self { bulk: true, ..self }
    }

    const fn fast(self) -> Self {
        Self {
            fast_sum: true,
            ..self
        }
    }

    const fn manual_only(self) -> Self {
        Self {
            quick: QuickCleanPolicy::ExcludeSubtree,
            ..self
        }
    }
}

const RULES: &[Rule] = &[
    rule(
        CACHE,
        &[PrefixCi("agent-")],
        Verdict::Llm,
        "agent scratch & logs · review before deleting",
    ),
    rule(
        CACHE,
        &[PrefixCi("claude-")],
        Verdict::Llm,
        "Claude CLI cache & temp files · regenerates",
    )
    .bulk(),
    rule(
        CACHE,
        &[PrefixCi("cursor-")],
        Verdict::Llm,
        "Cursor compile cache · regenerates",
    )
    .bulk(),
    rule(CACHE, &[PrefixCi("t3code")], Verdict::Llm, T3_CACHE).bulk(),
    rule(CACHE, &[PrefixCi("com.t3")], Verdict::Llm, T3_CACHE).bulk(),
    rule(
        CACHE,
        &[OneOfCi(&[
            "transformers",
            "torch",
            "whisper",
            "vllm",
            "llama.cpp",
            "mlx",
            "triton",
        ])],
        Verdict::Llm,
        MODEL_CACHE,
    )
    .bulk(),
    rule(
        CACHE,
        &[
            At("huggingface"),
            OneOf(&["hub", "xet", "datasets", "assets", "modules"]),
        ],
        Verdict::Llm,
        MODEL_CACHE,
    )
    .bulk(),
    rule(
        CACHE,
        &[At("huggingface")],
        Verdict::Yours,
        "Hugging Face settings · only its download folders are caches",
    )
    .manual_only(),
    rule(
        CACHE,
        &[At("rclone")],
        Verdict::Unused,
        "rclone cache · may hold files that are not uploaded yet",
    )
    .manual_only(),
    rule(
        CACHE,
        &[OneOfCi(&[
            "ms-playwright",
            "puppeteer",
            "chromium-headless",
        ])],
        Verdict::Llm,
        "headless browser cache for agents/tests · re-installs",
    )
    .bulk(),
    rule(
        CACHE,
        &[OneOfCi(&["lm-rig", "qui-rig", "qui-mutation", "papercut"])],
        Verdict::Llm,
        TEST_RIG,
    )
    .bulk(),
    rule(
        CACHE,
        &[PrefixCi("command-guard-test.")],
        Verdict::Llm,
        TEST_RIG,
    )
    .bulk(),
    rule(
        CACHE,
        &[Name(is_llm_cache_name)],
        Verdict::Llm,
        "agent/build log or LLM cache · safe to delete",
    )
    .bulk(),
    rule(
        HOME,
        &[
            At("Library/Application Support"),
            Ci("Claude"),
            Ci("vm_bundles"),
        ],
        Verdict::Unused,
        "Claude Desktop VM bundles · re-downloads on launch",
    )
    .fast()
    .manual_only(),
    rule(
        HOME,
        &[
            At("Library/Application Support"),
            Ci("Claude"),
            OneOfCi(ELECTRON_CACHES),
        ],
        Verdict::Llm,
        "Claude Desktop cache · regenerates automatically",
    )
    .bulk()
    .fast(),
    rule(
        HOME,
        &[
            At("Library/Application Support"),
            Ci("Cursor"),
            OneOfCi(ELECTRON_CACHES),
        ],
        Verdict::Llm,
        "Cursor editor cache · regenerates automatically",
    )
    .bulk()
    .fast(),
    rule(
        HOME,
        &[
            At("Library/Application Support"),
            PrefixCi("t3code"),
            OneOfCi(ELECTRON_CACHES),
        ],
        Verdict::Llm,
        "T3 Code app cache · regenerates automatically",
    )
    .bulk()
    .fast(),
    rule(
        HOME,
        &[
            At("Library/Application Support"),
            DESKTOP_AI_APP,
            Ci("logs"),
        ],
        Verdict::Llm,
        "AI app logs · review before deleting",
    )
    .manual_only(),
    rule(
        HOME,
        &[At(".ollama/models")],
        Verdict::System,
        "Ollama models · remove cleanly with `ollama rm`",
    ),
    rule(
        HOME,
        &[At(".ollama"), Any],
        Verdict::Llm,
        "Ollama runtime data",
    ),
    rule(
        HOME,
        &[At(".claude"), Ci("cache")],
        Verdict::Llm,
        CLAUDE_SESSIONS,
    )
    .bulk(),
    rule(
        HOME,
        &[
            CLAUDE_HOME,
            OneOfCi(&[
                "projects",
                "session-env",
                "sessions",
                "shell-snapshots",
                "backups",
                "cache",
                "debug",
                "todos",
                "file-history",
                "paste-cache",
                "statsig",
                "telemetry",
            ]),
        ],
        Verdict::Llm,
        CLAUDE_SESSIONS,
    ),
    rule(
        HOME,
        &[CLAUDE_HOME, PrefixCi(".claude.json.tmp")],
        Verdict::Llm,
        CLAUDE_TEMP,
    ),
    rule(
        HOME,
        &[Prefix(".claude.json.tmp")],
        Verdict::Llm,
        CLAUDE_TEMP,
    )
    .bulk(),
    rule(
        HOME,
        &[At(".codex"), Ci("worktrees")],
        Verdict::Unused,
        "Codex git worktrees · remove finished ones with git worktree remove",
    ),
    rule(
        HOME,
        &[At(".codex"), OneOfCi(&["cache", "tmp", ".tmp"])],
        Verdict::Llm,
        CODEX,
    )
    .bulk(),
    rule(
        HOME,
        &[At(".codex"), Name(is_codex_session_name)],
        Verdict::Llm,
        CODEX,
    ),
    rule(
        HOME,
        &[At(".vibetunnel"), Name(is_vibetunnel_log)],
        Verdict::Llm,
        "VibeTunnel log file · safe to clear",
    ),
    rule(
        HOME,
        &[At(".t3"), Ci("caches")],
        Verdict::Llm,
        "T3 Code cache · rebuilds automatically",
    )
    .bulk()
    .fast(),
    rule(
        HOME,
        &[At(".t3"), Ci("scratch")],
        Verdict::Llm,
        "T3 Code scratch workspaces · safe to clear old ones",
    )
    .fast(),
    rule(
        HOME,
        &[At(".t3"), Ci("worktrees")],
        Verdict::Unused,
        "T3 Code git worktrees · remove finished ones with git worktree remove",
    )
    .fast(),
    rule(
        HOME,
        &[
            At(".t3"),
            Ci("userdata"),
            Deep,
            OneOf(&["brain", "logs", "scratch"]),
        ],
        Verdict::Llm,
        "T3 Code agent conversation logs & artifacts",
    ),
    rule(
        HOME,
        &[
            At(".gemini"),
            OneOfCi(&["tmp", "cache", "logs", "antigravity-cli"]),
        ],
        Verdict::Llm,
        "Gemini / Antigravity CLI state & logs",
    ),
    rule(
        HOME,
        &[
            At(".grok"),
            OneOfCi(&["downloads", "bundled", "logs", "cache"]),
        ],
        Verdict::Llm,
        "Grok CLI downloads or bundled cache",
    ),
    rule(
        HOME,
        &[At(".lmstudio/models")],
        Verdict::Llm,
        "LM Studio local model weights",
    ),
    rule(
        HOME,
        &[
            OneOf(&[".cursor", ".windsurf", ".hermes", ".pi"]),
            OneOfCi(&["cache", "cacheddata", "logs", "tmp", "sessions"]),
        ],
        Verdict::Llm,
        "AI editor/agent cache or logs",
    ),
    rule(
        CACHE,
        &[OneOfCi(&["go-build", "go-mod"])],
        Verdict::Cache,
        "Go build/module cache · rebuilds automatically",
    ),
    rule(
        CACHE,
        &[Ci("homebrew")],
        Verdict::Cache,
        "Homebrew download cache · safe to clear",
    ),
    rule(
        CACHE,
        &[OneOfCi(&["uv", "pip"])],
        Verdict::Cache,
        "Python package cache · safe to clear",
    ),
    rule(
        CACHE,
        &[OneOfCi(&[
            "pnpm",
            "bun",
            ".bun",
            "yarn",
            "npm",
            "node-compile-cache",
        ])],
        Verdict::Cache,
        "JS runtime/package cache · rebuilds automatically",
    ),
    rule(
        CACHE,
        &[OneOfCi(&[
            "mesa_shader_cache",
            "mesa_shader_cache_db",
            "nvidia",
        ])],
        Verdict::Cache,
        "GPU shader cache · rebuilds on launch",
    ),
    rule(
        CACHE,
        &[OneOfCi(&[
            "chromium",
            "mozilla",
            "google-chrome",
            "google",
            "bravesoftware",
            "vivaldi",
            "firefox",
        ])],
        Verdict::Cache,
        "browser cache · safe to clear",
    ),
    rule(
        CACHE,
        &[OneOfCi(&[
            "golangci-lint",
            "staticcheck",
            "goimports",
            "tree-sitter",
            "prek",
            "mise",
            "starship",
        ])],
        Verdict::Cache,
        "dev tool cache · rebuilds on demand",
    ),
    rule(
        CACHE,
        &[OneOfCi(&["zed", "nvim"])],
        Verdict::Cache,
        "editor cache · rebuilds on launch",
    ),
    rule(
        CACHE,
        &[OneOfCi(&["fontconfig", "gtk-3.0", "glycin", "imagemagick"])],
        Verdict::Cache,
        "desktop/graphics cache · safe to clear",
    ),
    rule(
        CACHE,
        &[Name(is_redirected_target)],
        Verdict::Cache,
        "redirected Rust target cache · rebuilds with cargo",
    ),
    rule(
        CACHE,
        &[Name(is_stale_cache_file)],
        Verdict::Cache,
        "stale log or temp file in cache",
    ),
    rule(
        CACHE,
        &[Any],
        Verdict::Cache,
        "cache · apps rebuild it when needed",
    ),
    rule(
        HOME,
        &[At("Library/Developer/Xcode/DerivedData")],
        Verdict::Junk,
        "Xcode DerivedData · rebuilds on next build",
    )
    .fast(),
    rule(
        HOME,
        &[At("Library/Developer/Xcode/Archives")],
        Verdict::Unused,
        "Xcode archives · inspect before deleting",
    )
    .fast(),
    rule(
        HOME,
        &[
            At("Library/Developer/Xcode"),
            OneOf(&["iOS DeviceSupport", "watchOS DeviceSupport"]),
        ],
        Verdict::Cache,
        XCODE_CACHE,
    )
    .fast(),
    rule(
        HOME,
        &[At("Library/Developer/CoreSimulator/Caches")],
        Verdict::Cache,
        XCODE_CACHE,
    )
    .fast(),
    rule(
        HOME,
        &[At("Library/Developer/CoreSimulator/Devices")],
        Verdict::System,
        "iOS Simulators · prune with `xcrun simctl delete unavailable`",
    )
    .fast(),
    rule(
        HOME,
        &[At("Library/pnpm/store")],
        Verdict::Cache,
        "pnpm package store · rebuilds on install",
    )
    .fast(),
    rule(DATA, &[At("pnpm/store")], Verdict::Cache, PACKAGE_STORE).fast(),
    rule(DATA, &[At("uv/cache")], Verdict::Cache, PACKAGE_STORE).fast(),
    rule(DATA, &[At("vitest")], Verdict::Cache, PACKAGE_STORE).fast(),
    rule(HOME, &[At(".android/avd")], Verdict::Unused, ANDROID).fast(),
    rule(HOME, &[At("Library/Android")], Verdict::Unused, ANDROID).fast(),
    rule(
        HOME,
        &[At("Library/Logs"), Any],
        Verdict::Cache,
        "macOS app logs · safe to clear",
    )
    .fast(),
    rule(
        HOME,
        &[At(".npm/_cacache")],
        Verdict::Cache,
        "npm package cache · safe to clear",
    )
    .fast(),
    rule(
        HOME,
        &[At(".npm")],
        Verdict::Yours,
        "npm folder · open to clear its package cache inside",
    )
    .exact()
    .manual_only(),
    rule(
        HOME,
        &[At(".npm")],
        Verdict::Yours,
        "npm data · only its _cacache folder is a cache",
    )
    .manual_only(),
    rule(
        HOME,
        &[At(".bun/install/cache")],
        Verdict::Cache,
        "bun package cache · safe to clear",
    )
    .fast(),
    rule(
        HOME,
        &[At(".cargo/registry"), OneOf(&["cache", "src"])],
        Verdict::Cache,
        CARGO,
    )
    .fast(),
    rule(HOME, &[At(".cargo/git/checkouts")], Verdict::Cache, CARGO).fast(),
    rule(
        HOME,
        &[At("go/pkg/mod/cache")],
        Verdict::Cache,
        "Go module download cache · re-fetches on build",
    ),
    rule(
        HOME,
        &[At(".docker")],
        Verdict::System,
        "Docker data · shrink with docker system prune",
    ),
    tool_managed(HOME, &[At(".t3"), OneOf(&["tools", "runtime", "speech"])]).fast(),
    tool_managed(HOME, &[At("Library/pnpm"), Any]).fast(),
    tool_managed(DATA, &[At("pnpm"), Any]).fast(),
    tool_managed(HOME, &[At(".nvm")]),
    tool_managed(HOME, &[At(".bun/install/global")]),
    tool_managed(HOME, &[At(".vscode/extensions")]),
    tool_managed(HOME, &[At(".cursor/extensions")]),
    tool_managed(DATA, &[OneOf(&["mise", "nvim", "zed"])]).fast(),
    tool_managed(DATA, &[At("uv/python")]).fast(),
    tool_managed(HOME, &[At(".rustup/toolchains")]).fast(),
    tool_managed(HOME, &[At(".asdf/installs")]),
    tool_managed(HOME, &[At(".volta/tools")]),
    tool_managed(HOME, &[At(".fnm")]),
    tool_managed(DATA, &[At("fnm")]),
    tool_managed(CONFIG, &[At("yarn/global")]),
    tool_managed(DATA, &[At("yarn/global")]),
    tool_managed(CONFIG, &[At("coc/extensions")]),
    tool_managed(DATA, &[At("code-server/extensions")]),
    tool_managed(
        HOME,
        &[OneOf(&[".vscode-server", ".vscode-server-insiders"])],
    ),
    tool_managed(HOME, &[At("Library/Application Support"), Ci("google")]),
    tool_managed(
        HOME,
        &[At("Library/Application Support"), Name(is_tool_managed_app)],
    )
    .fast(),
];

static NPM_GLOBAL: Rule = tool_managed(HOME, &[]);

const FAST_SUM: &[(Anchor, &[Seg])] = &[
    (HOME, &[Name(is_agent_home_except_t3), Any]),
    (HOME, &[At(".t3/logs")]),
    (HOME, &[At(".t3/userdata/logs")]),
    (
        HOME,
        &[
            At(".t3/userdata/providers"),
            Deep,
            OneOfCi(&["brain", "logs"]),
        ],
    ),
    (HOME, &[At("go/pkg/mod"), Any]),
    (DATA, &[OneOf(&["containers", "flatpak"])]),
];

const QUICK_CLEAN_CONTAINERS: &[&[Seg]] = &[
    &[At("Library/Developer/Xcode")],
    &[At("Library/Developer/CoreSimulator")],
    &[At("Library/pnpm")],
    &[At("Library/Application Support"), DESKTOP_AI_APP],
    &[At(".npm")],
    &[At(".t3/userdata/providers")],
];

const KEEP_ALL_FILES: &[(Anchor, &[Seg])] = &[
    (HOME, &[At("Downloads")]),
    (TRASH_FILES, &[]),
    (MAC_TRASH, &[]),
    (CACHE, &[]),
    (HOME, &[At("Library/Logs")]),
    (HOME, &[AGENT]),
];

const HOME_BUCKETS: &[(Anchor, &[Seg], HomeBucketPolicy)] = &[
    (MAC_TRASH, &[], HomeBucketPolicy::UnpackTrashChildren),
    (TRASH_FILES, &[], HomeBucketPolicy::UnpackTrashChildren),
    (CACHE, &[], HomeBucketPolicy::UnpackChildren),
    (DATA, &[], HomeBucketPolicy::UnpackChildren),
    (DATA, &[At("Trash")], HomeBucketPolicy::UnpackChildren),
    (HOME, &[At(".local")], HomeBucketPolicy::UnpackChildren),
    (HOME, &[At("Library")], HomeBucketPolicy::UnpackChildren),
    (
        HOME,
        &[At("Library"), OneOf(&["Logs", "Application Support"])],
        HomeBucketPolicy::UnpackChildren,
    ),
    (
        HOME,
        &[At(".local"), Any],
        HomeBucketPolicy::Bucket(Category::Apps),
    ),
];

const CATEGORIES: &[(Anchor, &[Seg], Scope, Category)] = &[
    (TRASH_FILES, &[], Scope::Subtree, Category::Trash),
    (MAC_TRASH, &[], Scope::Subtree, Category::Trash),
    (
        HOME,
        &[At("Downloads")],
        Scope::Subtree,
        Category::Downloads,
    ),
    (
        CACHE,
        &[Name(is_llm_cache_name)],
        Scope::Subtree,
        Category::Llm,
    ),
    (CACHE, &[], Scope::Subtree, Category::Caches),
    (HOME, &[AGENT], Scope::Subtree, Category::Llm),
    (HOME, &[At(".npm")], Scope::Subtree, Category::Caches),
    (HOME, &[OneOf(DEV_HOME_DIRS)], Scope::Subtree, Category::Dev),
    (
        DATA,
        &[OneOf(&["mise", "zed"])],
        Scope::Subtree,
        Category::Dev,
    ),
    (
        DATA,
        &[OneOf(&["pnpm", "uv", "vitest"])],
        Scope::Exact,
        Category::Caches,
    ),
    (
        HOME,
        &[At("Library"), OneOf(&["pnpm", "Logs"])],
        Scope::Subtree,
        Category::Caches,
    ),
    (
        HOME,
        &[At("Library"), OneOf(&["Developer", "Android"])],
        Scope::Subtree,
        Category::Dev,
    ),
    (
        HOME,
        &[At("Library/Application Support/Zed")],
        Scope::Subtree,
        Category::Dev,
    ),
    (
        DATA,
        &[OneOf(&["opencode", "superwhisper"])],
        Scope::Exact,
        Category::Llm,
    ),
    (
        HOME,
        &[At("Library/Application Support"), DESKTOP_AI_APP],
        Scope::Subtree,
        Category::Llm,
    ),
    (HOME, &[At("Library")], Scope::Subtree, Category::Apps),
    (DATA, &[], Scope::Subtree, Category::Apps),
    (CONFIG, &[], Scope::Subtree, Category::Apps),
];

#[derive(Clone, Copy)]
enum Applies {
    Anywhere,
    BelowHomeRoot,
}

struct Artifact {
    names: &'static [&'static str],
    cargo_output: bool,
    verdict: Option<(Verdict, &'static str, Applies)>,
    fast_sum: bool,
    atomic: bool,
}

const fn artifact(names: &'static [&'static str]) -> Artifact {
    Artifact {
        names,
        cargo_output: false,
        verdict: None,
        fast_sum: false,
        atomic: false,
    }
}

impl Artifact {
    const fn cargo_output(self) -> Self {
        Self {
            cargo_output: true,
            ..self
        }
    }

    const fn judged(self, verdict: Verdict, reason: &'static str, applies: Applies) -> Self {
        Self {
            verdict: Some((verdict, reason, applies)),
            ..self
        }
    }

    const fn fast(self) -> Self {
        Self {
            fast_sum: true,
            ..self
        }
    }

    const fn atomic(self) -> Self {
        Self {
            atomic: true,
            ..self
        }
    }

    fn names(&self, name: &[u8]) -> bool {
        self.names
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
    }

    fn holds(&self, path: &Path, name: &[u8]) -> bool {
        self.names(name) && (!self.cargo_output || is_rust_target(path))
    }
}

const ARTIFACTS: &[Artifact] = &[
    artifact(&["node_modules"])
        .judged(
            Verdict::Junk,
            "JS dependencies · rebuilds with npm/pnpm/bun install",
            Applies::Anywhere,
        )
        .fast()
        .atomic(),
    artifact(&["target"])
        .cargo_output()
        .judged(
            Verdict::Junk,
            "Rust build artifacts · rebuilds with cargo build",
            Applies::Anywhere,
        )
        .fast()
        .atomic(),
    artifact(BUILD_CACHE_NAMES)
        .judged(
            Verdict::Junk,
            "build cache · regenerates on next build",
            Applies::BelowHomeRoot,
        )
        .fast()
        .atomic(),
    artifact(&[".venv", "venv"])
        .judged(
            Verdict::Unused,
            "Python virtualenv · recreate with uv/pip",
            Applies::Anywhere,
        )
        .fast()
        .atomic(),
    artifact(&["dist", "build", "out"]).judged(
        Verdict::Unused,
        "build output · rebuilds from source",
        Applies::BelowHomeRoot,
    ),
    artifact(&[".git", "pods"]).fast().atomic(),
];

fn file_name_bytes(path: &Path) -> Option<&[u8]> {
    path.file_name().map(|name| name.as_encoded_bytes())
}

fn project_artifact(path: &Path, is_dir: bool, xdg: &XdgDirs) -> Option<(Verdict, &'static str)> {
    let name = file_name_bytes(path).filter(|_| is_dir)?;
    ARTIFACTS.iter().find_map(|artifact| {
        let (verdict, reason, applies) = artifact.verdict?;
        let placed = match applies {
            Applies::Anywhere => true,
            Applies::BelowHomeRoot => path.parent().is_some_and(|parent| parent != xdg.home),
        };
        (placed && artifact.holds(path, name)).then_some((verdict, reason))
    })
}

fn is_rust_target(path: &Path) -> bool {
    if path.join("CACHEDIR.TAG").exists()
        || path.join("debug").exists()
        || path.join("release").exists()
    {
        return true;
    }
    path.parent().is_some_and(|p| p.join("Cargo.toml").exists())
}

fn fallback(path: &Path, mtime_secs: i64, now_secs: i64, xdg: &XdgDirs) -> (Verdict, &'static str) {
    if let Some(ext) = path.extension().map(|ext| ext.as_encoded_bytes()) {
        if INSTALLER_EXTS
            .iter()
            .any(|e| ext.eq_ignore_ascii_case(e.as_bytes()))
        {
            return (Verdict::Junk, "installer image · not needed after install");
        }
        if ARCHIVE_EXTS
            .iter()
            .any(|e| ext.eq_ignore_ascii_case(e.as_bytes()))
            && path.starts_with(&xdg.downloads)
        {
            return (Verdict::Unused, "downloaded archive");
        }
    }
    if mtime_secs > 0 && now_secs > 0 {
        let age_secs = now_secs.saturating_sub(mtime_secs);
        if age_secs > 180 * DAY_SECS && path.starts_with(&xdg.downloads) {
            return (Verdict::Unused, "stale download (6+ months untouched)");
        }
        if age_secs > 365 * DAY_SECS {
            return (Verdict::Unused, "untouched for over a year");
        }
    }
    (Verdict::Yours, "")
}

enum Matched {
    System(&'static SystemPath),
    Locked(Protection),
    AgentLink,
    Trash,
    Rule(&'static Rule),
}

impl Matched {
    fn verdict(&self) -> (Verdict, &'static str) {
        match self {
            Matched::System(entry) => match entry.reason {
                Some(reason) => (Verdict::System, reason),
                None => (
                    Verdict::Protected,
                    entry.protection().reason().unwrap_or(CONTAINER),
                ),
            },
            Matched::Locked(lock) => (Verdict::Protected, lock.reason().unwrap_or(CONTAINER)),
            Matched::AgentLink => (Verdict::Protected, AGENT_LINK),
            Matched::Trash => (Verdict::Junk, IN_TRASH),
            Matched::Rule(rule) => (rule.verdict, rule.reason),
        }
    }
}

fn path_rule(path: &Path, rels: &Rels) -> Option<&'static Rule> {
    RULES
        .iter()
        .find(|rule| rels.hits(rule.at, rule.path, rule.scope))
        .or_else(|| is_npm_global(path).then_some(&NPM_GLOBAL))
}

fn is_npm_global(path: &Path) -> bool {
    let is_lib_modules = |modules: &Path| {
        file_name_bytes(modules) == Some(b"node_modules")
            && modules.parent().and_then(file_name_bytes) == Some(b"lib")
    };
    contains_ci(path.as_os_str().as_encoded_bytes(), "lib/node_modules")
        && path.ancestors().any(|modules| {
            is_lib_modules(modules) && !modules.with_file_name("package.json").exists()
        })
}

fn matched(path: &Path, rels: &Rels, is_symlink: bool, allow_system: bool) -> Option<Matched> {
    if let Some(entry) = system_lock(path, allow_system) {
        return Some(Matched::System(entry));
    }
    if let Some(lock) = user_lock(path, rels) {
        return Some(Matched::Locked(lock));
    }
    if is_symlink
        && rels.home.is_some_and(|rel| {
            AGENT_LINKS
                .iter()
                .any(|root| seg_match(root, rel.components(), Scope::Exact))
        })
    {
        return Some(Matched::AgentLink);
    }
    if rels.in_trash() {
        return Some(Matched::Trash);
    }
    path_rule(path, rels).map(Matched::Rule)
}

pub fn classify_path(
    path: &Path,
    is_dir: bool,
    is_symlink: bool,
    mtime_secs: i64,
    now_secs: i64,
    xdg: &XdgDirs,
) -> Classification {
    classify_path_with(path, is_dir, is_symlink, mtime_secs, now_secs, xdg, false)
}

pub fn classify_path_with(
    path: &Path,
    is_dir: bool,
    is_symlink: bool,
    mtime_secs: i64,
    now_secs: i64,
    xdg: &XdgDirs,
    allow_system: bool,
) -> Classification {
    let rels = Rels::of(path, xdg);
    let (verdict, reason) = matched(path, &rels, is_symlink, allow_system)
        .map(|m| m.verdict())
        .or_else(|| project_artifact(path, is_dir, xdg))
        .unwrap_or_else(|| fallback(path, mtime_secs, now_secs, xdg));
    Classification {
        verdict,
        reason: reason.to_string(),
    }
}

pub fn protection(path: &Path, xdg: &XdgDirs, allow_system: bool) -> Protection {
    if let Some(entry) = system_lock(path, allow_system) {
        return entry.protection();
    }
    user_lock(path, &Rels::of(path, xdg)).unwrap_or(Protection::Unprotected)
}

pub fn system_tier(path: &Path) -> Option<SystemTier> {
    system_path(path)?.tier
}

pub fn is_deletable(path: &Path, is_symlink: bool, xdg: &XdgDirs, allow_system: bool) -> bool {
    matched(path, &Rels::of(path, xdg), is_symlink, allow_system)
        .is_none_or(|m| m.verdict().0.is_deletable())
}

pub fn is_bulk_mark_safe(path: &Path, verdict: Verdict, xdg: &XdgDirs, allow_system: bool) -> bool {
    if !verdict.is_reclaimable() {
        return false;
    }
    match matched(path, &Rels::of(path, xdg), false, allow_system) {
        Some(Matched::Rule(rule)) => rule.verdict == verdict && rule.bulk,
        Some(_) => false,
        None => {
            verdict == Verdict::Junk
                && !path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(is_installer_name)
        }
    }
}

pub(crate) fn is_bulk_mark_safe_with(
    path: &Path,
    verdict: Verdict,
    xdg: &XdgDirs,
    allow_system: bool,
) -> bool {
    is_bulk_mark_safe(path, verdict, xdg, allow_system)
}

pub fn is_atomic_culprit(path: &Path) -> bool {
    let Some(name) = file_name_bytes(path) else {
        return false;
    };
    ARTIFACTS
        .iter()
        .any(|artifact| artifact.atomic && artifact.holds(path, name))
        || path
            .extension()
            .map(|ext| ext.as_encoded_bytes())
            .is_some_and(|ext| {
                BUNDLE_EXTS
                    .iter()
                    .any(|e| ext.eq_ignore_ascii_case(e.as_bytes()))
            })
}

pub fn is_installer_name(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    INSTALLER_EXTS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

fn is_opaque_fast_sum(path: &Path, rels: &Rels) -> bool {
    let Some(name) = file_name_bytes(path) else {
        return false;
    };
    let direct_child = |rel: Option<&Path>| {
        rel.is_some_and(|rel| {
            let mut comps = rel.components();
            comps.next().is_some() && comps.next().is_none()
        })
    };
    ARTIFACTS
        .iter()
        .any(|artifact| artifact.fast_sum && artifact.holds(path, name))
        || direct_child(rels.trash_files)
        || direct_child(rels.mac_trash)
        || LOCKS
            .iter()
            .any(|lock| lock.fast_sum && rels.hits(lock.at, lock.path, Scope::Exact))
        || RULES
            .iter()
            .any(|rule| rule.fast_sum && rels.hits(rule.at, rule.path, Scope::Exact))
        || FAST_SUM
            .iter()
            .any(|&(at, pattern)| rels.hits(at, pattern, Scope::Exact))
}

pub fn traversal_policy(path: &Path, xdg: &XdgDirs, scope: TraversalScope<'_>) -> TraversalPolicy {
    let rels = Rels::of(path, xdg);
    if is_tcc_skip(path, rels.home) {
        return TraversalPolicy::SkipTcc;
    }
    let forced_list = scope.depth == 0
        || scope
            .exclude
            .is_some_and(|excluded| excluded.starts_with(path));
    if !forced_list {
        let below_cache_root = rels.cache.map_or(0, |rel| rel.components().take(4).count());
        if scope.depth > 1 && below_cache_root == 2 {
            return if scope.browsing && !is_opaque_fast_sum(path, &rels) {
                TraversalPolicy::CacheListing
            } else {
                TraversalPolicy::OpaqueFastSum
            };
        }
        if (scope.browsing && scope.depth > 2 && below_cache_root == 3)
            || is_opaque_fast_sum(path, &rels)
        {
            return TraversalPolicy::OpaqueFastSum;
        }
    }
    let keeps_all_files = scope.depth == 0
        || (scope.depth == 1 && !is_cache_entry(path, xdg))
        || KEEP_ALL_FILES
            .iter()
            .any(|&(at, pattern)| rels.hits(at, pattern, Scope::Exact));
    if keeps_all_files {
        TraversalPolicy::KeepAllFiles
    } else {
        TraversalPolicy::Normal
    }
}

pub fn quick_clean_policy(path: &Path, xdg: &XdgDirs) -> QuickCleanPolicy {
    let rels = Rels::of(path, xdg);
    if is_tcc_skip(path, rels.home) {
        return QuickCleanPolicy::ExcludeSubtree;
    }
    match user_lock(path, &rels) {
        Some(Protection::EntireSubtree { .. }) => return QuickCleanPolicy::ExcludeSubtree,
        Some(Protection::ExactContainerOnly { .. }) => return QuickCleanPolicy::DescendContainer,
        _ => {}
    }
    if QUICK_CLEAN_CONTAINERS
        .iter()
        .any(|pattern| rels.hits(HOME, pattern, Scope::Exact))
    {
        return QuickCleanPolicy::DescendContainer;
    }
    path_rule(path, &rels).map_or(QuickCleanPolicy::CandidateIfReclaimable, |rule| rule.quick)
}

pub fn home_bucket_policy(path: &Path, xdg: &XdgDirs) -> HomeBucketPolicy {
    let rels = Rels::of(path, xdg);
    HOME_BUCKETS
        .iter()
        .find(|&&(at, pattern, _)| rels.hits(at, pattern, Scope::Exact))
        .map_or_else(
            || HomeBucketPolicy::Bucket(category(&rels)),
            |&(_, _, policy)| policy,
        )
}

fn category(rels: &Rels) -> Category {
    CATEGORIES
        .iter()
        .find(|&&(at, pattern, scope, _)| rels.hits(at, pattern, scope))
        .map_or(Category::Home, |&(_, _, _, category)| category)
}

pub fn category_for_top_home_entry(path: &Path, xdg: &XdgDirs) -> Category {
    category(&Rels::of(path, xdg))
}

pub fn system_reason(path: &str) -> Option<&'static str> {
    system_path(Path::new(path))?.reason
}

pub fn system_hint_targets() -> &'static [&'static str] {
    static TARGETS: OnceLock<Vec<&'static str>> = OnceLock::new();
    TARGETS.get_or_init(|| {
        SYSTEM
            .iter()
            .filter_map(|entry| entry.hint)
            .filter(|&(os, _)| os.is_current())
            .map(|(_, target)| target)
            .collect()
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectoryScan {
    List,
    CacheListing,
    Summarize,
}

pub(crate) fn directory_scan(
    path: &Path,
    depth: usize,
    xdg: &XdgDirs,
    exclude: Option<&Path>,
    browsing: bool,
) -> DirectoryScan {
    let scope = TraversalScope {
        depth,
        exclude,
        browsing,
    };
    match traversal_policy(path, xdg, scope) {
        TraversalPolicy::OpaqueFastSum => DirectoryScan::Summarize,
        TraversalPolicy::CacheListing => DirectoryScan::CacheListing,
        TraversalPolicy::SkipTcc | TraversalPolicy::KeepAllFiles | TraversalPolicy::Normal => {
            DirectoryScan::List
        }
    }
}

pub(crate) fn is_tcc_skip_dir(path: &Path, xdg: &XdgDirs) -> bool {
    let plain = is_plain(path.as_os_str().as_encoded_bytes());
    is_tcc_skip(path, strip(path, plain, &xdg.home))
}

pub(crate) fn is_cache_entry(path: &Path, xdg: &XdgDirs) -> bool {
    path.parent()
        .is_some_and(|p| p == xdg.cache || p == xdg.library_caches)
}

pub(crate) fn is_agent_container_name(name: &str) -> bool {
    is_agent_home(name.as_bytes())
}

fn starts_with_ci(name: &[u8], prefix: &str) -> bool {
    name.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn ends_with_ci(name: &[u8], suffix: &str) -> bool {
    name.len() >= suffix.len()
        && name[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

fn contains_ci(name: &[u8], needle: &str) -> bool {
    name.windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

fn is_agent_home(name: &[u8]) -> bool {
    AGENT_HOMES.iter().any(|home| name == home.as_bytes()) || name.starts_with(b".claude-")
}

fn is_agent_home_except_t3(name: &[u8]) -> bool {
    name != b".t3" && is_agent_home(name)
}

fn is_claude_home(name: &[u8]) -> bool {
    name == b".claude" || name.starts_with(b".claude-")
}

fn is_desktop_ai_app(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"Claude")
        || name.eq_ignore_ascii_case(b"Cursor")
        || starts_with_ci(name, "t3code")
}

fn is_tool_managed_app(name: &[u8]) -> bool {
    !(["claude", "cursor", "google"]
        .iter()
        .any(|app| name.eq_ignore_ascii_case(app.as_bytes()))
        || starts_with_ci(name, "t3code"))
}

fn is_llm_cache_name(name: &[u8]) -> bool {
    LLM_CACHE_PREFIXES
        .iter()
        .any(|prefix| starts_with_ci(name, prefix))
        || (ends_with_ci(name, ".log") && LLM_LOG_WORDS.iter().any(|word| contains_ci(name, word)))
}

fn is_codex_session_name(name: &[u8]) -> bool {
    [
        "archived_sessions",
        "sessions",
        "cache",
        "tmp",
        ".tmp",
        "log",
        "shell_snapshots",
        "models_cache.json",
    ]
    .iter()
    .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
        || (ends_with_ci(name, ".sqlite")
            && (starts_with_ci(name, "logs_") || starts_with_ci(name, "thread_history_")))
}

fn is_vibetunnel_log(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"log.txt") || ends_with_ci(name, ".log")
}

fn is_redirected_target(name: &[u8]) -> bool {
    ends_with_ci(name, "-target")
}

fn is_stale_cache_file(name: &[u8]) -> bool {
    ends_with_ci(name, ".log") || ends_with_ci(name, ".bak") || starts_with_ci(name, "tmp.")
}
