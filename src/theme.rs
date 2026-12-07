use crate::model::{Category, Verdict};
use ratatui::style::{Color, Modifier, Style};
use serde::Deserialize;
#[cfg(target_os = "linux")]
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Theme {
    pub is_omarchy: bool,
    pub name: Option<String>,
    pub modal_bg: Color,
    pub selection_bg: Color,
    pub border_active: Color,
    pub border_inactive: Color,
    pub fg: Color,
    pub fg_file: Color,
    pub fg_muted: Color,
    pub badge_fg: Color,
    pub accent: Color,
    pub red: Color,
    pub bright_red: Color,
    pub yellow: Color,
    pub orange: Color,
    pub green: Color,
    pub bright_green: Color,
    pub cyan: Color,
    pub bright_cyan: Color,
    pub blue: Color,
    pub bright_blue: Color,
    pub magenta: Color,
    pub bright_magenta: Color,
}

#[derive(Debug, Deserialize)]
struct OmarchyColorsToml {
    accent: Option<String>,
    selection: Option<String>,
    muted: Option<String>,
    background: Option<String>,
    darker_background: Option<String>,
    dark_background: Option<String>,
    foreground: Option<String>,
    dark_foreground: Option<String>,
    light_foreground: Option<String>,
    bright_foreground: Option<String>,
    red: Option<String>,
    yellow: Option<String>,
    orange: Option<String>,
    green: Option<String>,
    cyan: Option<String>,
    blue: Option<String>,
    magenta: Option<String>,
    bright_red: Option<String>,
    bright_green: Option<String>,
    bright_cyan: Option<String>,
    bright_blue: Option<String>,
    bright_magenta: Option<String>,
}

impl Theme {
    pub fn default_palette() -> Self {
        Self {
            is_omarchy: false,
            name: None,
            modal_bg: Color::Reset,
            selection_bg: Color::Rgb(35, 50, 68),
            border_active: Color::Cyan,
            border_inactive: Color::DarkGray,
            fg: Color::White,
            fg_file: Color::Gray,
            fg_muted: Color::DarkGray,
            badge_fg: Color::Black,
            accent: Color::Cyan,
            red: Color::Red,
            bright_red: Color::LightRed,
            yellow: Color::Yellow,
            orange: Color::Yellow,
            green: Color::Green,
            bright_green: Color::LightGreen,
            cyan: Color::Cyan,
            bright_cyan: Color::LightCyan,
            blue: Color::Blue,
            bright_blue: Color::LightBlue,
            magenta: Color::Magenta,
            bright_magenta: Color::Magenta,
        }
    }

    pub fn detect() -> Self {
        let Some(path) = detect_omarchy_colors_path() else {
            return Self::default_palette();
        };
        Self::load_omarchy_file(&path).unwrap_or_else(Self::default_palette)
    }

    pub fn load_omarchy_file(path: &Path) -> Option<Self> {
        let content = fs::read_to_string(path).ok()?;
        let name = path
            .parent()
            .and_then(|p| p.parent())
            .map(|p| p.join("theme.name"))
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self::from_omarchy_toml(&content, name)
    }

    pub fn from_omarchy_toml(content: &str, name: Option<String>) -> Option<Self> {
        let parsed: OmarchyColorsToml = toml::from_str(content).ok()?;
        let mut theme = Self::default_palette();
        theme.is_omarchy = true;
        theme.name = name;

        let background = parsed.background.as_deref().and_then(parse_hex_color);
        let dark_bg = parsed
            .darker_background
            .as_deref()
            .or(parsed.dark_background.as_deref())
            .and_then(parse_hex_color)
            .or(background);
        let accent = parsed.accent.as_deref().and_then(parse_hex_color);
        let selection = parsed.selection.as_deref().and_then(parse_hex_color);
        let muted = parsed.muted.as_deref().and_then(parse_hex_color);
        let fg = parsed
            .bright_foreground
            .as_deref()
            .or(parsed.foreground.as_deref())
            .and_then(parse_hex_color);
        let fg_file = parsed
            .foreground
            .as_deref()
            .or(parsed.light_foreground.as_deref())
            .and_then(parse_hex_color);
        let fg_muted = parsed
            .dark_foreground
            .as_deref()
            .or(parsed.muted.as_deref())
            .and_then(parse_hex_color);

        if let Some(c) = dark_bg {
            theme.modal_bg = c;
        }
        if let Some(c) = background {
            theme.badge_fg = c;
        }
        if let Some(c) = selection {
            theme.selection_bg = c;
        }
        if let Some(c) = accent {
            theme.accent = c;
            theme.border_active = c;
        }
        if let Some(c) = muted {
            theme.border_inactive = c;
        }
        if let Some(c) = fg {
            theme.fg = c;
        }
        if let Some(c) = fg_file {
            theme.fg_file = c;
        }
        if let Some(c) = fg_muted {
            theme.fg_muted = c;
        }

        if let Some(c) = parsed.red.as_deref().and_then(parse_hex_color) {
            theme.red = c;
            theme.bright_red = c;
        }
        if let Some(c) = parsed.bright_red.as_deref().and_then(parse_hex_color) {
            theme.bright_red = c;
        }
        if let Some(c) = parsed.yellow.as_deref().and_then(parse_hex_color) {
            theme.yellow = c;
        }
        if let Some(c) = parsed.orange.as_deref().and_then(parse_hex_color) {
            theme.orange = c;
        } else {
            theme.orange = theme.yellow;
        }
        if let Some(c) = parsed.green.as_deref().and_then(parse_hex_color) {
            theme.green = c;
            theme.bright_green = c;
        }
        if let Some(c) = parsed.bright_green.as_deref().and_then(parse_hex_color) {
            theme.bright_green = c;
        }
        if let Some(c) = parsed.cyan.as_deref().and_then(parse_hex_color) {
            theme.cyan = c;
            theme.bright_cyan = c;
        }
        if let Some(c) = parsed.bright_cyan.as_deref().and_then(parse_hex_color) {
            theme.bright_cyan = c;
        }
        if let Some(c) = parsed.blue.as_deref().and_then(parse_hex_color) {
            theme.blue = c;
            theme.bright_blue = c;
        }
        if let Some(c) = parsed.bright_blue.as_deref().and_then(parse_hex_color) {
            theme.bright_blue = c;
        }
        if let Some(c) = parsed.magenta.as_deref().and_then(parse_hex_color) {
            theme.magenta = c;
            theme.bright_magenta = c;
        }
        if let Some(c) = parsed.bright_magenta.as_deref().and_then(parse_hex_color) {
            theme.bright_magenta = c;
        }

        Some(theme)
    }

    pub fn category_color(&self, cat: Category) -> Color {
        match cat {
            Category::QuickClean => self.bright_cyan,
            Category::Llm => self.magenta,
            Category::Caches => self.cyan,
            Category::Dev => self.yellow,
            Category::Trash => self.red,
            Category::Downloads => self.bright_blue,
            Category::Apps => self.blue,
            Category::Home => self.green,
            Category::System => self.fg_muted,
        }
    }

    pub fn verdict_color(&self, v: Verdict) -> Color {
        match v {
            Verdict::Llm => self.magenta,
            Verdict::Cache => self.cyan,
            Verdict::Junk => self.yellow,
            Verdict::Unused => self.blue,
            Verdict::System | Verdict::Protected => self.red,
            Verdict::Yours => self.fg_muted,
        }
    }

    pub fn verdict_style(&self, v: Verdict) -> Style {
        match v {
            Verdict::Llm => Style::default().fg(self.bright_magenta).add_modifier(Modifier::BOLD),
            Verdict::Cache => Style::default().fg(self.cyan),
            Verdict::Junk => Style::default().fg(self.yellow),
            Verdict::Unused => Style::default().fg(self.bright_blue),
            Verdict::System | Verdict::Protected => Style::default().fg(self.red),
            Verdict::Yours => Style::default().fg(self.fg_muted),
        }
    }

    pub fn modal_style(&self) -> Style {
        if self.is_omarchy {
            Style::default().fg(self.fg).bg(self.modal_bg)
        } else {
            Style::default()
        }
    }
}

pub struct ThemeWatcher {
    path: Option<PathBuf>,
    last_mtime: Option<SystemTime>,
    last_checked: Instant,
}

impl ThemeWatcher {
    pub fn new() -> (Self, Theme) {
        let path = detect_omarchy_colors_path();
        let last_mtime = path
            .as_deref()
            .and_then(|p| fs::metadata(p).ok())
            .and_then(|m| m.modified().ok());
        let theme = path
            .as_deref()
            .and_then(Theme::load_omarchy_file)
            .unwrap_or_else(Theme::default_palette);
        (
            Self {
                path,
                last_mtime,
                last_checked: Instant::now(),
            },
            theme,
        )
    }

    pub fn poll_reload(&mut self) -> Option<Theme> {
        let path = self.path.as_deref()?;
        if self.last_checked.elapsed() < Duration::from_secs(1) {
            return None;
        }
        self.last_checked = Instant::now();
        let mtime = fs::metadata(path).ok().and_then(|m| m.modified().ok());
        if mtime != self.last_mtime {
            self.last_mtime = mtime;
            return Theme::load_omarchy_file(path);
        }
        None
    }
}

pub fn parse_hex_color(raw: &str) -> Option<Color> {
    let hex = raw.trim().strip_prefix('#').unwrap_or(raw.trim());
    if hex.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some(Color::Rgb(r, g, b))
}

#[cfg(target_os = "linux")]
pub fn detect_omarchy_colors_path() -> Option<PathBuf> {
    if !is_omarchy_environment() {
        return None;
    }
    let home = env::var_os("HOME").map(PathBuf::from)?;
    let state_home = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".local/state"));
    let config_home = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".config"));

    let candidates = [
        state_home.join("omarchy/current/theme/colors.toml"),
        config_home.join("omarchy/current/theme/colors.toml"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

#[cfg(not(target_os = "linux"))]
pub fn detect_omarchy_colors_path() -> Option<PathBuf> {
    None
}

#[cfg(target_os = "linux")]
fn is_omarchy_environment() -> bool {
    let has_env = |key: &str| env::var_os(key).is_some_and(|v| !v.is_empty());
    if has_env("OMARCHY_PATH") || has_env("OMARCHY") || has_env("omarchy") {
        return true;
    }
    Path::new("/usr/share/omarchy").is_dir()
}
