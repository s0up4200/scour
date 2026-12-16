#![forbid(unsafe_code)]

pub mod changes;
pub mod classify;
pub mod delete;
pub mod developer;
pub mod disk;
pub mod format;
mod links;
pub mod model;
pub mod plain;
pub mod preferences;
pub mod scanner;
#[cfg(all(test, unix))]
mod testdir;
pub mod theme;
pub mod tui;
mod worktrees;
#[cfg(unix)]
mod walk;
#[cfg(any(not(unix), test))]
mod walk_std;
