#![forbid(unsafe_code)]

pub mod classify;
pub mod delete;
pub mod disk;
pub mod format;
pub mod model;
pub mod plain;
pub mod scanner;
pub mod snapshot;
#[cfg(all(test, unix))]
mod testdir;
pub mod theme;
pub mod tui;
#[cfg(unix)]
mod walk;
#[cfg(any(not(unix), test))]
mod walk_std;
