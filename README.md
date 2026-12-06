# scour

`scour` is a fast terminal disk analyzer and cleaner written in safe Rust. It is an alternative to [fix-storage](https://github.com/govijr/fix-storage) for cleaning caches and leftovers from LLM tools and coding agents. The crate uses `#![forbid(unsafe_code)]` and builds to a single 2 MB binary.

## Features

`scour` scans your home directory or a path that you pass on the command line. It groups items into categories and puts safe LLM leftovers, caches, and build outputs in a top Quick Clean list.

The interface supports these actions:

- Mark items for batch deletion, review the total size, and delete them together.
- Delete the selected item right away with a modifier key.
- Jump straight to the culprit inside a large folder with `g`. A culprit is the deepest child that holds more than half of the parent size.
- Filter by category or reclaimable verdict, sort by size, age, or name, and search by name.
- Run with `--plain` for a terminal summary, `--json` for JSON output, or `--dry-run` to simulate deletions without changing files.
- Follow the active Omarchy theme on Linux. If `scour` runs on Omarchy, it reads `colors.toml` for dark or light themes and reloads colors live when the theme changes. On macOS and other Linux distributions, `scour` keeps its default palette.

## Safety

`scour` splits items into permanent deletions, Trash moves, and locked paths.

- `scour` permanently deletes LLM leftovers, caches, Trash contents, and build junk so free disk space returns right away.
- `scour` moves regular files to the system Trash by default so you can recover them.
- `scour` locks system directories, SSH keys, GPG keys, keyrings, browser profiles, and agent credentials. It refuses to delete them even if you press a direct delete key.

Do not press `Shift+Delete` or `Alt+Shift+D` on files that you want to keep. Those keys permanently delete regular files without moving them to the Trash.

## Performance

On a 10-core Linux machine with a warm cache, `scour` scans 4.4 million files in 4.49 seconds. After the scan finishes, folder navigation, filtering, sorting, and culprit jumps read from memory in under a millisecond. Deleting an item updates parent sizes in memory without a full rescan.

A hardlink is a second directory entry that points to the same data on disk. Four design choices keep scans fast:

- Parallel traversal spreads directory reads across all CPU cores with `rayon`.
- Directory reads call `DirEntry::metadata`, which uses `fstatat` on Linux instead of walking full paths from root.
- Opaque caches like `go-build`, `node-compile-cache`, `node_modules`, `target`, and `pnpm/store` sum sizes in a tight loop. `scour` skips allocating tree nodes for their internal files and expands a folder on demand when you press `Enter`.
- Hardlink deduplication hashes inodes across 256 shards only when a file has more than one link. Progress counters update once per directory to avoid cross-core contention.

## Install

Install Rust and Cargo on your system before you build `scour`.

1. Clone this repository and open the project directory.
2. Build and install the release binary into `~/.local/bin`:

```bash
cargo build --release
install -m 755 target/release/scour ~/.local/bin/scour
```

3. If you want to remove Rust build files after installation, run `cargo clean`.

## Usage

Run `scour` with no arguments to scan `$HOME` and open the interactive terminal interface. If you want to preview deletions before touching disk, pass `--dry-run`. Use `--plain` or `--json` when you want non-interactive output.

```bash
scour                  # scan $HOME and open the interactive view
scour --dry-run        # simulate all deletions without changing files
scour ~/.cache         # scan a specific folder
scour --plain          # print a summary and top reclaimable items
scour --llm --plain    # print only LLM and agent leftovers
scour --caches --plain # print only caches
scour --json           # output the report as JSON
```

## Keybindings

These keys control the interactive terminal view. Press `?` inside `scour` at any time to open the keybinding list. Press `q` or `Ctrl+c` to exit cleanly.

| Key | Action |
| --- | --- |
| `j` `k` or `↑` `↓` | Move the cursor |
| `Enter` `l` `→` | Open a category or folder |
| `h` `←` `Esc` `Backspace` | Go up one level |
| `Tab` | Switch between categories and items |
| `1` to `9` | Jump to a category |
| `Space` | Toggle mark on the current item and move down |
| `m` | Toggle mark on the current item in place |
| `M` | Mark all visible reclaimable items |
| `u` | Clear all marks |
| `x` | Review marked items and confirm deletion |
| `D` or `Alt+d` | Delete the current item right away |
| `Shift+Delete` or `Alt+Shift+D` | Permanently delete the current item right away |
| `g` | Jump to the biggest culprit inside the selected folder |
| `f` | Cycle the verdict filter |
| `s` | Cycle sort order between size, age, and name |
| `/` | Filter the current list by name |
| `r` | Rescan the disk |
| `?` | Show all keybindings |
| `q` | Quit |
