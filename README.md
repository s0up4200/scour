# scour

`scour` is a fast terminal disk analyzer and cleaner written in safe Rust. It finds and removes caches and leftovers from LLM tools and coding agents. The crate uses `#![forbid(unsafe_code)]` and builds to a single 2 MB binary.

<img width="2434" height="1298" alt="image" src="https://github.com/user-attachments/assets/4ea0e245-74d8-49f9-99a3-017c71a8dc33" />


## Features

`scour` scans your home directory or a path that you pass on the command line. It groups items into categories and puts safe LLM leftovers, caches, and build outputs in a top Quick Clean list.

The interface supports these actions:

- Mark items for batch deletion, review the total size, and delete them together.
- Delete the selected item right away with a modifier key.
- Jump straight to the culprit inside a large folder with `g`. A culprit is the deepest child that holds more than half of the parent size.
- Filter by category or reclaimable verdict, sort by size, age, or name, and search by name.
- Browse, search, and mark items from the last saved scan while a new scan runs. When you open `scour` again on the same folder, the interface shows the saved result right away, with its age (for example `last scan 2h ago`) and scan progress (for example `[SCANNING 41%]`) in the header. When the new scan ends, the interface replaces the saved numbers with the fresh ones while keeping your open folder, selected row, and marks in place. Deleting waits until the scan ends.
- Run with `--plain` for a terminal summary, `--json` for JSON output, or `--dry-run` to simulate deletions without changing files.
- Follow the active Omarchy theme on Linux. If `scour` runs on Omarchy, it reads `colors.toml` for dark or light themes and reloads colors live when the theme changes. On macOS and other Linux distributions, `scour` keeps its default palette.

## Safety

`scour` splits items into permanent deletions, Trash moves, and locked paths.

- `scour` permanently deletes LLM leftovers, caches, Trash contents, and build junk so free disk space returns right away.
- `scour` moves regular files to the system Trash by default so you can recover them.
- `scour` locks system directories, SSH keys, GPG keys, keyrings, browser profiles, and agent credentials. It refuses to delete them even if you press a direct delete key.

Do not press `Shift+Delete` or `Alt+Shift+D` on files that you want to keep. Those keys permanently delete regular files without moving them to the Trash.

## Performance

On an 8-core (16-thread) Linux laptop with an NVMe SSD and a btrfs file system, `scour` scans 1,037,661 files in 0.20 s with a warm cache (metadata already in memory from an earlier read). The interface checks every 5 ms and shows the result as soon as the scan ends. After the scan, `scour` answers everything from memory and draws only the rows that fit on screen. In a folder with 30,000 entries, a redraw takes about 0.5 ms, a key press plus redraw takes about 0.6 ms, and a search takes about 2 ms. Deleting an item updates parent sizes in memory without a full rescan.

| Tool | Median time |
| --- | --- |
| `scour` | 0.20 s |
| `pdu` 0.24.1 | 0.29 s |
| `diskus` 0.9.0 | 0.32 s |
| `gdu` 5.39.0 | 0.44 s |
| `dust` 1.2.8 | 0.60 s |
| `dua` 3.1.1 | 1.16 s |
| GNU `du` 9.12 | 2.52 s |

Each tool scanned the same folder of source checkouts with build output and `node_modules` 15 times in the same session, taking turns, and the table shows the median. Results depend on the machine and the folder, and a cold cache (the first scan after a reboot) is slower for every tool because the operating system reads from disk.

`scour` saves each finished scan in `~/.cache/scour/` (or `$XDG_CACHE_HOME/scour/` when that environment variable is set to an absolute path) in files that only your own user can read: `home.scan` for the home folder and `path.scan` for the most recent command-line path. When you open `scour` again on the same folder, the interface shows the saved result right away while a new scan starts at launch and takes as long as before. On the same laptop in a real terminal, for a folder with 1 million files, the interface shows the 0.7 MB saved result 17 to 18 ms after launch (median of 11 launches, measured twice), while the scan result arrives after about 0.21 s. For a home folder with 9.2 million files, the interface shows the 2.5 MB saved result after 53 ms (median of 5 launches, range 45 to 59 ms), compared to 8 to 15 s for the scan in those launches. `scour` saves again after each deletion so the next launch starts from what you last saw, while `--plain` and `--json` always scan without reading or writing a saved result. If a saved file is damaged, belongs to another folder, or comes from an incompatible version, `scour` ignores it and shows the scanning screen instead. Deleting that `scour` folder removes the saved results, and the next launch scans as before.

Five design choices keep scans fast:

- Parallel traversal uses `rayon` (a Rust thread pool). It runs one worker per logical CPU on Linux (between 4 and 32 workers) and uses the performance cores on macOS (between 4 and 12 workers). Every folder is a separate task, so idle workers take over folders that wait. When a folder holds 256 or more files that need a size lookup, `scour` hands all but the first 128 to idle workers in batches of 128.
- Directory reads use platform-specific system calls (direct requests to the operating system). On Linux, `scour` reads directory entries with `getdents64` into a reused 64 KB buffer. It reads each file's size with `statx` relative to the open directory, so the operating system does not walk the full path from root. On btrfs, the size of a directory tells `scour` when it has read every entry, so it skips the final empty read and saves one system call per folder. On macOS, `getattrlistbulk` returns names and sizes for many files in one call.
- Opaque caches (`go-build`, `node-compile-cache`, `node_modules`, `target`, and `pnpm/store`) sum sizes without allocating tree nodes for their internal files. `scour` expands a folder on demand when you press `Enter`.
- A hardlink is a second directory entry that points to the same data on disk, and `scour` counts that data once. It records a file only when the file has more than one link, in a table split into 256 shards (independent buckets) so workers rarely wait for each other. On btrfs, ext4, XFS, F2FS, and tmpfs, the directory entry already carries the file's inode number (its internal ID on the file system), so `scour` recognizes files it has already counted and skips the size lookup.
- Progress counters update in batches. Each worker keeps its own counts and adds them to the shared totals after every 64 folders or 4,096 files, which keeps CPU cores from waiting on each other.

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
| `M` | Mark visible caches and build junk (skips agent sessions and worktrees) |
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
