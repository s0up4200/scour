# scour

`scour` is a fast terminal disk analyzer and cleaner written in safe Rust. It finds and removes caches and leftovers from LLM tools and coding agents. The crate uses `#![forbid(unsafe_code)]` and builds to a single 2 MB binary.

<img width="2434" height="1298" alt="image" src="https://github.com/user-attachments/assets/4ea0e245-74d8-49f9-99a3-017c71a8dc33" />


## Features

`scour` scans your home directory or a path that you pass on the command line. It groups items into categories and puts caches and build outputs in a top Quick Clean list.

The interface supports these actions:

- Mark items for batch deletion, review the total size, and delete them together.
- Mark visible caches and build outputs that have not changed in a number of days with `o`, where the age of a folder is the age of its newest file. If a running scan finds a newer file in a marked folder, `scour` removes that mark.
- Delete the selected item right away with a modifier key.
- Jump straight to the culprit inside a large folder with `g`. A culprit is the deepest child that holds more than half of the parent size.
- Filter by category or reclaimable verdict, sort by size, age, or name, and search by name.
- See the details of the selected row beside the list on a wide terminal: its path, size, file count, the reason for its verdict, and the largest items inside it.
- Browse, search, and mark items while a long scan still runs. Sizes update about three times a second. If `scour` only has a folder’s total, it opens the folder and loads the contents automatically when the scan ends. You can go back with `h` or `Esc` at any time. A rescan with `r` keeps the last complete result on screen until the new one is ready. Deleting waits until the scan ends.
- Run with `--plain` for a terminal summary, `--json` for JSON output, or `--dry-run` to simulate deletions without changing files.
- Follow the active Omarchy theme on Linux. If `scour` runs on Omarchy, it reads `colors.toml` for dark or light themes and reloads colors live when the theme changes. On macOS and other Linux distributions, `scour` keeps its default palette.

## Safety

`scour` splits items into permanent deletions, Trash moves, and locked paths.

- Smart cleanup permanently deletes caches, build output and selected Trash contents.
- `scour` moves agent history, scratch workspaces and regular files to the system Trash by default so you can recover them.
- `scour` locks system directories, SSH keys, GPG keys, keyrings, browser profiles, and agent credentials. It refuses to delete them even if you press a direct delete key.
- On Linux and macOS, `scour` stays on one filesystem. A scan does not count a disk, a network share, or a btrfs subvolume inside the scanned folder, and a permanent delete leaves it in place.

A folder marked `shared` includes files with hard links elsewhere (`shared_bytes` in JSON). Quick Clean counts their space once, and only if it includes every link.

In review, `p`, `t` and `a` choose permanent deletion, Trash and Smart for the batch, and uppercase applies to the selected row. After cleanup, the change in free space includes other disk activity during the operation.

Do not press `Shift+Delete` or `Alt+Shift+D` on files that you want to keep. Those keys permanently delete regular files without moving them to the Trash.

## Performance

On an 8-core (16-thread) Linux laptop with an NVMe SSD and a btrfs file system, `scour` scans 1,037,661 files in 0.20 s with a warm cache (metadata already in memory from an earlier read). The interface checks every 5 ms and shows the result as soon as the scan ends. After the scan, `scour` draws only the rows that fit on screen. In a folder with 30,000 entries, a redraw takes about 0.5 ms, a key press plus redraw takes about 0.6 ms, and a search takes about 2 ms. Deleting an item updates parent sizes in memory without a full rescan.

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

Five design choices keep scans fast:

- Parallel traversal uses `rayon` (a Rust thread pool). It runs one worker per logical CPU on Linux (between 4 and 32 workers) and uses the performance cores on macOS (between 4 and 12 workers). Every folder is a separate task, so idle workers take over folders that wait. When a folder holds 256 or more files that need a size lookup, `scour` hands all but the first 128 to idle workers in batches of 128.
- Directory reads use platform-specific system calls (direct requests to the operating system). On Linux, `scour` reads directory entries with `getdents64` into a reused 64 KB buffer. It reads each file's size with `statx` relative to the open directory, so the operating system does not walk the full path from root. On btrfs, the size of a directory tells `scour` when it has read every entry, so it skips the final empty read and saves one system call per folder. On macOS, `getattrlistbulk` returns names and sizes for many files in one call.
- For folders such as `~/.cache/agent-scratch` and `~/Library/Caches/Homebrew`, the scan keeps the size and file count of each immediate subfolder. The interactive view keeps one more level where it fits, up to 4,096 extra subfolders across the scan. Deeper folders and build caches such as `node_modules` load in the background when you open them.
- A hardlink is a second directory entry that points to the same data on disk, and `scour` counts that data once. It records a file only when the file has more than one link, in a table split into 256 shards (independent buckets) so workers rarely wait for each other. On btrfs, ext4, XFS, F2FS, and tmpfs, the directory entry already carries the file's inode number (its internal ID on the file system), so `scour` recognizes files it has already counted and skips the size lookup.
- Progress counters update in batches. Each worker keeps its own counts and adds them to the shared totals after every 64 folders or 4,096 files, which keeps CPU cores from waiting on each other.

## Install

Check [Releases](https://github.com/s0up4200/scour/releases) for Linux x86_64 and Apple silicon builds. Verify the archive against `SHA256SUMS`, extract it and put `scour` in `~/.local/bin`.

### Build from source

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
| `o` | Mark visible caches and build outputs that have not changed in a number of days, such as `30`, `2w`, `3mo`, or `1y` |
| `u` | Clear all marks |
| `x` | Review every target with ↑/↓, skip or restore with Space, group by action with `g`, and confirm with Enter or cancel with Esc |
| `D` or `Alt+d` | Delete the current item right away |
| `Shift+Delete` or `Alt+Shift+D` | Permanently delete the current item right away |
| `g` | Jump to the biggest culprit inside the selected folder |
| `f` | Cycle the verdict filter |
| `s` | Cycle sort order between size, age, and name |
| `/` | Filter the current list by name |
| `r` | Rescan the disk |
| `?` | Show all keybindings |
| `q` | Quit |

## Optional cleanup preferences

Create `$XDG_CONFIG_HOME/scour/config.toml` (usually `~/.config/scour/config.toml`) to set defaults.

```toml
exclude = ["~/projects/keep", "/data/archive"]
not_system = ["/var/git", "/usr/local/src"]
min_age_days = 7
min_bytes = 1048576
sort = "size" # size, age, name
remember_sort = true
```

Excluded paths still count toward disk usage, but Scour locks them, their contents and their parents against deletion. `not_system` marks specific subfolders under system prefixes such as `/var` or `/usr` as regular user workspaces so build artifacts inside them classify and clean normally, while OS-critical directories, sensitive credentials and `exclude` rules stay locked. The minimums apply to Quick Clean, `M` and `o`, and the optional sort preference saves on exit outside dry runs.

## Compare scans

Run `scour --changes [PATH]` twice to see growth and shrinkage by folder since the previous comparison, with direct files grouped under their parent and `.` for the scan root. Each scan path gets a private snapshot of folder names, sizes and time under `$XDG_STATE_HOME/scour` (usually `~/.local/state/scour`).

On Linux and macOS, comparisons count files with multiple hard links once under “Shared hard links” so the scan order cannot change folder totals. A comparison with an older snapshot shows only the total when shared data cannot be compared by folder.

```bash
scour --changes
scour --changes --dry-run          # compare without replacing the snapshot
scour --changes ~/projects --json --top 10
```

## Developer review

`scour --developer` lists builds whose parent folder has been quiet for 30 days, possible orphan caches and Claude or Codex sessions by project and last activity. It reads Claude project folder names and Codex session headers and leaves all files in place.

```bash
scour --developer
scour --developer ~/projects/example --json
```

Pass a trusted Git repository root to include worktrees, local changes outside submodules, locks and missing checkouts. “Merged” means the checkout’s commit is an ancestor of the main checkout’s commit, so squash merges can appear unmerged.

Cache hints cover Python bytecode missing its source and selected tools absent from PATH. A tool may still be installed elsewhere.
