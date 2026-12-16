# scour

Disk usage analysis, classification, and safe cleanup rules across Linux and macOS home directories.

## Language

**Path Policy**:
The single authoritative evaluation of a filesystem path covering protection, scan traversal, category placement, Quick Clean eligibility, bulk-mark safety, and verdict.
_Avoid_: path heuristics, classification flags

**Exact-Container Lock**:
A protection rule that locks a directory itself against deletion while allowing users to open it and clean reclaimable items inside (for example `~/.cache`, `~/Library`, `~/.claude`).
_Avoid_: soft lock, partial protection

**Subtree Lock**:
A protection rule that locks a directory and every descendant inside it against deletion (for example `~/.ssh`, `~/Library/Keychains`, `~/.claude/skills`).
_Avoid_: hard lock, deep protection

**Opaque Fast-Sum**:
A scan-speed traversal directive that totals a directory's bytes and file count without keeping child tree nodes; strictly a performance optimization, never a Quick Clean or safety exclusion gate.
_Avoid_: hidden directory, excluded folder

**Tool-Managed Subtree**:
A directory whose contents are installed and maintained by a package manager, runtime, or desktop application (for example `~/Library/pnpm/global`, `~/.t3/tools`, `~/.nvm`), excluded from Quick Clean and shielded from project-junk heuristics.
_Avoid_: opaque folder, vendor folder

**Quick Clean Container**:
A directory that Quick Clean descends through to surface reclaimable children rather than offering the directory itself for deletion (for example `~/Library`, `~/.t3`, `~/.npm`).
_Avoid_: expandable folder, wrapper directory

**TCC Skip**:
A macOS directory or bundle (`~/Library/Containers`, `~/Library/Safari`, `*.photoslibrary`) that `scour` never opens during scanning, fast-summing, or expansion so macOS never raises privacy permission dialogs.
_Avoid_: permission skip, sandbox ignore
