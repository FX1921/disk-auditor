# disk-auditor

Read-only whole-disk audit for Windows (also runs on Linux/macOS paths).
It scans every file, classifies importance, and produces a report so a human
can decide what is safe to clean. **It never deletes, moves, or modifies
scanned files** — deletion is a separate, human-approved step.

## Modes

- `quick` — metadata only (size / type / age) + importance first pass.
  Minutes for a whole disk.
- `deep` — quick + content fingerprint (head+tail hash) only for large
  files (default ≥ 100 MB), to spot duplicates without reading everything.
- `full` — full SHA-256 of every non-sensitive file for exact duplicate
  detection. Slowest.

## Drive health (SMART)

`--health` reads drive health on Windows via `Get-PhysicalDisk` +
`Get-StorageReliabilityCounter`: health status, temperature (and limit),
wear percent, power-on hours, start/stop cycles, read/write error counters,
and max read/write/flush latencies. It writes `health.md` + `health.json`
with a plain-language verdict (OK / WARNING / CRITICAL).

```powershell
python disk_audit.py --health --out-dir D:\disk-audit\health
python disk_audit.py C:\ D:\ --mode quick --health --out-dir D:\disk-audit\quick
```

Notes: some NVMe drives do not expose power-on hours / cycle / error
counters through the Windows API — those fields report as not exposed
(never as 0); use the vendor tool or smartctl for the raw SMART log.
Serial numbers are deliberately not collected. Read-only, like the rest.

## Safety invariants

- Sensitive paths (keys, credentials, `Documents`, `.ssh`, wallets) are
  classified `KEEP_NEVER_TOUCH` and their contents are **never read**,
  even in `full` mode.
- System files (`pagefile.sys`, `hiberfil.sys`, `swapfile.sys`,
  `MEMORY.DMP`) are sized only, never read.
- Protected trees (`.codex`, `.git`, browser profiles, creative-app data)
  are itemized for human review, never defaulted to deletable.
- Cache matching uses whole path components, never substrings, so
  `catalog` / `dialog` / `login` do not match `log`.
- Symlinks and Windows junctions (reparse points) are recorded, not
  followed, so junctioned folders are not double-counted.
- Output is a report only. Nothing is deleted by this tool.

## Usage

```powershell
python disk_audit.py C:\ D:\ --mode quick --out-dir D:\disk-audit\quick
python disk_audit.py C:\ D:\ --mode deep  --out-dir D:\disk-audit\deep
python disk_audit.py C:\ D:\ --mode full  --out-dir D:\disk-audit\full
```

Options: `--deep-min-mb N` (deep-mode size threshold, default 100).

Outputs in `--out-dir`:

- `report.md` — summary by verdict, largest 50 files, duplicate groups.
- `files.csv` — one row per file: path, size, age, verdict, reason, hash.
- `summary.json` — machine-readable summary.

Tip: put `--out-dir` on a different drive than the one you are auditing,
and expect `files.csv` to be large on multi-million-file disks.

## Verdicts

`KEEP_NEVER_TOUCH` / `SYSTEM_RESERVED` / `KEEP` /
`REVIEW_CODEX_*` (itemized) / `REVIEW_CREATIVE_APP` /
`REVIEW_BROWSER_PROFILE` / `REVIEW_BIG_MODEL` / `REVIEW_BIG_ARCHIVE` /
`REVIEW_BIG_MEDIA` / `REVIEW_CODE_OR_SESSION` / `SAFE_CACHE_CANDIDATE`
(whitelisted cache older than 7 days) / `REVIEW_CACHE_RECENT` /
`REVIEW_OVER_1GB` / `REVIEW_APP_DATA` / `REVIEW`.

`SAFE_CACHE_CANDIDATE` is still only a candidate list for human approval,
not an instruction to delete.

## Requirements

Python 3.10+, standard library only.

## License

GPL-3.0 with an Additional Non-Commercial Term (copyleft: derivatives
must stay open source under the same license; personal non-commercial
use only — commercial use is prohibited without prior written
permission from FX1921, who reserves the right to pursue infringement
and recovery of unauthorized commercial profits).
Copyright (C) 2026 FX1921. See LICENSE.
