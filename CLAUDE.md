# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`ntfsreport` is a Windows-only Go CLI that recursively walks a folder tree and exports every folder's NTFS DACL (access control list) to CSV. It is built to survive scans of very large trees (hundreds of thousands of folders) where PowerShell's `Get-Acl`/`Get-ChildItem` fail — deep paths past `MAX_PATH`, malformed ACEs, and native crashes.

## Commands

```sh
go build -o ntfsreport.exe ./cmd/ntfsreport   # build
go vet ./...                                                 # vet
go test ./...                                                # test (no tests exist yet)
go test ./internal/acl -run TestName                         # run a single test

# run
./ntfsreport.exe [flags] <root-path> <output.csv>
./ntfsreport.exe --explicit-only --log scan.log C:\Shares\Data report.csv
```

This binary only builds/runs meaningfully on Windows — it depends on `golang.org/x/sys/windows` and Win32 security APIs.

## Architecture

Two packages:

- `cmd/ntfsreport/main.go` — flag parsing and wiring only. Translates flags into `acl.Options` + an `acl.Logger`, then calls `acl.Scan`.
- `internal/acl` — all logic. `acl.go` is the scanner; `log.go` is the verbosity-aware logger.

`acl.Scan` is a producer/consumer pipeline:
1. **Producer** goroutine (`produce`) walks the tree depth-first via `subdirs` and pushes every folder path into a `paths` channel.
2. **Worker** goroutines (default `4 × NumCPU`, min 8) read each folder's DACL via `safeGetFolderPermissions` and push `[]PermissionEntry` into a `results` channel.
3. **Writer** — the `Scan` goroutine itself owns the single `csv.Writer` and drains `results`, so CSV writes are serialized without locking and each folder's rows stay grouped. Ignore-list filtering happens here at write time.

SID→name resolution is cached in `scanner.sidCache` (a `sync.Map`) — the same SIDs recur across every folder, so this collapses millions of network-bound `LookupAccount` calls into one per unique SID.

## Windows-native gotchas (the reason this tool exists — do not regress these)

These are load-bearing. Comments in `acl.go` explain each in detail:

- **Never `LocalFree` the security descriptor** from `GetNamedSecurityInfo` — it returns a Go-heap object managed by the GC. Freeing it corrupts the heap and silently fast-fail-crashes the process.
- **Long-path prefix (`longPath`)** — every path is wrapped in `\\?\` (or `\\?\UNC\`) so Win32 can address paths beyond 260 chars. Paths must be absolute and clean; `Scan` makes the root absolute up front.
- **ACE type filtering** — only `ACCESS_ALLOWED_ACE`/`ACCESS_DENIED_ACE` place the SID at `SidStart`. Reading `SidStart` on object/audit/callback ACEs yields a bogus pointer and a native crash. `getFolderPermissions` skips non-allow/deny ACEs and validates `sid.IsValid()` before use.
- **`subdirs` uses raw `FindFirstFile`/`FindNextFile`**, deliberately *not* `os.ReadDir`, which has crashed with native access violations on some toolchains. It also skips reparse points (junctions/symlinks) to avoid loops.
- **`safeGetFolderPermissions`** recovers Go panics per-folder so one bad ACL doesn't abort the whole scan — but it cannot catch native access violations, which is why the up-front ACE/SID validation above matters.

## Behavioral details

- Output CSV is written with a UTF-8 BOM and header so it opens cleanly in Excel. `--split N` rotates to numbered files (`report_1.csv`, ...) every N data rows (use `1000000` to stay under Excel's ~1,048,576-row limit); each part gets its own BOM + header.
- `--explicit-only` skips inherited ACEs *before* SID resolution.
- `-i <file>` loads an ignore list of identities to omit (see `LoadIgnoreList`): one per line, `#` comments, case-insensitive, exact match by default, `*` wildcard supported (e.g. `NT AUTHORITY\*`). Matching decisions are memoized per identity at write time.
- Logging (`log.go`): three verbosity levels (`Quiet`/`Normal`/`Verbose`) control console output; a `--log` file always receives everything. `--debug` logs each path before it is walked/read (unbuffered) so the last line before a crash pinpoints the offending folder.
