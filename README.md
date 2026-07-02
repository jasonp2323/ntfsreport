# ntfsreport

A Windows command-line tool that recursively scans a folder tree and exports every folder's NTFS permissions (ACLs) to CSV.

It is built to survive scans that PowerShell's `Get-Acl` / `Get-ChildItem` cannot complete — trees with hundreds of thousands of folders, paths longer than 260 characters (`MAX_PATH`), and folders with malformed access control entries that would otherwise crash the enumeration.

## Features

- **Concurrent** — reads ACLs across many worker goroutines (default `4 × CPU cores`).
- **Handles long paths** — uses the `\\?\` extended-length prefix so deeply nested folders that `Get-Acl` reports as "does not exist" are scanned correctly.
- **Crash-resistant** — validates access control entries and SIDs, recovers from per-folder errors, and skips reparse points (junctions/symlinks) so one bad folder never aborts the scan.
- **Excel-friendly output** — UTF-8 CSV with a byte-order mark and header; optional splitting into numbered files to stay under Excel's row limit.
- **Identity resolution** — resolves SIDs to `DOMAIN\name`, with caching so repeated identities don't trigger repeated (network-bound) lookups.
- **Filtering** — export only explicit (non-inherited) permissions, and/or omit noise identities via an ignore list with wildcard support.

## Installation

Download `ntfsreport.exe` from the [releases](../../releases) page, or build from source:

```sh
go build -o ntfsreport.exe ./cmd/ntfsreport
```

Requires Go 1.26+ and Windows (the tool uses Win32 security APIs).

## Usage

```
ntfsreport [flags] <root-path> <output.csv>
```

Example — scan a share, export only explicit permissions, write a detailed log:

```sh
ntfsreport --explicit-only --log scan.log C:\Shares\Data report.csv
```

### Flags

| Flag | Description |
| --- | --- |
| `--explicit-only` | Only report non-inherited (explicit) permissions. |
| `--max-depth <n>` | Limit folder recursion depth (`0` = unlimited). |
| `--workers <n>` | Number of concurrent ACL readers (`0` = auto, `4 × CPU`). |
| `--split <n>` | Max data rows per output file; starts numbered files (`report_1.csv`, ...). Use `1000000` to stay under Excel's ~1,048,576-row limit. `0` = single file. |
| `-i <file>` | Path to a text file of identities to omit from output (see below). |
| `--log <file>` | Write a detailed timestamped log to this file. |
| `--verbose` | Show every per-folder warning on the console. |
| `--quiet` | Suppress progress; show only the final result. |
| `--debug` | Log each folder path before it is walked/read (for diagnosing crashes). |

### Ignore list

Pass `-i <file>` to omit identities from the report. One identity per line; blank lines and lines starting with `#` are ignored. Matching is case-insensitive.

- Exact entries match the CSV's Identity column exactly: `BUILTIN\Administrators`, `NT AUTHORITY\SYSTEM`, `DOMAIN\jsmith`.
- Entries containing `*` are treated as wildcards: `NT AUTHORITY\*` omits every `NT AUTHORITY` identity.

## Output

A CSV with one row per access control entry:

| Column | Example |
| --- | --- |
| Folder Path | `C:\Shares\Data\Finance` |
| Identity | `DOMAIN\FinanceTeam` |
| Rights | `ReadData \| Execute` (or `FullControl`) |
| Access Type | `Allow` / `Deny` |
| Is Inherited | `True` / `False` |
| Inheritance Flags | `ContainerInherit \| ObjectInherit` (or `None`) |

## Building & CI

```sh
go build -o ntfsreport.exe ./cmd/ntfsreport
go vet ./...
go test ./...
```

Pushes and pull requests are built on `windows-latest` via GitHub Actions (`.github/workflows/build.yml`); creating a release attaches the built `ntfsreport.exe` to it.
