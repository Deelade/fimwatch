# FimWatch

[![CI](https://github.com/Deelade/fimwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/fimwatch/actions/workflows/ci.yml)

File integrity monitoring for blue teams. FimWatch records a directory tree as a JSON baseline (relative path, type, size, SHA-256 and permission mode) and later verifies the tree against it. It reports changed, removed and added files, permission changes, hidden files, symlinks and setuid/setgid bits using 10 named rules with stable IDs and severities. Output is text or JSON. Written in Python 3.10+ with zero external dependencies.

## Why

Attackers change files. A web shell appears in a web root, a config file gets one extra line, a cron file is dropped, a binary gets the setuid bit, or a tracked file quietly disappears. File integrity monitoring (FIM) is the daily check that makes those changes visible. FimWatch is a small offline tool you can run from a terminal or a scheduled CI job without an agent or a server.

## How it works

1. **Snapshot**: walk the tree, skip `.git` and `.hg`, skip hidden names (segments starting with `.`) unless `--include-hidden` is given, skip paths matched by `--exclude`, and record each regular file's size, four-digit octal mode and SHA-256. Symlinks are recorded with their target and never followed. Entries are sorted by relative POSIX path.
2. **Baseline**: write a JSON document with `format_version`, an algorithm name, a UTC `created` timestamp, the snapshot options and the sorted entries. When hidden names are excluded, their paths are stored in `ignored_hidden`, so pre-existing dotfiles do not raise false alarms later while a newly dropped dotfile is still caught as FIM-006.
3. **Verify**: walk the live tree including hidden names, apply the options stored in the baseline, compare it with the baseline entries, and emit findings sorted by severity (high, medium, low), then path, then rule ID. The baseline is never modified.

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m fimwatch baseline DIR -o baseline.json [--exclude PATTERN ...] [--include-hidden]
python -m fimwatch verify baseline.json --root DIR [--format text|json] [--min-severity critical|high|medium|low] [-o FILE]
python -m fimwatch rules
python -m fimwatch --version
```

- `--exclude` can be repeated. A pattern matches the relative path, the basename, or a directory prefix (`cache` and `cache/*` both skip children of `cache/`).
- `--include-hidden` records hidden files, directories and symlinks as tracked entries.
- `--min-severity` (alias `--fail-on`) defaults to `medium`.

### Example: verify the bundled clean tree

```
$ python -m fimwatch verify examples/baseline.json --root examples/site
fimwatch 1.0.0: baseline 4 entries, tree 4 entries, 0 findings (critical 0, high 0, medium 0, low 0)

No findings.
```

That run exits with code `0`.

### Example: tampered copy

Copy the sample site, then modify a config file, add a file, remove a file and make `index.html` world-writable:

```
cp -r examples/site /tmp/tampered
printf '\n# tampered by demo\n' >> /tmp/tampered/config/app.conf
echo "new payload" > /tmp/tampered/config/extra.txt
rm /tmp/tampered/docs/readme.txt
chmod 0666 /tmp/tampered/index.html
python -m fimwatch verify examples/baseline.json --root /tmp/tampered
```

Real output:

```
fimwatch 1.0.0: baseline 4 entries, tree 4 entries, 5 findings (critical 0, high 2, medium 3, low 0)

[HIGH] FIM-001 File content modified - config/app.conf
  SHA-256 digest changed from the baseline value.
  Evidence: sha256_before=33d9ead030261be61786b9dbbcd6a771f6ab1ed1a1c7c9971c655d33141d8194; sha256_after=08382640493de438448ce452d1de4fbfebcc7eca0bd11eb3a40c302cc59fecce
  Fix: Confirm the change was planned and authorized. Restore the file from a trusted copy if it was not.

[HIGH] FIM-002 Tracked file removed - docs/readme.txt
  File present in baseline is missing from the tree.
  Evidence: type=file; sha256=30c394afa34ca4321744bd79790864657bed0215ab3b715b2e58b1c445fbf957
  Fix: Find out who removed the file. Restore it from backup or update the baseline after review.

[MEDIUM] FIM-003 New file added - config/extra.txt
  New regular file is not present in the baseline.
  Evidence: sha256=47e398fd8b576f545397f4b4db4e470b55d4fbe4b4ca219fb0be6abf307e82d0; size=12; mode=0644
  Fix: Review the new file. If it is expected, rebuild the baseline; if not, remove it and investigate.

[MEDIUM] FIM-004 File permissions changed - index.html
  Permission mode changed from 0644 to 0666.
  Evidence: mode_before=0644; mode_after=0666
  Fix: Compare the old and new modes. Restore the least-privilege mode if the change was not approved.

[MEDIUM] FIM-005 World-writable file - index.html
  File mode 0666 lets any user write to the file.
  Evidence: mode=0666
  Fix: Remove the other-write bit with chmod o-w unless the file genuinely needs it.
```

That run exits with code `1` because findings at or above the default `medium` threshold exist.

### JSON format

Real output for the clean tree:

```
$ python -m fimwatch verify examples/baseline.json --root examples/site --format json
{
  "tool": "fimwatch",
  "version": "1.0.0",
  "root": "examples/site",
  "baseline_created": "2026-12-20T03:20:25Z",
  "entries_in_baseline": 4,
  "entries_in_tree": 4,
  "summary": {
    "total": 0,
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0
  },
  "findings": []
}
```

Each finding object has `rule_id`, `severity`, `path`, `title`, `detail`, `remediation` and `evidence`. Use `-o report.json` to write the report to a file instead of stdout.

### Example: create a baseline

```
$ python -m fimwatch baseline examples/site -o /tmp/baseline.json
fimwatch 1.0.0: wrote baseline for 4 entries to /tmp/baseline.json
```

### Bundled examples

| Path | What it is |
| --- | --- |
| `examples/site/index.html` | sample web page |
| `examples/site/config/app.conf` | sample application config |
| `examples/site/scripts/backup.sh` | sample backup script |
| `examples/site/docs/readme.txt` | sample note |
| `examples/baseline.json` | baseline for `examples/site` with 4 file entries, mode `0644` |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Verify completed with no finding at or above `--min-severity` (default `medium`), or baseline was written |
| `1` | Verify completed and at least one finding is at or above `--min-severity` |
| `2` | Usage, I/O, missing directory or invalid baseline file |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| FIM-001 | high | content modified: SHA-256 of a tracked regular file differs from the baseline |
| FIM-002 | high | tracked path removed: a path from the baseline is missing from the verified tree |
| FIM-003 | medium | new regular file added that is not in the baseline |
| FIM-004 | medium | permission mode of a tracked regular file changed |
| FIM-005 | medium | world-writable regular file in the verified tree (mode & `0002`) |
| FIM-006 | low | hidden file added (a new path with a segment that starts with `.`) |
| FIM-007 | high | entry type changed between regular file and symbolic link |
| FIM-008 | medium | new symbolic link added |
| FIM-009 | medium | tracked symbolic link now points to a different target |
| FIM-010 | high | regular file has the setuid (`4000`) or setgid (`2000`) bit set |

Every finding carries the rule ID, severity, path, plain detail, evidence (hashes, modes, sizes or link targets) and a concrete fix. World-writable and setuid/setgid findings apply to every current regular file, even when it existed unchanged in the baseline.

## Project layout

```
fimwatch/
  __init__.py    version
  __main__.py    python -m fimwatch entry point
  models.py      Rule, Entry, Finding, VerifyResult, FimError
  rules.py       rule catalog (FIM-001 to FIM-010)
  snapshot.py    tree walking, hashing, baseline read/write/validation
  engine.py      baseline vs tree comparison and sorting
  formats.py     text and JSON renderers, rules listing
  cli.py         argparse CLI and exit codes
tests/           unittest suite (242 tests)
examples/        sample tree and its baseline
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 242 tests and covers entry validation, hidden and excluded path handling, symlink handling, deterministic ordering, baseline round-trips and every validation error, each of the 10 rules with positive and negative cases, finding order, both output formats, and CLI exit codes and thresholds. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- FimWatch compares a tree at one point in time with a baseline. It is not a real-time watcher (no inotify or audit hooks).
- Only regular files and symbolic links are recorded. Directories, sockets, FIFOs and device nodes are skipped.
- Symlink permission bits are not tracked; only the link target is compared.
- Hidden paths present when a baseline was taken without `--include-hidden` are ignored until you rebuild the baseline with `--include-hidden`.
- Tree paths are relative to the root and compared as POSIX paths. Exclusion patterns are case-sensitive `fnmatch` globs.
- The baseline file itself is not protected. Store it off the monitored host (or in read-only storage) so an attacker cannot rewrite both the file and its baseline.
- A file that changes while it is being hashed can produce a digest that matches neither the old nor a stable new version; the next verify shows the settled value.

## License

MIT. See [LICENSE](LICENSE).
