"""Tree snapshots, hashing and baseline file handling."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .models import Entry, FimError

BASELINE_FORMAT_VERSION = 1
ALGORITHM = "sha256"
DEFAULT_SKIPPED_DIRS = {".git", ".hg"}
CHUNK_SIZE = 1024 * 1024


def is_hidden(rel: str) -> bool:
    """True when any segment of a relative POSIX path starts with a dot."""
    return any(part.startswith(".") for part in rel.split("/") if part)


def is_excluded(rel: str, patterns: Iterable[str]) -> bool:
    """True when rel or its basename matches a pattern, or rel is under a matched directory."""
    name = rel.rsplit("/", 1)[-1]
    for pattern in patterns:
        pat = pattern.strip()
        if not pat:
            continue
        if fnmatch.fnmatchcase(rel, pat) or fnmatch.fnmatchcase(name, pat):
            return True
        if fnmatch.fnmatchcase(rel, pat.rstrip("/") + "/*"):
            return True
    return False


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def walk_tree(root: str | os.PathLike[str], excludes: Iterable[str] = (), include_hidden: bool = False) -> dict[str, Entry]:
    """Return a mapping of relative POSIX path -> Entry for regular files and symlinks."""
    base = Path(root)
    if not base.exists():
        raise FimError(f"tree path does not exist: {root}")
    if not base.is_dir():
        raise FimError(f"tree path is not a directory: {root}")
    patterns = tuple(excludes)
    entries: dict[str, Entry] = {}
    for dirpath, dirnames, filenames in os.walk(base, topdown=True, followlinks=False):
        dirnames.sort()
        filenames.sort()
        keep: list[str] = []
        for name in dirnames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, base).replace(os.sep, "/")
            if name in DEFAULT_SKIPPED_DIRS:
                continue
            if os.path.islink(full):
                if (include_hidden or not is_hidden(rel)) and not is_excluded(rel, patterns):
                    entries[rel] = Entry(path=rel, type="symlink", target=os.readlink(full))
                continue
            if not include_hidden and name.startswith("."):
                continue
            if is_excluded(rel, patterns):
                continue
            keep.append(name)
        dirnames[:] = keep
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, base).replace(os.sep, "/")
            if not include_hidden and is_hidden(rel):
                continue
            if is_excluded(rel, patterns):
                continue
            try:
                info = os.lstat(full)
            except OSError as exc:
                raise FimError(f"cannot stat {rel}: {exc.strerror or exc}") from exc
            if stat.S_ISLNK(info.st_mode):
                entries[rel] = Entry(path=rel, type="symlink", target=os.readlink(full))
            elif stat.S_ISREG(info.st_mode):
                try:
                    digest = sha256_file(full)
                except OSError as exc:
                    raise FimError(f"cannot read {rel}: {exc.strerror or exc}") from exc
                entries[rel] = Entry(
                    path=rel,
                    type="file",
                    mode=f"{stat.S_IMODE(info.st_mode):04o}",
                    size=info.st_size,
                    sha256=digest,
                )
    return dict(sorted(entries.items()))


def create_baseline(
    root: str | os.PathLike[str],
    excludes: Iterable[str] = (),
    include_hidden: bool = False,
    created: str | None = None,
) -> dict[str, Any]:
    """Build a baseline document for the tree at root."""
    patterns = [str(p) for p in excludes]
    all_entries = walk_tree(root, patterns, include_hidden=True)
    if include_hidden:
        entries = all_entries
        ignored_hidden: list[str] = []
    else:
        entries = {path: entry for path, entry in all_entries.items() if not is_hidden(path)}
        ignored_hidden = sorted(path for path in all_entries if is_hidden(path))
    stamp = created or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "tool": "fimwatch",
        "version": __version__,
        "format_version": BASELINE_FORMAT_VERSION,
        "algorithm": ALGORITHM,
        "created": stamp,
        "include_hidden": bool(include_hidden),
        "ignored_hidden": ignored_hidden,
        "excludes": patterns,
        "entry_count": len(entries),
        "entries": [entry.to_dict() for entry in entries.values()],
    }


def write_baseline(document: dict[str, Any], path: str | os.PathLike[str]) -> None:
    """Write a baseline document as pretty JSON."""
    try:
        Path(path).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        raise FimError(f"cannot write {path}: {exc.strerror or exc}") from exc


def load_baseline(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read and validate a baseline document; returns entries as a path -> Entry map."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise FimError(f"cannot read baseline {path}: no such file or directory") from exc
    except OSError as exc:
        raise FimError(f"cannot read baseline {path}: {exc.strerror or exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise FimError(f"invalid baseline JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise FimError("invalid baseline: top-level value must be an object")
    version = data.get("format_version")
    if version != BASELINE_FORMAT_VERSION:
        raise FimError(f"unsupported baseline format_version: {version!r}")
    algorithm = data.get("algorithm", ALGORITHM)
    if algorithm != ALGORITHM:
        raise FimError(f"unsupported baseline algorithm: {algorithm!r}")
    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list):
        raise FimError("invalid baseline: 'entries' must be a list")
    created = data.get("created", "")
    if not isinstance(created, str):
        raise FimError("invalid baseline: 'created' must be a string")
    excludes = data.get("excludes", [])
    if not isinstance(excludes, list) or not all(isinstance(x, str) for x in excludes):
        raise FimError("invalid baseline: 'excludes' must be a list of strings")
    include_hidden = data.get("include_hidden", False)
    if not isinstance(include_hidden, bool):
        raise FimError("invalid baseline: 'include_hidden' must be a boolean")
    ignored_hidden = data.get("ignored_hidden", [])
    if not isinstance(ignored_hidden, list) or not all(isinstance(x, str) for x in ignored_hidden):
        raise FimError("invalid baseline: 'ignored_hidden' must be a list of strings")
    entries: dict[str, Entry] = {}
    for index, item in enumerate(raw_entries):
        try:
            entry = Entry.from_dict(item)
        except ValueError as exc:
            raise FimError(f"invalid baseline entry #{index}: {exc}") from exc
        if entry.path in entries:
            raise FimError(f"invalid baseline: duplicate entry path: {entry.path}")
        entries[entry.path] = entry
    recorded_count = data.get("entry_count")
    if recorded_count is not None and recorded_count != len(entries):
        raise FimError(
            f"invalid baseline: entry_count {recorded_count!r} does not match {len(entries)} entries"
        )
    return {
        "created": created,
        "excludes": tuple(excludes),
        "include_hidden": include_hidden,
        "ignored_hidden": tuple(sorted(ignored_hidden)),
        "entries": dict(sorted(entries.items())),
    }
