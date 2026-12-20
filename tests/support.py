"""Shared helpers for the fimwatch test suite."""

import hashlib
import os
from pathlib import Path

from fimwatch.models import Entry
from fimwatch.snapshot import create_baseline, walk_tree


def file_entry(path="a.txt", content="hello", mode="0644", digest=None):
    data = content.encode("utf-8") if isinstance(content, str) else content
    return Entry(
        path=path,
        type="file",
        mode=mode,
        size=len(data),
        sha256=digest or hashlib.sha256(data).hexdigest(),
    )


def symlink_entry(path="link", target="a.txt"):
    return Entry(path=path, type="symlink", target=target)


def entries(*items):
    return {item.path: item for item in items}


def ids(findings):
    return [finding.rule_id for finding in findings]


def write_tree(root, files, modes=None):
    modes = modes or {}
    for rel, content in files.items():
        path = Path(root) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        if rel in modes:
            os.chmod(path, modes[rel])
    return Path(root)


def loaded(root, excludes=(), include_hidden=False, created="2026-01-01T00:00:00Z"):
    doc = create_baseline(root, excludes, include_hidden, created=created)
    return {
        "created": doc["created"],
        "excludes": tuple(doc["excludes"]),
        "include_hidden": doc["include_hidden"],
        "ignored_hidden": tuple(doc.get("ignored_hidden", [])),
        "entries": {item["path"]: Entry.from_dict(item) for item in doc["entries"]},
    }


def snapshot(root, excludes=(), include_hidden=False):
    return walk_tree(root, excludes, include_hidden)
