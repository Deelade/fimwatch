"""Data models shared by the fimwatch modules."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
ENTRY_TYPES = ("file", "symlink")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_MODE = re.compile(r"^[0-7]{4}$")


class FimError(Exception):
    """Raised when a tree, baseline file or baseline entry is invalid."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class Entry:
    """One tracked path in a baseline or in the live tree."""

    path: str
    type: str
    mode: str | None = None
    size: int | None = None
    sha256: str | None = None
    target: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"path": self.path, "type": self.type}
        if self.type == "file":
            data["mode"] = self.mode
            data["size"] = self.size
            data["sha256"] = self.sha256
        else:
            data["target"] = self.target
        return data

    @classmethod
    def from_dict(cls, data: Any) -> "Entry":
        if not isinstance(data, dict):
            raise ValueError("entry must be an object")
        path = data.get("path")
        if not isinstance(path, str) or not path:
            raise ValueError("entry path must be a non-empty string")
        if path.startswith("/") or path.startswith("\\") or "\\" in path:
            raise ValueError(f"entry path must be a relative POSIX path: {path!r}")
        parts = path.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise ValueError(f"entry path has an empty, '.' or '..' segment: {path!r}")
        kind = data.get("type")
        if kind not in ENTRY_TYPES:
            raise ValueError(f"entry type must be one of {ENTRY_TYPES}: {kind!r}")
        if kind == "file":
            mode = data.get("mode")
            if not isinstance(mode, str) or not _MODE.match(mode):
                raise ValueError(f"file mode must be a 4-digit octal string: {mode!r}")
            size = data.get("size")
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                raise ValueError(f"file size must be a non-negative integer: {size!r}")
            digest = data.get("sha256")
            if not isinstance(digest, str) or not _HEX64.match(digest):
                raise ValueError("file sha256 must be 64 lowercase hex characters")
            return cls(path=path, type="file", mode=mode, size=size, sha256=digest)
        target = data.get("target")
        if not isinstance(target, str) or not target:
            raise ValueError("symlink target must be a non-empty string")
        return cls(path=path, type="symlink", target=target)


@dataclass(frozen=True)
class Finding:
    """One rule hit on one path."""

    rule_id: str
    severity: str
    path: str
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "path": self.path,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class VerifyResult:
    """Result of comparing a live tree against a baseline."""

    root: str
    baseline_created: str
    entries_in_baseline: int
    entries_in_tree: int
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return counts
