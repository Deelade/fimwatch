"""Comparison engine: baseline entries vs live tree entries."""

from __future__ import annotations

import os
from typing import Any

from .models import Entry, Finding, VerifyResult
from .rules import RULE_BY_ID
from .snapshot import is_hidden, walk_tree


def _finding(rule_id: str, path: str, detail: str, evidence: dict[str, Any]) -> Finding:
    rule = RULE_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        path=path,
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
        evidence=evidence,
    )


def _mode_int(entry: Entry) -> int:
    return int(entry.mode or "0", 8)


def compare_entries(baseline: dict[str, Entry], current: dict[str, Entry]) -> list[Finding]:
    """Compare two entry maps and return findings sorted by severity, path and rule ID."""
    findings: list[Finding] = []
    for path in sorted(set(baseline) | set(current)):
        old = baseline.get(path)
        new = current.get(path)
        if old is not None and new is None:
            findings.append(
                _finding(
                    "FIM-002",
                    path,
                    f"{'File' if old.type == 'file' else 'Symlink'} present in baseline is missing from the tree.",
                    {"type": old.type, **({"sha256": old.sha256} if old.type == "file" else {"target": old.target})},
                )
            )
            continue
        if old is None and new is not None:
            if new.type == "symlink":
                findings.append(
                    _finding(
                        "FIM-008",
                        path,
                        "New symbolic link is not present in the baseline.",
                        {"target": new.target},
                    )
                )
            elif any(part.startswith(".") for part in path.split("/")):
                findings.append(
                    _finding(
                        "FIM-006",
                        path,
                        "Hidden file is not present in the baseline.",
                        {"sha256": new.sha256, "size": new.size},
                    )
                )
            else:
                findings.append(
                    _finding(
                        "FIM-003",
                        path,
                        "New regular file is not present in the baseline.",
                        {"sha256": new.sha256, "size": new.size, "mode": new.mode},
                    )
                )
        else:
            assert old is not None and new is not None
            if old.type != new.type:
                findings.append(
                    _finding(
                        "FIM-007",
                        path,
                        f"Entry changed type from {old.type} to {new.type}.",
                        {"before": old.type, "after": new.type},
                    )
                )
            elif new.type == "file":
                if old.sha256 != new.sha256:
                    findings.append(
                        _finding(
                            "FIM-001",
                            path,
                            "SHA-256 digest changed from the baseline value.",
                            {"sha256_before": old.sha256, "sha256_after": new.sha256},
                        )
                    )
                if old.mode != new.mode:
                    findings.append(
                        _finding(
                            "FIM-004",
                            path,
                            f"Permission mode changed from {old.mode} to {new.mode}.",
                            {"mode_before": old.mode, "mode_after": new.mode},
                        )
                    )
            elif old.target != new.target:
                findings.append(
                    _finding(
                        "FIM-009",
                        path,
                        "Symbolic link target changed from the baseline value.",
                        {"target_before": old.target, "target_after": new.target},
                    )
                )
        if new is not None and new.type == "file":
            mode = _mode_int(new)
            if mode & 0o002:
                findings.append(
                    _finding(
                        "FIM-005",
                        path,
                        f"File mode {new.mode} lets any user write to the file.",
                        {"mode": new.mode},
                    )
                )
            if mode & 0o6000:
                bit = "setuid" if mode & 0o4000 else "setgid"
                findings.append(
                    _finding(
                        "FIM-010",
                        path,
                        f"File mode {new.mode} has the {bit} bit set.",
                        {"mode": new.mode, "bit": bit},
                    )
                )
    findings.sort(key=lambda f: (-{"critical": 4, "high": 3, "medium": 2, "low": 1}[f.severity], f.path, f.rule_id))
    return findings


def verify_tree(baseline: dict[str, Any], root: str | os.PathLike[str]) -> VerifyResult:
    """Walk root and compare it with a loaded baseline document.

    The live tree always includes hidden paths so a dropped dotfile can be
    reported (FIM-006). Hidden paths that were already present when an
    include_hidden=False baseline was taken are stored as ignored_hidden and
    stay ignored.
    """
    walked = walk_tree(root, baseline.get("excludes", ()), include_hidden=True)
    if baseline.get("include_hidden", False):
        current = walked
    else:
        ignored = set(baseline.get("ignored_hidden", ()))
        current = {path: entry for path, entry in walked.items() if not (is_hidden(path) and path in ignored)}
    old_entries: dict[str, Entry] = baseline.get("entries", {})
    findings = compare_entries(old_entries, current)
    return VerifyResult(
        root=str(root),
        baseline_created=str(baseline.get("created", "")),
        entries_in_baseline=len(old_entries),
        entries_in_tree=len(current),
        findings=tuple(findings),
    )
