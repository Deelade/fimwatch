"""Rule catalog for fimwatch."""

from __future__ import annotations

from .models import Rule

RULES: tuple[Rule, ...] = (
    Rule(
        id="FIM-001",
        title="File content modified",
        severity="high",
        description="A tracked regular file exists in both trees but its SHA-256 digest changed.",
        remediation="Confirm the change was planned and authorized. Restore the file from a trusted copy if it was not.",
        tags=("integrity", "file", "tamper"),
    ),
    Rule(
        id="FIM-002",
        title="Tracked file removed",
        severity="high",
        description="A path recorded in the baseline no longer exists in the verified tree.",
        remediation="Find out who removed the file. Restore it from backup or update the baseline after review.",
        tags=("integrity", "file", "deletion"),
    ),
    Rule(
        id="FIM-003",
        title="New file added",
        severity="medium",
        description="A regular file exists in the verified tree but is not listed in the baseline.",
        remediation="Review the new file. If it is expected, rebuild the baseline; if not, remove it and investigate.",
        tags=("integrity", "file", "addition"),
    ),
    Rule(
        id="FIM-004",
        title="File permissions changed",
        severity="medium",
        description="The permission mode of a tracked regular file differs from the baseline.",
        remediation="Compare the old and new modes. Restore the least-privilege mode if the change was not approved.",
        tags=("integrity", "permissions"),
    ),
    Rule(
        id="FIM-005",
        title="World-writable file",
        severity="medium",
        description="A regular file in the verified tree has the other-write bit set (mode & 0002).",
        remediation="Remove the other-write bit with chmod o-w unless the file genuinely needs it.",
        tags=("hardening", "permissions"),
    ),
    Rule(
        id="FIM-006",
        title="Hidden file added",
        severity="low",
        description="A hidden file (a name that starts with '.') is present in the verified tree but not in the baseline.",
        remediation="Inspect hidden files carefully; attackers often hide persistence or payload files this way.",
        tags=("integrity", "hidden", "addition"),
    ),
    Rule(
        id="FIM-007",
        title="Entry type changed",
        severity="high",
        description="A path changed between a regular file and a symbolic link since the baseline was taken.",
        remediation="Treat a type flip as suspicious. Restore the original object and investigate how it changed.",
        tags=("integrity", "symlink", "tamper"),
    ),
    Rule(
        id="FIM-008",
        title="New symlink added",
        severity="medium",
        description="A symbolic link exists in the verified tree but is not listed in the baseline.",
        remediation="Check where the link points. Remove it if it was not approved.",
        tags=("integrity", "symlink", "addition"),
    ),
    Rule(
        id="FIM-009",
        title="Symlink target changed",
        severity="medium",
        description="A tracked symbolic link now points to a different target than in the baseline.",
        remediation="Confirm the new target is trusted and expected, or restore the original link.",
        tags=("integrity", "symlink", "tamper"),
    ),
    Rule(
        id="FIM-010",
        title="Setuid or setgid bit set",
        severity="high",
        description="A regular file in the verified tree has the setuid (4000) or setgid (2000) bit set.",
        remediation="Remove the bit with chmod u-s,g-s unless the binary needs it, and review who can write to it.",
        tags=("hardening", "permissions", "privilege"),
    ),
)

RULE_BY_ID = {rule.id: rule for rule in RULES}
