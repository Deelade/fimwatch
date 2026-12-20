"""Report renderers: text and JSON."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import SEVERITIES, Rule, VerifyResult
from .rules import RULES

FORMATS = ("text", "json")


def _entry_count(count: int) -> str:
    return f"{count} entry" if count == 1 else f"{count} entries"


def _finding_count(count: int) -> str:
    return f"{count} finding" if count == 1 else f"{count} findings"


def _evidence_text(evidence: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, value in evidence.items():
        if isinstance(value, str):
            parts.append(f"{key}={value}")
        else:
            parts.append(f"{key}={json.dumps(value)}")
    return "; ".join(parts)


def format_text(result: VerifyResult) -> str:
    """Human readable report with a summary and one block per finding."""
    summary = result.summary()
    lines = [
        f"fimwatch {__version__}: baseline {_entry_count(result.entries_in_baseline)}, "
        f"tree {_entry_count(result.entries_in_tree)}, "
        f"{_finding_count(summary['total'])} "
        f"(critical {summary['critical']}, high {summary['high']}, "
        f"medium {summary['medium']}, low {summary['low']})"
    ]
    if not result.findings:
        lines.append("")
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    for finding in result.findings:
        lines.append("")
        lines.append(f"[{finding.severity.upper()}] {finding.rule_id} {finding.title} - {finding.path}")
        lines.append(f"  {finding.detail}")
        lines.append(f"  Evidence: {_evidence_text(finding.evidence)}")
        lines.append(f"  Fix: {finding.remediation}")
    return "\n".join(lines) + "\n"


def build_report(result: VerifyResult) -> dict[str, Any]:
    """Build the JSON report structure."""
    summary = result.summary()
    return {
        "tool": "fimwatch",
        "version": __version__,
        "root": result.root,
        "baseline_created": result.baseline_created,
        "entries_in_baseline": result.entries_in_baseline,
        "entries_in_tree": result.entries_in_tree,
        "summary": {
            "total": summary["total"],
            **{severity: summary[severity] for severity in SEVERITIES},
        },
        "findings": [finding.to_dict() for finding in result.findings],
    }


def format_json(result: VerifyResult) -> str:
    return json.dumps(build_report(result), indent=2) + "\n"


def render(result: VerifyResult, fmt: str) -> str:
    """Render a verify result in the requested format."""
    if fmt == "text":
        return format_text(result)
    if fmt == "json":
        return format_json(result)
    raise ValueError(f"unknown format: {fmt}")


def format_rules_text(rules: tuple[Rule, ...] = RULES) -> str:
    """Plain text listing of every rule with its fix."""
    lines: list[str] = []
    for rule in rules:
        lines.append(f"{rule.id}  {rule.severity:<8}  {rule.title}")
        lines.append(f"    {rule.description}")
        lines.append(f"    Fix: {rule.remediation}")
    return "\n".join(lines) + "\n"
