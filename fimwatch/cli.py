"""Command line interface for fimwatch."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .engine import verify_tree
from .formats import FORMATS, format_rules_text, render
from .models import FimError, SEVERITIES, SEVERITY_RANK
from .snapshot import create_baseline, load_baseline, write_baseline


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fimwatch",
        description="File integrity monitoring: snapshot a directory tree and verify it later.",
    )
    parser.add_argument("--version", action="version", version=f"fimwatch {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    baseline = subparsers.add_parser("baseline", help="record a baseline for a directory tree")
    baseline.add_argument("root", help="directory tree to snapshot")
    baseline.add_argument("-o", "--output", required=True, metavar="FILE", help="baseline JSON file to write")
    baseline.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="glob pattern to skip (repeatable; matches relative path, basename or directory prefix)",
    )
    baseline.add_argument(
        "--include-hidden",
        action="store_true",
        help="also record hidden files and directories (names that start with a dot)",
    )

    verify = subparsers.add_parser("verify", help="compare a directory tree with a baseline")
    verify.add_argument("baseline", help="baseline JSON file created by the baseline command")
    verify.add_argument("--root", required=True, help="directory tree to verify")
    verify.add_argument("--format", choices=FORMATS, default="text", help="report format (default: text)")
    verify.add_argument(
        "--min-severity",
        "--fail-on",
        dest="min_severity",
        choices=SEVERITIES,
        default="medium",
        help="lowest severity that makes the exit code 1 (default: medium)",
    )
    verify.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout")

    subparsers.add_parser("rules", help="list all detection rules")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        sys.stdout.write(format_rules_text())
        return 0

    if args.command == "baseline":
        try:
            document = create_baseline(args.root, args.exclude, args.include_hidden)
            write_baseline(document, args.output)
        except FimError as exc:
            print(f"fimwatch: error: {exc}", file=sys.stderr)
            return 2
        count = document["entry_count"]
        noun = "entry" if count == 1 else "entries"
        sys.stdout.write(f"fimwatch {__version__}: wrote baseline for {count} {noun} to {args.output}\n")
        return 0

    if args.command == "verify":
        try:
            document = load_baseline(args.baseline)
            result = verify_tree(document, args.root)
        except FimError as exc:
            print(f"fimwatch: error: {exc}", file=sys.stderr)
            return 2
        report = render(result, args.format)
        if args.output:
            try:
                Path(args.output).write_text(report, encoding="utf-8")
            except OSError as exc:
                print(
                    f"fimwatch: error: cannot write {args.output}: {exc.strerror or exc}",
                    file=sys.stderr,
                )
                return 2
        else:
            sys.stdout.write(report)
        threshold = SEVERITY_RANK[args.min_severity]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in result.findings):
            return 1
        return 0

    parser.error(f"unknown command: {args.command}")  # pragma: no cover
    return 2
