"""End-to-end tests for the command line interface."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
SITE = EXAMPLES / "site"
BASELINE = EXAMPLES / "baseline.json"
ALL_RULE_IDS = [f"FIM-{i:03d}" for i in range(1, 11)]


def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "fimwatch", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


class TempDirMixin:
    def new_dir(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        return Path(tmp)

    def make_copy(self):
        dst = self.new_dir() / "site"
        shutil.copytree(SITE, dst)
        return dst

    def baseline_for(self, tree, *extra):
        out = self.new_dir() / "baseline.json"
        proc = run_cli("baseline", str(tree), "-o", str(out), *extra)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return out


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "fimwatch 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_unknown_command_is_usage_error(self):
        proc = run_cli("snapshot")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_baseline_requires_output(self):
        proc = run_cli("baseline", "examples/site")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--output", proc.stderr)

    def test_verify_requires_root(self):
        proc = run_cli("verify", "examples/baseline.json")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--root", proc.stderr)


class RulesCommandTests(unittest.TestCase):
    def test_rules_lists_all_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)
        self.assertIn("File content modified", proc.stdout)
        self.assertIn("Fix:", proc.stdout)

    def test_rules_contains_ten_fix_lines(self):
        proc = run_cli("rules")
        self.assertEqual(proc.stdout.count("Fix: "), 10)


class ExamplesTests(unittest.TestCase):
    def test_examples_verify_clean_text(self):
        proc = run_cli("verify", "examples/baseline.json", "--root", "examples/site")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("fimwatch 1.0.0: baseline 4 entries, tree 4 entries, 0 findings", proc.stdout)
        self.assertIn("No findings.", proc.stdout)

    def test_examples_verify_clean_json(self):
        proc = run_cli("verify", "examples/baseline.json", "--root", "examples/site", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["tool"], "fimwatch")
        self.assertEqual(data["entries_in_baseline"], 4)
        self.assertEqual(data["entries_in_tree"], 4)
        self.assertEqual(data["summary"]["total"], 0)
        self.assertEqual(data["findings"], [])

    def test_examples_baseline_document_matches_site(self):
        data = json.loads(BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(data["tool"], "fimwatch")
        self.assertEqual(data["format_version"], 1)
        self.assertEqual(data["algorithm"], "sha256")
        self.assertEqual(data["entry_count"], 4)
        self.assertEqual(
            [entry["path"] for entry in data["entries"]],
            ["config/app.conf", "docs/readme.txt", "index.html", "scripts/backup.sh"],
        )
        for entry in data["entries"]:
            self.assertEqual(entry["type"], "file")
            self.assertEqual(entry["mode"], "0644")
            self.assertEqual(len(entry["sha256"]), 64)

    def test_examples_verify_with_low_threshold_still_clean(self):
        proc = run_cli(
            "verify", "examples/baseline.json", "--root", "examples/site", "--min-severity", "low"
        )
        self.assertEqual(proc.returncode, 0)


class BaselineCommandTests(TempDirMixin, unittest.TestCase):
    def test_baseline_writes_file_and_reports_count(self):
        out = self.new_dir() / "baseline.json"
        proc = run_cli("baseline", "examples/site", "-o", str(out))
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), f"fimwatch 1.0.0: wrote baseline for 4 entries to {out}")
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["entry_count"], 4)
        self.assertEqual(len(data["entries"]), 4)

    def test_baseline_singular_entry_message(self):
        tree = self.new_dir() / "one"
        tree.mkdir()
        (tree / "only.txt").write_text("x", encoding="utf-8")
        out = self.new_dir() / "baseline.json"
        proc = run_cli("baseline", str(tree), "-o", str(out))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("wrote baseline for 1 entry to", proc.stdout)

    def test_baseline_then_verify_roundtrip(self):
        tree = self.new_dir() / "tree"
        shutil.copytree(SITE, tree)
        out = self.baseline_for(tree)
        proc = run_cli("verify", str(out), "--root", str(tree))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No findings.", proc.stdout)

    def test_baseline_missing_dir_exits_two(self):
        out = self.new_dir() / "baseline.json"
        proc = run_cli("baseline", "examples/does-not-exist", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("fimwatch: error:", proc.stderr)
        self.assertIn("does not exist", proc.stderr)
        self.assertFalse(out.exists())

    def test_baseline_file_as_root_exits_two(self):
        out = self.new_dir() / "baseline.json"
        proc = run_cli("baseline", "examples/site/index.html", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not a directory", proc.stderr)

    def test_baseline_output_in_missing_dir_exits_two(self):
        out = self.new_dir() / "nope" / "baseline.json"
        proc = run_cli("baseline", "examples/site", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)

    def test_baseline_stores_excludes_and_hidden_option(self):
        tree = self.new_dir() / "tree"
        tree.mkdir()
        (tree / "keep.txt").write_text("k", encoding="utf-8")
        (tree / "app.log").write_text("l", encoding="utf-8")
        (tree / ".env").write_text("e", encoding="utf-8")
        out = self.baseline_for(tree, "--exclude", "*.log", "--include-hidden")
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["excludes"], ["*.log"])
        self.assertTrue(data["include_hidden"])
        self.assertEqual([e["path"] for e in data["entries"]], [".env", "keep.txt"])

    def test_baseline_records_ignored_hidden_paths(self):
        tree = self.new_dir() / "tree"
        tree.mkdir()
        (tree / "keep.txt").write_text("k", encoding="utf-8")
        (tree / ".env").write_text("e", encoding="utf-8")
        out = self.baseline_for(tree)
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["ignored_hidden"], [".env"])
        self.assertEqual([e["path"] for e in data["entries"]], ["keep.txt"])


class TamperTests(TempDirMixin, unittest.TestCase):
    def test_modified_file_exits_one(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        (tree / "config" / "app.conf").write_text("tampered\n", encoding="utf-8")
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("[HIGH] FIM-001 File content modified - config/app.conf", proc.stdout)
        self.assertIn("1 finding (critical 0, high 1, medium 0, low 0)", proc.stdout)

    def test_removed_file_exits_one(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        (tree / "docs" / "readme.txt").unlink()
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("[HIGH] FIM-002 Tracked file removed - docs/readme.txt", proc.stdout)

    def test_added_file_exits_one_by_default(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        (tree / "config" / "extra.txt").write_text("payload\n", encoding="utf-8")
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("[MEDIUM] FIM-003 New file added - config/extra.txt", proc.stdout)

    def test_chmod_world_writable_exits_one(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        os.chmod(tree / "index.html", 0o666)
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FIM-004 File permissions changed - index.html", proc.stdout)
        self.assertIn("FIM-005 World-writable file - index.html", proc.stdout)

    def test_chmod_setuid_exits_one(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        os.chmod(tree / "index.html", 0o4755)
        if not (os.stat(tree / "index.html").st_mode & 0o4000):
            self.skipTest("filesystem dropped the setuid bit")
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FIM-010 Setuid or setgid bit set - index.html", proc.stdout)

    def test_added_hidden_file_reports_low_and_exits_zero_by_default(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        (tree / ".payload").write_text("x", encoding="utf-8")
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("[LOW] FIM-006 Hidden file added - .payload", proc.stdout)

    def test_added_hidden_file_exits_one_with_low_threshold(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        (tree / ".payload").write_text("x", encoding="utf-8")
        proc = run_cli("verify", str(baseline), "--root", str(tree), "--min-severity", "low")
        self.assertEqual(proc.returncode, 1)

    def test_preexisting_hidden_file_stays_ignored(self):
        tree = self.make_copy()
        (tree / ".env").write_text("SECRET=1\n", encoding="utf-8")
        baseline = self.baseline_for(tree)
        proc = run_cli("verify", str(baseline), "--root", str(tree), "--min-severity", "low")
        self.assertEqual(proc.returncode, 0)
        (tree / ".env").write_text("SECRET=2\n", encoding="utf-8")
        proc = run_cli("verify", str(baseline), "--root", str(tree), "--min-severity", "low")
        self.assertEqual(proc.returncode, 0)

    def test_hidden_file_tracked_with_include_hidden(self):
        tree = self.make_copy()
        (tree / ".env").write_text("SECRET=1\n", encoding="utf-8")
        baseline = self.baseline_for(tree, "--include-hidden")
        (tree / ".env").write_text("SECRET=2\n", encoding="utf-8")
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FIM-001 File content modified - .env", proc.stdout)


class ThresholdTests(TempDirMixin, unittest.TestCase):
    def test_added_file_below_high_threshold_exits_zero(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        (tree / "new.txt").write_text("new\n", encoding="utf-8")
        proc = run_cli("verify", str(baseline), "--root", str(tree), "--min-severity", "high")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("FIM-003", proc.stdout)

    def test_fail_on_alias_works(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        (tree / "new.txt").write_text("new\n", encoding="utf-8")
        proc = run_cli("verify", str(baseline), "--root", str(tree), "--fail-on", "medium")
        self.assertEqual(proc.returncode, 1)

    def test_high_finding_below_critical_threshold_exits_zero(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        (tree / "index.html").unlink()
        proc = run_cli("verify", str(baseline), "--root", str(tree), "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("FIM-002", proc.stdout)

    def test_high_finding_exits_one_with_high_threshold(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        (tree / "index.html").unlink()
        proc = run_cli("verify", str(baseline), "--root", str(tree), "--min-severity", "high")
        self.assertEqual(proc.returncode, 1)


class OutputTests(TempDirMixin, unittest.TestCase):
    def test_json_to_stdout(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        (tree / "index.html").unlink()
        proc = run_cli("verify", str(baseline), "--root", str(tree), "--format", "json")
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["summary"]["high"], 1)
        self.assertEqual(data["findings"][0]["rule_id"], "FIM-002")

    def test_json_to_file(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        (tree / "new.txt").write_text("x\n", encoding="utf-8")
        out = self.new_dir() / "report.json"
        proc = run_cli("verify", str(baseline), "--root", str(tree), "--format", "json", "-o", str(out))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "")
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["summary"]["total"], 1)

    def test_text_to_file(self):
        out = self.new_dir() / "report.txt"
        proc = run_cli("verify", "examples/baseline.json", "--root", "examples/site", "-o", str(out))
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")
        self.assertIn("No findings.", out.read_text(encoding="utf-8"))

    def test_output_to_missing_directory_exits_two(self):
        out = self.new_dir() / "nope" / "report.txt"
        proc = run_cli("verify", "examples/baseline.json", "--root", "examples/site", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("verify", "examples/baseline.json", "--root", "examples/site", "--format", "xml")
        self.assertEqual(proc.returncode, 2)


class ErrorTests(TempDirMixin, unittest.TestCase):
    def test_missing_baseline_exits_two(self):
        proc = run_cli("verify", "examples/nope.json", "--root", "examples/site")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("fimwatch: error:", proc.stderr)
        self.assertIn("no such file or directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_invalid_baseline_json_exits_two(self):
        bad = self.new_dir() / "bad.json"
        bad.write_text("{ not json", encoding="utf-8")
        proc = run_cli("verify", str(bad), "--root", "examples/site")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid baseline JSON", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_wrong_format_version_exits_two(self):
        bad = self.new_dir() / "bad.json"
        bad.write_text(json.dumps({"format_version": 9, "entries": []}), encoding="utf-8")
        proc = run_cli("verify", str(bad), "--root", "examples/site")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unsupported baseline format_version", proc.stderr)

    def test_missing_verify_root_exits_two(self):
        proc = run_cli("verify", "examples/baseline.json", "--root", "examples/does-not-exist")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("does not exist", proc.stderr)

    def test_verify_file_as_root_exits_two(self):
        proc = run_cli("verify", "examples/baseline.json", "--root", "examples/site/index.html")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not a directory", proc.stderr)

    def test_invalid_entry_in_baseline_exits_two(self):
        bad = self.new_dir() / "bad.json"
        bad.write_text(
            json.dumps({"format_version": 1, "entries": [{"path": "a.txt", "type": "file"}]}),
            encoding="utf-8",
        )
        proc = run_cli("verify", str(bad), "--root", "examples/site")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid baseline entry #0", proc.stderr)


class ExcludeTests(TempDirMixin, unittest.TestCase):
    def test_excluded_log_change_is_ignored(self):
        tree = self.make_copy()
        (tree / "debug.log").write_text("v1\n", encoding="utf-8")
        baseline = self.baseline_for(tree, "--exclude", "*.log")
        (tree / "debug.log").write_text("v2\n", encoding="utf-8")
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 0)

    def test_non_excluded_change_still_detected(self):
        tree = self.make_copy()
        (tree / "debug.log").write_text("v1\n", encoding="utf-8")
        baseline = self.baseline_for(tree, "--exclude", "*.log")
        (tree / "index.html").write_text("changed\n", encoding="utf-8")
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FIM-001", proc.stdout)

    def test_excluded_new_file_is_ignored(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree, "--exclude", "cache")
        (tree / "cache").mkdir()
        (tree / "cache" / "data.bin").write_text("x\n", encoding="utf-8")
        proc = run_cli("verify", str(baseline), "--root", str(tree), "--min-severity", "low")
        self.assertEqual(proc.returncode, 0)


class SymlinkTests(TempDirMixin, unittest.TestCase):
    def link(self, src, dst):
        try:
            os.symlink(src, dst)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not supported here")

    def test_new_symlink_exits_one(self):
        tree = self.make_copy()
        baseline = self.baseline_for(tree)
        self.link("index.html", tree / "home.html")
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FIM-008 New symlink added - home.html", proc.stdout)

    def test_retargeted_symlink_exits_one(self):
        tree = self.make_copy()
        self.link("index.html", tree / "home.html")
        baseline = self.baseline_for(tree)
        (tree / "home.html").unlink()
        self.link("docs/readme.txt", tree / "home.html")
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FIM-009 Symlink target changed - home.html", proc.stdout)

    def test_unchanged_symlink_is_clean(self):
        tree = self.make_copy()
        self.link("index.html", tree / "home.html")
        baseline = self.baseline_for(tree)
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No findings.", proc.stdout)

    def test_symlink_replaced_by_file_exits_one(self):
        tree = self.make_copy()
        self.link("index.html", tree / "home.html")
        baseline = self.baseline_for(tree)
        (tree / "home.html").unlink()
        (tree / "home.html").write_text("now a file\n", encoding="utf-8")
        proc = run_cli("verify", str(baseline), "--root", str(tree))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FIM-007 Entry type changed - home.html", proc.stdout)


if __name__ == "__main__":
    unittest.main()
