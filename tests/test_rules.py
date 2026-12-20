"""Tests for the comparison engine and rule catalog."""

import hashlib
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from fimwatch.engine import compare_entries, verify_tree
from fimwatch.models import SEVERITY_RANK
from fimwatch.rules import RULES, RULE_BY_ID

from support import entries, file_entry, ids, loaded, symlink_entry, write_tree

EXPECTED_SEVERITIES = {
    "FIM-001": "high",
    "FIM-002": "high",
    "FIM-003": "medium",
    "FIM-004": "medium",
    "FIM-005": "medium",
    "FIM-006": "low",
    "FIM-007": "high",
    "FIM-008": "medium",
    "FIM-009": "medium",
    "FIM-010": "high",
}


def make_tree(testcase, files, modes=None):
    tmp = tempfile.mkdtemp()
    testcase.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
    write_tree(tmp, files, modes)
    return Path(tmp)


def symlink_or_skip(testcase, src, dst):
    try:
        os.symlink(src, dst)
    except (OSError, NotImplementedError):
        testcase.skipTest("symlinks are not supported here")


class RuleCatalogTests(unittest.TestCase):
    def test_ten_rules(self):
        self.assertEqual(len(RULES), 10)

    def test_ids_are_sequential(self):
        self.assertEqual([rule.id for rule in RULES], [f"FIM-{i:03d}" for i in range(1, 11)])

    def test_ids_are_unique(self):
        self.assertEqual(len({rule.id for rule in RULES}), len(RULES))

    def test_severities_are_valid(self):
        for rule in RULES:
            self.assertIn(rule.severity, ("critical", "high", "medium", "low"), rule.id)

    def test_expected_severity_mapping(self):
        for rule_id, severity in EXPECTED_SEVERITIES.items():
            self.assertEqual(RULE_BY_ID[rule_id].severity, severity, rule_id)

    def test_titles_are_non_empty(self):
        for rule in RULES:
            self.assertTrue(rule.title.strip(), rule.id)

    def test_descriptions_are_non_empty(self):
        for rule in RULES:
            self.assertTrue(rule.description.strip(), rule.id)

    def test_remediations_are_non_empty(self):
        for rule in RULES:
            self.assertTrue(rule.remediation.strip(), rule.id)

    def test_tags_are_non_empty_tuples(self):
        for rule in RULES:
            self.assertIsInstance(rule.tags, tuple, rule.id)
            self.assertTrue(rule.tags, rule.id)
            self.assertTrue(all(isinstance(tag, str) and tag for tag in rule.tags), rule.id)

    def test_rule_by_id_matches_catalog(self):
        for rule in RULES:
            self.assertIs(RULE_BY_ID[rule.id], rule)

    def test_severity_rank_order(self):
        self.assertGreater(SEVERITY_RANK["critical"], SEVERITY_RANK["high"])
        self.assertGreater(SEVERITY_RANK["high"], SEVERITY_RANK["medium"])
        self.assertGreater(SEVERITY_RANK["medium"], SEVERITY_RANK["low"])


class CompareCleanTests(unittest.TestCase):
    def test_unchanged_file_has_no_findings(self):
        tree = entries(file_entry("a.txt", "hello", "0644"))
        self.assertEqual(compare_entries(tree, tree), [])

    def test_unchanged_symlink_has_no_findings(self):
        tree = entries(symlink_entry("link", "a.txt"))
        self.assertEqual(compare_entries(tree, tree), [])

    def test_empty_trees_have_no_findings(self):
        self.assertEqual(compare_entries({}, {}), [])

    def test_multiple_unchanged_entries_have_no_findings(self):
        tree = entries(
            file_entry("a.txt", "a", "0644"),
            file_entry("dir/b.txt", "b", "0600"),
            symlink_entry("link", "a.txt"),
        )
        self.assertEqual(compare_entries(tree, tree), [])


class ContentRuleTests(unittest.TestCase):
    def test_modified_content_emits_fim001(self):
        findings = compare_entries(
            entries(file_entry("a.txt", "hello", "0644")),
            entries(file_entry("a.txt", "world", "0644")),
        )
        self.assertEqual(ids(findings), ["FIM-001"])
        finding = findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.title, "File content modified")
        self.assertEqual(finding.path, "a.txt")
        self.assertIn("SHA-256", finding.detail)
        self.assertTrue(finding.remediation.strip())
        self.assertEqual(
            finding.evidence["sha256_before"], hashlib.sha256(b"hello").hexdigest()
        )
        self.assertEqual(
            finding.evidence["sha256_after"], hashlib.sha256(b"world").hexdigest()
        )

    def test_modified_content_same_mode_has_no_fim004(self):
        findings = compare_entries(
            entries(file_entry("a.txt", "hello", "0644")),
            entries(file_entry("a.txt", "changed", "0644")),
        )
        self.assertEqual(ids(findings), ["FIM-001"])

    def test_same_content_different_object_has_no_finding(self):
        findings = compare_entries(
            entries(file_entry("a.txt", "hello", "0644")),
            entries(file_entry("a.txt", "hello", "0644")),
        )
        self.assertEqual(findings, [])

    def test_modified_file_evidence_keys(self):
        findings = compare_entries(
            entries(file_entry("a.txt", "one", "0644")),
            entries(file_entry("a.txt", "two", "0644")),
        )
        self.assertEqual(set(findings[0].evidence), {"sha256_before", "sha256_after"})


class RemovalRuleTests(unittest.TestCase):
    def test_removed_file_emits_fim002(self):
        old = file_entry("a.txt", "hello", "0644")
        findings = compare_entries(entries(old), {})
        self.assertEqual(ids(findings), ["FIM-002"])
        finding = findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.title, "Tracked file removed")
        self.assertEqual(finding.path, "a.txt")
        self.assertEqual(finding.evidence["type"], "file")
        self.assertEqual(finding.evidence["sha256"], old.sha256)

    def test_removed_symlink_emits_fim002(self):
        findings = compare_entries(entries(symlink_entry("link", "a.txt")), {})
        self.assertEqual(ids(findings), ["FIM-002"])
        self.assertEqual(findings[0].evidence, {"type": "symlink", "target": "a.txt"})

    def test_removed_entry_does_not_emit_content_rule(self):
        findings = compare_entries(entries(file_entry("a.txt", "hello", "0666")), {})
        self.assertEqual(ids(findings), ["FIM-002"])


class AdditionRuleTests(unittest.TestCase):
    def test_added_file_emits_fim003(self):
        new = file_entry("new.txt", "data", "0644")
        findings = compare_entries({}, entries(new))
        self.assertEqual(ids(findings), ["FIM-003"])
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.title, "New file added")
        self.assertEqual(finding.evidence, {"sha256": new.sha256, "size": 4, "mode": "0644"})

    def test_added_hidden_file_emits_fim006_only(self):
        findings = compare_entries({}, entries(file_entry(".env", "SECRET=1", "0600")))
        self.assertEqual(ids(findings), ["FIM-006"])
        self.assertEqual(findings[0].severity, "low")
        self.assertEqual(findings[0].title, "Hidden file added")
        self.assertEqual(set(findings[0].evidence), {"sha256", "size"})

    def test_nested_hidden_file_emits_fim006(self):
        findings = compare_entries({}, entries(file_entry("config/.env", "x", "0600")))
        self.assertEqual(ids(findings), ["FIM-006"])

    def test_hidden_name_with_dot_inside_is_fim003(self):
        findings = compare_entries({}, entries(file_entry("config/app.v2.conf", "x", "0644")))
        self.assertEqual(ids(findings), ["FIM-003"])

    def test_added_symlink_emits_fim008_only(self):
        findings = compare_entries({}, entries(symlink_entry("link", "../outside")))
        self.assertEqual(ids(findings), ["FIM-008"])
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.evidence, {"target": "../outside"})

    def test_hidden_added_symlink_emits_fim008(self):
        findings = compare_entries({}, entries(symlink_entry(".link", "a.txt")))
        self.assertEqual(ids(findings), ["FIM-008"])

    def test_existing_hidden_file_unchanged_is_clean(self):
        tree = entries(file_entry(".env", "SECRET=1", "0600"))
        self.assertEqual(compare_entries(tree, tree), [])


class PermissionRuleTests(unittest.TestCase):
    def test_mode_change_emits_fim004(self):
        findings = compare_entries(
            entries(file_entry("a.txt", "hello", "0644")),
            entries(file_entry("a.txt", "hello", "0600")),
        )
        self.assertEqual(ids(findings), ["FIM-004"])
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.title, "File permissions changed")
        self.assertIn("0644", finding.detail)
        self.assertIn("0600", finding.detail)
        self.assertEqual(finding.evidence, {"mode_before": "0644", "mode_after": "0600"})

    def test_content_and_mode_change_emits_both(self):
        findings = compare_entries(
            entries(file_entry("a.txt", "hello", "0644")),
            entries(file_entry("a.txt", "changed", "0600")),
        )
        self.assertEqual(ids(findings), ["FIM-001", "FIM-004"])

    def test_mode_change_to_world_writable_emits_fim004_and_fim005(self):
        findings = compare_entries(
            entries(file_entry("a.txt", "hello", "0644")),
            entries(file_entry("a.txt", "hello", "0666")),
        )
        self.assertEqual(ids(findings), ["FIM-004", "FIM-005"])

    def test_world_writable_modes_flagged(self):
        for mode in ("0666", "0777", "0622", "0757", "0646"):
            with self.subTest(mode=mode):
                finding = compare_entries(
                    entries(file_entry("a.txt", "hello", mode)),
                    entries(file_entry("a.txt", "hello", mode)),
                )
                self.assertEqual(ids(finding), ["FIM-005"])
                self.assertEqual(finding[0].severity, "medium")
                self.assertEqual(finding[0].evidence, {"mode": mode})

    def test_non_world_writable_modes_not_flagged(self):
        for mode in ("0644", "0600", "0640", "0664", "0755", "0700", "0750"):
            with self.subTest(mode=mode):
                findings = compare_entries(
                    entries(file_entry("a.txt", "hello", mode)),
                    entries(file_entry("a.txt", "hello", mode)),
                )
                self.assertEqual(findings, [])

    def test_world_writable_new_file_emits_fim003_and_fim005(self):
        findings = compare_entries({}, entries(file_entry("a.txt", "hello", "0666")))
        self.assertEqual(ids(findings), ["FIM-003", "FIM-005"])

    def test_world_writable_modified_file_emits_three_rules(self):
        findings = compare_entries(
            entries(file_entry("a.txt", "hello", "0644")),
            entries(file_entry("a.txt", "changed", "0666")),
        )
        self.assertEqual(ids(findings), ["FIM-001", "FIM-004", "FIM-005"])

    def test_world_writable_filename_is_reported(self):
        findings = compare_entries({}, entries(file_entry("a.txt", "x", "0666")))
        world = [f for f in findings if f.rule_id == "FIM-005"][0]
        self.assertEqual(world.path, "a.txt")
        self.assertIn("0666", world.detail)


class SpecialBitRuleTests(unittest.TestCase):
    def test_setuid_flagged(self):
        findings = compare_entries(
            entries(file_entry("a.txt", "x", "4755")),
            entries(file_entry("a.txt", "x", "4755")),
        )
        self.assertEqual(ids(findings), ["FIM-010"])
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].title, "Setuid or setgid bit set")
        self.assertEqual(findings[0].evidence, {"mode": "4755", "bit": "setuid"})

    def test_setgid_flagged(self):
        findings = compare_entries(
            entries(file_entry("a.txt", "x", "2755")),
            entries(file_entry("a.txt", "x", "2755")),
        )
        self.assertEqual(ids(findings), ["FIM-010"])
        self.assertEqual(findings[0].evidence["bit"], "setgid")

    def test_setuid_and_setgid_reports_setuid(self):
        findings = compare_entries(
            entries(file_entry("a.txt", "x", "6755")),
            entries(file_entry("a.txt", "x", "6755")),
        )
        self.assertEqual(ids(findings), ["FIM-010"])
        self.assertEqual(findings[0].evidence["bit"], "setuid")

    def test_normal_modes_not_flagged(self):
        for mode in ("0755", "0644", "0600", "0777"):
            with self.subTest(mode=mode):
                findings = compare_entries(
                    entries(file_entry("a.txt", "x", mode)),
                    entries(file_entry("a.txt", "x", mode)),
                )
                self.assertNotIn("FIM-010", ids(findings))

    def test_new_setuid_file_emits_fim003_and_fim010(self):
        findings = compare_entries({}, entries(file_entry("suid", "x", "4755")))
        self.assertEqual(ids(findings), ["FIM-010", "FIM-003"])

    def test_world_writable_setuid_emits_fim005_and_fim010(self):
        findings = compare_entries(
            entries(file_entry("suid", "x", "4777")),
            entries(file_entry("suid", "x", "4777")),
        )
        self.assertEqual(ids(findings), ["FIM-010", "FIM-005"])


class TypeAndSymlinkRuleTests(unittest.TestCase):
    def test_file_to_symlink_emits_fim007_only(self):
        findings = compare_entries(
            entries(file_entry("a.txt", "hello", "0666")),
            entries(symlink_entry("a.txt", "b.txt")),
        )
        self.assertEqual(ids(findings), ["FIM-007"])
        finding = findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.title, "Entry type changed")
        self.assertEqual(finding.evidence, {"before": "file", "after": "symlink"})

    def test_symlink_to_file_emits_fim007(self):
        findings = compare_entries(
            entries(symlink_entry("a.txt", "b.txt")),
            entries(file_entry("a.txt", "hello", "0644")),
        )
        self.assertEqual(ids(findings), ["FIM-007"])
        self.assertEqual(findings[0].evidence, {"before": "symlink", "after": "file"})

    def test_symlink_to_world_writable_file_emits_fim007_and_fim005(self):
        findings = compare_entries(
            entries(symlink_entry("a.txt", "b.txt")),
            entries(file_entry("a.txt", "hello", "0666")),
        )
        self.assertEqual(ids(findings), ["FIM-007", "FIM-005"])

    def test_symlink_target_changed_emits_fim009(self):
        findings = compare_entries(
            entries(symlink_entry("link", "old.txt")),
            entries(symlink_entry("link", "new.txt")),
        )
        self.assertEqual(ids(findings), ["FIM-009"])
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.title, "Symlink target changed")
        self.assertEqual(finding.evidence, {"target_before": "old.txt", "target_after": "new.txt"})

    def test_symlink_target_unchanged_is_clean(self):
        tree = entries(symlink_entry("link", "a.txt"))
        self.assertEqual(compare_entries(tree, tree), [])


class SortingTests(unittest.TestCase):
    def test_high_before_medium_before_low(self):
        baseline = entries(file_entry("a.txt", "old", "0644"))
        current = entries(
            file_entry("a.txt", "new", "0644"),
            file_entry("m.txt", "m", "0644"),
            file_entry(".hidden", "h", "0600"),
        )
        findings = compare_entries(baseline, current)
        self.assertEqual(ids(findings), ["FIM-001", "FIM-003", "FIM-006"])

    def test_paths_sorted_within_severity(self):
        baseline = entries(
            file_entry("b.txt", "old b", "0644"),
            file_entry("a.txt", "old a", "0644"),
        )
        current = entries(
            file_entry("b.txt", "new b", "0644"),
            file_entry("a.txt", "new a", "0644"),
        )
        findings = compare_entries(baseline, current)
        self.assertEqual([f.path for f in findings], ["a.txt", "b.txt"])
        self.assertEqual(ids(findings), ["FIM-001", "FIM-001"])

    def test_rule_ids_sorted_within_same_path_and_severity(self):
        findings = compare_entries({}, entries(file_entry("a.txt", "x", "0666")))
        self.assertEqual(ids(findings), ["FIM-003", "FIM-005"])
        self.assertEqual([f.path for f in findings], ["a.txt", "a.txt"])

    def test_result_is_deterministic(self):
        baseline = entries(file_entry("b.txt", "old", "0644"))
        current = entries(file_entry("b.txt", "new", "0666"), file_entry("a.txt", "a", "0644"))
        first = compare_entries(baseline, current)
        second = compare_entries(baseline, current)
        self.assertEqual(first, second)

    def test_iteration_order_of_maps_does_not_matter(self):
        old = [file_entry("b.txt", "old b", "0644"), file_entry("a.txt", "old a", "0644")]
        new = [file_entry("a.txt", "new a", "0644"), file_entry("b.txt", "new b", "0644")]
        forward = compare_entries(entries(*old), entries(*new))
        backward = compare_entries(entries(*reversed(old)), entries(*reversed(new)))
        self.assertEqual(ids(forward), ids(backward))
        self.assertEqual([f.path for f in forward], [f.path for f in backward])


class VerifyTreeTests(unittest.TestCase):
    def test_clean_tree_has_no_findings_and_counts_entries(self):
        root = make_tree(self, {"a.txt": "a", "dir/b.txt": "b"})
        baseline = loaded(root)
        result = verify_tree(baseline, root)
        self.assertEqual(result.findings, ())
        self.assertEqual(result.entries_in_baseline, 2)
        self.assertEqual(result.entries_in_tree, 2)
        self.assertEqual(result.root, str(root))
        self.assertEqual(result.baseline_created, "2026-01-01T00:00:00Z")
        self.assertEqual(result.summary(), {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})

    def test_modified_file_detected(self):
        root = make_tree(self, {"a.txt": "hello"})
        baseline = loaded(root)
        (root / "a.txt").write_text("changed", encoding="utf-8")
        result = verify_tree(baseline, root)
        self.assertEqual(ids(result.findings), ["FIM-001"])
        self.assertEqual(result.findings[0].path, "a.txt")

    def test_removed_file_detected(self):
        root = make_tree(self, {"a.txt": "a", "b.txt": "b"})
        baseline = loaded(root)
        (root / "a.txt").unlink()
        result = verify_tree(baseline, root)
        self.assertEqual(ids(result.findings), ["FIM-002"])
        self.assertEqual(result.findings[0].path, "a.txt")
        self.assertEqual(result.entries_in_tree, 1)

    def test_added_file_detected(self):
        root = make_tree(self, {"a.txt": "a"})
        baseline = loaded(root)
        (root / "new.txt").write_text("new", encoding="utf-8")
        result = verify_tree(baseline, root)
        self.assertEqual(ids(result.findings), ["FIM-003"])
        self.assertEqual(result.findings[0].path, "new.txt")
        self.assertEqual(result.entries_in_tree, 2)

    def test_added_hidden_file_detected_by_default(self):
        root = make_tree(self, {"a.txt": "a"})
        baseline = loaded(root)
        (root / ".env").write_text("SECRET=1", encoding="utf-8")
        result = verify_tree(baseline, root)
        self.assertEqual(ids(result.findings), ["FIM-006"])
        self.assertEqual(result.findings[0].path, ".env")

    def test_hidden_file_present_at_baseline_stays_ignored(self):
        root = make_tree(self, {"a.txt": "a", ".env": "SECRET=1"})
        baseline = loaded(root)
        self.assertEqual(baseline["ignored_hidden"], (".env",))
        self.assertEqual(list(baseline["entries"]), ["a.txt"])
        self.assertEqual(verify_tree(baseline, root).findings, ())
        (root / ".env").write_text("SECRET=2", encoding="utf-8")
        self.assertEqual(verify_tree(baseline, root).findings, ())

    def test_hidden_file_tracked_when_include_hidden(self):
        root = make_tree(self, {"a.txt": "a", ".env": "SECRET=1"})
        baseline = loaded(root, include_hidden=True)
        self.assertEqual(sorted(baseline["entries"]), [".env", "a.txt"])
        self.assertEqual(baseline["ignored_hidden"], ())
        (root / ".env").write_text("SECRET=2", encoding="utf-8")
        result = verify_tree(baseline, root)
        self.assertEqual(ids(result.findings), ["FIM-001"])
        self.assertEqual(result.findings[0].path, ".env")

    def test_new_hidden_file_with_hidden_baseline_emits_fim006(self):
        root = make_tree(self, {"a.txt": "a"})
        baseline = loaded(root, include_hidden=True)
        (root / ".new").write_text("x", encoding="utf-8")
        result = verify_tree(baseline, root)
        self.assertEqual(ids(result.findings), ["FIM-006"])

    def test_chmod_world_writable_detected(self):
        root = make_tree(self, {"a.txt": "hello"}, modes={"a.txt": 0o644})
        baseline = loaded(root)
        os.chmod(root / "a.txt", 0o666)
        result = verify_tree(baseline, root)
        self.assertEqual(ids(result.findings), ["FIM-004", "FIM-005"])
        self.assertEqual(result.findings[0].path, "a.txt")

    def test_chmod_setuid_detected(self):
        root = make_tree(self, {"run": "#!/bin/sh\n"}, modes={"run": 0o755})
        baseline = loaded(root)
        os.chmod(root / "run", 0o4755)
        if not (os.stat(root / "run").st_mode & 0o4000):
            self.skipTest("filesystem dropped the setuid bit")
        result = verify_tree(baseline, root)
        self.assertEqual(ids(result.findings), ["FIM-010", "FIM-004"])

    def test_excludes_respected(self):
        root = make_tree(self, {"keep.txt": "keep", "app.log": "v1"})
        baseline = loaded(root, excludes=("*.log",))
        self.assertEqual(list(baseline["entries"]), ["keep.txt"])
        (root / "app.log").write_text("v2", encoding="utf-8")
        self.assertEqual(verify_tree(baseline, root).findings, ())
        (root / "keep.txt").write_text("changed", encoding="utf-8")
        result = verify_tree(baseline, root)
        self.assertEqual(ids(result.findings), ["FIM-001"])
        self.assertEqual(result.findings[0].path, "keep.txt")

    def test_excluded_new_hidden_file_ignored(self):
        root = make_tree(self, {"keep.txt": "keep"})
        baseline = loaded(root, excludes=("*.tmp",))
        (root / ".cache.tmp").write_text("x", encoding="utf-8")
        self.assertEqual(verify_tree(baseline, root).findings, ())

    def test_symlink_retarget_detected(self):
        root = make_tree(self, {"a.txt": "a", "b.txt": "b"})
        symlink_or_skip(self, "a.txt", root / "link")
        baseline = loaded(root)
        (root / "link").unlink()
        symlink_or_skip(self, "b.txt", root / "link")
        result = verify_tree(baseline, root)
        self.assertEqual(ids(result.findings), ["FIM-009"])

    def test_new_symlink_detected(self):
        root = make_tree(self, {"a.txt": "a"})
        baseline = loaded(root)
        symlink_or_skip(self, "a.txt", root / "link")
        result = verify_tree(baseline, root)
        self.assertEqual(ids(result.findings), ["FIM-008"])

    def test_symlink_unchanged_is_clean(self):
        root = make_tree(self, {"a.txt": "a"})
        symlink_or_skip(self, "a.txt", root / "link")
        baseline = loaded(root)
        self.assertEqual(verify_tree(baseline, root).findings, ())

    def test_summary_counts_severities(self):
        root = make_tree(self, {"a.txt": "hello"})
        baseline = loaded(root)
        (root / "a.txt").write_text("changed", encoding="utf-8")
        (root / "new.txt").write_text("new", encoding="utf-8")
        (root / ".hidden").write_text("h", encoding="utf-8")
        result = verify_tree(baseline, root)
        self.assertEqual(result.summary(), {"total": 3, "critical": 0, "high": 1, "medium": 1, "low": 1})


if __name__ == "__main__":
    unittest.main()
