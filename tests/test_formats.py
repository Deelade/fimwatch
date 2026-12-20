"""Tests for the text and JSON renderers and the rule listing."""

import json
import unittest

from fimwatch.engine import compare_entries
from fimwatch.formats import build_report, format_json, format_rules_text, format_text, render
from fimwatch.models import VerifyResult
from fimwatch.rules import RULES

from support import entries, file_entry, ids


def result_with(findings=(), baseline=1, tree=1):
    return VerifyResult(
        root="/tmp/site",
        baseline_created="2026-01-01T00:00:00Z",
        entries_in_baseline=baseline,
        entries_in_tree=tree,
        findings=tuple(findings),
    )


def changed_findings():
    return compare_entries(
        entries(file_entry("a.txt", "hello", "0644")),
        entries(file_entry("a.txt", "changed", "0666")),
    )


class SummaryTests(unittest.TestCase):
    def test_empty_summary(self):
        result = result_with()
        self.assertEqual(result.summary(), {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})

    def test_summary_counts_each_severity(self):
        findings = changed_findings()
        self.assertEqual(ids(findings), ["FIM-001", "FIM-004", "FIM-005"])
        summary = result_with(findings).summary()
        self.assertEqual(summary, {"total": 3, "critical": 0, "high": 1, "medium": 2, "low": 0})

    def test_summary_counts_low_finding(self):
        findings = compare_entries({}, entries(file_entry(".env", "x", "0600")))
        summary = result_with(findings).summary()
        self.assertEqual(summary, {"total": 1, "critical": 0, "high": 0, "medium": 0, "low": 1})


class TextFormatTests(unittest.TestCase):
    def test_clean_summary_line(self):
        text = format_text(result_with())
        self.assertEqual(
            text.splitlines()[0],
            "fimwatch 1.0.0: baseline 1 entry, tree 1 entry, 0 findings "
            "(critical 0, high 0, medium 0, low 0)",
        )

    def test_clean_report_says_no_findings(self):
        text = format_text(result_with())
        self.assertTrue(text.endswith("No findings.\n"))

    def test_plural_entries_and_findings(self):
        text = format_text(result_with(baseline=2, tree=3))
        self.assertIn("baseline 2 entries, tree 3 entries", text)

    def test_singular_finding_word(self):
        findings = compare_entries({}, entries(file_entry(".env", "x", "0600")))
        text = format_text(result_with(findings, baseline=0, tree=1))
        self.assertIn("1 finding (critical 0, high 0, medium 0, low 1)", text)

    def test_finding_block_contains_fields(self):
        findings = changed_findings()
        text = format_text(result_with(findings))
        self.assertIn("[HIGH] FIM-001 File content modified - a.txt", text)
        self.assertIn("SHA-256 digest changed from the baseline value.", text)
        self.assertIn("sha256_before=", text)
        self.assertIn("sha256_after=", text)
        self.assertIn("Fix: ", text)

    def test_medium_finding_block(self):
        findings = changed_findings()
        text = format_text(result_with(findings))
        self.assertIn("[MEDIUM] FIM-004 File permissions changed - a.txt", text)
        self.assertIn("Permission mode changed from 0644 to 0666.", text)
        self.assertIn("mode_before=0644; mode_after=0666", text)
        self.assertIn("[MEDIUM] FIM-005 World-writable file - a.txt", text)

    def test_one_fix_line_per_finding(self):
        findings = changed_findings()
        text = format_text(result_with(findings))
        self.assertEqual(text.count("  Fix: "), 3)

    def test_findings_appear_in_sorted_order(self):
        findings = changed_findings()
        text = format_text(result_with(findings))
        positions = [text.index(f"[{f.severity.upper()}] {f.rule_id}") for f in findings]
        self.assertEqual(positions, sorted(positions))


class JsonFormatTests(unittest.TestCase):
    def test_report_is_valid_json(self):
        report = format_json(result_with())
        self.assertEqual(json.loads(report)["tool"], "fimwatch")
        self.assertTrue(report.endswith("\n"))

    def test_report_top_level_keys(self):
        data = json.loads(format_json(result_with()))
        self.assertEqual(
            set(data),
            {
                "tool",
                "version",
                "root",
                "baseline_created",
                "entries_in_baseline",
                "entries_in_tree",
                "summary",
                "findings",
            },
        )

    def test_report_metadata_values(self):
        data = build_report(result_with(baseline=2, tree=4))
        self.assertEqual(data["tool"], "fimwatch")
        self.assertEqual(data["version"], "1.0.0")
        self.assertEqual(data["root"], "/tmp/site")
        self.assertEqual(data["baseline_created"], "2026-01-01T00:00:00Z")
        self.assertEqual(data["entries_in_baseline"], 2)
        self.assertEqual(data["entries_in_tree"], 4)

    def test_clean_report_findings_empty(self):
        data = json.loads(format_json(result_with()))
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})

    def test_finding_objects_have_all_fields(self):
        findings = changed_findings()
        data = json.loads(format_json(result_with(findings)))
        self.assertEqual(len(data["findings"]), 3)
        for item in data["findings"]:
            self.assertEqual(
                set(item),
                {"rule_id", "severity", "path", "title", "detail", "remediation", "evidence"},
            )

    def test_finding_evidence_values(self):
        findings = changed_findings()
        data = build_report(result_with(findings))
        first = data["findings"][0]
        self.assertEqual(first["rule_id"], "FIM-001")
        self.assertEqual(first["path"], "a.txt")
        self.assertIn("sha256_before", first["evidence"])

    def test_json_evidence_keeps_integer_types(self):
        findings = compare_entries({}, entries(file_entry("new.txt", "data", "0644")))
        data = build_report(result_with(findings))
        self.assertEqual(data["findings"][0]["evidence"]["size"], 4)
        self.assertIsInstance(data["findings"][0]["evidence"]["size"], int)


class RenderTests(unittest.TestCase):
    def test_render_text_matches_format_text(self):
        result = result_with(changed_findings())
        self.assertEqual(render(result, "text"), format_text(result))

    def test_render_json_matches_format_json(self):
        result = result_with(changed_findings())
        self.assertEqual(render(result, "json"), format_json(result))

    def test_render_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(result_with(), "xml")


class RulesTextTests(unittest.TestCase):
    def test_all_rule_ids_listed_once(self):
        text = format_rules_text()
        for index in range(1, 11):
            rule_id = f"FIM-{index:03d}"
            self.assertEqual(text.count(rule_id), 1, rule_id)

    def test_rule_titles_listed(self):
        text = format_rules_text()
        for rule in RULES:
            self.assertIn(rule.title, text)

    def test_each_rule_has_fix_line(self):
        text = format_rules_text()
        self.assertEqual(text.count("Fix: "), len(RULES))

    def test_rule_severities_listed(self):
        text = format_rules_text()
        self.assertIn("high      File content modified", text)
        self.assertIn("medium    New file added", text)
        self.assertIn("low       Hidden file added", text)

    def test_explicit_rules_argument(self):
        self.assertEqual(format_rules_text(RULES), format_rules_text())


if __name__ == "__main__":
    unittest.main()
