"""Initial core unit tests for gbnf-gate (Sprint 2 — 13:00-14:59 slot)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from gbnf_gate import (
    diff_grammars,
    generate_samples,
    lint_text,
    parse_gbnf,
)
from gbnf_gate.formatters import format_report


VALID_JSON_GBNF = """
# Minimal valid bounded JSON object grammar
root   ::= "{" ws pair ("," ws pair)* ws "}"
pair   ::= string ws ":" ws value
value  ::= string | number | "true" | "false" | "null"
string ::= "\\"" [a-zA-Z0-9_ ]{0,32} "\\""
number ::= "-"? [0-9]{1,8}
ws     ::= [ \\t\\n]{0,4}
"""


class TestGbnfGateCore(unittest.TestCase):
    def test_valid_grammar_passes_cleanly(self) -> None:
        report = lint_text(VALID_JSON_GBNF, source_path="json.gbnf")
        self.assertTrue(report.passed)
        self.assertEqual(report.error_count, 0)
        self.assertEqual(report.warning_count, 0)
        self.assertEqual(report.rules_total, 6)

    def test_gb001_missing_root(self) -> None:
        report = lint_text('item ::= "ok"\n')
        ids = {f.rule_id for f in report.findings}
        self.assertIn("GB001", ids)
        self.assertFalse(report.passed)

    def test_gb002_undefined_rule_with_suggestion(self) -> None:
        report = lint_text('root ::= strng\nstring ::= "a"\n')
        gb002 = [f for f in report.findings if f.rule_id == "GB002"]
        self.assertEqual(len(gb002), 1)
        self.assertIn("string", gb002[0].hint or "")

    def test_gb003_duplicate_rule(self) -> None:
        report = lint_text('root ::= "a"\nroot ::= "b"\n')
        self.assertIn("GB003", {f.rule_id for f in report.findings})

    def test_gb004_top_level_newline_boundary(self) -> None:
        # Bare continuation on next line without parens or '|' is invalid in llama.cpp
        bad = 'root ::= "hello"\n"world"\n'
        report = lint_text(bad)
        self.assertIn("GB004", {f.rule_id for f in report.findings})

    def test_gb005_inverted_char_range(self) -> None:
        report = lint_text("root ::= [z-a]\n")
        self.assertIn("GB005", {f.rule_id for f in report.findings})

    def test_gb006_invalid_quantifier(self) -> None:
        report = lint_text('root ::= "a"{5,2}\n')
        self.assertIn("GB006", {f.rule_id for f in report.findings})

    def test_gb007_direct_and_indirect_left_recursion(self) -> None:
        direct = 'root ::= root "+" "1" | "1"\n'
        self.assertIn("GB007", {f.rule_id for f in lint_text(direct).findings})

        indirect = 'root ::= a\na ::= b "x" | "0"\nb ::= a "y" | "1"\n'
        self.assertIn("GB007", {f.rule_id for f in lint_text(indirect).findings})

    def test_gb008_nullable_cycle_and_nullable_repeat(self) -> None:
        null_rep = 'root ::= ("a"?)*\n'
        self.assertIn("GB008", {f.rule_id for f in lint_text(null_rep).findings})

        null_cycle = 'root ::= a\na ::= b\nb ::= a\n'
        self.assertIn("GB008", {f.rule_id for f in lint_text(null_cycle).findings})

    def test_gb009_non_productive_rule(self) -> None:
        non_prod = 'root ::= "x" root\n'
        self.assertIn("GB009", {f.rule_id for f in lint_text(non_prod).findings})

    def test_gb010_unreachable_rule(self) -> None:
        report = lint_text('root ::= "ok"\norphan ::= "unused"\n')
        self.assertIn("GB010", {f.rule_id for f in report.findings})
        self.assertTrue(report.passed)  # warning by default
        strict_report = lint_text('root ::= "ok"\norphan ::= "unused"\n', strict=True)
        self.assertFalse(strict_report.passed)

    def test_gb011_unbounded_broad_repetition(self) -> None:
        report = lint_text('root ::= [^"]*\n')
        self.assertIn("GB011", {f.rule_id for f in report.findings})

    def test_gb012_camelcase_warning(self) -> None:
        report = lint_text('root ::= myRule\nmyRule ::= "hi"\n')
        self.assertIn("GB012", {f.rule_id for f in report.findings})

    def test_gb013_bidi_trojan_unicode(self) -> None:
        trojan = 'root ::= "ok" # \u202e hidden\n'
        report = lint_text(trojan)
        self.assertIn("GB013", {f.rule_id for f in report.findings})
        self.assertFalse(report.passed)

    def test_gb014_redacted_secret(self) -> None:
        secret = 'root ::= "sk-proj-1234567890abcdefghijklmnop"\n'
        report = lint_text(secret)
        gb014 = [f for f in report.findings if f.rule_id == "GB014"]
        self.assertEqual(len(gb014), 1)
        self.assertNotIn("1234567890", gb014[0].message)

    def test_special_tokens_supported(self) -> None:
        g = 'root ::= <think> [a-z ]{1,16} </think> <[1000,1005-1010]> !<[42]>\n'
        report = lint_text(g)
        self.assertTrue(report.passed)
        self.assertEqual(report.error_count, 0)

    def test_sampler_is_deterministic_and_valid_json(self) -> None:
        grammar = parse_gbnf(VALID_JSON_GBNF)
        s1 = generate_samples(grammar, count=3, seed=7)
        s2 = generate_samples(grammar, count=3, seed=7)
        self.assertEqual(s1, s2)
        for sample in s1:
            parsed = json.loads(sample)
            self.assertIsInstance(parsed, dict)

    def test_structural_diff(self) -> None:
        base = parse_gbnf('root ::= a\na ::= [a-z]{1,8}\n')
        target = parse_gbnf('root ::= b\nb ::= [^"]*\n')
        diff = diff_grammars(base, target)
        self.assertTrue(diff.has_changes)
        self.assertTrue(diff.has_breaking)
        self.assertEqual(diff.added_rules, ["b"])
        self.assertEqual(diff.removed_rules, ["a"])
        self.assertTrue(diff.risk_changes)

    def test_all_formatters_and_cli(self) -> None:
        report = lint_text('root ::= unknown\n', source_path="bad.gbnf")
        for fmt in ("text", "json", "sarif", "github", "md"):
            out = format_report(report, fmt)
            self.assertTrue(len(out) > 10)
        sarif = json.loads(format_report(report, "sarif"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "GB002")

        with tempfile.TemporaryDirectory() as tmp:
            gpath = Path(tmp) / "ok.gbnf"
            gpath.write_text(VALID_JSON_GBNF, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-m", "gbnf_gate.cli", "lint", str(gpath), "--format", "json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["passed"])


if __name__ == "__main__":
    unittest.main()
