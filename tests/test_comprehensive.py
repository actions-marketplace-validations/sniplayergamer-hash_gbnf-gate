"""Comprehensive unit, edge-case, malformed, large-file, and Turkish/Unicode tests."""

from __future__ import annotations

import json
import time
import unittest

from gbnf_gate import (
    diff_grammars,
    generate_samples,
    lint_text,
    parse_gbnf,
)


class TestGbnfComprehensive(unittest.TestCase):
    def test_multiline_grouped_and_pipe_continuations(self) -> None:
        g = """
# Multi-line grouped rule and pipe continuation
root ::= (
    "{" ws pair ("," ws pair){0,4} ws "}"
)
pair ::= key ":" val
key  ::=
    "\\"a\\""
  | "\\"b\\""
  | "\\"c\\""
val  ::= "1" |
         "2" |
         "3"
ws   ::= [ \\t\\n]{0,2}
"""
        report = lint_text(g, source_path="multiline.gbnf")
        self.assertTrue(report.passed, [f.to_dict() for f in report.findings])
        self.assertEqual(report.rules_total, 5)

    def test_indirect_left_recursion_via_nullable_prefix(self) -> None:
        g = """
root ::= opt root | "base"
opt  ::= "" | "prefix-"
"""
        report = lint_text(g)
        ids = {f.rule_id for f in report.findings}
        self.assertIn("GB007", ids)

    def test_right_recursion_does_not_false_positive_gb007(self) -> None:
        g = """
root ::= "a" root | "b"
"""
        report = lint_text(g)
        ids = {f.rule_id for f in report.findings}
        self.assertNotIn("GB007", ids)
        self.assertNotIn("GB009", ids)
        self.assertTrue(report.passed)

    def test_three_node_nullable_cycle_and_nullable_plus(self) -> None:
        g1 = "root ::= a\na ::= b\nb ::= c\nc ::= a\n"
        self.assertIn("GB008", {f.rule_id for f in lint_text(g1).findings})

        g2 = 'root ::= ("a" | "")+\n'
        self.assertIn("GB008", {f.rule_id for f in lint_text(g2).findings})

    def test_mutual_non_productive_vs_productive_cycle(self) -> None:
        non_prod = 'root ::= a\na ::= "x" b\nb ::= "y" a\n'
        self.assertIn("GB009", {f.rule_id for f in lint_text(non_prod).findings})

        prod = 'root ::= a\na ::= "x" b | "done"\nb ::= "y" a\n'
        rep = lint_text(prod)
        self.assertNotIn("GB009", {f.rule_id for f in rep.findings})
        self.assertTrue(rep.passed)

    def test_quantifier_matrix_and_edge_cases(self) -> None:
        valid = 'root ::= "a"{3} "b"{2,} "c"{2,5} "d"{0,10} "e"?\n'
        self.assertTrue(lint_text(valid).passed)

        for bad in (
            'root ::= "a"{5,2}\n',
            'root ::= "a"{abc}\n',
            'root ::= "a"{1,xyz}\n',
            'root ::= "a"{10001}\n',
            'root ::= "a"{2\n',
        ):
            rep = lint_text(bad)
            self.assertIn("GB006", {f.rule_id for f in rep.findings}, f"Failed for {bad!r}")

    def test_char_class_escapes_trailing_hyphen_and_unicode(self) -> None:
        valid = r'root ::= [\[\]\-\\a-z-]{1,8} [\x20-\x7e]{1,4} [\u00e7\u011f\u0131\u00f6\u015f\u00fc]{1,4}' + "\n"
        rep = lint_text(valid)
        self.assertTrue(rep.passed, [f.to_dict() for f in rep.findings])

        for bad in ("root ::= []\n", "root ::= [^]\n", "root ::= [z-a]\n"):
            self.assertIn("GB005", {f.rule_id for f in lint_text(bad).findings}, f"Failed for {bad!r}")

    def test_turkish_and_unicode_literals_comments_bom_and_sampling(self) -> None:
        # Leading UTF-8 BOM is valid and must NOT trigger GB013
        g = (
            '\ufeff# Türkçe doğrulama grameri — İstanbul, İzmir, Ağrı\n'
            'root ::= "Şehir: " sehir " 🚀"\n'
            'sehir ::= "İstanbul" | "İzmir" | "Çanakkale" | "Şanlıurfa" | [çğıöşüÇĞİÖŞÜ]{2,6}\n'
        )
        rep = lint_text(g, source_path="turkce.gbnf")
        self.assertTrue(rep.passed, [f.to_dict() for f in rep.findings])
        self.assertEqual(rep.error_count, 0)

        samples = generate_samples(parse_gbnf(g), count=5, seed=123)
        self.assertEqual(len(samples), 5)
        for s in samples:
            self.assertTrue(s.startswith("Şehir: "))
            self.assertTrue(s.endswith(" 🚀"))

        # Mid-file U+FEFF MUST trigger GB013
        bad_bom = 'root ::= "merhaba"\n# \ufeff gizli\n'
        self.assertIn("GB013", {f.rule_id for f in lint_text(bad_bom).findings})

    def test_empty_whitespace_comment_only_and_malformed_inputs(self) -> None:
        for text in ("", "   \n\t\n", "# only a comment\n"):
            rep = lint_text(text)
            self.assertIn("GB001", {f.rule_id for f in rep.findings})
            self.assertFalse(rep.passed)

        for malformed in (
            'root ::= "unclosed string\n',
            'root ::= [a-z\n',
            'root ::= ("a" | "b"\n',
            'root ::= "a")\n',
            'root ::= <think\n',
            'root ::= <[abc]>\n',
            'root ::= <>\n',
            'root ::= "\\xZZ"\n',
            'root ::= "\\U99999999"\n',
            'root ::= "ok"\x00\n',
        ):
            rep = lint_text(malformed)
            self.assertIn("GB004", {f.rule_id for f in rep.findings}, f"Expected GB004 for {malformed!r}")

    def test_deep_parentheses_nesting_guard(self) -> None:
        deep = "root ::= " + "(" * 80 + '"x"' + ")" * 80 + "\n"
        rep = lint_text(deep)
        self.assertIn("GB004", {f.rule_id for f in rep.findings})
        self.assertFalse(rep.passed)

    def test_large_file_linear_performance_and_max_bytes_guard(self) -> None:
        lines = ["root ::= r0"]
        for i in range(1, 1500):
            lines.append(f'r{i - 1} ::= "t{i}-" r{i}')
        lines.append('r1499 ::= [a-z0-9]{1,8}')
        large_text = "\n".join(lines) + "\n"

        t0 = time.perf_counter()
        rep = lint_text(large_text, source_path="large.gbnf")
        elapsed = time.perf_counter() - t0
        self.assertTrue(rep.passed, [f.to_dict() for f in rep.findings[:5]])
        self.assertEqual(rep.rules_total, 1501)
        self.assertLess(elapsed, 3.0, f"Parser/analyzer too slow: {elapsed:.2f}s")

        # Exceeding max_bytes must fail cleanly with GB004
        oversized = lint_text(large_text, max_bytes=1024)
        self.assertFalse(oversized.passed)
        self.assertIn("GB004", {f.rule_id for f in oversized.findings})

    def test_diff_ignores_comments_and_formatting(self) -> None:
        g1 = parse_gbnf('# v1 comment\nroot ::= "a" | "b"\n')
        g2 = parse_gbnf('# v2 different comment\nroot   ::=   "a"   |   "b"  \n')
        diff = diff_grammars(g1, g2)
        self.assertFalse(diff.has_changes)
        self.assertFalse(diff.has_breaking)

    def test_diff_detects_removed_root_and_changed_rule(self) -> None:
        g1 = parse_gbnf('root ::= item\nitem ::= [0-9]{1,4}\n')
        g2 = parse_gbnf('entry ::= item\nitem ::= [0-9]+\n')
        diff = diff_grammars(g1, g2)
        self.assertTrue(diff.has_changes)
        self.assertTrue(diff.has_breaking)
        self.assertIn("root", diff.removed_rules)
        self.assertIn("entry", diff.added_rules)
        self.assertEqual(len(diff.changed_rules), 1)
        self.assertTrue(any("unbounded" in r for r in diff.risk_changes))

    def test_sampler_recursive_json_respects_bounds(self) -> None:
        g = parse_gbnf(
            'root ::= obj\n'
            'obj ::= "{" (pair ("," pair){0,2})? "}"\n'
            'pair ::= "\\"" [a-z]{1,4} "\\":" val\n'
            'val ::= obj | [0-9]{1,3}\n'
        )
        samples = generate_samples(g, count=4, seed=99, max_depth=8, max_chars=512)
        self.assertEqual(len(samples), 4)
        for s in samples:
            self.assertLessEqual(len(s), 512)
            self.assertIsInstance(json.loads(s), dict)


if __name__ == "__main__":
    unittest.main()
