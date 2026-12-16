"""Real-world llama.cpp GBNF grammar compatibility and boundary tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from gbnf_gate import generate_samples, lint_text, parse_gbnf

REPO_ROOT = Path(__file__).resolve().parent.parent

# Modeled after llama.cpp's official grammars/json.gbnf (bounded for strict pass)
OFFICIAL_STYLE_JSON_GBNF = r"""
root   ::= object
value  ::= object | array | string | number | ("true" | "false" | "null") ws

object ::=
  "{" ws (
            string ":" ws value
    ("," ws string ":" ws value){0,8}
  )? "}" ws

array  ::=
  "[" ws (
            value
    ("," ws value){0,8}
  )? "]" ws

string ::=
  "\"" (
    [^"\\\x7F\x00-\x1F] |
    "\\" (["\\bfnrt] | "u" [0-9a-fA-F]{4})
  ){0,64} "\"" ws

number ::= ("-"? ([0-9] | [1-9] [0-9]{0,15})) ("." [0-9]{1,8})? ([eE] [-+]? [0-9]{1,3})? ws

# Optional space: by convention, applied in this grammar after literal chars when allowed
ws ::= | " " | "\n" [ \t]{0,8}
"""

SQL_SELECT_GBNF = r"""
root      ::= "SELECT " columns " FROM " table where-opt limit-opt ";"
columns   ::= "*" | ident (", " ident){0,8}
table     ::= ident
where-opt ::= (" WHERE " ident " = " literal)?
limit-opt ::= (" LIMIT " [1-9] [0-9]{0,3})?
ident     ::= [a-z_] [a-z0-9_]{0,24}
literal   ::= "'" [a-zA-Z0-9 _.-]{0,32} "'" | [0-9]{1,8}
"""


def _run_cli(args: list[str], stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    return subprocess.run(
        [sys.executable, "-m", "gbnf_gate.cli", *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        env=env,
    )


class TestRealWorldGrammars(unittest.TestCase):
    def test_official_style_json_gbnf_lint_and_sample(self) -> None:
        rep = lint_text(OFFICIAL_STYLE_JSON_GBNF, source_path="json_official.gbnf")
        self.assertTrue(rep.passed, [f.to_dict() for f in rep.findings])
        self.assertEqual(rep.error_count, 0)
        self.assertEqual(rep.warning_count, 0)

        samples = generate_samples(parse_gbnf(OFFICIAL_STYLE_JSON_GBNF), count=5, seed=2026)
        self.assertEqual(len(samples), 5)
        for s in samples:
            parsed = json.loads(s)
            self.assertIsInstance(parsed, dict)

    def test_sql_select_grammar_lint_and_sample(self) -> None:
        rep = lint_text(SQL_SELECT_GBNF, source_path="sql.gbnf")
        self.assertTrue(rep.passed, [f.to_dict() for f in rep.findings])
        samples = generate_samples(parse_gbnf(SQL_SELECT_GBNF), count=4, seed=11)
        for s in samples:
            self.assertTrue(s.startswith("SELECT "))
            self.assertIn(" FROM ", s)
            self.assertTrue(s.endswith(";"))

    def test_epsilon_leading_and_trailing_pipe_branches(self) -> None:
        g = 'root ::= a b\na ::= | "x"\nb ::= "y" |\n'
        rep = lint_text(g)
        self.assertTrue(rep.passed, [f.to_dict() for f in rep.findings])

    def test_left_recursion_hidden_behind_star_prefix(self) -> None:
        g = 'root ::= b* root | "end"\nb ::= "y"\n'
        rep = lint_text(g)
        self.assertIn("GB007", {f.rule_id for f in rep.findings})

    def test_invalid_utf8_file_and_empty_directory_via_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_utf8 = Path(tmp) / "bad.gbnf"
            bad_utf8.write_bytes(b'root ::= "\xff\xfe"\n')
            p_utf8 = _run_cli(["lint", str(bad_utf8), "--format", "json"])
            self.assertEqual(p_utf8.returncode, 1)
            payload = json.loads(p_utf8.stdout)
            self.assertFalse(payload["passed"])
            self.assertIn("UTF-8", payload["findings"][0]["message"])

            empty_dir = Path(tmp) / "empty"
            empty_dir.mkdir()
            p_empty = _run_cli(["lint", str(empty_dir)])
            self.assertEqual(p_empty.returncode, 2)
            self.assertIn("no .gbnf files found", p_empty.stderr)

    def test_sample_edge_cli_bounds(self) -> None:
        p = _run_cli(
            ["sample", "-", "--count", "0", "--max-chars", "16"],
            stdin_text='root ::= "hello"\n',
        )
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
