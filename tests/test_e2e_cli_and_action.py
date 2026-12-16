"""End-to-end CLI and GitHub Action execution tests for gbnf-gate."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = REPO_ROOT / "examples"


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


class TestGbnfGateE2E(unittest.TestCase):
    def test_cli_lint_examples_directory_passes(self) -> None:
        proc = _run_cli(["lint", str(EXAMPLES_DIR), "--format", "json"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["passed"])
        self.assertEqual(data["files_checked"], 3)
        self.assertEqual(data["errors"], 0)

    def test_cli_lint_stdin_and_sarif_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sarif_file = Path(tmp) / "out.sarif"
            proc = _run_cli(
                ["lint", "-", "--format", "github", "--sarif-out", str(sarif_file)],
                stdin_text='root ::= missing_rule\n',
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("::error file=<stdin>,line=1,col=10,title=gbnf-gate GB002::", proc.stdout)
            sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "gbnf-gate")
            self.assertEqual(len(sarif["runs"][0]["results"]), 1)

    def test_cli_lint_strict_ignore_and_policy_flags(self) -> None:
        g = 'root ::= "ok"\nunused ::= "x"\n'
        p_default = _run_cli(["lint", "-"], stdin_text=g)
        self.assertEqual(p_default.returncode, 0)

        p_strict = _run_cli(["lint", "-", "--strict"], stdin_text=g)
        self.assertEqual(p_strict.returncode, 1)

        p_ignored = _run_cli(["lint", "-", "--strict", "--ignore", "GB010"], stdin_text=g)
        self.assertEqual(p_ignored.returncode, 0)

        p_max_rules = _run_cli(["lint", "-", "--max-rules", "1"], stdin_text=g)
        self.assertEqual(p_max_rules.returncode, 1)

    def test_cli_lint_missing_path_exits_2(self) -> None:
        proc = _run_cli(["lint", "/nonexistent/path/grammar.gbnf"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Path not found", proc.stderr)

    def test_cli_sample_json_and_turkish_example(self) -> None:
        proc = _run_cli(
            ["sample", str(EXAMPLES_DIR / "turkish_invoice.gbnf"), "--count", "3", "--seed", "7", "--format", "json"]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(len(payload["samples"]), 3)
        for sample in payload["samples"]:
            obj = json.loads(sample)
            self.assertIn("fatura_no", obj)
            self.assertIn(obj["para_birimi"], ("TRY", "USD", "EUR"))

    def test_cli_diff_breaking_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "v1.gbnf"
            f2 = Path(tmp) / "v2.gbnf"
            f1.write_text('root ::= a\na ::= "1"\n', encoding="utf-8")
            f2.write_text('root ::= b\nb ::= "2"\n', encoding="utf-8")

            p_ok = _run_cli(["diff", str(f1), str(f2), "--format", "json"])
            self.assertEqual(p_ok.returncode, 0)
            data = json.loads(p_ok.stdout)
            self.assertTrue(data["has_breaking"])

            p_fail = _run_cli(["diff", str(f1), str(f2), "--fail-on-breaking"])
            self.assertEqual(p_fail.returncode, 1)
            self.assertIn("Breaking changes:", p_fail.stdout)

    def test_cli_rules_and_version(self) -> None:
        p_rules = _run_cli(["rules", "--format", "json"])
        self.assertEqual(p_rules.returncode, 0)
        rules = json.loads(p_rules.stdout)
        self.assertEqual(len(rules), 14)
        self.assertIn("GB001", rules)
        self.assertIn("GB014", rules)

        p_ver = _run_cli(["--version"])
        self.assertEqual(p_ver.returncode, 0)
        self.assertIn("gbnf-gate 0.1.0", p_ver.stdout)

    def test_github_action_composite_runner_e2e(self) -> None:
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        # Verify Marketplace constraints
        m_desc = re.search(r'^description:\s*"([^"]+)"', action_text, re.M)
        self.assertIsNotNone(m_desc)
        assert m_desc is not None
        self.assertLess(len(m_desc.group(1)), 125)
        self.assertIn("branding:", action_text)
        self.assertNotIn("${{ inputs.", action_text.split("run: |", 1)[1])

        # Extract embedded Python runner from action.yml and execute it E2E
        m_py = re.search(r"python3 - << 'PYEOF'\n(.*?)\n\s*PYEOF", action_text, re.S)
        self.assertIsNotNone(m_py)
        assert m_py is not None
        # Dedent 8 spaces from YAML block
        runner_code = "\n".join(line[8:] if line.startswith("        ") else line for line in m_py.group(1).splitlines())

        with tempfile.TemporaryDirectory() as tmp:
            gh_out = Path(tmp) / "github_output.txt"
            env = os.environ.copy()
            env.update(
                {
                    "ACTION_PATH": str(REPO_ROOT),
                    "INPUT_PATHS": str(EXAMPLES_DIR),
                    "INPUT_FORMAT": "github",
                    "INPUT_ENTRY": "root",
                    "INPUT_IGNORE": "",
                    "INPUT_STRICT": "true",
                    "INPUT_MAX_RULES": "",
                    "INPUT_MAX_DEPTH": "",
                    "INPUT_SARIF_OUT": str(Path(tmp) / "action.sarif"),
                    "GITHUB_OUTPUT": str(gh_out),
                }
            )
            proc = subprocess.run([sys.executable, "-c", runner_code], capture_output=True, text=True, env=env)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("exit_code=0", gh_out.read_text(encoding="utf-8"))
            self.assertTrue((Path(tmp) / "action.sarif").is_file())

            # Now test failing grammar through the Action runner
            bad_file = Path(tmp) / "broken.gbnf"
            bad_file.write_text('root ::= root "a" | "a"\n', encoding="utf-8")
            gh_out_fail = Path(tmp) / "github_output_fail.txt"
            env["INPUT_PATHS"] = str(bad_file)
            env["GITHUB_OUTPUT"] = str(gh_out_fail)
            proc_fail = subprocess.run([sys.executable, "-c", runner_code], capture_output=True, text=True, env=env)
            self.assertEqual(proc_fail.returncode, 1)
            self.assertIn("GB007", proc_fail.stdout)
            self.assertIn("exit_code=1", gh_out_fail.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
