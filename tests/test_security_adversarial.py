"""Adversarial security & regression test suite for gbnf-gate."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from gbnf_gate import lint_text
from gbnf_gate.formatters import format_report

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(args: list[str], stdin_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    return subprocess.run(
        [sys.executable, "-m", "gbnf_gate.cli", *args],
        input=stdin_bytes,
        capture_output=True,
        env=env,
    )


class TestSecurityAdversarial(unittest.TestCase):
    def test_chained_quantifiers_dos_does_not_stack_overflow(self) -> None:
        """Regression #4: 2,500 chained '*' must emit GB006 cleanly without RecursionError."""
        payload = 'root ::= "a"' + ("*" * 2500) + "\n"
        t0 = time.perf_counter()
        rep = lint_text(payload)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 1.0)
        self.assertIn("GB006", {f.rule_id for f in rep.findings})
        self.assertFalse(rep.passed)

    def test_github_workflow_command_injection_escaped(self) -> None:
        """Filenames with newlines, colons, commas, and % must be escaped in ::error."""
        evil_name = "bad,line=1:x%0A::add-mask::secret\n::error::pwn.gbnf"
        rep = lint_text("root ::= missing\n", source_path=evil_name)
        out = format_report(rep, "github")
        # Must stay a single annotation line (no injected newline command)
        self.assertEqual(len(out.splitlines()), 1)
        self.assertIn("%0A", out)
        self.assertIn("%2C", out)
        self.assertIn("%3A", out)
        self.assertIn("%25", out)

    def test_markdown_xss_and_backtick_breakout_escaped(self) -> None:
        """Regression #5: HTML tags and backticks in filenames are escaped in md output."""
        evil_name = 'x`|<script>alert(1)</script>.gbnf'
        rep = lint_text("root ::= missing\n", source_path=evil_name)
        md = format_report(rep, "md")
        self.assertNotIn("<script>", md)
        self.assertIn("&lt;script&gt;", md)
        self.assertIn("\\`", md)

    def test_terminal_ansi_escape_injection_sanitized(self) -> None:
        """Regression #6: ANSI/OSC-52 escape codes in filenames are neutralized in text output."""
        evil_name = "\x1b]52;c;cHdu\x07evil.gbnf"
        rep = lint_text("root ::= missing\n", source_path=evil_name)
        txt = format_report(rep, "text")
        self.assertNotIn("\x1b", txt)
        self.assertNotIn("\x07", txt)
        self.assertIn("\\x1b", txt)

    def test_secret_never_leaked_in_any_output_format(self) -> None:
        """GB014 must redact secret values across all 5 formatters."""
        raw_secret = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        rep = lint_text(f'root ::= "{raw_secret}"\n', source_path="sec.gbnf")
        self.assertIn("GB014", {f.rule_id for f in rep.findings})
        for fmt in ("text", "json", "sarif", "github", "md"):
            out = format_report(rep, fmt)
            self.assertNotIn(raw_secret, out, f"Secret leaked in {fmt} output!")

    def test_sample_stdin_respects_max_bytes_and_blocks_nul(self) -> None:
        """Regression #2: sample - must enforce --max-bytes and reject NUL bytes."""
        big = b'root ::= "' + (b"a" * 2048) + b'"\n'
        p_big = _run_cli(["sample", "-", "--max-bytes", "512"], stdin_bytes=big)
        self.assertEqual(p_big.returncode, 2)
        self.assertIn(b"exceeds --max-bytes", p_big.stderr)

        nul = b'root ::= "a\x00b"\n'
        p_nul = _run_cli(["sample", "-"], stdin_bytes=nul)
        self.assertEqual(p_nul.returncode, 2)
        self.assertIn(b"binary data", p_nul.stderr)

    def test_sarif_out_refuses_symlink_clobber(self) -> None:
        """Regression #3: --sarif-out must refuse to overwrite an existing symlink."""
        with tempfile.TemporaryDirectory() as tmp:
            victim = Path(tmp) / "victim.txt"
            victim.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
            link = Path(tmp) / "evil.sarif"
            link.symlink_to(victim)

            proc = _run_cli(
                ["lint", "-", "--sarif-out", str(link)],
                stdin_bytes=b'root ::= "ok"\n',
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn(b"refusing to overwrite symlink", proc.stderr)
            self.assertEqual(victim.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE")

    def test_directory_scan_ignores_symlink_loops_and_symlink_files(self) -> None:
        """Directory discovery must not infinite-loop on cyclic symlinks or follow file symlinks."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "ok.gbnf").write_text('root ::= "ok"\n', encoding="utf-8")
            sub = base / "sub"
            sub.mkdir()
            (sub / "loop").symlink_to(base)
            (sub / "linked.gbnf").symlink_to(base / "ok.gbnf")

            proc = _run_cli(["lint", str(base), "--format", "json"])
            self.assertEqual(proc.returncode, 0)
            self.assertIn(b'"files_checked": 1', proc.stdout)

    def test_action_runner_blocks_option_injection_in_paths(self) -> None:
        """Regression #1: action.yml runner must reject flag smuggling via INPUT_PATHS."""
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        m_py = re.search(r"python3 - << 'PYEOF'\n(.*?)\n\s*PYEOF", action_text, re.S)
        self.assertIsNotNone(m_py)
        assert m_py is not None
        runner_code = "\n".join(
            line[8:] if line.startswith("        ") else line
            for line in m_py.group(1).splitlines()
        )

        env = os.environ.copy()
        env.update(
            {
                "ACTION_PATH": str(REPO_ROOT),
                "INPUT_PATHS": "--ignore GB001,GB007 examples",
                "INPUT_FORMAT": "github",
                "INPUT_ENTRY": "root",
            }
        )
        proc = subprocess.run([sys.executable, "-c", runner_code], capture_output=True, text=True, env=env)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("option-like path rejected", proc.stderr)

    def test_non_ascii_rule_name_rejected_by_parser(self) -> None:
        """llama.cpp requires ASCII rule identifiers; non-ASCII names must fail GB004."""
        rep = lint_text('root ::= kural\nşekil ::= "a"\n')
        self.assertIn("GB004", {f.rule_id for f in rep.findings})

    def test_secret_regex_redos_resistance(self) -> None:
        """Long adversarial comment/literal must complete in linear time (<0.5s)."""
        adversarial = 'root ::= "ok"\n# Bearer ' + ("a" * 50_000) + "!\n"
        t0 = time.perf_counter()
        rep = lint_text(adversarial)
        self.assertLess(time.perf_counter() - t0, 0.5)
        self.assertTrue(rep.passed)

    def test_negative_cli_bounds_rejected_cleanly(self) -> None:
        p1 = _run_cli(["lint", "-", "--max-bytes", "-10"], stdin_bytes=b'root ::= "a"\n')
        self.assertEqual(p1.returncode, 2)
        p2 = _run_cli(["sample", "-", "--max-chars", "0"], stdin_bytes=b'root ::= "a"\n')
        self.assertEqual(p2.returncode, 2)


if __name__ == "__main__":
    unittest.main()
