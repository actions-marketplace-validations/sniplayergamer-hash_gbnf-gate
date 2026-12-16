"""Command-line interface for gbnf-gate.

Subcommands:
- lint: Static analysis of one or more .gbnf files, directories, or stdin ('-').
- sample: Deterministic bounded sample string generation from a GBNF grammar.
- diff: Structural AST diff between two GBNF grammar files.
- rules: List all static analysis rules (GB001-GB014).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .analyzer import RULE_CATALOG, analyze_grammar
from .ast_nodes import Finding, LintReport
from .differ import diff_grammars
from .formatters import format_diff_text, format_report, format_sarif
from .parser import DEFAULT_MAX_BYTES, parse_gbnf
from .sampler import generate_samples

MAX_DISCOVERED_FILES = 1000


def _discover_gbnf_files(targets: list[str]) -> tuple[list[Path], list[str]]:
    """Expand file/directory targets into .gbnf paths with symlink-loop protection."""
    files: list[Path] = []
    errors: list[str] = []
    seen_real: set[str] = set()

    for raw in targets:
        p = Path(raw)
        if not p.exists():
            errors.append(f"Path not found: {raw}")
            continue
        if p.is_file():
            real = os.path.realpath(p)
            if real not in seen_real:
                seen_real.add(real)
                files.append(p)
            continue
        if p.is_dir():
            visited_dirs: set[tuple[int, int]] = set()
            for root_dir, dirnames, filenames in os.walk(p, followlinks=False):
                try:
                    st = os.stat(root_dir)
                    dir_key = (st.st_dev, st.st_ino)
                    if dir_key in visited_dirs:
                        dirnames[:] = []
                        continue
                    visited_dirs.add(dir_key)
                except OSError:
                    dirnames[:] = []
                    continue
                dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
                for fname in sorted(filenames):
                    if fname.endswith(".gbnf"):
                        candidate = Path(root_dir) / fname
                        if candidate.is_symlink():
                            continue
                        real = os.path.realpath(candidate)
                        if real not in seen_real:
                            seen_real.add(real)
                            files.append(candidate)
                            if len(files) >= MAX_DISCOVERED_FILES:
                                return files, errors
    return files, errors


def _read_stdin_safe(max_bytes: int) -> tuple[str | None, str | None]:
    raw_bytes = sys.stdin.buffer.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        return None, f"stdin exceeds --max-bytes ({max_bytes})."
    if b"\x00" in raw_bytes:
        return None, "binary data detected on stdin."
    try:
        return raw_bytes.decode("utf-8"), None
    except UnicodeDecodeError as exc:
        return None, f"invalid UTF-8 on stdin: {exc}"


def _read_text_safe(path: Path, max_bytes: int) -> tuple[str | None, str | None]:
    try:
        size = path.stat().st_size
        if size > max_bytes:
            return None, f"File size ({size} bytes) exceeds --max-bytes ({max_bytes})."
        raw = path.read_bytes()
        if b"\x00" in raw:
            return None, "Binary file (NUL byte detected); expected UTF-8 GBNF text."
        return raw.decode("utf-8"), None
    except UnicodeDecodeError as exc:
        return None, f"Invalid UTF-8 encoding: {exc}"
    except OSError as exc:
        return None, f"Failed to read file: {exc}"


def _cmd_lint(args: argparse.Namespace) -> int:
    ignore_set = {
        r.strip().upper()
        for r in (args.ignore or "").split(",")
        if r.strip()
    }

    all_findings: list[Finding] = []
    files_checked = 0
    rules_total = 0

    if args.max_bytes <= 0:
        print("gbnf-gate error: --max-bytes must be a positive integer.", file=sys.stderr)
        return 2
    if args.max_rules is not None and args.max_rules <= 0:
        print("gbnf-gate error: --max-rules must be a positive integer.", file=sys.stderr)
        return 2
    if args.max_depth is not None and args.max_depth < 0:
        print("gbnf-gate error: --max-depth must be non-negative.", file=sys.stderr)
        return 2

    if args.paths == ["-"]:
        text, stdin_err = _read_stdin_safe(args.max_bytes)
        if stdin_err is not None:
            print(f"gbnf-gate error: {stdin_err}", file=sys.stderr)
            return 2
        assert text is not None
        grammar = parse_gbnf(text, source_path="<stdin>", max_bytes=args.max_bytes)
        rep = analyze_grammar(
            grammar,
            raw_text=text,
            entry_rule=args.entry,
            ignore_rules=ignore_set,
            strict=args.strict,
            max_rules=args.max_rules,
            max_depth=args.max_depth,
        )
        files_checked = 1
        rules_total = rep.rules_total
        all_findings.extend(rep.findings)
    else:
        targets, disc_errors = _discover_gbnf_files(args.paths)
        if disc_errors:
            for err in disc_errors:
                print(f"gbnf-gate error: {err}", file=sys.stderr)
            return 2
        if not targets:
            print("gbnf-gate error: no .gbnf files found.", file=sys.stderr)
            return 2

        for fpath in targets:
            text, read_err = _read_text_safe(fpath, args.max_bytes)
            display_path = str(fpath).replace("\\", "/")
            if read_err is not None:
                all_findings.append(
                    Finding(
                        rule_id="GB004",
                        severity="error",
                        message=read_err,
                        file=display_path,
                        line=1,
                        col=1,
                    )
                )
                files_checked += 1
                continue
            assert text is not None
            grammar = parse_gbnf(text, source_path=display_path, max_bytes=args.max_bytes)
            rep = analyze_grammar(
                grammar,
                raw_text=text,
                entry_rule=args.entry,
                ignore_rules=ignore_set,
                strict=args.strict,
                max_rules=args.max_rules,
                max_depth=args.max_depth,
            )
            files_checked += 1
            rules_total += rep.rules_total
            all_findings.extend(rep.findings)

    report = LintReport(
        files_checked=files_checked,
        rules_total=rules_total,
        findings=all_findings,
    )

    output = format_report(report, args.format)
    if output:
        print(output)

    if args.sarif_out:
        sarif_path = Path(args.sarif_out)
        if sarif_path.is_symlink():
            print(
                f"gbnf-gate error: refusing to overwrite symlink at --sarif-out: {args.sarif_out}",
                file=sys.stderr,
            )
            return 2
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(format_sarif(report), encoding="utf-8")

    return 0 if report.passed else 1


def _cmd_sample(args: argparse.Namespace) -> int:
    if args.max_bytes <= 0 or args.max_chars <= 0 or args.max_depth < 1 or args.max_repeat < 0 or args.count < 0:
        print("gbnf-gate error: invalid numeric bound for sample.", file=sys.stderr)
        return 2
    if args.file == "-":
        text, stdin_err = _read_stdin_safe(args.max_bytes)
        if stdin_err is not None:
            print(f"gbnf-gate error: {stdin_err}", file=sys.stderr)
            return 2
        assert text is not None
        source_path = "<stdin>"
    else:
        p = Path(args.file)
        if not p.is_file():
            print(f"gbnf-gate error: file not found: {args.file}", file=sys.stderr)
            return 2
        text, read_err = _read_text_safe(p, args.max_bytes)
        if read_err is not None:
            print(f"gbnf-gate error: {read_err}", file=sys.stderr)
            return 2
        assert text is not None
        source_path = str(p)

    grammar = parse_gbnf(text, source_path=source_path, max_bytes=args.max_bytes)
    try:
        samples = generate_samples(
            grammar,
            count=args.count,
            entry_rule=args.entry,
            seed=args.seed,
            max_depth=args.max_depth,
            max_repeat=args.max_repeat,
            max_chars=args.max_chars,
        )
    except ValueError as exc:
        print(f"gbnf-gate error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps({"samples": samples}, indent=2, ensure_ascii=False))
    else:
        for idx, s in enumerate(samples, 1):
            if args.count > 1:
                print(f"--- sample {idx} ---")
            print(s)
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    base_p, target_p = Path(args.base), Path(args.target)
    for p in (base_p, target_p):
        if not p.is_file():
            print(f"gbnf-gate error: file not found: {p}", file=sys.stderr)
            return 2

    base_text, b_err = _read_text_safe(base_p, args.max_bytes)
    target_text, t_err = _read_text_safe(target_p, args.max_bytes)
    if b_err or t_err:
        print(f"gbnf-gate error: {b_err or t_err}", file=sys.stderr)
        return 2
    assert base_text is not None and target_text is not None

    base_g = parse_gbnf(base_text, source_path=str(base_p), max_bytes=args.max_bytes)
    target_g = parse_gbnf(target_text, source_path=str(target_p), max_bytes=args.max_bytes)
    diff = diff_grammars(base_g, target_g, entry_rule=args.entry)

    if args.format == "json":
        print(json.dumps(diff.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(format_diff_text(diff))

    if args.fail_on_breaking and diff.has_breaking:
        return 1
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(json.dumps(RULE_CATALOG, indent=2, ensure_ascii=False))
        return 0
    for rule_id, meta in sorted(RULE_CATALOG.items()):
        print(f"{rule_id} [{meta['severity'].upper():7s}] {meta['title']} — {meta['description']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gbnf-gate",
        description="Offline zero-dependency static linter, sampler, and differ for llama.cpp / XGrammar / vLLM GBNF grammars.",
    )
    parser.add_argument("--version", action="version", version=f"gbnf-gate {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # lint
    p_lint = sub.add_parser("lint", help="Lint one or more .gbnf files, directories, or stdin ('-').")
    p_lint.add_argument("paths", nargs="+", help="File(s), directory(ies), or '-' for stdin.")
    p_lint.add_argument(
        "--format",
        choices=("text", "json", "sarif", "github", "md"),
        default="text",
        help="Output format (default: text).",
    )
    p_lint.add_argument("--entry", default="root", help="Expected entry rule name (default: root).")
    p_lint.add_argument("--ignore", default="", help="Comma-separated rule IDs to ignore (e.g. GB011,GB012).")
    p_lint.add_argument("--strict", action="store_true", help="Treat warnings as errors.")
    p_lint.add_argument("--max-rules", type=int, default=None, help="Fail if rule count exceeds N.")
    p_lint.add_argument("--max-depth", type=int, default=None, help="Fail if nesting depth exceeds N.")
    p_lint.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help="Max file size in bytes.")
    p_lint.add_argument("--sarif-out", default=None, help="Also write SARIF 2.1.0 report to this file.")
    p_lint.set_defaults(func=_cmd_lint)

    # sample
    p_sample = sub.add_parser("sample", help="Generate deterministic sample strings from a GBNF grammar.")
    p_sample.add_argument("file", help="Path to .gbnf file or '-' for stdin.")
    p_sample.add_argument("--count", type=int, default=3, help="Number of samples (default: 3).")
    p_sample.add_argument("--seed", type=int, default=42, help="Deterministic PRNG seed (default: 42).")
    p_sample.add_argument("--entry", default="root", help="Entry rule name (default: root).")
    p_sample.add_argument("--max-depth", type=int, default=12, help="Max rule recursion depth (default: 12).")
    p_sample.add_argument("--max-repeat", type=int, default=3, help="Max extra repetitions (default: 3).")
    p_sample.add_argument("--max-chars", type=int, default=1024, help="Max output characters per sample.")
    p_sample.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help="Max file size in bytes.")
    p_sample.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    p_sample.set_defaults(func=_cmd_sample)

    # diff
    p_diff = sub.add_parser("diff", help="Structural AST diff between two GBNF files.")
    p_diff.add_argument("base", help="Base .gbnf file.")
    p_diff.add_argument("target", help="Target .gbnf file.")
    p_diff.add_argument("--entry", default="root", help="Entry rule name (default: root).")
    p_diff.add_argument("--fail-on-breaking", action="store_true", help="Exit 1 if breaking rule removals exist.")
    p_diff.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help="Max file size in bytes.")
    p_diff.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    p_diff.set_defaults(func=_cmd_diff)

    # rules
    p_rules = sub.add_parser("rules", help="List all built-in GBNF static analysis rules.")
    p_rules.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    p_rules.set_defaults(func=_cmd_rules)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
