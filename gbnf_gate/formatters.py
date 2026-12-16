"""Output formatters for gbnf-gate: text, json, sarif (2.1.0), github, and md."""

from __future__ import annotations

import json

from .analyzer import RULE_CATALOG
from .ast_nodes import Finding, LintReport
from .differ import DiffReport

__TOOL_VERSION__ = "0.1.0"
__SARIF_SCHEMA__ = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
)


def _escape_gh_data(value: str) -> str:
    """Escape GitHub Actions workflow command message data (prevents command injection)."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_gh_prop(value: str) -> str:
    """Escape GitHub Actions workflow command property values."""
    return (
        _escape_gh_data(value)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _sanitize_terminal(text: str) -> str:
    """Neutralize ANSI/C0 control sequences before printing to a terminal."""
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp == 0x1B:
            out.append("\\x1b")
        elif cp < 0x20 or cp == 0x7F:
            out.append(f"\\x{cp:02x}")
        else:
            out.append(ch)
    return "".join(out)


def format_text(report: LintReport) -> str:
    lines: list[str] = []
    for f in report.findings:
        sev = f.severity.upper()
        loc = f"{_sanitize_terminal(f.file)}:{f.line}:{f.col}"
        lines.append(f"{loc} [{sev}] {f.rule_id}: {_sanitize_terminal(f.message)}")
        if f.hint:
            lines.append(f"  hint: {_sanitize_terminal(f.hint)}")
    status = "PASS" if report.passed else "FAIL"
    summary = (
        f"gbnf-gate {status} — {report.files_checked} file(s), "
        f"{report.rules_total} rule(s), {report.error_count} error(s), "
        f"{report.warning_count} warning(s)."
    )
    if lines:
        lines.append("")
    lines.append(summary)
    return "\n".join(lines)


def format_json(report: LintReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def format_github(report: LintReport) -> str:
    lines: list[str] = []
    for f in report.findings:
        cmd = "error" if f.severity == "error" else "warning"
        file_prop = _escape_gh_prop(f.file)
        title_prop = _escape_gh_prop(f"gbnf-gate {f.rule_id}")
        msg = _escape_gh_data(f"{f.message}" + (f" ({f.hint})" if f.hint else ""))
        lines.append(
            f"::{cmd} file={file_prop},line={f.line},col={f.col},title={title_prop}::{msg}"
        )
    return "\n".join(lines)


def format_sarif(report: LintReport) -> str:
    rules_meta = []
    for rule_id, meta in sorted(RULE_CATALOG.items()):
        level = "error" if meta["severity"] == "error" else "warning"
        rules_meta.append(
            {
                "id": rule_id,
                "name": meta["title"],
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["description"]},
                "defaultConfiguration": {"level": level},
            }
        )

    results = []
    for f in report.findings:
        level = "error" if f.severity == "error" else "warning"
        text = f.message + (f" Hint: {f.hint}" if f.hint else "")
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level,
                "message": {"text": text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file.replace("\\", "/")},
                            "region": {
                                "startLine": max(1, f.line),
                                "startColumn": max(1, f.col),
                            },
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": __SARIF_SCHEMA__,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "gbnf-gate",
                        "version": __TOOL_VERSION__,
                        "informationUri": "https://github.com/sniplayergamer-hash/gbnf-gate",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def _md_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("`", "\\`")
        .replace("|", "\\|")
        .replace("\n", " ")
        .replace("\r", "")
    )


def format_md(report: LintReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"### gbnf-gate: {status}",
        "",
        f"- Files checked: **{report.files_checked}**",
        f"- Rules parsed: **{report.rules_total}**",
        f"- Errors: **{report.error_count}** | Warnings: **{report.warning_count}**",
    ]
    if report.findings:
        lines.extend(
            [
                "",
                "| File | Line | Rule | Severity | Message |",
                "| :--- | ---: | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings:
            lines.append(
                f"| `{_md_escape(f.file)}` | {f.line} | `{f.rule_id}` | {f.severity} | {_md_escape(f.message)} |"
            )
    return "\n".join(lines)


def format_report(report: LintReport, fmt: str) -> str:
    if fmt == "text":
        return format_text(report)
    if fmt == "json":
        return format_json(report)
    if fmt == "sarif":
        return format_sarif(report)
    if fmt == "github":
        return format_github(report)
    if fmt == "md":
        return format_md(report)
    raise ValueError(f"Unsupported format: {fmt}")


def format_diff_text(diff: DiffReport) -> str:
    lines: list[str] = []
    if not diff.has_changes:
        return "No structural grammar differences detected."
    if diff.added_rules:
        lines.append("Added rules: " + ", ".join(diff.added_rules))
    if diff.removed_rules:
        lines.append("Removed rules: " + ", ".join(diff.removed_rules))
    if diff.changed_rules:
        lines.append("Changed rules:")
        for ch in diff.changed_rules:
            lines.append(f"  ~ {ch['rule']}:")
            lines.append(f"    - {ch['before']}")
            lines.append(f"    + {ch['after']}")
    if diff.breaking_changes:
        lines.append("Breaking changes:")
        for b in diff.breaking_changes:
            lines.append(f"  ! {b}")
    if diff.risk_changes:
        lines.append("Risk changes:")
        for r in diff.risk_changes:
            lines.append(f"  * {r}")
    return "\n".join(lines)
