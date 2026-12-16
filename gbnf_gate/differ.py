"""Structural AST diff engine for comparing two GBNF grammars."""

from __future__ import annotations

from dataclasses import dataclass, field

from .ast_nodes import (
    Alt,
    CharClass,
    Expr,
    Grammar,
    Literal,
    Repeat,
    RuleRef,
    Seq,
    SpecialToken,
)


def _canonical_expr(expr: Expr) -> str:
    """Serialize an AST node into a normalized whitespace-free string for diffing."""
    if isinstance(expr, Literal):
        return expr.raw
    if isinstance(expr, CharClass):
        return expr.raw
    if isinstance(expr, RuleRef):
        return expr.name
    if isinstance(expr, SpecialToken):
        return expr.raw
    if isinstance(expr, Repeat):
        inner = _canonical_expr(expr.expr)
        if isinstance(expr.expr, (Seq, Alt)):
            inner = f"({inner})"
        return f"{inner}{expr.operator}"
    if isinstance(expr, Seq):
        parts: list[str] = []
        for item in expr.items:
            s = _canonical_expr(item)
            if isinstance(item, Alt):
                s = f"({s})"
            parts.append(s)
        return " ".join(parts)
    if isinstance(expr, Alt):
        return " | ".join(_canonical_expr(b) for b in expr.branches)
    return ""


def _count_unbounded(expr: Expr) -> int:
    if isinstance(expr, Repeat):
        return (1 if expr.max_count is None else 0) + _count_unbounded(expr.expr)
    if isinstance(expr, Seq):
        return sum(_count_unbounded(i) for i in expr.items)
    if isinstance(expr, Alt):
        return sum(_count_unbounded(b) for b in expr.branches)
    return 0


@dataclass
class DiffReport:
    """Structured comparison between a base grammar and a target grammar."""

    added_rules: list[str] = field(default_factory=list)
    removed_rules: list[str] = field(default_factory=list)
    changed_rules: list[dict[str, str]] = field(default_factory=list)
    breaking_changes: list[str] = field(default_factory=list)
    risk_changes: list[str] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return bool(self.added_rules or self.removed_rules or self.changed_rules)

    @property
    def has_breaking(self) -> bool:
        return bool(self.breaking_changes)

    def to_dict(self) -> dict[str, object]:
        return {
            "has_changes": self.has_changes,
            "has_breaking": self.has_breaking,
            "added_rules": self.added_rules,
            "removed_rules": self.removed_rules,
            "changed_rules": self.changed_rules,
            "breaking_changes": self.breaking_changes,
            "risk_changes": self.risk_changes,
        }


def diff_grammars(base: Grammar, target: Grammar, entry_rule: str = "root") -> DiffReport:
    """Compare two parsed GBNF grammars structurally (ignoring comments & formatting)."""
    base_map = base.rule_map()
    target_map = target.rule_map()
    base_names = set(base_map.keys())
    target_names = set(target_map.keys())

    report = DiffReport(
        added_rules=sorted(target_names - base_names),
        removed_rules=sorted(base_names - target_names),
    )

    if entry_rule in base_names and entry_rule not in target_names:
        report.breaking_changes.append(f"Entry rule '{entry_rule}' was removed.")
    for removed in report.removed_rules:
        if removed != entry_rule:
            report.breaking_changes.append(f"Rule '{removed}' was removed.")

    for name in sorted(base_names & target_names):
        b_canon = _canonical_expr(base_map[name].expr)
        t_canon = _canonical_expr(target_map[name].expr)
        if b_canon != t_canon:
            report.changed_rules.append(
                {
                    "rule": name,
                    "before": b_canon,
                    "after": t_canon,
                }
            )
            b_unb = _count_unbounded(base_map[name].expr)
            t_unb = _count_unbounded(target_map[name].expr)
            if t_unb > b_unb:
                report.risk_changes.append(
                    f"Rule '{name}' introduced {t_unb - b_unb} new unbounded repetition(s)."
                )

    for added in report.added_rules:
        t_unb = _count_unbounded(target_map[added].expr)
        if t_unb > 0:
            report.risk_changes.append(
                f"New rule '{added}' contains {t_unb} unbounded repetition(s)."
            )

    return report
