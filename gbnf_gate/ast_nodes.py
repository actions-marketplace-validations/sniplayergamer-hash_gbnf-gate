"""AST node definitions and diagnostic report models for gbnf-gate."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Union


@dataclass(frozen=True)
class Span:
    """1-based line and column source location."""

    line: int
    col: int
    end_line: int | None = None
    end_col: int | None = None

    def to_dict(self) -> dict[str, int]:
        data = {"line": self.line, "col": self.col}
        if self.end_line is not None:
            data["end_line"] = self.end_line
        if self.end_col is not None:
            data["end_col"] = self.end_col
        return data


@dataclass(frozen=True)
class Literal:
    """Quoted string terminal, e.g. "hello"."""

    value: str
    raw: str
    span: Span


@dataclass(frozen=True)
class CharRange:
    """Single character or character range inside a character class."""

    start: int  # Unicode code point
    end: int  # Unicode code point (equal to start for single char)
    span: Span


@dataclass(frozen=True)
class CharClass:
    """Character class terminal, e.g. [a-z0-9] or [^"\\]."""

    negated: bool
    ranges: tuple[CharRange, ...]
    raw: str
    span: Span


@dataclass(frozen=True)
class RuleRef:
    """Reference to another non-terminal rule."""

    name: str
    span: Span


@dataclass(frozen=True)
class SpecialToken:
    """llama.cpp extended tokenizer token terminal, e.g. <think>, <[1000]>, !<[1000-1010]>."""

    raw: str
    negated: bool
    is_token_id: bool
    span: Span


@dataclass(frozen=True)
class Repeat:
    """Repetition quantifier applied to an inner expression."""

    expr: Expr
    min_count: int
    max_count: int | None  # None means unbounded (*, +, {m,})
    operator: str
    span: Span


@dataclass(frozen=True)
class Seq:
    """Ordered sequence of expressions (empty tuple represents epsilon / empty match)."""

    items: tuple[Expr, ...]
    span: Span


@dataclass(frozen=True)
class Alt:
    """Alternation of branches separated by |."""

    branches: tuple[Expr, ...]
    span: Span


Expr = Union[Literal, CharClass, RuleRef, SpecialToken, Repeat, Seq, Alt]


@dataclass(frozen=True)
class Rule:
    """Top-level GBNF production rule: name ::= expr."""

    name: str
    expr: Expr
    span: Span
    name_span: Span


@dataclass
class Finding:
    """Single diagnostic finding emitted by the parser or analyzer."""

    rule_id: str
    severity: str  # "error" | "warning" | "info"
    message: str
    file: str = "<stdin>"
    line: int = 1
    col: int = 1
    rule_name: str | None = None
    hint: str | None = None

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "col": self.col,
        }
        if self.rule_name is not None:
            out["rule_name"] = self.rule_name
        if self.hint is not None:
            out["hint"] = self.hint
        return out


@dataclass
class Grammar:
    """Parsed GBNF grammar container."""

    rules: list[Rule] = field(default_factory=list)
    comments: list[tuple[int, str]] = field(default_factory=list)
    parse_errors: list[Finding] = field(default_factory=list)
    source_path: str = "<stdin>"
    max_ast_depth: int = 0

    def rule_map(self) -> dict[str, Rule]:
        """Return first-definition mapping of rule names to Rule nodes."""
        mapping: dict[str, Rule] = {}
        for rule in self.rules:
            if rule.name not in mapping:
                mapping[rule.name] = rule
        return mapping


@dataclass
class LintReport:
    """Aggregated lint result across one or more grammar files."""

    files_checked: int
    rules_total: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "warning")

    @property
    def passed(self) -> bool:
        return self.error_count == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "files_checked": self.files_checked,
            "rules_total": self.rules_total,
            "errors": self.error_count,
            "warnings": self.warning_count,
            "findings": [f.to_dict() for f in self.findings],
        }
