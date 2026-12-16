"""gbnf-gate: Offline static linter, deterministic sampler, and structural differ for GBNF grammars."""

from .ast_nodes import (
    Alt,
    CharClass,
    CharRange,
    Finding,
    Grammar,
    LintReport,
    Literal,
    Repeat,
    Rule,
    RuleRef,
    Seq,
    Span,
    SpecialToken,
)
from .parser import parse_gbnf
from .analyzer import analyze_grammar, lint_text, RULE_CATALOG
from .sampler import generate_samples
from .differ import diff_grammars, DiffReport

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "Span",
    "Literal",
    "CharRange",
    "CharClass",
    "RuleRef",
    "SpecialToken",
    "Repeat",
    "Seq",
    "Alt",
    "Rule",
    "Grammar",
    "Finding",
    "LintReport",
    "RULE_CATALOG",
    "parse_gbnf",
    "analyze_grammar",
    "lint_text",
    "generate_samples",
    "diff_grammars",
    "DiffReport",
]
