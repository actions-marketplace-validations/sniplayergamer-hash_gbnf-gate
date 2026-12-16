"""Static analysis rules (GB001-GB014) for GBNF grammars.

Catches runtime crashers and footguns before deploying GBNF grammars to
llama.cpp, XGrammar, or vLLM:
- GB001: Missing entry rule (`root`)
- GB002: Undefined rule reference (with Levenshtein suggestion)
- GB003: Duplicate rule definition
- GB004: Syntax error / top-level newline boundary violation
- GB005: Invalid or inverted character class range
- GB006: Invalid or excessive repetition quantifier
- GB007: Direct or indirect left recursion (llama.cpp stack blowup)
- GB008: Nullable cycle or repetition of nullable expression (infinite loop)
- GB009: Non-productive rule (cannot derive any finite terminal string)
- GB010: Unreachable / dead rule
- GB011: Unbounded repetition / token-explosion risk
- GB012: Non-lowercase / camelCase rule name compatibility warning
- GB013: Invisible / BiDi Trojan Source Unicode characters
- GB014: Potential hardcoded secret in grammar literals or comments (redacted)
"""

from __future__ import annotations

import re
from collections import deque

from .ast_nodes import (
    Alt,
    CharClass,
    Expr,
    Finding,
    Grammar,
    LintReport,
    Literal,
    Repeat,
    Rule,
    RuleRef,
    Seq,
    SpecialToken,
)
from .parser import DEFAULT_MAX_BYTES, parse_gbnf

RULE_CATALOG: dict[str, dict[str, str]] = {
    "GB001": {
        "severity": "error",
        "title": "Missing entry rule",
        "description": "Grammar must define a 'root' entry rule (or the configured --entry rule).",
    },
    "GB002": {
        "severity": "error",
        "title": "Undefined rule reference",
        "description": "A rule references a non-terminal that is never defined in the grammar.",
    },
    "GB003": {
        "severity": "error",
        "title": "Duplicate rule definition",
        "description": "The same non-terminal name is defined more than once.",
    },
    "GB004": {
        "severity": "error",
        "title": "Syntax error",
        "description": "Malformed GBNF syntax, unclosed delimiter, or top-level newline rule boundary error.",
    },
    "GB005": {
        "severity": "error",
        "title": "Invalid character class",
        "description": "Empty character class or inverted character range such as [z-a].",
    },
    "GB006": {
        "severity": "error",
        "title": "Invalid quantifier",
        "description": "Malformed repetition quantifier, min > max, or excessive repetition bound.",
    },
    "GB007": {
        "severity": "error",
        "title": "Left recursion",
        "description": "Direct or indirect left recursion causes stack overflow / infinite recursion in llama.cpp.",
    },
    "GB008": {
        "severity": "error",
        "title": "Nullable infinite cycle",
        "description": "A cycle of nullable rules or repetition over a nullable expression can spin without consuming tokens.",
    },
    "GB009": {
        "severity": "error",
        "title": "Non-productive rule",
        "description": "Rule has no finite terminal derivation path and can never terminate.",
    },
    "GB010": {
        "severity": "warning",
        "title": "Unreachable rule",
        "description": "Defined rule is never reachable from the entry rule.",
    },
    "GB011": {
        "severity": "warning",
        "title": "Unbounded repetition risk",
        "description": "Unbounded * or + repetition on broad character classes can trigger runaway LLM token generation.",
    },
    "GB012": {
        "severity": "warning",
        "title": "Non-lowercase rule name",
        "description": "Uppercase / camelCase rule names conflict with llama.cpp GBNF conventions and historical parser quirks.",
    },
    "GB013": {
        "severity": "error",
        "title": "Trojan Source / invisible Unicode",
        "description": "BiDi override or zero-width invisible characters detected in grammar source.",
    },
    "GB014": {
        "severity": "warning",
        "title": "Potential hardcoded secret",
        "description": "High-confidence API key or bearer token pattern found inside grammar literals or comments.",
    },
}

_BIDI_AND_INVISIBLE = frozenset(
    {
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x200D,  # ZERO WIDTH JOINER
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,  # LRE
        0x202B,  # RLE
        0x202C,  # PDF
        0x202D,  # LRO
        0x202E,  # RLO
        0x2066,  # LRI
        0x2067,  # RLI
        0x2068,  # FSI
        0x2069,  # PDI
        0xFEFF,  # BOM / ZWNBSP (mid-file)
    }
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI-style API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("GitHub personal access token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Bearer token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{24,}\b")),
)


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _closest_rule(name: str, candidates: set[str]) -> str | None:
    best: str | None = None
    best_dist = 3  # max edit distance 2
    for cand in sorted(candidates):
        d = _levenshtein(name.lower(), cand.lower())
        if d < best_dist:
            best_dist = d
            best = cand
    return best


def _walk_refs(expr: Expr) -> list[RuleRef]:
    refs: list[RuleRef] = []
    stack: list[Expr] = [expr]
    while stack:
        node = stack.pop()
        if isinstance(node, RuleRef):
            refs.append(node)
        elif isinstance(node, Repeat):
            stack.append(node.expr)
        elif isinstance(node, Seq):
            stack.extend(reversed(node.items))
        elif isinstance(node, Alt):
            stack.extend(reversed(node.branches))
    return refs


def _expr_nullable(expr: Expr, nullable_rules: set[str]) -> bool:
    if isinstance(expr, Literal):
        return len(expr.value) == 0
    if isinstance(expr, (CharClass, SpecialToken)):
        return False
    if isinstance(expr, RuleRef):
        return expr.name in nullable_rules
    if isinstance(expr, Repeat):
        return expr.min_count == 0 or _expr_nullable(expr.expr, nullable_rules)
    if isinstance(expr, Seq):
        return all(_expr_nullable(item, nullable_rules) for item in expr.items)
    if isinstance(expr, Alt):
        return any(_expr_nullable(branch, nullable_rules) for branch in expr.branches)
    return False


def _compute_nullable_rules(rule_map: dict[str, Rule]) -> set[str]:
    nullable: set[str] = set()
    changed = True
    while changed:
        changed = False
        for name, rule in rule_map.items():
            if name not in nullable and _expr_nullable(rule.expr, nullable):
                nullable.add(name)
                changed = True
    return nullable


def _expr_productive(expr: Expr, productive_rules: set[str], defined_names: set[str]) -> bool:
    if isinstance(expr, Literal):
        return True
    if isinstance(expr, CharClass):
        return bool(expr.ranges) or expr.negated
    if isinstance(expr, SpecialToken):
        return True
    if isinstance(expr, RuleRef):
        # Undefined refs already emit GB002; avoid cascading GB009 noise on typos.
        if expr.name not in defined_names:
            return True
        return expr.name in productive_rules
    if isinstance(expr, Repeat):
        if expr.min_count == 0:
            return True
        return _expr_productive(expr.expr, productive_rules, defined_names)
    if isinstance(expr, Seq):
        return all(_expr_productive(item, productive_rules, defined_names) for item in expr.items)
    if isinstance(expr, Alt):
        return any(_expr_productive(branch, productive_rules, defined_names) for branch in expr.branches)
    return False


def _compute_productive_rules(rule_map: dict[str, Rule]) -> set[str]:
    defined_names = set(rule_map.keys())
    productive: set[str] = set()
    changed = True
    while changed:
        changed = False
        for name, rule in rule_map.items():
            if name not in productive and _expr_productive(rule.expr, productive, defined_names):
                productive.add(name)
                changed = True
    return productive


def _leftmost_refs(expr: Expr, nullable_rules: set[str]) -> set[str]:
    """Return rule names that can appear in the leftmost derivation position of expr."""
    if isinstance(expr, RuleRef):
        return {expr.name}
    if isinstance(expr, (Literal, CharClass, SpecialToken)):
        return set()
    if isinstance(expr, Repeat):
        return _leftmost_refs(expr.expr, nullable_rules)
    if isinstance(expr, Alt):
        out: set[str] = set()
        for branch in expr.branches:
            out.update(_leftmost_refs(branch, nullable_rules))
        return out
    if isinstance(expr, Seq):
        out = set()
        for item in expr.items:
            out.update(_leftmost_refs(item, nullable_rules))
            if not _expr_nullable(item, nullable_rules):
                break
        return out
    return set()


def _nullable_unit_edges(expr: Expr, nullable_rules: set[str]) -> set[str]:
    """Return rule names that can be derived with zero consumed tokens on both sides."""
    if isinstance(expr, RuleRef):
        return {expr.name}
    if isinstance(expr, Repeat):
        return _nullable_unit_edges(expr.expr, nullable_rules)
    if isinstance(expr, Alt):
        out: set[str] = set()
        for branch in expr.branches:
            out.update(_nullable_unit_edges(branch, nullable_rules))
        return out
    if isinstance(expr, Seq):
        out = set()
        for idx, item in enumerate(expr.items):
            others_nullable = all(
                _expr_nullable(other, nullable_rules)
                for j, other in enumerate(expr.items)
                if j != idx
            )
            if others_nullable:
                out.update(_nullable_unit_edges(item, nullable_rules))
        return out
    return set()


def _find_cycle_from(start: str, adj: dict[str, set[str]]) -> list[str] | None:
    """BFS to find shortest cycle returning to `start`."""
    queue: deque[tuple[str, list[str]]] = deque()
    visited: set[str] = set()
    for nxt in sorted(adj.get(start, ())):
        if nxt == start:
            return [start, start]
        queue.append((nxt, [start, nxt]))
        visited.add(nxt)
    while queue:
        node, path = queue.popleft()
        for nxt in sorted(adj.get(node, ())):
            if nxt == start:
                return path + [start]
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, path + [nxt]))
    return None


def _is_broad_char_class(node: Expr) -> bool:
    """Check if an expression is a broad negated class like [^"] or large range."""
    if isinstance(node, CharClass):
        if node.negated:
            return True
        total_chars = sum(r.end - r.start + 1 for r in node.ranges)
        return total_chars >= 26
    if isinstance(node, Alt):
        return any(_is_broad_char_class(b) for b in node.branches)
    if isinstance(node, Seq):
        return any(_is_broad_char_class(i) for i in node.items)
    return False


def _scan_unicode_trojan(text: str, source_path: str) -> list[Finding]:
    findings: list[Finding] = []
    # Skip index 0 BOM (valid UTF-8 file header)
    for line_no, line_text in enumerate(text.splitlines(), 1):
        for col_no, ch in enumerate(line_text, 1):
            cp = ord(ch)
            if cp == 0xFEFF and line_no == 1 and col_no == 1:
                continue
            if cp in _BIDI_AND_INVISIBLE:
                findings.append(
                    Finding(
                        rule_id="GB013",
                        severity="error",
                        message=f"Invisible or BiDi control character U+{cp:04X} detected.",
                        file=source_path,
                        line=line_no,
                        col=col_no,
                        hint="Remove hidden Unicode control characters or use explicit \\uXXXX escapes.",
                    )
                )
    return findings


def _scan_secrets(grammar: Grammar) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    def check_text(value: str, line: int, col: int, rule_name: str | None) -> None:
        for label, pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                key = (line, label)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        rule_id="GB014",
                        severity="warning",
                        message=f"Potential hardcoded secret ({label}) detected [REDACTED].",
                        file=grammar.source_path,
                        line=line,
                        col=col,
                        rule_name=rule_name,
                        hint="Never embed live credentials or API keys in GBNF grammar files.",
                    )
                )

    for line_no, comment_text in grammar.comments:
        check_text(comment_text, line_no, 1, None)

    for rule in grammar.rules:
        stack: list[Expr] = [rule.expr]
        while stack:
            node = stack.pop()
            if isinstance(node, Literal):
                check_text(node.value, node.span.line, node.span.col, rule.name)
            elif isinstance(node, Repeat):
                stack.append(node.expr)
            elif isinstance(node, Seq):
                stack.extend(node.items)
            elif isinstance(node, Alt):
                stack.extend(node.branches)

    return findings


def analyze_grammar(
    grammar: Grammar,
    raw_text: str = "",
    entry_rule: str = "root",
    ignore_rules: set[str] | None = None,
    strict: bool = False,
    max_rules: int | None = None,
    max_depth: int | None = None,
) -> LintReport:
    """Run all static analysis rules (GB001-GB014) against a parsed Grammar."""
    ignored = {r.upper() for r in (ignore_rules or set())}
    findings: list[Finding] = list(grammar.parse_errors)

    # GB013: Trojan Source / invisible Unicode
    if raw_text:
        findings.extend(_scan_unicode_trojan(raw_text, grammar.source_path))

    # GB003: Duplicate rule definitions
    seen_rules: dict[str, Rule] = {}
    for rule in grammar.rules:
        if rule.name in seen_rules:
            first = seen_rules[rule.name]
            findings.append(
                Finding(
                    rule_id="GB003",
                    severity="error",
                    message=f"Duplicate rule '{rule.name}' (first defined at line {first.span.line}).",
                    file=grammar.source_path,
                    line=rule.name_span.line,
                    col=rule.name_span.col,
                    rule_name=rule.name,
                    hint="Merge duplicate definitions into a single rule using `|` alternation.",
                )
            )
        else:
            seen_rules[rule.name] = rule

    defined_names = set(seen_rules.keys())

    # GB001: Missing entry rule
    if entry_rule not in defined_names:
        findings.append(
            Finding(
                rule_id="GB001",
                severity="error",
                message=f"Missing entry rule '{entry_rule}'.",
                file=grammar.source_path,
                line=1,
                col=1,
                hint=f"Define `{entry_rule} ::= ...` or pass `--entry <rule>`.",
            )
        )

    # GB002: Undefined rule references & build dependency graph
    ref_graph: dict[str, set[str]] = {name: set() for name in defined_names}
    for rule in grammar.rules:
        for ref in _walk_refs(rule.expr):
            if ref.name not in defined_names:
                suggestion = _closest_rule(ref.name, defined_names)
                hint = f"Did you mean '{suggestion}'?" if suggestion else f"Define `{ref.name} ::= ...`."
                findings.append(
                    Finding(
                        rule_id="GB002",
                        severity="error",
                        message=f"Undefined rule reference '{ref.name}' in rule '{rule.name}'.",
                        file=grammar.source_path,
                        line=ref.span.line,
                        col=ref.span.col,
                        rule_name=rule.name,
                        hint=hint,
                    )
                )
            elif rule.name in ref_graph:
                ref_graph[rule.name].add(ref.name)

    # GB012: Non-lowercase / camelCase rule names
    for name, rule in seen_rules.items():
        if any(ch.isupper() for ch in name):
            kebab = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", name).lower()
            findings.append(
                Finding(
                    rule_id="GB012",
                    severity="warning",
                    message=f"Rule name '{name}' contains uppercase characters.",
                    file=grammar.source_path,
                    line=rule.name_span.line,
                    col=rule.name_span.col,
                    rule_name=name,
                    hint=f"Prefer lowercase kebab-case like '{kebab}' for llama.cpp compatibility.",
                )
            )

    # Compute nullable & productive sets
    nullable_rules = _compute_nullable_rules(seen_rules)
    productive_rules = _compute_productive_rules(seen_rules)

    # GB007: Direct & indirect left recursion
    left_adj: dict[str, set[str]] = {
        name: _leftmost_refs(rule.expr, nullable_rules) & defined_names
        for name, rule in seen_rules.items()
    }
    reported_lr_cycles: set[frozenset[str]] = set()
    for name, rule in seen_rules.items():
        cycle = _find_cycle_from(name, left_adj)
        if cycle:
            cycle_key = frozenset(cycle)
            if cycle_key not in reported_lr_cycles:
                reported_lr_cycles.add(cycle_key)
                kind = "Direct" if len(cycle) == 2 else "Indirect"
                findings.append(
                    Finding(
                        rule_id="GB007",
                        severity="error",
                        message=f"{kind} left recursion detected: {' -> '.join(cycle)}.",
                        file=grammar.source_path,
                        line=rule.span.line,
                        col=rule.span.col,
                        rule_name=name,
                        hint="Rewrite left recursion as right recursion or repetition (e.g. `expr ::= term (\"+\" term)*`).",
                    )
                )

    # GB008: Nullable infinite cycles & repetition over nullable expression
    unit_adj: dict[str, set[str]] = {
        name: _nullable_unit_edges(rule.expr, nullable_rules) & defined_names
        for name, rule in seen_rules.items()
    }
    reported_null_cycles: set[frozenset[str]] = set()
    for name, rule in seen_rules.items():
        cycle = _find_cycle_from(name, unit_adj)
        if cycle:
            cycle_key = frozenset(cycle)
            if cycle_key not in reported_null_cycles:
                reported_null_cycles.add(cycle_key)
                findings.append(
                    Finding(
                        rule_id="GB008",
                        severity="error",
                        message=f"Nullable infinite cycle detected: {' -> '.join(cycle)}.",
                        file=grammar.source_path,
                        line=rule.span.line,
                        col=rule.span.col,
                        rule_name=name,
                        hint="Ensure every cycle consumes at least one non-empty terminal.",
                    )
                )

    # Check Repeat(* / + / {m,}) wrapping a nullable inner expression (GB008)
    # and unbounded repetition on broad char classes (GB011)
    for name, rule in seen_rules.items():
        stack: list[Expr] = [rule.expr]
        while stack:
            node = stack.pop()
            if isinstance(node, Repeat):
                if node.max_count is None and _expr_nullable(node.expr, nullable_rules):
                    findings.append(
                        Finding(
                            rule_id="GB008",
                            severity="error",
                            message=f"Unbounded repetition '{node.operator}' applied to a nullable expression in rule '{name}'.",
                            file=grammar.source_path,
                            line=node.span.line,
                            col=node.span.col,
                            rule_name=name,
                            hint="Remove inner `?`/`*` or empty branch before applying unbounded repetition.",
                        )
                    )
                elif node.max_count is None and _is_broad_char_class(node.expr):
                    findings.append(
                        Finding(
                            rule_id="GB011",
                            severity="warning",
                            message=f"Unbounded repetition '{node.operator}' on broad character class in rule '{name}'.",
                            file=grammar.source_path,
                            line=node.span.line,
                            col=node.span.col,
                            rule_name=name,
                            hint="Consider bounding length with `{0,256}` or `{1,128}` to prevent runaway LLM token generation.",
                        )
                    )
                stack.append(node.expr)
            elif isinstance(node, Seq):
                stack.extend(node.items)
            elif isinstance(node, Alt):
                stack.extend(node.branches)

    # GB009: Non-productive rules
    for name, rule in seen_rules.items():
        if name not in productive_rules:
            findings.append(
                Finding(
                    rule_id="GB009",
                    severity="error",
                    message=f"Non-productive rule '{name}' can never derive a finite terminal string.",
                    file=grammar.source_path,
                    line=rule.span.line,
                    col=rule.span.col,
                    rule_name=name,
                    hint="Add a terminating base case branch or fix undefined/cyclic references.",
                )
            )

    # GB010: Unreachable / dead rules
    if entry_rule in defined_names:
        reachable: set[str] = set()
        queue: deque[str] = deque([entry_rule])
        while queue:
            cur = queue.popleft()
            if cur in reachable:
                continue
            reachable.add(cur)
            for nxt in ref_graph.get(cur, ()):
                if nxt not in reachable:
                    queue.append(nxt)
        for name, rule in seen_rules.items():
            if name not in reachable:
                findings.append(
                    Finding(
                        rule_id="GB010",
                        severity="warning",
                        message=f"Unreachable rule '{name}' is never referenced from '{entry_rule}'.",
                        file=grammar.source_path,
                        line=rule.name_span.line,
                        col=rule.name_span.col,
                        rule_name=name,
                        hint="Remove unused rule or reference it from an active production.",
                    )
                )

    # GB014: Potential hardcoded secrets
    findings.extend(_scan_secrets(grammar))

    # Optional policy checks
    if max_rules is not None and len(seen_rules) > max_rules:
        findings.append(
            Finding(
                rule_id="GB011",
                severity="error",
                message=f"Grammar defines {len(seen_rules)} rules, exceeding --max-rules={max_rules}.",
                file=grammar.source_path,
                line=1,
                col=1,
            )
        )
    if max_depth is not None and grammar.max_ast_depth > max_depth:
        findings.append(
            Finding(
                rule_id="GB011",
                severity="error",
                message=f"Grammar nesting depth ({grammar.max_ast_depth}) exceeds --max-depth={max_depth}.",
                file=grammar.source_path,
                line=1,
                col=1,
            )
        )

    # Filter ignored rules and apply --strict
    filtered: list[Finding] = []
    for f in findings:
        if f.rule_id.upper() in ignored:
            continue
        if strict and f.severity == "warning":
            f = Finding(
                rule_id=f.rule_id,
                severity="error",
                message=f.message,
                file=f.file,
                line=f.line,
                col=f.col,
                rule_name=f.rule_name,
                hint=f.hint,
            )
        filtered.append(f)

    filtered.sort(key=lambda f: (f.file, f.line, f.col, f.rule_id))
    return LintReport(files_checked=1, rules_total=len(seen_rules), findings=filtered)


def lint_text(
    text: str,
    source_path: str = "<stdin>",
    entry_rule: str = "root",
    ignore_rules: set[str] | None = None,
    strict: bool = False,
    max_rules: int | None = None,
    max_depth: int | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> LintReport:
    """Convenience helper: parse and analyze a GBNF string in one call."""
    grammar = parse_gbnf(text, source_path=source_path, max_bytes=max_bytes)
    return analyze_grammar(
        grammar,
        raw_text=text,
        entry_rule=entry_rule,
        ignore_rules=ignore_rules,
        strict=strict,
        max_rules=max_rules,
        max_depth=max_depth,
    )
