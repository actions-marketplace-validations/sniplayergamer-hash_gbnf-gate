"""Deterministic bounded sample string generator for GBNF grammars.

Uses a shortest-derivation heuristic so recursive grammars (such as JSON or
arithmetic expressions) terminate cleanly within configured depth and length
caps without needing a compiled llama.cpp runtime.
"""

from __future__ import annotations

import random

from .ast_nodes import (
    Alt,
    CharClass,
    Expr,
    Grammar,
    Literal,
    Repeat,
    Rule,
    RuleRef,
    Seq,
    SpecialToken,
)

_PRINTABLE_ASCII = [chr(c) for c in range(32, 127)]


def _compute_min_heights(rule_map: dict[str, Rule]) -> dict[str, int]:
    """Compute minimum derivation height for each rule so recursion can unwind."""
    heights: dict[str, int] = {}
    INF = 10**9

    def expr_height(expr: Expr) -> int:
        if isinstance(expr, (Literal, CharClass, SpecialToken)):
            return 0
        if isinstance(expr, RuleRef):
            return heights.get(expr.name, INF)
        if isinstance(expr, Repeat):
            if expr.min_count == 0:
                return 0
            return expr_height(expr.expr)
        if isinstance(expr, Seq):
            if not expr.items:
                return 0
            vals = [expr_height(i) for i in expr.items]
            return max(vals) if all(v < INF for v in vals) else INF
        if isinstance(expr, Alt):
            vals = [expr_height(b) for b in expr.branches]
            return min(vals) if vals else INF
        return INF

    for _ in range(len(rule_map) + 2):
        changed = False
        for name, rule in rule_map.items():
            h = expr_height(rule.expr)
            if h < INF:
                cand = h + 1
                if cand < heights.get(name, INF):
                    heights[name] = cand
                    changed = True
        if not changed:
            break
    return heights


def _sample_char_class(node: CharClass, rng: random.Random) -> str:
    if not node.negated:
        if not node.ranges:
            return ""
        r = rng.choice(node.ranges)
        # Prefer printable character if range is huge
        lo, hi = r.start, r.end
        if hi - lo > 256:
            lo = max(lo, 32)
            hi = min(hi, 126) if hi >= 32 else hi
        if lo > hi:
            lo, hi = r.start, r.end
        return chr(rng.randint(lo, hi))

    # Negated class: pick from safe printable ASCII not in excluded ranges
    excluded = node.ranges
    candidates = [
        ch
        for ch in _PRINTABLE_ASCII
        if not any(r.start <= ord(ch) <= r.end for r in excluded)
    ]
    if candidates:
        return rng.choice(candidates)
    return "x"


def generate_samples(
    grammar: Grammar,
    count: int = 3,
    entry_rule: str = "root",
    seed: int = 42,
    max_depth: int = 12,
    max_repeat: int = 3,
    max_chars: int = 1024,
) -> list[str]:
    """Generate `count` deterministic sample strings conforming to the GBNF AST."""
    rule_map = grammar.rule_map()
    if entry_rule not in rule_map:
        raise ValueError(f"Entry rule '{entry_rule}' not found in grammar.")

    heights = _compute_min_heights(rule_map)
    rng = random.Random(seed)
    INF = 10**9

    def expr_height(expr: Expr) -> int:
        if isinstance(expr, (Literal, CharClass, SpecialToken)):
            return 0
        if isinstance(expr, RuleRef):
            return heights.get(expr.name, INF)
        if isinstance(expr, Repeat):
            return 0 if expr.min_count == 0 else expr_height(expr.expr)
        if isinstance(expr, Seq):
            return max((expr_height(i) for i in expr.items), default=0)
        if isinstance(expr, Alt):
            return min((expr_height(b) for b in expr.branches), default=INF)
        return INF

    def gen(expr: Expr, depth: int, buf: list[str], total_len: list[int]) -> None:
        if total_len[0] >= max_chars:
            return

        if isinstance(expr, Literal):
            buf.append(expr.value)
            total_len[0] += len(expr.value)
            return

        if isinstance(expr, CharClass):
            ch = _sample_char_class(expr, rng)
            buf.append(ch)
            total_len[0] += len(ch)
            return

        if isinstance(expr, SpecialToken):
            buf.append(expr.raw)
            total_len[0] += len(expr.raw)
            return

        if isinstance(expr, RuleRef):
            target = rule_map.get(expr.name)
            if target is None:
                return
            if depth >= max_depth:
                return
            gen(target.expr, depth + 1, buf, total_len)
            return

        if isinstance(expr, Seq):
            for item in expr.items:
                if total_len[0] >= max_chars:
                    break
                gen(item, depth, buf, total_len)
            return

        if isinstance(expr, Alt):
            if not expr.branches:
                return
            if depth >= max_depth - 2:
                # Pick shortest terminating branch to unwind recursion cleanly
                ranked = sorted(expr.branches, key=expr_height)
                min_h = expr_height(ranked[0])
                shortest = [b for b in ranked if expr_height(b) == min_h]
                branch = rng.choice(shortest)
            else:
                productive_branches = [b for b in expr.branches if expr_height(b) < INF]
                branch = rng.choice(productive_branches or list(expr.branches))
            gen(branch, depth, buf, total_len)
            return

        if isinstance(expr, Repeat):
            lo = expr.min_count
            if depth >= max_depth - 2:
                reps = lo
            else:
                hi = min(expr.max_count, lo + max_repeat) if expr.max_count is not None else lo + max_repeat
                hi = max(lo, hi)
                reps = rng.randint(lo, hi)
            for _ in range(reps):
                if total_len[0] >= max_chars:
                    break
                gen(expr.expr, depth, buf, total_len)

    samples: list[str] = []
    for _ in range(max(0, count)):
        buf: list[str] = []
        total_len = [0]
        gen(rule_map[entry_rule].expr, 0, buf, total_len)
        samples.append("".join(buf)[:max_chars])
    return samples
