"""Linear-time GBNF parser implementing llama.cpp / XGrammar / vLLM GBNF syntax.

Key fidelity features:
- Enforces llama.cpp top-level newline rule boundaries (newlines inside `(...)`
  or immediately after `|` continue the rule; bare top-level newlines terminate
  the current rule so missing `::=` errors are caught rather than silently merged).
- Supports llama.cpp special tokenizer terminals: `<token>`, `<|im_end|>`,
  `<[1000]>`, `<[1000,1005-1010]>`, and negated `!<[1000]>`.
- Supports string & char-class escapes: \\n, \\r, \\t, \\", \\\\, \\xHH, \\uHHHH, \\UHHHHHHHH.
- Strict O(n) scanning with recursion depth cap (no catastrophic regex backtracking).
"""

from __future__ import annotations

from dataclasses import dataclass

from .ast_nodes import (
    Alt,
    CharClass,
    CharRange,
    Expr,
    Finding,
    Grammar,
    Literal,
    Repeat,
    Rule,
    RuleRef,
    Seq,
    Span,
    SpecialToken,
)

MAX_PARSE_DEPTH = 64
MAX_QUANTIFIER_BOUND = 10_000
DEFAULT_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB


@dataclass
class _Parser:
    text: str
    source_path: str
    pos: int = 0
    line: int = 1
    col: int = 1
    depth: int = 0
    max_depth_seen: int = 0

    def __post_init__(self) -> None:
        self.length = len(self.text)
        self.errors: list[Finding] = []
        self.comments: list[tuple[int, str]] = []

    def eof(self) -> bool:
        return self.pos >= self.length

    def peek(self, offset: int = 0) -> str:
        idx = self.pos + offset
        if idx >= self.length:
            return ""
        return self.text[idx]

    def advance(self, count: int = 1) -> str:
        out_chars: list[str] = []
        for _ in range(count):
            if self.pos >= self.length:
                break
            ch = self.text[self.pos]
            self.pos += 1
            if ch == "\n":
                self.line += 1
                self.col = 1
            else:
                self.col += 1
            out_chars.append(ch)
        return "".join(out_chars)

    def add_error(
        self,
        rule_id: str,
        message: str,
        line: int | None = None,
        col: int | None = None,
        hint: str | None = None,
        severity: str = "error",
    ) -> None:
        self.errors.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                message=message,
                file=self.source_path,
                line=line if line is not None else self.line,
                col=col if col is not None else self.col,
                hint=hint,
            )
        )

    def skip_ws(self, allow_newline: bool) -> None:
        """Skip spaces, tabs, comments, and optionally newlines."""
        while not self.eof():
            ch = self.peek()
            if ch in (" ", "\t", "\r"):
                self.advance()
            elif ch == "#":
                start_line = self.line
                start = self.pos
                while not self.eof() and self.peek() != "\n":
                    self.advance()
                self.comments.append((start_line, self.text[start : self.pos]))
            elif ch == "\n" and allow_newline:
                self.advance()
            else:
                break

    def skip_to_next_line(self) -> None:
        while not self.eof() and self.peek() != "\n":
            self.advance()
        if not self.eof() and self.peek() == "\n":
            self.advance()

    @staticmethod
    def _is_ident_char(ch: str) -> bool:
        return bool(ch) and ch.isascii() and (ch.isalnum() or ch in ("-", "_"))

    def _parse_ident(self) -> tuple[str, Span]:
        start_line, start_col = self.line, self.col
        start = self.pos
        while not self.eof() and self._is_ident_char(self.peek()):
            self.advance()
        return self.text[start : self.pos], Span(start_line, start_col, self.line, self.col)

    def _peek_is_new_rule_after_newlines(self) -> bool:
        """Check if skipping whitespace/newlines/comments leads to `ident ::=`."""
        saved_pos, saved_line, saved_col = self.pos, self.line, self.col
        saved_comments_len = len(self.comments)
        try:
            self.skip_ws(allow_newline=True)
            if self.eof():
                return True
            ch = self.peek()
            if not self._is_ident_char(ch):
                return False
            while not self.eof() and self._is_ident_char(self.peek()):
                self.advance()
            while not self.eof() and self.peek() in (" ", "\t", "\r"):
                self.advance()
            return self.text[self.pos : self.pos + 3] == "::="
        finally:
            self.pos, self.line, self.col = saved_pos, saved_line, saved_col
            del self.comments[saved_comments_len:]

    def _peek_next_non_ws_after_newlines(self) -> str:
        """Peek the first non-whitespace, non-comment character across newlines."""
        idx = self.pos
        while idx < self.length:
            ch = self.text[idx]
            if ch in (" ", "\t", "\r", "\n"):
                idx += 1
            elif ch == "#":
                while idx < self.length and self.text[idx] != "\n":
                    idx += 1
            else:
                return ch
        return ""

    def parse_grammar(self) -> Grammar:
        rules: list[Rule] = []
        self.skip_ws(allow_newline=True)

        while not self.eof():
            rule_start_line, rule_start_col = self.line, self.col
            ch = self.peek()
            if not self._is_ident_char(ch):
                self.add_error(
                    "GB004",
                    f"Unexpected character {ch!r} at start of rule; expected rule name.",
                    hint="Every top-level GBNF rule must start with `<name> ::= <expression>`.",
                )
                self.skip_to_next_line()
                self.skip_ws(allow_newline=True)
                continue

            name, name_span = self._parse_ident()
            self.skip_ws(allow_newline=False)

            if self.text[self.pos : self.pos + 3] != "::=":
                self.add_error(
                    "GB004",
                    f"Expected '::=' after rule name '{name}'.",
                    hint="In llama.cpp GBNF, bare top-level newlines end a rule; wrap multi-line rules in `(...)` or end lines with `|`.",
                )
                self.skip_to_next_line()
                self.skip_ws(allow_newline=True)
                continue

            self.advance(3)
            self.skip_ws(allow_newline=False)
            if self.peek() == "\n" and not self._peek_is_new_rule_after_newlines():
                self.skip_ws(allow_newline=True)
            expr = self._parse_alt(in_group=False)
            rule_end_line, rule_end_col = self.line, self.col
            rules.append(
                Rule(
                    name=name,
                    expr=expr,
                    span=Span(rule_start_line, rule_start_col, rule_end_line, rule_end_col),
                    name_span=name_span,
                )
            )
            self.skip_ws(allow_newline=True)

        return Grammar(
            rules=rules,
            comments=self.comments,
            parse_errors=self.errors,
            source_path=self.source_path,
            max_ast_depth=self.max_depth_seen,
        )

    def _parse_alt(self, in_group: bool) -> Expr:
        start_line, start_col = self.line, self.col
        branches: list[Expr] = [self._parse_seq(in_group=in_group)]

        while True:
            self.skip_ws(allow_newline=in_group)
            if self.peek() == "|":
                self.advance()
                # llama.cpp allows a newline immediately after `|`
                self.skip_ws(allow_newline=True)
                branches.append(self._parse_seq(in_group=in_group))
                continue

            # Outside groups, allow leading `|` on the next line as continuation
            if not in_group and self.peek() == "\n":
                if self._peek_next_non_ws_after_newlines() == "|":
                    self.skip_ws(allow_newline=True)
                    self.advance()  # consume '|'
                    self.skip_ws(allow_newline=True)
                    branches.append(self._parse_seq(in_group=in_group))
                    continue
            break

        if len(branches) == 1:
            return branches[0]
        return Alt(
            branches=tuple(branches),
            span=Span(start_line, start_col, self.line, self.col),
        )

    def _parse_seq(self, in_group: bool) -> Expr:
        start_line, start_col = self.line, self.col
        items: list[Expr] = []

        while not self.eof():
            self.skip_ws(allow_newline=in_group)
            if self.eof():
                break
            ch = self.peek()
            if ch == "|":
                break
            if ch == ")":
                if in_group:
                    break
                self.add_error("GB004", "Unmatched closing parenthesis ')'.")
                self.advance()
                continue
            if ch == "\n" and not in_group:
                break

            atom = self._parse_atom()
            if atom is None:
                break
            atom = self._parse_quantifiers(atom)
            items.append(atom)

        if len(items) == 1:
            return items[0]
        return Seq(
            items=tuple(items),
            span=Span(start_line, start_col, self.line, self.col),
        )

    def _parse_atom(self) -> Expr | None:
        ch = self.peek()
        if not ch:
            return None

        if ch == '"':
            return self._parse_literal()
        if ch == "[":
            return self._parse_char_class()
        if ch == "(":
            return self._parse_group()
        if ch == "<" or (ch == "!" and self.peek(1) == "<"):
            return self._parse_special_token()
        if self._is_ident_char(ch):
            name, span = self._parse_ident()
            return RuleRef(name=name, span=span)

        self.add_error(
            "GB004",
            f"Unexpected character {ch!r} in grammar expression.",
            hint="Use quotes for literals (e.g. \"...\"), brackets for char classes ([a-z]), or parentheses for groups.",
        )
        self.advance()
        return None

    def _parse_escape(self, context: str) -> str:
        """Parse backslash escape sequence starting AFTER the backslash."""
        if self.eof():
            self.add_error("GB004", f"Unterminated escape sequence in {context}.")
            return ""
        esc = self.advance()
        simple = {
            "n": "\n",
            "r": "\r",
            "t": "\t",
            '"': '"',
            "\\": "\\",
            "]": "]",
            "[": "[",
            "-": "-",
            "'": "'",
            "0": "\0",
        }
        if esc in simple:
            return simple[esc]
        if esc in ("x", "u", "U"):
            width = {"x": 2, "u": 4, "U": 8}[esc]
            hex_start_line, hex_start_col = self.line, self.col
            digits = ""
            for _ in range(width):
                c = self.peek()
                if c and c in "0123456789abcdefABCDEF":
                    digits += self.advance()
                else:
                    break
            if len(digits) != width:
                self.add_error(
                    "GB004",
                    f"Invalid \\{esc} escape sequence in {context}: expected {width} hex digits, got {len(digits)}.",
                    line=hex_start_line,
                    col=hex_start_col,
                )
                return ""
            codepoint = int(digits, 16)
            if codepoint > 0x10FFFF:
                self.add_error(
                    "GB004",
                    f"Unicode escape \\{esc}{digits} exceeds maximum code point U+10FFFF.",
                    line=hex_start_line,
                    col=hex_start_col,
                )
                return ""
            return chr(codepoint)
        # Unknown escape: keep character literally as llama.cpp does for escaped punctuation
        return esc

    def _parse_literal(self) -> Literal:
        start_line, start_col = self.line, self.col
        raw_start = self.pos
        self.advance()  # opening '"'
        chars: list[str] = []
        closed = False
        while not self.eof():
            ch = self.peek()
            if ch == '"':
                self.advance()
                closed = True
                break
            if ch == "\n":
                self.add_error(
                    "GB004",
                    "Unclosed string literal before end of line.",
                    line=start_line,
                    col=start_col,
                    hint="Use \\n for a literal newline inside quotes.",
                )
                break
            if ch == "\\":
                self.advance()
                chars.append(self._parse_escape("string literal"))
            else:
                chars.append(self.advance())
        if not closed and self.eof():
            self.add_error(
                "GB004",
                "Unclosed string literal at end of file.",
                line=start_line,
                col=start_col,
            )
        return Literal(
            value="".join(chars),
            raw=self.text[raw_start : self.pos],
            span=Span(start_line, start_col, self.line, self.col),
        )

    def _parse_char_class(self) -> CharClass:
        start_line, start_col = self.line, self.col
        raw_start = self.pos
        self.advance()  # opening '['
        negated = False
        if self.peek() == "^":
            negated = True
            self.advance()

        ranges: list[CharRange] = []
        closed = False
        while not self.eof():
            ch = self.peek()
            if ch == "]":
                self.advance()
                closed = True
                break
            if ch == "\n":
                self.add_error(
                    "GB004",
                    "Unclosed character class '[' before end of line.",
                    line=start_line,
                    col=start_col,
                    hint="Use \\n inside character classes instead of a raw newline.",
                )
                break

            item_line, item_col = self.line, self.col
            if ch == "\\":
                self.advance()
                c1 = self._parse_escape("character class")
            else:
                c1 = self.advance()

            if not c1:
                continue

            # Check range `a-z` (only when '-' is followed by a non-']' char)
            if self.peek() == "-" and self.peek(1) not in ("", "]", "\n"):
                self.advance()  # consume '-'
                if self.peek() == "\\":
                    self.advance()
                    c2 = self._parse_escape("character class range")
                else:
                    c2 = self.advance()
                if c2:
                    o1, o2 = ord(c1[0]), ord(c2[0])
                    if o1 > o2:
                        self.add_error(
                            "GB005",
                            f"Inverted character range '[{c1}-{c2}]' (U+{o1:04X} > U+{o2:04X}).",
                            line=item_line,
                            col=item_col,
                            hint=f"Swap the bounds to '[{c2}-{c1}]' or escape '-' as '\\-'.",
                        )
                    ranges.append(
                        CharRange(
                            start=min(o1, o2),
                            end=max(o1, o2),
                            span=Span(item_line, item_col, self.line, self.col),
                        )
                    )
            else:
                o1 = ord(c1[0])
                ranges.append(
                    CharRange(
                        start=o1,
                        end=o1,
                        span=Span(item_line, item_col, self.line, self.col),
                    )
                )

        if not closed and self.eof():
            self.add_error(
                "GB004",
                "Unclosed character class '[' at end of file.",
                line=start_line,
                col=start_col,
            )

        if closed and not ranges:
            self.add_error(
                "GB005",
                "Empty character class '[]' matches nothing."
                if not negated
                else "Empty negated character class '[^]' is invalid.",
                line=start_line,
                col=start_col,
            )

        return CharClass(
            negated=negated,
            ranges=tuple(ranges),
            raw=self.text[raw_start : self.pos],
            span=Span(start_line, start_col, self.line, self.col),
        )

    def _parse_group(self) -> Expr:
        start_line, start_col = self.line, self.col
        self.advance()  # consume '('
        self.depth += 1
        if self.depth > self.max_depth_seen:
            self.max_depth_seen = self.depth

        if self.depth > MAX_PARSE_DEPTH:
            self.add_error(
                "GB004",
                f"Maximum parenthesized nesting depth ({MAX_PARSE_DEPTH}) exceeded.",
                line=start_line,
                col=start_col,
                hint="Refactor deeply nested groups into separate named rules.",
            )
            self.depth -= 1
            return Seq(items=(), span=Span(start_line, start_col, self.line, self.col))

        inner = self._parse_alt(in_group=True)
        self.skip_ws(allow_newline=True)
        if self.peek() == ")":
            self.advance()
        else:
            self.add_error(
                "GB004",
                "Unclosed group '(' — expected matching ')'.",
                line=start_line,
                col=start_col,
            )
        self.depth -= 1
        return inner

    def _parse_special_token(self) -> SpecialToken:
        """Parse llama.cpp special token terminal: <think>, <|im_end|>, <[1000]>, !<[1000-1010]>."""
        start_line, start_col = self.line, self.col
        raw_start = self.pos
        negated = False
        if self.peek() == "!":
            negated = True
            self.advance()
        self.advance()  # consume '<'

        is_token_id = self.peek() == "["
        closed = False
        if is_token_id:
            self.advance()  # consume '['
            while not self.eof() and self.peek() not in ("]", "\n"):
                self.advance()
            if self.peek() == "]":
                self.advance()
            if self.peek() == ">":
                self.advance()
                closed = True
        else:
            while not self.eof() and self.peek() not in (">", "\n"):
                self.advance()
            if self.peek() == ">":
                self.advance()
                closed = True

        raw = self.text[raw_start : self.pos]
        if not closed:
            self.add_error(
                "GB004",
                f"Unclosed special token terminal '{raw}'.",
                line=start_line,
                col=start_col,
                hint="Special tokens must be closed with `>` (e.g. `<think>` or `<[1000]>`).",
            )
        elif is_token_id:
            inner = raw[3:-2] if negated else raw[2:-2]
            if not inner or not all(c in "0123456789,- " for c in inner):
                self.add_error(
                    "GB004",
                    f"Invalid token ID specification in '{raw}'.",
                    line=start_line,
                    col=start_col,
                    hint="Use integer IDs or ranges like `<[1000]>` or `<[1000,1005-1010]>`.",
                )
        else:
            inner = raw[2:-1] if negated else raw[1:-1]
            if not inner:
                self.add_error(
                    "GB004",
                    f"Empty special token terminal '{raw}'.",
                    line=start_line,
                    col=start_col,
                )

        return SpecialToken(
            raw=raw,
            negated=negated,
            is_token_id=is_token_id,
            span=Span(start_line, start_col, self.line, self.col),
        )

    def _parse_quantifiers(self, expr: Expr) -> Expr:
        """Parse postfix quantifiers (*, +, ?, {m,n}) with anti-DoS chain cap."""
        chain = 0
        reported_chain = False
        while not self.eof():
            ch = self.peek()
            if ch not in ("*", "+", "?", "{"):
                break
            q_line, q_col = self.line, self.col
            chain += 1
            if chain > 2:
                if not reported_chain:
                    self.add_error(
                        "GB006",
                        "Excessive chained postfix quantifiers on a single expression.",
                        line=q_line,
                        col=q_col,
                        hint="Simplify redundant stacked quantifiers into a single quantifier.",
                    )
                    reported_chain = True
                # Consume the extra quantifier safely without deepening the AST
                if ch == "{":
                    self._parse_brace_quantifier(expr)
                else:
                    self.advance()
                continue
            if ch == "*":
                self.advance()
                expr = Repeat(expr, 0, None, "*", Span(q_line, q_col, self.line, self.col))
            elif ch == "+":
                self.advance()
                expr = Repeat(expr, 1, None, "+", Span(q_line, q_col, self.line, self.col))
            elif ch == "?":
                self.advance()
                expr = Repeat(expr, 0, 1, "?", Span(q_line, q_col, self.line, self.col))
            elif ch == "{":
                expr = self._parse_brace_quantifier(expr)
        return expr

    def _parse_brace_quantifier(self, expr: Expr) -> Expr:
        start_line, start_col = self.line, self.col
        raw_start = self.pos
        self.advance()  # consume '{'
        content = ""
        closed = False
        while not self.eof():
            c = self.peek()
            if c == "}":
                self.advance()
                closed = True
                break
            if c == "\n":
                break
            content += self.advance()
        raw = self.text[raw_start : self.pos]

        if not closed:
            self.add_error(
                "GB006",
                f"Unclosed repetition quantifier '{raw}'.",
                line=start_line,
                col=start_col,
            )
            return expr

        parts = [p.strip() for p in content.split(",")]
        if len(parts) not in (1, 2) or not parts[0].isdigit():
            self.add_error(
                "GB006",
                f"Invalid repetition quantifier '{raw}'.",
                line=start_line,
                col=start_col,
                hint="Use `{m}`, `{m,}`, or `{m,n}` with non-negative integers.",
            )
            return expr

        min_val = int(parts[0])
        if len(parts) == 1:
            max_val: int | None = min_val
        elif parts[1] == "":
            max_val = None
        elif parts[1].isdigit():
            max_val = int(parts[1])
        else:
            self.add_error(
                "GB006",
                f"Invalid upper bound in quantifier '{raw}'.",
                line=start_line,
                col=start_col,
            )
            return expr

        if max_val is not None and min_val > max_val:
            self.add_error(
                "GB006",
                f"Invalid quantifier '{raw}': minimum ({min_val}) exceeds maximum ({max_val}).",
                line=start_line,
                col=start_col,
                hint=f"Swap bounds to '{{{max_val},{min_val}}}'.",
            )
            return expr

        if min_val > MAX_QUANTIFIER_BOUND or (max_val is not None and max_val > MAX_QUANTIFIER_BOUND):
            self.add_error(
                "GB006",
                f"Excessive quantifier bound '{raw}' exceeds safe limit ({MAX_QUANTIFIER_BOUND}).",
                line=start_line,
                col=start_col,
                hint="Very large repetition bounds cause massive grammar state expansion in llama.cpp.",
            )

        return Repeat(
            expr=expr,
            min_count=min_val,
            max_count=max_val,
            operator=raw,
            span=Span(start_line, start_col, self.line, self.col),
        )


def parse_gbnf(
    text: str,
    source_path: str = "<stdin>",
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> Grammar:
    """Parse a GBNF grammar string into an AST with syntax findings."""
    raw_size = len(text.encode("utf-8", errors="replace"))
    if raw_size > max_bytes:
        return Grammar(
            source_path=source_path,
            parse_errors=[
                Finding(
                    rule_id="GB004",
                    severity="error",
                    message=f"Grammar size ({raw_size} bytes) exceeds limit ({max_bytes} bytes).",
                    file=source_path,
                    line=1,
                    col=1,
                    hint="Increase --max-bytes if you intentionally process oversized grammars.",
                )
            ],
        )

    if "\x00" in text:
        return Grammar(
            source_path=source_path,
            parse_errors=[
                Finding(
                    rule_id="GB004",
                    severity="error",
                    message="Binary data (NUL byte) detected; expected UTF-8 GBNF text.",
                    file=source_path,
                    line=1,
                    col=1,
                )
            ],
        )

    # Strip leading UTF-8 BOM if present
    if text.startswith("\ufeff"):
        text = text[1:]

    parser = _Parser(text=text, source_path=source_path)
    return parser.parse_grammar()
