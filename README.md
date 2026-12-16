# gbnf-gate

Offline, zero-dependency Python static linter, deterministic sample generator, structural AST differ, and GitHub Action for **llama.cpp**, **XGrammar**, and **vLLM** GBNF (`.gbnf`) grammars.

Catch left recursion, nullable infinite loops, non-productive rules, top-level newline boundary mistakes, runaway unbounded repetitions, and BiDi Trojan Source characters in CI — **before** your grammar crashes `llama_grammar_advance_stack()` in production.

## Why gbnf-gate?

GBNF grammars drive constrained decoding across local LLM runtimes (`llama.cpp`, `llama-server`, `vLLM`, `XGrammar`). Yet most teams only discover grammar bugs at inference time — when a subtle indirect left recursion, nullable cycle `(a?)*`, or bare top-level newline causes stack blowups or silent grammar rejection (see [ggml-org/llama.cpp#10321](https://github.com/ggml-org/llama.cpp/issues/10321)).

`gbnf-gate` runs completely offline with **zero external runtime dependencies** (Python 3.10+ standard library only) and integrates directly into GitHub Actions with SARIF 2.1.0 and workflow annotations.

## Installation

Install directly from GitHub (requires Python 3.10+):

```bash
pip install git+https://github.com/sniplayergamer-hash/gbnf-gate.git
```

Or run directly from a cloned checkout without installing:

```bash
git clone https://github.com/sniplayergamer-hash/gbnf-gate.git
cd gbnf-gate
python3 -m gbnf_gate.cli lint examples/
```

## Quick Start (Verified CLI Output)

### 1. Lint a directory of `.gbnf` files

```bash
gbnf-gate lint examples/
```

```text
gbnf-gate PASS — 3 file(s), 18 rule(s), 0 error(s), 0 warning(s).
```

### 2. Catch crashers from stdin (`-`)

```bash
printf 'root ::= expr\nexpr ::= expr "+" term | term\nterm ::= num\norphan ::= [^"]*\n' | gbnf-gate lint -
```

```text
<stdin>:2:1 [ERROR] GB007: Direct left recursion detected: expr -> expr.
  hint: Rewrite left recursion as right recursion or repetition (e.g. `expr ::= term ("+" term)*`).
<stdin>:3:10 [ERROR] GB002: Undefined rule reference 'num' in rule 'term'.
  hint: Define `num ::= ...`.
<stdin>:4:1 [WARNING] GB010: Unreachable rule 'orphan' is never referenced from 'root'.
  hint: Remove unused rule or reference it from an active production.
<stdin>:4:16 [WARNING] GB011: Unbounded repetition '*' on broad character class in rule 'orphan'.
  hint: Consider bounding length with `{0,256}` or `{1,128}` to prevent runaway LLM token generation.

gbnf-gate FAIL — 1 file(s), 4 rule(s), 2 error(s), 2 warning(s).
```

### 3. Generate deterministic sample strings (`sample`)

```bash
gbnf-gate sample examples/turkish_invoice.gbnf --count 2 --seed 7
```

```text
--- sample 1 ---
{"fatura_no":"MCL0611939004298","musteri":" Ğ","tutar":9,"para_birimi":"USD"}
--- sample 2 ---
{"fatura_no":"OLH1854822615991","musteri":"ş","tutar":4.57,"para_birimi":"USD"}
```

### 4. Structural AST diff (`diff`)

Compare two versions of a grammar while ignoring comments and formatting whitespace:

```bash
gbnf-gate diff old.gbnf new.gbnf --fail-on-breaking
```

## GitHub Action Usage

```yaml
- uses: sniplayergamer-hash/gbnf-gate@main
  with:
    paths: "grammars/"
    format: "github"
    strict: "true"
    sarif-out: "gbnf-gate.sarif"
```

Supported output formats: `text`, `json`, `sarif` (SARIF 2.1.0), `github` (escaped workflow annotations), and `md` (escaped Markdown summary table).

## Static Analysis Rules (`GB001–GB014`)

| Rule | Default Severity | What It Catches |
| :--- | :--- | :--- |
| `GB001` | `error` | Missing `root` (or `--entry`) entry rule |
| `GB002` | `error` | Undefined rule reference (with Levenshtein "did you mean" hint) |
| `GB003` | `error` | Duplicate rule definition |
| `GB004` | `error` | Syntax error, unclosed delimiter, non-ASCII rule name, or top-level newline boundary error |
| `GB005` | `error` | Empty character class (`[]`) or inverted range (`[z-a]`) |
| `GB006` | `error` | Invalid quantifier (`{5,2}`), excessive bound (`>10000`), or chained quantifier DoS |
| `GB007` | `error` | Direct or indirect left recursion (including behind nullable prefixes) |
| `GB008` | `error` | Nullable infinite cycle or unbounded repetition over a nullable expression (`(a?)*`) |
| `GB009` | `error` | Non-productive rule that can never derive a finite terminal string |
| `GB010` | `warning` | Unreachable / dead rule not reachable from `root` |
| `GB011` | `warning` | Unbounded `*`/`+` on broad character classes (`[^"]*`) — runaway token risk |
| `GB012` | `warning` | Uppercase / camelCase rule name (recommends llama.cpp kebab-case) |
| `GB013` | `error` | Invisible or BiDi Trojan Source Unicode control characters |
| `GB014` | `warning` | Potential hardcoded secret in grammar literals or comments (always redacted) |

## Comparison with Existing Tools

| Capability | `gbnf-gate` | `llama-gbnf-validator` (llama.cpp) | `@tabnas/gbnf` |
| :--- | :--- | :--- | :--- |
| Zero native C/C++ build required | Yes (pure Python 3.10+ stdlib) | No (requires compiling llama.cpp) | No (requires compiled C shared libs) |
| Static crash analysis (`GB007` left recursion, `GB008` nullable cycle, `GB009` non-productive) | Yes (14 rules) | No (runtime string accept/reject only) | No (string-matching parser only) |
| llama.cpp top-level newline rule boundaries | Enforced | Enforced | Ignored (accepts superset) |
| llama.cpp special tokens (`<think>`, `<[1000]>`, `!<[42]>`) | Supported | Supported | Rejected |
| Deterministic sample generation (`sample`) | Yes (`--seed`, bounded) | No | No |
| Structural AST diff (`diff`) | Yes (`--fail-on-breaking`) | No | No |
| SARIF 2.1.0 + GitHub Action | Yes (`action.yml`) | No | No |

## When to Use / When NOT to Use

- **Use `gbnf-gate` when** you maintain `.gbnf` files in Git repositories, want instant offline CI gating in Python or GitHub Actions, need to catch left recursion / nullable cycles / unbounded token-explosion traps before deployment, or want deterministic smoke-test samples and structural PR diffs.
- **Do NOT use `gbnf-gate` as a replacement for** runtime tokenizer-mask validation when you need to verify exact BPE token-ID alignment against a specific model's vocabulary — pair `gbnf-gate` in CI with your target `llama.cpp` / `XGrammar` / `vLLM` runtime integration test.

## Security & Hardening

- Linear-time `O(n)` parser with nesting depth cap (64), chained quantifier cap (prevents `RecursionError` DoS), NUL-byte rejection, and `--max-bytes` limits on both files and `stdin`.
- GitHub Action composite runner passes all inputs via `env:`, allowlists `--format`, blocks option-like flag smuggling in `paths`, and separates paths with `--`.
- `--sarif-out` refuses to clobber symlinks; directory scanning ignores symlinked files and cyclic symlink loops.
- `text`, `github`, and `md` formatters neutralize ANSI/OSC-52 control sequences, GitHub workflow command injection, and HTML/backtick breakout; `GB014` never prints matched secrets.

## License

MIT — see [LICENSE](LICENSE).
