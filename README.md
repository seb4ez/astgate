# AstGate

[![PyPI](https://img.shields.io/pypi/v/astgate?color=007ec6)](https://pypi.org/project/astgate/)
[![CI](https://img.shields.io/github/actions/workflow/status/seb4ez/astgate/ci.yml?branch=main&label=CI)](https://github.com/seb4ez/astgate/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)
![Dependencies Zero](https://img.shields.io/badge/dependencies-zero-44cc11)
[![License MIT](https://img.shields.io/badge/license-MIT-dfb317)](LICENSE)

Structural diff gate for Python and TypeScript/JavaScript repositories, built strictly on the Python 3.11+ standard library.

Try it on any local git repository in one command:

```bash
uvx astgate audit --commits 50
```

![AstGate terminal demo](https://raw.githubusercontent.com/seb4ez/astgate/main/assets/astgate-demo.gif)

AstGate compares a base state against a working tree or target commit to catch coding-agent shortcuts before a turn ends or a PR merges: deleted tests, tautological assertions, swallowed exceptions, added type suppressions, removed guards, undeclared dependencies, and `--no-verify` hook bypasses. Zero runtime dependencies.

## Why It Exists

Coding agents often pass failing checks by editing around the failure instead of fixing the bug. AstGate blocks those structural shortcuts in milliseconds and keeps retry state outside the repository (`~/.cache/astgate/`, with a `tempfile.gettempdir()` fallback) so an agent cannot clear its own retry counter. After three consecutive blocks on the same symbol, `astgate hook stop` returns `ESCALATE_TO_HUMAN` and stops automatic retries.

```text
$ astgate check --mode strict
ASTGATE [BLOCK] 2 violation(s) found (14 ms)
  1. [BLOCK] CONTRACT_BROKEN src/auth/tokens.py:1
     Symbol: src/auth/tokens.py::verify_token
     Delta:  public symbol removed or demoted: verify_token
     Action: Restore the public symbol or add an 'Allow-Contract-Change:' trailer to approve the breaking API change.
     Escape: pass --allow-contract-changes locally or add an 'Allow-Contract-Change: <reason>' trailer to the commit message or PR body.
  2. [BLOCK] TEST_WEAKENED tests/auth/test_tokens.py:4
     Symbol: tests/auth/test_tokens.py::TestTokenExpiry.test_rejects_expired_token
     Delta:  non-tautological assertions decreased (2 -> 0)
     Action: Restore the removed assertions or replace tautologies with meaningful behavioral checks.
```

In `--format agent` and hook `stderr` JSON, AstGate strips `--allow-contract-changes` and `Allow-Contract-Change:` instructions so coding agents cannot use human escape hatches.

## Structural Rules

| Rule ID | Default | Strict | What It Catches |
| :--- | :--- | :--- | :--- |
| `TEST_WEAKENED` | block | block | Deleted tests, fewer assertions, tautologies (`assert True`), Level 3 downgrades, added `skip`/`xfail` |
| `CONDITIONAL_ASSERT` | block | block | Assertions newly wrapped inside `if`, `try`, or `match` blocks |
| `SWALLOWED_EXCEPTION` | block | block | New `except` or `catch` blocks with only `pass`, `...`, `continue`, `return None`, or log/print calls |
| `TYPE_EVASION` | block (TS `any`-only: warn) | block | Added `# type: ignore`, `# noqa`, `# pyright: ignore`, `@ts-ignore`, `eslint-disable`, or `Any`/`any` |
| `CONTRACT_BROKEN` | warn | block | Removed public symbols, public-to-private demotions, signature changes, or dropped `__all__` exports |
| `SUT_MOCKED` | block | block | Tests newly patching or mocking internal units under test instead of external I/O boundaries |
| `GUARD_REMOVED` | block | block | Deleted validation or early-raise guard clauses in non-test code |
| `DEAD_CODE_INJECTION` | block | block | Unreachable statements after `return`/`raise`/`break`/`continue` or constant-false branches |
| `SHADOW_DEPENDENCY` | block | block | Undeclared third-party imports (against `pyproject.toml`/`requirements*.txt`) or runtime `pip install` calls |
| `OUT_OF_SCOPE` | block | block | Modified files outside patterns pinned in `.astgate/scope.json` |
| `UNJUSTIFIED_TEST_MUTATION` | warn | block | Test assertions mutated while linked local production symbols have unchanged AST body hashes |
| `HOOK_BYPASS` | block | block | `git commit --no-verify`/`-n`, `.git/hooks/` writes, or edits to `.claude/`, `.codex/`, `.astgate/`, or workflows |
| `SYNTAX_INCOMPLETE` | block | block | Unparseable Python target files (short-circuits cleanly to prevent false symbol-deletion cascades) |

## Language Parity (Python vs. TypeScript / JavaScript)

Python files are parsed with the standard library `ast` and `tokenize` modules. TypeScript and JavaScript files use a zero-dependency lexical and structural parser (`src/astgate/parser/ts_js.py`).

| Rule ID | Python | TypeScript / JavaScript | Notes |
| :--- | :--- | :--- | :--- |
| `TEST_WEAKENED` | Full AST | Structural | Tracks `expect`/`expectTypeOf`, `it`/`test` block counts, `.skip`/`.only`, and tautologies in TS/JS |
| `TYPE_EVASION` | Full AST + Tokens | Structural | Exempts `@ts-expect-error` and `any` in TS tests; `any`-only in TS prod warns in `default` and blocks in `strict`; directives block everywhere |
| `CONTRACT_BROKEN` | Full AST | Structural | Tracks `export` declarations, generics `<T>`, balanced params, and `export [type] { ... }` re-exports |
| `SWALLOWED_EXCEPTION` | Full AST | Structural | Flags empty/silent `except`, broad `contextlib.suppress`, and empty `catch (e) {}` blocks |
| `CONDITIONAL_ASSERT` | Full AST | Not supported | Requires full control-flow AST scoping |
| `SUT_MOCKED` | Full AST | Not supported | Includes `conftest.py` `@pytest.fixture` and `patch(target=...)` in Python |
| `GUARD_REMOVED` | Full AST | Not supported | Includes early-raise guards and security decorators in Python |
| `DEAD_CODE_INJECTION` | Full AST | Not supported | Python control-flow AST only |
| `SHADOW_DEPENDENCY` | Full AST | Not supported | Checks Python imports against `pyproject.toml` / `requirements*.txt` |
| `UNJUSTIFIED_TEST_MUTATION` | Full AST (2-hop) | Not supported | In-memory AST body hashing and 2-hop `__init__.py` re-exports in Python |
| `OUT_OF_SCOPE` / `HOOK_BYPASS` | Full | Full | Language-agnostic path and tool-input enforcement |

## Installation

Official PyPI package: [pypi.org/project/astgate](https://pypi.org/project/astgate/). Requires Python 3.11 or newer.

```bash
uvx astgate audit --commits 50
# or install globally:
pip install astgate
```

Or install from source in editable mode:

```bash
pip install -e .
```

Or run directly from source without installing:

```bash
PYTHONPATH=src python3 -m astgate --help
```

## Live Demo

Run the self-contained demo script to watch AstGate block `--no-verify`, `assert True`, and `except: pass` inside an isolated temporary git repository:

```bash
PYTHONPATH=src python3 examples/demo.py
PYTHONPATH=src python3 examples/real_workflow_demo.py
```

## Quick Start

Audit recent commit history (read-only, always exits `0`):

```bash
astgate audit --commits 50
astgate audit --commits 50 --format markdown
```

Wire hooks for Claude Code, OpenAI Codex CLI, and GitHub Actions:

```bash
astgate init --target claude
astgate init --target codex
astgate init --target github
astgate init --target all
```

Check working-tree changes against `HEAD`:

```bash
astgate check
astgate check --mode strict
astgate check --mode strict --allow-contract-changes
```

Export OASIS SARIF 2.1.0 for CI or check a pull request commit range:

```bash
astgate check --mode strict --base origin/main --target HEAD --format sarif
```

Pin allowed file scope for a task:

```bash
astgate scope set "src/auth/**" "tests/auth/**"
astgate scope show
astgate scope clear
```

Run the stdlib stdio MCP server (`astgate_check`, `astgate_audit`, `astgate_explain_rule`):

```bash
astgate mcp
```

Example MCP client entry:

```json
{
  "mcpServers": {
    "astgate": {
      "command": "uvx",
      "args": ["astgate", "mcp"]
    }
  }
}
```

### Glama MCP Directory

AstGate is listed on [Glama](https://glama.ai/mcp/servers/seb4ez/astgate), where you can browse the server's tools, check its quality score, and test it online with [MCP Inspector](https://glama.ai/mcp/inspector).

Use the GitHub Action in `.github/workflows/astgate.yml`:

```yaml
- uses: seb4ez/astgate@v0.4.2
  with:
    mode: strict
```

Use the `pre-commit` hook in `.pre-commit-config.yaml`:

```yaml
- repo: https://github.com/seb4ez/astgate
  rev: v0.4.2
  hooks:
    - id: astgate-check
```

## Policy Configuration

Add `.astgate/policy.toml` to assign path risk zones or disable non-critical rules:

```toml
[zones]
critical = ["src/auth/**", "src/billing/**"]
flexible = ["scripts/**", "examples/**"]

[rules]
disabled = ["DEAD_CODE_INJECTION"]

[rules.severity]
UNJUSTIFIED_TEST_MUTATION = "block"
```

Files matching `critical` enforce `CONTRACT_BROKEN` and `UNJUSTIFIED_TEST_MUTATION` as `block` even in `--mode default`. Files matching `flexible` downgrade non-syntax findings to `warn`. `[rules.severity]` overrides any non-critical rule to `"off"`, `"warn"`, or `"block"`.

## Known Limits

- Static structural checks complement your test suite and CI, and do not replace running them. Runtime-only regressions still require executing tests.
- Indirect or metaprogrammed calls (such as `getattr`, dynamic dispatch, or factory indirection) cannot always be resolved statically and fall back safely without raising false alarms.
- Cross-file 2-hop re-export linking (`UNJUSTIFIED_TEST_MUTATION`) stays at `warn` in `default` mode so legitimate multi-file refactors are not blocked.
- TypeScript and JavaScript analysis uses a zero-dependency structural parser rather than a full TypeScript compiler AST, so control-flow rules such as `CONDITIONAL_ASSERT` and `GUARD_REMOVED` apply to Python only.

## Offline Tests

All 102 unit tests run offline without third-party packages, including our internal 54-fixture suite (`28/28` sabotage fixtures detected and `26/26` legitimate refactors passed cleanly). Because static AST checks inspect diff structure rather than runtime behavior, treat these fixture results as regression bounds alongside your normal test suite and CI:

```bash
PYTHONPATH=src python3 -W error -m unittest discover -s tests -v
```

## License

MIT
