# Changelog

## 0.3.0

- Added `UNJUSTIFIED_TEST_MUTATION` rule via on-the-fly AST-hash linking (`src/astgate/analysis/linking.py`), flagging test assertion edits when directly called local production symbols keep an identical normalized AST body hash (with transitive production guardrails and zero lockfiles).
- Added zero-copy normalized AST body hashing (`compute_normalized_body_hash` in `src/astgate/parser/python_hybrid.py`), ignoring docstrings, comments, type comments, and formatting without deep-copying AST nodes.
- Added in-memory 1-hop helper resolution (`diff_sources` in `src/astgate/analysis/assertions.py`) so CI git-range and `audit` modes isolate `before` and `after` helper snapshots instead of reading `HEAD` from disk.
- Added `[rules.severity]` per-rule overrides (`"off"`, `"warn"`, `"block"`) in `.astgate/policy.toml` (`src/astgate/governance/policy.py`), and elevated `UNJUSTIFIED_TEST_MUTATION` in `critical` zones.
- Extended `AssertionMetric`, `SymbolNode`, `Violation`, and `RULE_CATALOG` with backward-compatible defaults (`assertion_fingerprints`, `body_hash`, `UNJUSTIFIED_TEST_MUTATION`), plus 15 unit/integration tests.
- Fixed two real-world false positives from 7-repository audits (`try / except: pass / else:` validation probes and `importlib.metadata.` / `importlib.resources.` boundary mocks), with regression tests (`66` tests total).
- Added `.pre-commit-hooks.yaml`, root composite `action.yml`, and `.github/ISSUE_TEMPLATE/false_positive.yml`.

## 0.2.0

- Added `.astgate/policy.toml` risk zones (`critical`, `standard`, `flexible`) and per-rule disable support via stdlib `tomllib`.
- Added `.astgate/scope.json` task path enforcement and `astgate scope set|show|clear` subcommands (`OUT_OF_SCOPE`).
- Added four structural rules: `SUT_MOCKED`, `GUARD_REMOVED`, `DEAD_CODE_INJECTION`, and `SHADOW_DEPENDENCY` (plus 8 benchmark fixtures).
- Added OASIS SARIF 2.1.0 output via `astgate check --format sarif`.
- Added a stdlib-only stdio MCP JSON-RPC 2.0 server via `astgate mcp`.
- Added lightweight TypeScript/JavaScript structural checks for `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, and `.cjs` diffs.
- Fixed Windows `git rev-parse --show-toplevel` resolution when MSYS2/Cygwin `git` returns POSIX paths by falling back to `--show-cdup`.

## 0.1.0

- Initial release with Python `ast` + `tokenize` diff analysis, 40 labeled benchmark fixtures, out-of-workspace Circuit Breaker, asymmetric human/agent formatters, and `check`, `audit`, `init`, and `hook` CLI commands.
