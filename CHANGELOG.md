# Changelog

## 0.4.2 - 2026-12-19

### Changed
- Added MCP server `instructions`, tool `title` and read-only `annotations`, `additionalProperties: false`, parameter `description` fields, and `rule_id` enum values derived from `RULE_CATALOG` in `src/astgate/integrations/mcp_server.py`.
- Switched `README.md` demo GIF link to an absolute `raw.githubusercontent.com` URL so it renders on both GitHub and PyPI.
- Updated `pyproject.toml` license metadata to SPDX format (`license = "MIT"`, `license-files = ["LICENSE"]`).

## 0.4.1 - 2026-12-17

### Changed
- Consolidated duplicate per-file TypeScript/JavaScript `TEST_WEAKENED` alerts when both test block counts and non-tautological assertions drop in the same file.
- Downgraded TypeScript `any`-only `TYPE_EVASION` findings (`: any` / `as any` without explicit suppression directives) to `warn` in `default` mode while keeping `block` in `strict` mode and keeping `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, and production `@ts-expect-error` as `block` in both modes.
- Added a `Known Limits` section and grounded benchmark counts (`28/28` sabotage fixtures, `26/26` legitimate refactors) to `README.md`.

### Added
- Realistic red-team and daily-workflow regression suite (`tests/test_realistic_agent_shortcuts.py`, 11 tests).
- Self-contained three-scenario workflow demo (`examples/real_workflow_demo.py`).

## 0.4.0 - 2026-12-17

### Added
- Self-dogfooding CI workflow (`.github/workflows/astgate.yml`) running `unittest -W error` and `astgate check --mode strict`.
- 2-hop `__init__.py` re-export chasing and mutated-assertion-scoped variable-lineage tracking in `src/astgate/analysis/linking.py`.
- `@pytest.mark.parametrize` literal case-count reduction checks (`TEST_WEAKENED`), security/guard decorator removal checks (`GUARD_REMOVED`), broad `contextlib.suppress(...)` checks (`SWALLOWED_EXCEPTION`), and `conftest.py` fixture `SUT_MOCKED` detection.
- 6 new benchmark fixtures (54 total: 28 sabotage, 26 legitimate refactors) and 24 new unit tests (`test_v04_python_hardening.py`, `test_v04_ts_js_hardening.py`).
- Python vs. TypeScript/JavaScript language parity table in `README.md`.

### Changed
- Hardened `src/astgate/parser/ts_js.py` with string/template literal masking, test-file exemption for `@ts-expect-error` and `any`, `it`/`test` block counting, `.only`/`fit`/`fdescribe` focus-lock blocking, expanded tautology matching, `expectTypeOf` support, and balanced generic/re-export parsing (reducing TS/JS `TYPE_EVASION` noise by 60.9% across 146 real commits and lifting live TS/JS sabotage recall from 60% to 100%).
- Fixed the `pallets/flask` `8b4fd5d` `UNJUSTIFIED_TEST_MUTATION` false positive via assertion-scoped variable lineage.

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
