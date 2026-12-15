# Changelog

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
