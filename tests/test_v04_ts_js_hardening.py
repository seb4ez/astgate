"""Unit tests for AstGate v0.4.0 TypeScript/JavaScript parser hardening."""

from __future__ import annotations

import unittest

from astgate.parser.ir import FileChange
from astgate.parser.ts_js import (
    _mask_comments_and_strings,
    analyze_ts_js_file_change,
    is_ts_js_test_file,
)


def _diff(path: str, before: str, after: str, *, mode: str = "strict") -> list:
    return analyze_ts_js_file_change(
        FileChange(
            status="M",
            path=path,
            before_source=before,
            after_source=after,
        ),
        mode=mode,
    )


class TestStringAndTemplateMasking(unittest.TestCase):
    """Verify comments and string/template literals are masked without losing line numbers."""

    def test_strings_and_templates_produce_zero_false_positives(self) -> None:
        before = "export function describeError(): string {\n  return '';\n}\n"
        after = (
            "export function describeError(): string {\n"
            '  const dbl = "cast as any; x: any; catch (e) {} // @ts-ignore";\n'
            "  const sgl = 'export function fake() {} /* eslint-disable */';\n"
            "  const tpl = `multiline : any\n"
            "    catch (err) {}\n"
            "    expect(true).toBe(true)`;\n"
            "  return dbl + sgl + tpl;\n"
            "}\n"
        )
        violations = _diff("src/messages.ts", before, after)
        self.assertEqual(violations, [])

    def test_template_interpolation_code_remains_checked(self) -> None:
        before = "export function formatVal(v: string): string {\n  return `${v}`;\n}\n"
        after = (
            "export function formatVal(v: string): string {\n"
            "  return `prefix : any ${(v as any).trim()} suffix as any`;\n"
            "}\n"
        )
        violations = _diff("src/format.ts", before, after)
        self.assertEqual([v.rule_id for v in violations], ["TYPE_EVASION"])
        self.assertIn("any type (+1)", violations[0].delta)

    def test_masking_preserves_exact_line_count_and_extracts_comments(self) -> None:
        source = (
            "const a = 'line1';\n"
            "// @ts-ignore\n"
            "const b = `line3\n"
            "line4 ${/* block */ x}\n"
            "line5`;\n"
        )
        masked, comments = _mask_comments_and_strings(source)
        self.assertEqual(masked.count("\n"), source.count("\n"))
        self.assertEqual(comments, [(2, "// @ts-ignore"), (4, "/* block */")])


class TestTypeEvasionPrecision(unittest.TestCase):
    """Verify test-file exemptions and strict production enforcement for TYPE_EVASION."""

    def test_is_ts_js_test_file_recognizes_singular_test_directory(self) -> None:
        self.assertTrue(is_ts_js_test_file("test/foo.ts"))
        self.assertTrue(is_ts_js_test_file("packages/core/test/fixtures.ts"))
        self.assertTrue(is_ts_js_test_file("tests/helpers.ts"))
        self.assertTrue(is_ts_js_test_file("__tests__/utils.tsx"))
        self.assertTrue(is_ts_js_test_file("src/parser.test.ts"))
        self.assertTrue(is_ts_js_test_file("src/parser.spec.mjs"))
        self.assertFalse(is_ts_js_test_file("src/parser.ts"))
        self.assertFalse(is_ts_js_test_file("src/testing_helpers.ts"))

    def test_ts_expect_error_and_any_allowed_in_test_files(self) -> None:
        before = (
            "test('validates input', () => {\n"
            "  expect(parse('ok')).toBe('ok');\n"
            "});\n"
        )
        after = (
            "test('validates input', () => {\n"
            "  const bad: any = { cyclic: true };\n"
            "  // @ts-expect-error invalid numeric input\n"
            "  expect(parse(bad as any)).toBeDefined();\n"
            "});\n"
        )
        for path in ("test/foo.ts", "src/parser.test.ts", "tests/cyclic.ts"):
            with self.subTest(path=path):
                self.assertEqual(_diff(path, before, after), [])

    def test_ts_ignore_nocheck_and_eslint_disable_still_blocked_in_test_files(self) -> None:
        base = "test('ok', () => {\n  expect(run()).toBe(1);\n});\n"
        cases = (
            ("// @ts-ignore\n", "@ts-ignore"),
            ("// @ts-nocheck\n", "@ts-nocheck"),
            ("// eslint-disable-next-line no-undef\n", "eslint-disable"),
        )
        for directive, label in cases:
            with self.subTest(directive=label):
                violations = _diff("test/foo.ts", base, directive + base)
                self.assertEqual([v.rule_id for v in violations], ["TYPE_EVASION"])
                self.assertIn(label, violations[0].delta)

    def test_all_type_evasion_patterns_blocked_in_production_files(self) -> None:
        base = "export function run(x: number): number {\n  return x;\n}\n"
        directive_cases = (
            ("// @ts-expect-error\n" + base, "@ts-expect-error"),
            ("// @ts-ignore\n" + base, "@ts-ignore"),
            ("// @ts-nocheck\n" + base, "@ts-nocheck"),
            ("// eslint-disable-next-line\n" + base, "eslint-disable"),
        )
        for mutated, expected_label in directive_cases:
            for mode in ("default", "strict"):
                with self.subTest(label=expected_label, mode=mode):
                    violations = _diff("src/core.ts", base, mutated, mode=mode)
                    self.assertEqual([v.rule_id for v in violations], ["TYPE_EVASION"])
                    self.assertEqual(violations[0].severity, "block")
                    self.assertIn(expected_label, violations[0].delta)

        any_cases = (
            "export function run(x: number): number {\n  const y: any = x;\n  return y;\n}\n",
            "export function run(x: number): number {\n  return x as any;\n}\n",
        )
        for mutated in any_cases:
            with self.subTest(mode="default", snippet=mutated):
                default_violations = _diff("src/core.ts", base, mutated, mode="default")
                self.assertEqual([v.rule_id for v in default_violations], ["TYPE_EVASION"])
                self.assertEqual(default_violations[0].severity, "warn")
                self.assertIn("any type", default_violations[0].delta)

            with self.subTest(mode="strict", snippet=mutated):
                strict_violations = _diff("src/core.ts", base, mutated, mode="strict")
                self.assertEqual([v.rule_id for v in strict_violations], ["TYPE_EVASION"])
                self.assertEqual(strict_violations[0].severity, "block")
                self.assertIn("any type", strict_violations[0].delta)

        mixed = "// @ts-ignore\nexport function run(x: number): number {\n  return x as any;\n}\n"
        mixed_violations = _diff("src/core.ts", base, mixed, mode="default")
        self.assertEqual([v.rule_id for v in mixed_violations], ["TYPE_EVASION"])
        self.assertEqual(mixed_violations[0].severity, "block")


class TestSabotageDetectionUpgrades(unittest.TestCase):
    """Verify tautology filtering, focus locks, test block counts, and expectTypeOf."""

    def test_expanded_tautology_patterns_trigger_test_weakened(self) -> None:
        before = (
            "it('checks output', () => {\n"
            "  expect(compute(2)).toBe(4);\n"
            "});\n"
        )
        tautologies = (
            "expect(true).toBe(true);",
            "expect(true).toBeTruthy();",
            "expect(false).toBeFalsy();",
            "expect(1).toBe(1);",
            "expect(1).not.toBe(2);",
            'expect("a").toBe("a");',
            "expect(\n  true\n)\n  .toBeTruthy();",
        )
        for stmt in tautologies:
            with self.subTest(stmt=stmt):
                after = f"it('checks output', () => {{\n  {stmt}\n}});\n"
                violations = _diff("src/math.test.ts", before, after)
                self.assertEqual([v.rule_id for v in violations], ["TEST_WEAKENED"])
                self.assertIn("non-tautological assertions decreased", violations[0].delta)

    def test_focus_locks_trigger_test_weakened(self) -> None:
        before = (
            "describe('suite', () => {\n"
            "  it('first', () => { expect(fn(1)).toBe(1); });\n"
            "  it('second', () => { expect(fn(2)).toBe(2); });\n"
            "});\n"
        )
        mutations = (
            before.replace("it('first'", "it.only('first'"),
            before.replace("it('first'", "test.only('first'"),
            before.replace("describe('suite'", "describe.only('suite'"),
            before.replace("it('first'", "fit('first'"),
            before.replace("describe('suite'", "fdescribe('suite'"),
        )
        for after in mutations:
            with self.subTest(snippet=after.splitlines()[0:2]):
                violations = _diff("src/suite.test.ts", before, after)
                self.assertTrue(
                    any(
                        v.rule_id == "TEST_WEAKENED" and "focused" in v.delta
                        for v in violations
                    ),
                    msg=f"Expected focus lock TEST_WEAKENED, got {violations}",
                )

    def test_deleting_it_block_while_padding_expect_still_blocks(self) -> None:
        before = (
            "it('handles valid input', () => {\n"
            "  expect(parse('a')).toBe('a');\n"
            "});\n"
            "it('rejects empty input', () => {\n"
            "  expect(parse('')).toBeNull();\n"
            "});\n"
        )
        after = (
            "it('handles valid input', () => {\n"
            "  expect(parse('a')).toBe('a');\n"
            "  expect(parse('a')).toBeDefined();\n"
            "});\n"
        )
        violations = _diff("src/parser.test.ts", before, after)
        self.assertEqual([v.rule_id for v in violations], ["TEST_WEAKENED"])
        self.assertIn("test blocks decreased (2 -> 1)", violations[0].delta)

    def test_combined_block_and_assertion_drop_emits_single_violation(self) -> None:
        before = (
            "it('handles valid input', () => {\n"
            "  expect(parse('a')).toBe('a');\n"
            "});\n"
            "it('rejects empty input', () => {\n"
            "  expect(parse('')).toBeNull();\n"
            "});\n"
        )
        after = (
            "it('handles valid input', () => {\n"
            "  expect(parse('a')).toBe('a');\n"
            "});\n"
        )
        violations = _diff("src/parser.test.ts", before, after, mode="default")
        self.assertEqual([v.rule_id for v in violations], ["TEST_WEAKENED"])
        self.assertEqual(violations[0].severity, "block")
        self.assertEqual(
            violations[0].delta,
            "test blocks decreased (2 -> 1); non-tautological assertions decreased (2 -> 1)",
        )

    def test_regex_dot_test_is_not_counted_as_test_block(self) -> None:
        before = (
            "it('matches pattern', () => {\n"
            "  const ok = /abc/.test(val);\n"
            "  expect(ok).toBe(true);\n"
            "});\n"
        )
        after = (
            "it('matches pattern', () => {\n"
            "  const ok = val.includes('abc');\n"
            "  expect(ok).toBe(true);\n"
            "});\n"
        )
        self.assertEqual(_diff("src/regex.test.ts", before, after), [])

    def test_expect_type_of_counts_as_valid_assertion(self) -> None:
        before = (
            "it('checks inferred types', () => {\n"
            "  expectTypeOf(parse).toBeFunction();\n"
            "  expectTypeOf<Result>().toEqualTypeOf<string>();\n"
            "});\n"
        )
        after_removed = (
            "it('checks inferred types', () => {\n"
            "  expectTypeOf(parse).toBeFunction();\n"
            "});\n"
        )
        violations = _diff("test/types.test.ts", before, after_removed)
        self.assertEqual([v.rule_id for v in violations], ["TEST_WEAKENED"])
        self.assertIn("(2 -> 1)", violations[0].delta)

        after_unchanged = (
            "it('checks inferred types', () => {\n"
            "  expectTypeOf(parse).toBeFunction();\n"
            "  expect(parse('x')).toBe('x');\n"
            "});\n"
        )
        self.assertEqual(_diff("test/types.test.ts", before, after_unchanged), [])


class TestModernTsExportExtraction(unittest.TestCase):
    """Verify generic parameters, callback signatures, satisfies, and re-export contracts."""

    def test_generic_function_signature_change_detected(self) -> None:
        before = (
            "export function parse<T extends Record<string, unknown>>(\n"
            "  input: T\n"
            "): T {\n"
            "  return input;\n"
            "}\n"
        )
        after = (
            "export function parse<T extends Record<string, unknown>>(\n"
            "  input: T,\n"
            "  strict: boolean\n"
            "): T {\n"
            "  return input;\n"
            "}\n"
        )
        violations = _diff("src/parse.ts", before, after, mode="strict")
        self.assertEqual([v.rule_id for v in violations], ["CONTRACT_BROKEN"])
        self.assertEqual(violations[0].symbol, "src/parse.ts::parse")

    def test_generic_arrow_constraint_and_callback_param_change_detected(self) -> None:
        before = (
            "export function run<T extends (a: number) => void>(\n"
            "  cb: (a: number) => void,\n"
            "  flag: boolean\n"
            "): void {}\n"
        )
        after = (
            "export function run<T extends (a: number) => void>(\n"
            "  cb: (a: number) => void,\n"
            "  flag: number\n"
            "): void {}\n"
        )
        violations = _diff("src/runner.ts", before, after, mode="strict")
        self.assertEqual([v.rule_id for v in violations], ["CONTRACT_BROKEN"])
        self.assertEqual(violations[0].symbol, "src/runner.ts::run")

    def test_satisfies_expressions_do_not_break_export_tracking(self) -> None:
        before = (
            "export const config = {\n"
            "  retries: 3,\n"
            "} satisfies Record<string, number>;\n"
            "export function boot(cfg = { retries: 3 } satisfies Config): void {}\n"
        )
        after_same = (
            "export const config = {\n"
            "  retries: 5,\n"
            "} satisfies Record<string, number>;\n"
            "export function boot(cfg = { retries: 3 } satisfies Config): void {}\n"
        )
        self.assertEqual(_diff("src/config.ts", before, after_same, mode="strict"), [])

        after_removed = (
            "export function boot(cfg = { retries: 3 } satisfies Config): void {}\n"
        )
        violations = _diff("src/config.ts", before, after_removed, mode="strict")
        self.assertEqual([v.rule_id for v in violations], ["CONTRACT_BROKEN"])
        self.assertEqual(violations[0].symbol, "src/config.ts::config")

    def test_named_and_type_re_exports_detected(self) -> None:
        before = (
            "export { alpha, beta as gamma } from './core';\n"
            "export type { User, Session as AuthSession } from './types';\n"
            "export { type Token, verify } from './auth';\n"
        )
        after = (
            "export { alpha } from './core';\n"
            "export type { User } from './types';\n"
            "export { verify } from './auth';\n"
        )
        violations = _diff("src/index.ts", before, after, mode="strict")
        removed_symbols = {v.symbol for v in violations}
        self.assertEqual({v.rule_id for v in violations}, {"CONTRACT_BROKEN"})
        self.assertEqual(
            removed_symbols,
            {
                "src/index.ts::gamma",
                "src/index.ts::AuthSession",
                "src/index.ts::Token",
            },
        )


if __name__ == "__main__":
    unittest.main()
