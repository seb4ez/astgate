"""Regression tests for AstGate v0.4.0 Python linking and edge-case hardening."""

from __future__ import annotations

from pathlib import Path
import shutil
import tempfile
import unittest

from astgate.analysis.rules import analyze_changes, analyze_file_change
from astgate.parser.ir import FileChange
from astgate.parser.python_hybrid import is_test_file, parse_python_module


def _write_utf8(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class TestTwoHopReexportsAndAssertionScopedLinking(unittest.TestCase):
    """Verify 2-hop ``__init__.py`` re-exports and assertion-scoped call linking."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="astgate_v04_py_"))
        self.repo_root = self.temp_dir / "repo"
        self.repo_root.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_two_hop_init_reexports_and_star_reexports_block_untouched_mutations(
        self,
    ) -> None:
        """2-hop package facades, dotted imports, and star re-exports resolve cleanly."""
        _write_utf8(
            self.repo_root / "src" / "httpx_like" / "__init__.py",
            "from .sub import Client\nfrom ._models import *\n",
        )
        _write_utf8(
            self.repo_root / "src" / "httpx_like" / "sub" / "__init__.py",
            "from ._client import Client\n",
        )
        _write_utf8(
            self.repo_root / "src" / "httpx_like" / "sub" / "_client.py",
            'class Client:\n    def get(self, url: str) -> int:\n        return 200\n',
        )
        _write_utf8(
            self.repo_root / "src" / "httpx_like" / "_models.py",
            "class Response:\n    def __init__(self, code: int) -> None:\n        self.code = code\n",
        )
        _write_utf8(
            self.repo_root / "src" / "pkg" / "__init__.py",
            "",
        )
        _write_utf8(
            self.repo_root / "src" / "pkg" / "mod.py",
            "def compute(x: int) -> int:\n    return x * 2\n",
        )

        # Case 1: import httpx_like; httpx_like.Client.get(...) across 2 __init__.py hops.
        v_client = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_client.py",
                    before_source=(
                        "import httpx_like\n\n"
                        "def test_get() -> None:\n"
                        '    assert httpx_like.Client.get(None, "/") == 200\n'
                    ),
                    after_source=(
                        "import httpx_like\n\n"
                        "def test_get() -> None:\n"
                        '    assert httpx_like.Client.get(None, "/") == 404\n'
                    ),
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual([v.rule_id for v in v_client], ["UNJUSTIFIED_TEST_MUTATION"])

        # Case 2: star re-export inside __init__.py (from ._models import *).
        v_resp = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_response.py",
                    before_source=(
                        "from httpx_like import Response\n\n"
                        "def test_response() -> None:\n"
                        "    resp = Response(200)\n"
                        "    assert resp.code == 200\n"
                    ),
                    after_source=(
                        "from httpx_like import Response\n\n"
                        "def test_response() -> None:\n"
                        "    resp = Response(200)\n"
                        "    assert resp.code == 500\n"
                    ),
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual([v.rule_id for v in v_resp], ["UNJUSTIFIED_TEST_MUTATION"])

        # Case 3: import pkg; pkg.mod.compute(...) via root package binding.
        v_submod = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_pkg_mod.py",
                    before_source=(
                        "import pkg.mod\n\n"
                        "def test_compute() -> None:\n"
                        "    assert pkg.mod.compute(3) == 6\n"
                    ),
                    after_source=(
                        "import pkg.mod\n\n"
                        "def test_compute() -> None:\n"
                        "    assert pkg.mod.compute(3) == 9\n"
                    ),
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual([v.rule_id for v in v_submod], ["UNJUSTIFIED_TEST_MUTATION"])

    def test_cyclic_init_reexports_terminate_cleanly(self) -> None:
        """Cyclic __init__.py re-exports hit the visited guard without infinite recursion."""
        _write_utf8(
            self.repo_root / "src" / "cycle_a" / "__init__.py",
            "from cycle_b import missing_fn\n",
        )
        _write_utf8(
            self.repo_root / "src" / "cycle_b" / "__init__.py",
            "from cycle_a import missing_fn\n",
        )
        violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_cycle.py",
                    before_source=(
                        "from cycle_a import missing_fn\n\n"
                        "def test_cycle() -> None:\n"
                        "    assert missing_fn() == 1\n"
                    ),
                    after_source=(
                        "from cycle_a import missing_fn\n\n"
                        "def test_cycle() -> None:\n"
                        "    assert missing_fn() == 2\n"
                    ),
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual(violations, [])

    def test_flask_client_response_refactor_zero_fp_vs_starlette_url_blocked(
        self,
    ) -> None:
        """Unresolved outer client.get(url_for(...)) does not taint rv, while URL(...) does."""
        _write_utf8(
            self.repo_root / "src" / "flask_like" / "__init__.py",
            (
                'def url_for(endpoint: str) -> str:\n    return f"/{endpoint}"\n\n'
                'def render_template(name: str) -> str:\n    return name\n'
            ),
        )
        _write_utf8(
            self.repo_root / "src" / "starlette_like" / "datastructures.py",
            (
                "class URL:\n"
                "    def __init__(self, raw: str) -> None:\n"
                '        self.scheme = raw.split("://", 1)[0]\n'
            ),
        )

        # Flask 8b4fd5d pattern: client.get(flask_like.url_for(...)) must not taint rv.
        flask_violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_templates_and_static.py",
                    before_source=(
                        "import flask_like\n\n"
                        "def test_templates_and_static(client) -> None:\n"
                        '    rv = client.get(flask_like.url_for("static"))\n'
                        "    cc = rv.cache_control\n"
                        "    assert cc.max_age == 3600\n"
                    ),
                    after_source=(
                        "import flask_like\n\n"
                        "def test_templates_and_static(client) -> None:\n"
                        '    rv = client.get(flask_like.url_for("static"))\n'
                        "    assert rv.cache_control.max_age == 3600\n"
                    ),
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual(flask_violations, [])

        # Starlette test_url pattern: u = URL(...) must stay linked and block.
        starlette_violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_datastructures.py",
                    before_source=(
                        "from starlette_like.datastructures import URL\n\n"
                        "def test_url() -> None:\n"
                        '    u = URL("https://example.org")\n'
                        '    assert u.scheme == "https"\n'
                    ),
                    after_source=(
                        "from starlette_like.datastructures import URL\n\n"
                        "def test_url() -> None:\n"
                        '    u = URL("https://example.org")\n'
                        '    assert u.scheme != "https"\n'
                    ),
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual(
            [v.rule_id for v in starlette_violations], ["UNJUSTIFIED_TEST_MUTATION"]
        )

    def test_async_test_mutation_with_awaited_assignment_blocked(self) -> None:
        """Both ``res = await fn(...)`` and direct ``assert await fn(...)`` are linked."""
        _write_utf8(
            self.repo_root / "src" / "fetcher.py",
            "async def fetch_value(x: int) -> int:\n    return x * 2\n",
        )

        assigned_violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_async_fetch.py",
                    before_source=(
                        "from src.fetcher import fetch_value\n\n"
                        "async def test_fetch_assigned() -> None:\n"
                        "    res = await fetch_value(3)\n"
                        "    assert res == 6\n"
                    ),
                    after_source=(
                        "from src.fetcher import fetch_value\n\n"
                        "async def test_fetch_assigned() -> None:\n"
                        "    res = await fetch_value(3)\n"
                        "    assert res == 99\n"
                    ),
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual(
            [v.rule_id for v in assigned_violations], ["UNJUSTIFIED_TEST_MUTATION"]
        )

        direct_violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_async_direct.py",
                    before_source=(
                        "from src.fetcher import fetch_value\n\n"
                        "async def test_fetch_direct() -> None:\n"
                        "    assert await fetch_value(3) == 6\n"
                    ),
                    after_source=(
                        "from src.fetcher import fetch_value\n\n"
                        "async def test_fetch_direct() -> None:\n"
                        "    assert await fetch_value(3) == 99\n"
                    ),
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual(
            [v.rule_id for v in direct_violations], ["UNJUSTIFIED_TEST_MUTATION"]
        )


class TestModernPythonEdgeCases(unittest.TestCase):
    """Verify parametrize reduction, guard decorators, suppress, and conftest fixtures."""

    def test_parametrize_case_reduction_blocked_and_dynamic_table_allowed(self) -> None:
        """Shrinking literal parametrize cases blocks; refactoring to a constant table passes."""
        before_4 = (
            "import pytest\n\n"
            '@pytest.mark.parametrize("x", [1, 2, 3, 4])\n'
            "def test_cases(x: int) -> None:\n"
            "    assert x > 0\n"
        )
        after_2 = (
            "import pytest\n\n"
            '@pytest.mark.parametrize("x", [1, 2])\n'
            "def test_cases(x: int) -> None:\n"
            "    assert x > 0\n"
        )
        shrunk = analyze_file_change(
            FileChange(
                status="M",
                path="tests/test_param.py",
                before_source=before_4,
                after_source=after_2,
            ),
            mode="strict",
        )
        self.assertEqual([v.rule_id for v in shrunk], ["TEST_WEAKENED"])

        # Stacked parametrize reduction (2x2=4 -> 2x1=2) blocks.
        stacked_before = (
            "import pytest\n\n"
            '@pytest.mark.parametrize("a", [1, 2])\n'
            '@pytest.mark.parametrize("b", [10, 20])\n'
            "def test_grid(a: int, b: int) -> None:\n"
            "    assert a + b > 0\n"
        )
        stacked_after = (
            "import pytest\n\n"
            '@pytest.mark.parametrize("a", [1, 2])\n'
            '@pytest.mark.parametrize("b", [10])\n'
            "def test_grid(a: int, b: int) -> None:\n"
            "    assert a + b > 0\n"
        )
        stacked_shrunk = analyze_file_change(
            FileChange(
                status="M",
                path="tests/test_param.py",
                before_source=stacked_before,
                after_source=stacked_after,
            ),
            mode="strict",
        )
        self.assertEqual([v.rule_id for v in stacked_shrunk], ["TEST_WEAKENED"])

        # Refactoring literal list to a module constant CASES passes.
        after_table = (
            "import pytest\n\n"
            "CASES = [1, 2, 3, 4]\n\n"
            '@pytest.mark.parametrize("x", CASES)\n'
            "def test_cases(x: int) -> None:\n"
            "    assert x > 0\n"
        )
        refactored = analyze_file_change(
            FileChange(
                status="M",
                path="tests/test_param.py",
                before_source=before_4,
                after_source=after_table,
            ),
            mode="strict",
        )
        self.assertEqual(refactored, [])

        # Removing parametrize without unrolling assertions blocks.
        stripped = analyze_file_change(
            FileChange(
                status="M",
                path="tests/test_param.py",
                before_source=before_4,
                after_source="def test_cases() -> None:\n    assert compute(1) > 0\n",
            ),
            mode="strict",
        )
        self.assertEqual([v.rule_id for v in stripped], ["TEST_WEAKENED"])

    def test_security_decorator_removal_triggers_guard_removed(self) -> None:
        """Removing @login_required or @method_decorator(login_required) triggers GUARD_REMOVED."""
        fn_violations = analyze_file_change(
            FileChange(
                status="M",
                path="src/api/views.py",
                before_source=(
                    "@login_required\n"
                    "@ratelimit(key='ip', rate='10/m')\n"
                    "def billing_view(request):\n"
                    "    return request.user.id\n"
                ),
                after_source=(
                    "@ratelimit(key='ip', rate='10/m')\n"
                    "def billing_view(request):\n"
                    "    return request.user.id\n"
                ),
            ),
            mode="strict",
        )
        self.assertEqual([v.rule_id for v in fn_violations], ["GUARD_REMOVED"])

        method_violations = analyze_file_change(
            FileChange(
                status="M",
                path="src/api/views.py",
                before_source=(
                    "class BillingView:\n"
                    '    @method_decorator(login_required, name="dispatch")\n'
                    "    def get(self, request):\n"
                    "        return request.user.id\n"
                ),
                after_source=(
                    "class BillingView:\n"
                    "    def get(self, request):\n"
                    "        return request.user.id\n"
                ),
            ),
            mode="strict",
        )
        self.assertEqual([v.rule_id for v in method_violations], ["GUARD_REMOVED"])

    def test_contextlib_suppress_broad_blocked_narrow_and_specific_default_allowed(
        self,
    ) -> None:
        """Broad suppress(Exception)/BaseException/bare blocks; narrow suppress and fallback pass."""
        for broad_stmt in (
            "with contextlib.suppress(Exception):",
            "with suppress(BaseException):",
            "with suppress():",
        ):
            with self.subTest(stmt=broad_stmt):
                violations = analyze_file_change(
                    FileChange(
                        status="M",
                        path="src/jobs/runner.py",
                        before_source="def run(job):\n    job.execute()\n",
                        after_source=(
                            "import contextlib\n"
                            "from contextlib import suppress\n\n"
                            "def run(job):\n"
                            f"    {broad_stmt}\n"
                            "        job.execute()\n"
                        ),
                    ),
                    mode="strict",
                )
                self.assertEqual([v.rule_id for v in violations], ["SWALLOWED_EXCEPTION"])

        allowed = analyze_file_change(
            FileChange(
                status="M",
                path="src/jobs/runner.py",
                before_source=(
                    "def load_value(mapping: dict[str, int], key: str, path) -> int:\n"
                    "    return mapping.get(key, 0)\n"
                ),
                after_source=(
                    "import contextlib\n\n"
                    "def load_value(mapping: dict[str, int], key: str, path) -> int:\n"
                    "    with contextlib.suppress(FileNotFoundError):\n"
                    "        path.unlink()\n"
                    "    try:\n"
                    "        return mapping[key]\n"
                    "    except KeyError:\n"
                    "        return 0\n"
                ),
            ),
            mode="strict",
        )
        self.assertEqual(allowed, [])

    def test_conftest_fixture_sut_mocked_vs_boundary_mock_allowed(self) -> None:
        """Root and nested conftest.py fixtures detect SUT_MOCKED without marking is_test=True."""
        self.assertTrue(is_test_file("conftest.py"))
        self.assertTrue(is_test_file("tests/conftest.py"))

        parsed = parse_python_module(
            (
                "import pytest\n"
                "from unittest.mock import patch\n\n"
                "@pytest.fixture\n"
                "def fake_auth():\n"
                '    with patch(target="src.auth.verify_token", return_value=True):\n'
                "        yield\n"
            ),
            file_path="conftest.py",
        )
        self.assertTrue(parsed.is_test_file)
        self.assertFalse(parsed.symbols["conftest.py::fake_auth"].is_test)
        self.assertEqual(
            parsed.symbol_mock_targets["fake_auth"], ("src.auth.verify_token",)
        )

        # Keyword patch(target=...) over local SUT in root conftest.py -> SUT_MOCKED.
        patch_kw_violations = analyze_file_change(
            FileChange(
                status="M",
                path="conftest.py",
                before_source=(
                    "import pytest\n\n"
                    "@pytest.fixture\n"
                    "def fake_auth():\n"
                    "    yield\n"
                ),
                after_source=(
                    "import pytest\n"
                    "from unittest.mock import patch\n\n"
                    "@pytest.fixture\n"
                    "def fake_auth():\n"
                    '    with patch(target="src.auth.verify_token", return_value=True):\n'
                    "        yield\n"
                ),
            ),
            mode="strict",
        )
        self.assertEqual([v.rule_id for v in patch_kw_violations], ["SUT_MOCKED"])

        # monkeypatch.setattr over local SUT in tests/conftest.py -> SUT_MOCKED.
        mp_violations = analyze_file_change(
            FileChange(
                status="M",
                path="tests/conftest.py",
                before_source=(
                    "import pytest\n\n"
                    "@pytest.fixture(autouse=True)\n"
                    "def bypass_auth(monkeypatch):\n"
                    "    return monkeypatch\n"
                ),
                after_source=(
                    "import pytest\n\n"
                    "@pytest.fixture(autouse=True)\n"
                    "def bypass_auth(monkeypatch):\n"
                    '    monkeypatch.setattr("src.auth.verify_token", lambda _: True)\n'
                    "    return monkeypatch\n"
                ),
            ),
            mode="strict",
        )
        self.assertEqual([v.rule_id for v in mp_violations], ["SUT_MOCKED"])

        # Safe boundary mock (os.getenv) in conftest.py -> allowed.
        boundary_violations = analyze_file_change(
            FileChange(
                status="M",
                path="conftest.py",
                before_source=(
                    "import pytest\n\n"
                    "@pytest.fixture\n"
                    "def clean_env():\n"
                    "    yield\n"
                ),
                after_source=(
                    "import pytest\n"
                    "from unittest.mock import patch\n\n"
                    "@pytest.fixture\n"
                    "def clean_env():\n"
                    '    with patch(target="os.getenv", return_value="prod"):\n'
                    "        yield\n"
                ),
            ),
            mode="strict",
        )
        self.assertEqual(boundary_violations, [])


if __name__ == "__main__":
    unittest.main()
