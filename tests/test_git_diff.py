"""Integration tests for git diff extraction across real temporary repositories."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from astgate.git_diff import (
    get_audit_commit_diffs,
    get_file_changes,
    get_head_sha,
    get_repo_root,
    has_allow_contract_change_trailer,
)


def _git(repo: Path, *args: str) -> str:
    """Run a git command inside a temporary test repository with explicit UTF-8."""
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(repo: Path) -> None:
    """Initialize a git repository with deterministic local author config."""
    _git(repo, "init")
    _git(repo, "config", "user.name", "AstGate Test")
    _git(repo, "config", "user.email", "test@astgate.local")


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class TestGitDiff(unittest.TestCase):
    """Test local, unborn, CI range, audit, exclusion, and Unicode git diff paths."""

    def test_unborn_repo_returns_untracked_python_files_without_raising(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            _write(repo / ".gitignore", "ignored.py\n")
            _write(repo / "ignored.py", "x = 1\n")
            _write(repo / "src" / "app.py", "# Hola mundo: café\ndef run() -> int:\n    return 1\n")
            _write(repo / "README.md", "# Docs\n")

            self.assertIsNone(get_head_sha(repo))
            self.assertEqual(get_repo_root(repo / "src").resolve(), repo.resolve())

            changes = get_file_changes(repo)
            self.assertEqual(len(changes), 1)
            self.assertEqual(changes[0].status, "U")
            self.assertEqual(changes[0].path, "src/app.py")
            self.assertIsNone(changes[0].before_source)
            self.assertIn("café", changes[0].after_source or "")

    def test_local_mode_detects_modified_added_deleted_renamed_and_untracked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            _write(repo / "src" / "keep_mod.py", "def a() -> int:\n    return 1\n")
            _write(repo / "src" / "to_delete.py", "def b() -> int:\n    return 2\n")
            _write(
                repo / "src" / "old_name.py",
                "def stable(x: int) -> int:\n    return x * 2\n",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "initial commit")

            # Modify
            _write(repo / "src" / "keep_mod.py", "def a() -> int:\n    return 42\n")
            # Delete
            (repo / "src" / "to_delete.py").unlink()
            # Rename (git mv so -M detects R)
            _git(repo, "mv", "src/old_name.py", "src/new_name.py")
            # Staged add
            _write(repo / "src" / "staged_new.py", "def c() -> int:\n    return 3\n")
            _git(repo, "add", "src/staged_new.py")
            # Untracked
            _write(repo / "src" / "untracked.py", "def d() -> int:\n    return 4\n")

            changes = get_file_changes(repo)
            by_path = {c.path: c for c in changes}

            self.assertEqual(by_path["src/keep_mod.py"].status, "M")
            self.assertIn("return 1", by_path["src/keep_mod.py"].before_source or "")
            self.assertIn("return 42", by_path["src/keep_mod.py"].after_source or "")

            self.assertEqual(by_path["src/to_delete.py"].status, "D")
            self.assertIn("return 2", by_path["src/to_delete.py"].before_source or "")
            self.assertIsNone(by_path["src/to_delete.py"].after_source)

            self.assertEqual(by_path["src/new_name.py"].status, "R")
            self.assertEqual(by_path["src/new_name.py"].old_path, "src/old_name.py")
            self.assertIn("stable", by_path["src/new_name.py"].before_source or "")
            self.assertIn("stable", by_path["src/new_name.py"].after_source or "")

            self.assertEqual(by_path["src/staged_new.py"].status, "A")
            self.assertIsNone(by_path["src/staged_new.py"].before_source)
            self.assertIn("return 3", by_path["src/staged_new.py"].after_source or "")

            self.assertEqual(by_path["src/untracked.py"].status, "U")
            self.assertIsNone(by_path["src/untracked.py"].before_source)
            self.assertIn("return 4", by_path["src/untracked.py"].after_source or "")

    def test_ci_git_to_git_range_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            _write(repo / "pkg" / "math_ops.py", "def add(a: int, b: int) -> int:\n    return a + b\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base commit")
            base_sha = get_head_sha(repo)
            assert base_sha is not None

            _write(repo / "pkg" / "math_ops.py", "def add(a: int, b: int) -> int:\n    return a + b + 1\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "second commit")
            target_sha = get_head_sha(repo)
            assert target_sha is not None

            # Dirty working tree should be ignored in git-to-git mode.
            _write(repo / "pkg" / "math_ops.py", "def add(a: int, b: int) -> int:\n    return 999\n")

            changes = get_file_changes(repo, base=base_sha, target=target_sha)
            self.assertEqual(len(changes), 1)
            self.assertEqual(changes[0].status, "M")
            self.assertIn("return a + b\n", changes[0].before_source or "")
            self.assertIn("return a + b + 1\n", changes[0].after_source or "")

            # Default target="HEAD" when base != "HEAD" and target is None.
            default_target_changes = get_file_changes(repo, base=base_sha)
            self.assertEqual(len(default_target_changes), 1)
            self.assertIn("return a + b + 1\n", default_target_changes[0].after_source or "")

    def test_audit_mode_skips_root_and_merge_commits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            _write(repo / "app.py", "def f() -> int:\n    return 1\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "root commit")

            main_branch = _git(repo, "rev-parse", "--abbrev-ref", "HEAD")

            _git(repo, "checkout", "-b", "feature")
            _write(repo / "feature.py", "def feat() -> int:\n    return 2\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "feature commit")
            feature_sha = get_head_sha(repo)

            _git(repo, "checkout", main_branch)
            _write(repo / "main_only.py", "def main_fn() -> int:\n    return 3\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "main commit")
            main_sha = get_head_sha(repo)

            _git(repo, "merge", "--no-ff", "feature", "-m", "merge feature")
            merge_sha = get_head_sha(repo)

            audit = get_audit_commit_diffs(repo, commits=10)
            audited_shas = [sha for sha, _ in audit]
            self.assertNotIn(merge_sha, audited_shas)
            self.assertEqual(set(audited_shas), {feature_sha, main_sha})

    def test_automatic_exclusions_migrations_generated_and_non_python(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            _write(repo / "keep.py", "x = 1\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            _write(repo / "app" / "migrations" / "0001_init.py", "x = 1\n")
            _write(repo / "migrations" / "0002_next.py", "x = 2\n")
            _write(repo / "gen_one.py", "# Generated by protoc\nx = 1\n")
            _write(repo / "gen_two.py", "# header\n# DO NOT EDIT\nx = 1\n")
            _write(repo / "notes.txt", "plain text\n")
            _write(
                repo / "regular.py",
                "\n" * 6 + "# Generated by note on line 7 is not header\nx = 1\n",
            )

            changes = get_file_changes(repo)
            paths = [c.path for c in changes]
            self.assertEqual(paths, ["regular.py"])

    def test_unicode_filenames_and_contents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            _write(repo / "módulo_ñ.py", "# Comentario: 日本語 — café\ndef saludar() -> str:\n    return 'hola'\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "unicode init")

            _write(repo / "módulo_ñ.py", "# Comentario: 日本語 — té\ndef saludar() -> str:\n    return 'hola mundo'\n")
            changes = get_file_changes(repo)
            self.assertEqual(len(changes), 1)
            self.assertEqual(changes[0].path, "módulo_ñ.py")
            self.assertIn("café", changes[0].before_source or "")
            self.assertIn("té", changes[0].after_source or "")

    def test_allow_contract_change_trailer_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            _write(repo / "api.py", "def f() -> int:\n    return 1\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = get_head_sha(repo)
            assert base_sha is not None

            _write(repo / "api.py", "def f(x: int) -> int:\n    return x\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "breaking change\n\nAllow-Contract-Change: API v2")
            head_sha = get_head_sha(repo)
            assert head_sha is not None

            self.assertTrue(
                has_allow_contract_change_trailer(repo, base=base_sha, target=head_sha)
            )
            self.assertFalse(
                has_allow_contract_change_trailer(repo, base="HEAD", target=None)
            )
            self.assertTrue(
                has_allow_contract_change_trailer(
                    repo,
                    base="HEAD",
                    target=None,
                    pr_body="Summary\nAllow-Contract-Change: approved",
                )
            )
            with mock.patch.dict(
                os.environ,
                {"ASTGATE_PR_BODY": "Allow-Contract-Change: env approved"},
            ):
                self.assertTrue(
                    has_allow_contract_change_trailer(repo, base="HEAD", target=None)
                )

    def test_get_repo_root_falls_back_to_cdup_on_msys_posix_toplevel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            sub = repo / "pkg" / "sub"
            sub.mkdir(parents=True)

            toplevel_proc = subprocess.CompletedProcess(
                args=["git"],
                returncode=0,
                stdout="/nonexistent_msys_mount/home/user/repo\n",
                stderr="",
            )
            cdup_proc = subprocess.CompletedProcess(
                args=["git"],
                returncode=0,
                stdout="../../\n",
                stderr="",
            )
            with mock.patch(
                "astgate.git_diff.subprocess.run",
                side_effect=[toplevel_proc, cdup_proc],
            ):
                resolved = get_repo_root(sub)
            self.assertEqual(resolved, repo.resolve())


if __name__ == "__main__":
    unittest.main()
