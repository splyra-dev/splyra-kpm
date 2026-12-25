#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for splyra-kpm gen_release_notes.py and notify_telegram.py."""

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, ".github", "scripts")


def load_module(name: str, filename: str):
    path = os.path.join(SCRIPTS_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def git(cwd: str, *args: str) -> str:
    env = os.environ.copy()
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def commit_file(repo: str, rel_path: str, content: str, message: str) -> None:
    full = os.path.join(repo, rel_path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as f:
        f.write(content)
    git(repo, "add", rel_path)
    git(repo, "commit", "-m", message)


class TestKpmReleaseNotes(unittest.TestCase):
    def test_categories_annotated_tag_and_telegram(self) -> None:
        tg = load_module("kpm_notify_telegram", "notify_telegram.py")
        with tempfile.TemporaryDirectory() as repo:
            git(repo, "init")
            commit_file(repo, "kpm/a.c", "1\n", "feat(kpm): initial bridge")
            git(repo, "tag", "v0.9.0")
            commit_file(repo, "kpm/b.c", "2\n", "feat(kpm): add do_exit monitoring")
            commit_file(repo, "kpm/c.c", "3\n", "fix(ctrl): validate exit ring bounds")
            commit_file(repo, "README.md", "4\n", "docs: update build instructions")
            git(repo, "tag", "-a", "v0.10.0", "-m", "新增退出原因监控 ABI v0.10.0")

            tg_out = os.path.join(repo, "tg.txt")
            script = os.path.join(SCRIPTS_DIR, "gen_release_notes.py")
            proc = subprocess.run(
                [sys.executable, script, "--tag", "v0.10.0", "--tg-output", tg_out],
                cwd=repo,
                capture_output=True,
                text=True,
                check=True,
            )
            md = proc.stdout
            self.assertIn("### 📌 版本说明", md)
            self.assertIn("新增退出原因监控 ABI v0.10.0", md)
            self.assertIn("### ✨ 新功能", md)
            self.assertIn("add do_exit monitoring", md)
            self.assertIn("### 🐛 问题修复", md)
            self.assertIn("validate exit ring bounds", md)
            self.assertIn("### 🔧 其他变更", md)
            self.assertIn("update build instructions", md)
            self.assertNotIn("initial bridge", md)
            self.assertIn("/compare/v0.9.0...v0.10.0", md)

            lines = tg.load_notes_lines(tg_out)
            caption = tg.build_caption("kpm", "v0.10.0", "splyra-dev/splyra-kpm", [], notes_lines=lines)
            self.assertLessEqual(len(caption), tg.MAX_CAPTION_LEN)
            self.assertIn("更新内容", caption)


if __name__ == "__main__":
    unittest.main()
