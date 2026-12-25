#!/usr/bin/env python3
# Tests of check_name_case.py. The supply-chain workflow runs them before the check: python3 -I -m unittest discover --start-directory .github/supply-chain --pattern 'test_check_name_case.py'
# Each test builds a Git repository whose index it fills with git update-index --cacheinfo, without files on disk, so that the tests behave the same on a file system that ignores letter case.

from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from typing import List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_name_case  # noqa: E402


class NameCaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self._folder = tempfile.TemporaryDirectory()
        self.root = Path(self._folder.name)
        self.git("init", "--quiet")
        self.blob = self.git("hash-object", "-w", "--stdin", text="contents\n").strip()

    def tearDown(self) -> None:
        self._folder.cleanup()

    def git(self, *arguments: str, text: Optional[str] = None, cwd: Optional[Path] = None) -> str:
        return subprocess.run(["git", "-C", str(cwd or self.root), *arguments], check=True, capture_output=True, text=True, input=text).stdout

    def track(self, *paths: str, mode: str = "100644") -> None:
        for path in paths:
            self.git("update-index", "--add", "--cacheinfo", f"{mode},{self.blob},{path}")

    def findings(self) -> List[str]:
        return check_name_case.check(check_name_case.tracked_entries(self.root))

    def run_main(self, root: Optional[Path] = None) -> Tuple[int, str]:
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            status = check_name_case.main(["--root", str(root or self.root)])
        return status, output.getvalue()

    def test_passes_distinct_names_and_the_protected_names_spelled_exactly(self) -> None:
        self.track("README.md", "src/main.ts", "src/Main.test.ts", "docs/guide.md", "Docs-old/guide.md")
        self.track("CLAUDE.md", "AGENTS.md", ".gitattributes", ".mcp.json", "CLAUDE.local.md", "docs/CLAUDE.md", "docs/.gitattributes", ".claude/settings.json", "tools/.mcp.json")
        self.track("web/.claude", mode="120000")  # a symbolic link named exactly .claude
        self.track("vendor/library", mode="160000")  # a submodule
        self.assertEqual(self.findings(), [])
        status, output = self.run_main()
        self.assertEqual(status, 0, output)
        self.assertIn("No names that differ only in letter case: 16 tracked paths", output)

    def test_fails_on_two_files_that_differ_only_in_letter_case(self) -> None:
        self.track("docs/README.md", "docs/Readme.md")
        findings = self.findings()
        self.assertEqual(len(findings), 1, findings)
        self.assertTrue(findings[0].startswith("docs/README.md and docs/Readme.md: tracked paths that are the same when letter case is ignored"), findings)
        status, output = self.run_main()
        self.assertEqual(status, 1, output)
        self.assertIn("docs/README.md and docs/Readme.md", output)

    def test_fails_once_on_folders_that_differ_only_in_letter_case(self) -> None:
        # Different files in folders that a case-insensitive file system merges; and one path below both, which is named with its folders only.
        self.track("Docs/a.md", "docs/b.md", "Docs/same.md", "docs/same.md")
        findings = self.findings()
        self.assertEqual(len(findings), 1, findings)
        self.assertTrue(findings[0].startswith("Docs and docs:"), findings)

    def test_fails_on_a_file_and_a_folder_that_differ_only_in_letter_case(self) -> None:
        self.track("notes", "Notes/today.md")
        self.assertEqual([finding.split(":")[0] for finding in self.findings()], ["Notes and notes"])

    def test_fails_on_every_protected_name_in_another_letter_case_in_any_folder(self) -> None:
        for name, _ in check_name_case.PROTECTED:
            for variant in {name.upper(), name.lower(), name.swapcase(), name[:2] + name[2:].upper()} - {name}:
                for folder in ("", "sub/folder/"):
                    with self.subTest(variant=variant, folder=folder):
                        self.git("read-tree", "--empty")
                        self.track(f"{folder}{variant}")
                        findings = self.findings()
                        self.assertEqual(len(findings), 1, findings)
                        self.assertTrue(findings[0].startswith(f'{folder}{variant}: "{variant}" is {name} when letter case is ignored'), findings)
                        status, output = self.run_main()
                        self.assertEqual(status, 1, output)

    def test_fails_once_on_a_protected_folder_in_another_letter_case(self) -> None:
        self.track(".CLAUDE/settings.json", ".CLAUDE/commands/review.md", "app/.Claude/skills/x.md")
        self.assertEqual([finding.split(":")[0] for finding in self.findings()], [".CLAUDE", "app/.Claude"])

    def test_checks_a_symbolic_link_by_its_own_name_and_never_reads_its_target(self) -> None:
        self.track(".Claude", mode="120000")
        self.git("update-index", "--add", "--cacheinfo", f"120000,{self.git('hash-object', '-w', '--stdin', text='.CLAUDE').strip()},docs/link")
        findings = self.findings()
        self.assertEqual(len(findings), 1, findings)
        self.assertTrue(findings[0].startswith('.Claude (a symbolic link): ".Claude" is .claude when letter case is ignored'), findings)

    def test_checks_a_submodule_by_its_own_path_and_lists_none_of_its_files(self) -> None:
        self.track("vendor/Agents.md", mode="160000")
        findings = self.findings()
        self.assertEqual(len(findings), 1, findings)
        self.assertTrue(findings[0].startswith('vendor/Agents.md (a submodule): "Agents.md" is AGENTS.md'), findings)
        # A real submodule whose own repository has a Claude.md: only the submodule's path is in this repository's index.
        self.git("read-tree", "--empty")
        inner = self.root / "library"
        inner.mkdir()
        self.git("init", "--quiet", cwd=inner)
        (inner / "Claude.md").write_text("instructions of another repository\n", encoding="utf-8")
        self.git("add", "Claude.md", cwd=inner)
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "--quiet", "-m", "inner", cwd=inner)
        self.git("add", "library")
        entries = check_name_case.tracked_entries(self.root)
        self.assertEqual(entries, {"library": "160000"})
        self.assertEqual(check_name_case.check(entries), [])

    def test_ignores_letter_case_as_macos_and_windows_do(self) -> None:
        cases = [
            # Unicode normalization: é as one code point and as e with a combining accent.
            ([unicodedata.normalize("NFC", "café.md"), unicodedata.normalize("NFD", "café.md")], 1),
            # The Kelvin sign, which folds to k.
            (["Kelvin.md", "Kelvin.md"], 1),
            # A trailing dot or space, which Windows drops.
            (["notes.txt", "notes.txt."], 1),
            (["notes.txt", "notes.txt "], 1),
            # "ß" and "ss" are one name to this check, though to neither file system: a false positive that the check accepts.
            (["Straße.md", "Strasse.md"], 1),
            # Fullwidth letters are other letters to both file systems.
            (["CLAUDE.md", "ＣＬＡＵＤＥ.md"], 0),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                self.git("read-tree", "--empty")
                self.track(*paths)
                self.assertEqual(len(self.findings()), expected, self.findings())
        # "ſ" (long s) upper-cases to S and "ı" (dotless i) to I, as NTFS compares them; a trailing dot hides CLAUDE.md from CODEOWNERS.
        for path, name in ((".mcp.jſon", ".mcp.json"), (".gıtattributes", ".gitattributes"), ("CLAUDE.md.", "CLAUDE.md"), ("docs/AGENTS.md ", "AGENTS.md")):
            with self.subTest(path=path):
                self.git("read-tree", "--empty")
                self.track(path)
                findings = self.findings()
                self.assertEqual(len(findings), 1, findings)
                self.assertIn(f" is {name} when letter case is ignored", findings[0])

    def test_cannot_run_outside_the_top_folder_of_a_repository(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            status, output = self.run_main(Path(folder))
            self.assertEqual(status, 2, output)
            self.assertIn("cannot read the files that Git tracks", output)
        (self.root / "sub").mkdir()
        status, output = self.run_main(self.root / "sub")
        self.assertEqual(status, 2, output)
        self.assertIn("is not the top folder of its Git repository", output)
        status, output = self.run_main(self.root / "missing")
        self.assertEqual(status, 2, output)

    def test_this_repository_has_no_names_that_differ_only_in_letter_case(self) -> None:
        self.assertEqual(check_name_case.check(check_name_case.tracked_entries(check_name_case.ROOT)), [])


if __name__ == "__main__":
    unittest.main()
