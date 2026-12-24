#!/usr/bin/env python3
# Fails when two paths that Git tracks differ only in letter case, or when a tracked path is named like one of the agents' configuration files, AGENTS.md or .gitattributes in another letter case (FU-36; threat T16 in the docs repository's specs/threat-model.md).
#
# CI's macOS and Windows runners and most developers' machines compare file names without regard to letter case, while Git, GitHub and CODEOWNERS compare them exactly. There, of two tracked paths that differ only in letter case only one is kept, or their folders are merged, and a file named Claude.md is loaded as CLAUDE.md, which every agent session reads as its instructions, although CODEOWNERS, which protects CLAUDE.md, does not protect Claude.md: a change to it would get no security review.
#
# What it reads: the paths in Git's index (git ls-files --stage at the top folder of the repository: in CI, exactly the checked-out commit; on a developer's machine also what is staged), never a file's contents, so it sees every tracked name whatever the file system does with it.
# What it refuses:
#   (a) two tracked paths, or two folders on tracked paths (a file against a folder too), that are the same when letter case is ignored but not identical; a clash of folders is named once, not again for every path below them;
#   (b) any part of a tracked path, in any folder, that is one of the names in PROTECTED when letter case is ignored, but is not spelled exactly so (docs/Claude.md, .CLAUDE/settings.json, src/agents.md).
# "The same when letter case is ignored" means equal after Unicode canonical decomposition (NFD), upper-casing and full case folding, with the dots and spaces at the end of each part removed: at least as broad as macOS's file system (APFS, which also ignores Unicode normalization) and Windows (NTFS upper-cases, so "ı" matches "i" and "ſ" matches "s", and Windows drops a trailing dot or space, so "CLAUDE.md." opens CLAUDE.md). It finds a few pairs that neither treats as one (such as "ß" and "ss"), which a repository can rename.
# Symbolic links are checked by their own path, like any file (a link named .Claude is refused); their targets are not read, because a target does not change the name under which a file is loaded, and Git tracks no path beyond a link. Submodules are checked by their own path; their contents belong to another repository and are not listed.
#
# Usage: check_name_case.py [--root DIR]   (default: the repository this script is in; DIR must be the top folder of a Git repository)
# Exit status: 0 when nothing is found, 1 when a name is refused, 2 when the check could not run.
#
# Needs Python 3.9 or later and Git, nothing else. The tests are in test_check_name_case.py next to this file. This folder is identical in all five BayanDocs repositories: change it in all of them together.

from __future__ import annotations

import argparse
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parents[2]

# The names that CODEOWNERS protects in every folder of every BayanDocs repository (docs/plan/07-quality-security-testing.md, section 3), and AGENTS.md, which the root CLAUDE.md imports: what each is.
PROTECTED: Tuple[Tuple[str, str], ...] = (
    (".claude", "the agents' settings, hooks, commands and skills, which CODEOWNERS protects"),
    (".mcp.json", "the MCP servers that agent sessions start, which CODEOWNERS protects"),
    ("CLAUDE.md", "the instructions that every agent session loads, which CODEOWNERS protects"),
    ("CLAUDE.local.md", "instructions that agent sessions load, which CODEOWNERS protects"),
    (".gitattributes", "how Git shows and checks out files, which CODEOWNERS protects"),
    ("AGENTS.md", "the agents' instructions, which the root CLAUDE.md imports"),
)

# Git's file modes for entries that are not plain files.
KINDS = {"120000": "a symbolic link", "160000": "a submodule"}


class CheckError(Exception):
    """The check could not run (exit status 2)."""


def fold(part: str) -> str:
    """A part of a path (a file or folder name) as a file system that ignores letter case compares it."""
    text = unicodedata.normalize("NFD", part).rstrip(". ")
    return unicodedata.normalize("NFD", text.upper().casefold())


PROTECTED_BY_FOLD: Dict[str, Tuple[str, str]] = {fold(name): (name, what) for name, what in PROTECTED}


def tracked_entries(root: Path) -> Dict[str, str]:
    """Every path in the Git index of the repository whose top folder is `root`, with its file mode."""
    try:
        top = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel"], check=True, capture_output=True, text=True).stdout.strip()
        listed = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--stage"], check=True, capture_output=True).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        raise CheckError(f"cannot read the files that Git tracks in {root}: {error}") from error
    if Path(top).resolve() != root.resolve():
        raise CheckError(f"{root} is not the top folder of its Git repository ({top} is)")
    entries: Dict[str, str] = {}
    for record in listed.split(b"\0"):
        if not record:
            continue
        meta, _, path = record.partition(b"\t")
        mode = meta.split(b" ")[0].decode("ascii", "replace")
        # A path in conflict is listed once for each stage; it is the same path.
        entries[path.decode("utf-8", "surrogateescape")] = mode
    return entries


def check(entries: Dict[str, str]) -> List[str]:
    """Every refused name among the tracked `entries` (path: Git file mode), described for people; empty when there is none."""
    spellings: Dict[Tuple[str, ...], Set[str]] = {}
    for path in entries:
        parts = path.split("/")
        for end in range(1, len(parts) + 1):
            spellings.setdefault(tuple(fold(part) for part in parts[:end]), set()).add("/".join(parts[:end]))
    findings = []
    for key, names in sorted(spellings.items()):
        # A clash of folders is named once: every path below them clashes too.
        if len(names) > 1 and len(spellings.get(key[:-1], {""})) <= 1:
            findings.append(
                f"{' and '.join(sorted(names))}: tracked paths that are the same when letter case is ignored, so that where file names are compared without regard to case (macOS, Windows) only one of them is kept, or their folders are merged, while Git and CODEOWNERS see different paths"
            )
    for prefix in sorted({name for names in spellings.values() for name in names}):
        part = prefix.rsplit("/", 1)[-1]
        protected = PROTECTED_BY_FOLD.get(fold(part))
        if protected is None or part == protected[0]:
            continue
        name, what = protected
        kind = f" ({KINDS[entries[prefix]]})" if entries.get(prefix) in KINDS else ""
        findings.append(
            f"{prefix}{kind}: \"{part}\" is {name} when letter case is ignored, so that where file names are compared without regard to case (macOS, Windows) it is loaded as {name}, {what}, while CODEOWNERS and anything else that compares names exactly treats it as another file"
        )
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fails when two tracked paths differ only in letter case, or a tracked path is an agent configuration name, AGENTS.md or .gitattributes in another letter case.")
    parser.add_argument("--root", type=Path, default=ROOT, help="the top folder of the repository to check (default: the one this script is in)")
    arguments = parser.parse_args(argv)
    if not arguments.root.is_dir():
        print(f"error: {arguments.root} is not a folder", file=sys.stderr)
        return 2
    try:
        entries = tracked_entries(arguments.root)
    except CheckError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    findings = check(entries)
    if findings:
        print("Names that a file system which ignores letter case would mix up. Rename them:")
        for finding in findings:
            print(f"  - {finding}")
        return 1
    print(f"No names that differ only in letter case: {len(entries)} tracked paths, none the same as another, or as {', '.join(name for name, _ in PROTECTED)}, when letter case is ignored.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
