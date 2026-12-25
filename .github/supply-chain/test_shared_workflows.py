#!/usr/bin/env python3
# Tests of the workflows that every BayanDocs repository shares: of the two that hand artifacts between their jobs, codeql.yml and scorecard.yml (FU-36; threat T16 in the docs repository's specs/threat-model.md), and of how all six shared workflows run Python (PY-ISOLATE). The supply-chain workflow runs them: python3 -I -m unittest discover --start-directory .github/supply-chain --pattern 'test_shared_workflows.py'
#
# What they check, in this repository's copies of the two workflows:
#   - Every github/codeql-action/init step turns off every cache that the pinned action restores or saves (trap-caching: false and dependency-caching: false in its with:, CODEQL_OVERLAY_DATABASE_MODE: none in its env:), so that no cache entry, which a job of an earlier run on main could have planted, reaches an analysis, and no analysis saves one. Check the list again whenever the pin of github/codeql-action moves (the docs repository's developer/dependency-update-runbook.md).
#   - Every actions/download-artifact step downloads by the ID that the upload of a job it needs reported (artifact-ids, from that job's output, which passes on the artifact-id output of an actions/upload-artifact step), never by a name or a pattern, and not from another run or repository, because a later upload in the same run, by any job, can put another artifact under a name. A matrix job's runs share one set of outputs, so a matrix job passes each run's ID in an output of its own, which only the run of that matrix value sets. download-artifact downloads every artifact of the run when it is given an empty ID, so the job's first step stops it unless the ID is a number.
#   - In codeql.yml, every github/codeql-action/upload-sarif step uploads only a file that the step just before it checked (sha256sum --check --strict) against the SHA-256 that the job it needs recorded, in the step just before that job uploaded the file as an artifact; the job's first step stops it unless that SHA-256 is well formed; and the job, a required check, runs even when its analysis failed (if: ${{ !cancelled() }}).
#   - Every step's uses: names an action of a GitHub repository as <owner>/<repository>[/<path>]@<ref>, with one / between its parts and none of them empty, . or .., and a repository whose name does not end in .git, the form in which the rules recognise an action: not a local action (./ or .\ from the checked-out files, $/ from the workflow's own repository) or a Docker image (docker://), inside which no rule looks, and not another spelling that the runner's source reads as an action, which the rules would not recognise (it takes \ for / and leaves empty parts out, so actions\download-artifact@… is download-artifact, and it keeps . and .. in an action's path, so github/codeql-action/./init@… is CodeQL's init). No job calls another workflow (jobs.<id>.uses:), whose steps no rule reads.
#   - Nothing can skip the first step of a job that downloads an artifact or uploads a SARIF file, its guard, or let the job go on after it failed, or make it run something else than its script: no if: or continue-on-error: on it, no continue-on-error: on the job, no shell: on it, no defaults: run: shell: of the job or the workflow, and no BASH_ENV or SHELLOPTS, in any letter case, in an env: that reaches it (bash runs the file that BASH_ENV names before the script, and SHELLOPTS=noexec makes it read the script without running it; Windows reads the names of environment variables in any letter case).
# GitHub finds an action's owner and repository whatever their letter case, so the rules recognise these actions in any letter case and with any ref, and fail on a ref that is not a full commit SHA. The runner hands each input of a step (with:) to its action as INPUT_<NAME>, the name in upper case, so the rules read inputs in any letter case: Name: is name:.
# In this repository's copies of all six shared workflows (codeql.yml, dco.yml, reuse.yml, scorecard.yml, supply-chain.yml and workflow-lint.yml), they also check how Python runs (PY-ISOLATE):
#   - Every name of a Python interpreter in a run: script, a shell: or a value of an env: (the workflow's, a job's, a job's container's or a step's) is followed by -I, isolated mode. Started with -m, with -c or with a program on its standard input, Python otherwise puts its working folder, the root of the checkout, first on its module path, and started with a script, the script's own folder, so that a file of the checkout named like one of Python's standard modules would be imported in its place; -I leaves both off the path, and ignores the PYTHON* environment variables and the user's site-packages. The rule reads text, not shell: -I must be the next argument after the name, as an argument of its own, and a name of Python counts wherever it stands, also in prose, as a variable ($python) or as the delimiter of a here-document, in any letter case (py, Windows' launcher, only in lower case, because PY is a common delimiter).
#   - No run: script or shell: holds an expression (${{ … }}), whose value GitHub puts into it before the shell reads it, where the rule cannot see it; and no step or job uses a local action, a Docker image or another workflow, inside which the rule does not look (uses_problems, as in codeql.yml and scorecard.yml).
#   - In dco.yml, reuse.yml, supply-chain.yml and workflow-lint.yml, all of whose jobs run Python or a Python tool, every job sets PYTHONSAFEPATH: "1" in its env: or the workflow's, so that a Python that a tool starts by itself without -I or -E (pip-audit starts one, through its dependency pip-api) leaves its working folder off its module path too (Python 3.11 and later); no env: sets PYTHONSAFEPATH otherwise, and no run: script or shell: names it.
# What the rule does not read: the inputs of a step (with:), which go to an action; the value of an expression in an env:, such as a matrix value or a step's output, which a script could run as Python through the variable; a script that a run: script starts by its #! line, or that an action runs; and any spelling of a name of Python outside its pattern (PYTHON_NAME below: PY, a name put together from parts or quoted in pieces, a link or a copy under another name). Those are left to the review that every change under .github/ gets as a security-relevant change (AGENTS.md).
# The workflows are read as text by a small reader of the plain layout that these workflows use, not by a YAML library (the checks use Python's standard library only); a workflow that it cannot read fails the tests, and so does any character that YAML parsers may read as a line break or that does not show (every control character but the line feed, every format character, the line and paragraph separators, every space but ASCII's), a folded block scalar (">", whose lines YAML joins into one, so that a script would run otherwise than its lines read), and two keys of a mapping that differ only in letter case, which GitHub refuses too. Each rule is also tested on broken examples.
#
# Needs Python 3.9 or later, nothing else. This folder is identical in all five BayanDocs repositories: change it in all of them together.

from __future__ import annotations

import re
import unicodedata
import unittest
from pathlib import Path
from typing import Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple, Union

WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"
# The shared workflows that these tests check, and the one of them whose SARIF files must be checked against their analysis's SHA-256.
SHARED = ("codeql.yml", "scorecard.yml")
SARIF_CHECKED = "codeql.yml"
# The shared workflows whose Python must run in isolated mode: all six, codeql.yml with the languages and the toolchains that are each repository's own. Those of them that run Python, which the test must find doing so.
PYTHON_CHECKED = ("codeql.yml", "dco.yml", "reuse.yml", "scorecard.yml", "supply-chain.yml", "workflow-lint.yml")
RUN_PYTHON = ("dco.yml", "reuse.yml", "supply-chain.yml", "workflow-lint.yml")

# The actions that the rules check: an owner and repository, and the path of the action in it (None for any path, the repository's own action included). GitHub finds the owner and repository whatever their letter case, so a step is recognised in any letter case and with any ref; the rules then fail on a ref that is not a full commit SHA.
CODEQL_INIT = ("github/codeql-action", "init")
UPLOAD_SARIF = ("github/codeql-action", "upload-sarif")
DOWNLOAD = ("actions/download-artifact", None)
UPLOAD = ("actions/upload-artifact", None)
FULL_SHA = re.compile(r"[0-9a-f]{40}")
# A step's uses: as a local action (./ and .\ name the checked-out files, $/ the workflow's own repository), as a Docker image, and in the one form in which the rules recognise an action, its name (owner, repository and path) captured. GitHub runs docker:// (in lower case only) as a Docker image, ./, .\ and $/ as local actions, and splits any other uses: at its @ and then at both / and \, leaving empty parts out (actions/runner, src/Sdk/WorkflowParser/Conversion/WorkflowTemplateConverter.cs:1761-1783, src/Sdk/DTPipelines/Pipelines/PipelineConstants.cs:55-80); the parts after the repository become the action's path, . and .. included, which src/Runner.Worker/ActionManager.cs:715-718 joins to the action's folder without normalising it. The rule refuses docker:// in any letter case, which only refuses more.
LOCAL_ACTION = re.compile(r"\.[/\\]|\$/")
DOCKER_IMAGE = re.compile(r"docker://", re.IGNORECASE)
ACTION_FORM = re.compile(r"([A-Za-z0-9_-][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.-]+)+)@[^\s@]+")
# What a CodeQL init step must set so that the action restores and saves no cache (github/codeql-action 4.39.3: TRAP caching, on by default on GitHub's runners; dependency caching, off by default; overlay-base databases and their status, which GitHub's feature flags can switch on).
NO_CACHE = ((("with", "trap-caching"), "false"), (("with", "dependency-caching"), "false"), (("env", "CODEQL_OVERLAY_DATABASE_MODE"), "none"))
# download-artifact's inputs that choose artifacts by name, or from another run or repository.
REFUSED_INPUTS = (("name", "downloads an artifact by its name"), ("pattern", "downloads the artifacts whose names match a pattern"), ("github-token", "downloads from another run or repository"), ("repository", "downloads from another repository"), ("run-id", "downloads from another run"))
NOT_CANCELLED = re.compile(r"(?:\$\{\{\s*!\s*cancelled\(\s*\)\s*\}\}|!\s*cancelled\(\s*\))")
# A name of a Python interpreter as a word of its own: python, python3, python3.12, pythonw or pypy3 in any letter case, also with ABI flags (t free-threaded as in python3.13t, d debug, m before Python 3.8), as Debian's debug build (python3-dbg) or Windows' (python_d), and py, Windows' launcher, in lower case only (PY is a common delimiter of here-documents), each also with .exe, after a path, a quote or a variable's $ (/usr/bin/python3, C:\Python312\python.exe, "$python"), but not inside a longer name (check_dco.py, python3-venv) or as a folder (python/bin, and Python312 in C:\Python312\, since a backslash ends a folder's name as a slash does).
PYTHON_NAME = re.compile(r"(?<![A-Za-z0-9_.-])(?:(?i:(?:python|pypy)w?(?:[0-9]+(?:\.[0-9]+)*[dmt]*)?w?(?:-dbg|_d)?(?:\.exe)?)|py(?:\.exe)?)(?![A-Za-z0-9_./\\-])")
# What must follow such a name: -I as the next argument, on its own, after the quote, brace or parenthesis that ends the name, if any.
ISOLATED = re.compile(r"[\"'})]*[ \t]+-I(?=[\s\"']|$)")
# The variable with which Python 3.11 and later leave the working folder, or a script's own folder, off the module path, as -P does, also in a Python that a tool starts by itself without -I or -E (safe_path_problems).
SAFE_PATH = "PYTHONSAFEPATH"
# What can keep a job's first step, its guard, from stopping the job.
JOB_CONTINUES = "it has continue-on-error:, with which a run can pass although the job failed"
GUARD_IF = "its first step has an if: of its own, which can skip it"
GUARD_CONTINUES = "its first step has continue-on-error:, with which the job goes on after the step failed"
GUARD_SHELL = "its first step has a shell: of its own, which can run something else than its script"
# The variables with which bash runs other code before a script, or reads it without running it, found in any letter case (sets).
SHELL_VARIABLES = {"BASH_ENV": "runs the file that it names before the script", "SHELLOPTS": "reads the script without running it (noexec)"}

Node = Union[str, List["Node"], Dict[str, "Node"]]


class ReadError(Exception):
    """A workflow that the reader cannot read."""


# The reader: mappings ("key: value", "key:" with a block below), lists ("- item", "[a, b]"), literal block scalars ("|"), "{}", quoted and plain scalars, comments; two spaces per level.

LINE = re.compile(r"(?P<indent> *)(?P<dash>- )?(?P<rest>.*)")
KEY = re.compile(r"(?P<key>[A-Za-z0-9_.-]+):(?: +(?P<value>.*))?")


def scalar(text: str, number: int) -> str:
    """A scalar without its quotes or trailing comment."""
    text = text.strip()
    if text[:1] in ("'", '"'):
        quote = text[0]
        end = 1
        while True:
            end = text.find(quote, end)
            if end < 0:
                raise ReadError(f"line {number}: unterminated quoted value")
            if quote == "'" and text[end + 1 : end + 2] == "'":
                end += 2
                continue
            break
        rest = text[end + 1 :].strip()
        if rest and not rest.startswith("#"):
            raise ReadError(f"line {number}: text after a quoted value")
        inner = text[1:end]
        if quote == '"' and "\\" in inner:
            raise ReadError(f"line {number}: an escape in a double-quoted value")
        return inner.replace("''", "'") if quote == "'" else inner
    if text[:1] == ">":
        # YAML joins the lines of a folded block scalar into one, with or without an indentation indicator, while this reader would read them one by one: a guard whose first line is a comment would read as a check here and run as one comment.
        raise ReadError(f"line {number}: a folded block scalar ({text}), whose lines YAML joins into one; write a literal one (|)")
    if text[:1] in ("&", "*", "!", "%", "@", "`", "{", "|"):
        raise ReadError(f"line {number}: a value this reader does not read: {text}")
    return re.split(r"\s#", text, maxsplit=1)[0].strip() if not text.startswith("#") else ""


def refused_character(character: str) -> bool:
    """A character that YAML parsers may read as a line break (U+0085, U+2028, U+2029, a carriage return) or that does not show: every control character but the line feed (a tab included), every format character (such as U+200B or the bidirectional controls), the line and paragraph separators, and every space but ASCII's."""
    return character not in "\n " and unicodedata.category(character) in ("Cc", "Cf", "Zl", "Zp", "Zs")


class Reader:
    def __init__(self, text: str) -> None:
        for number, line in enumerate(text.split("\n"), start=1):
            for character in line:
                if refused_character(character):
                    raise ReadError(f"line {number}: the character U+{ord(character):04X}, which YAML parsers may read as a line break, or which does not show")
        self.lines = text.split("\n")
        self.index = 0

    def content(self) -> Optional[Tuple[int, int, str]]:
        """The next line with content (number, indent, text), skipping blank and comment lines, without consuming it."""
        while self.index < len(self.lines):
            line = self.lines[self.index].rstrip()
            stripped = line.lstrip(" ")
            if stripped and not stripped.startswith("#"):
                return self.index + 1, len(line) - len(stripped), stripped
            self.index += 1
        return None

    def block(self, indent: int) -> Node:
        """The mapping or list whose lines are indented by `indent`."""
        first = self.content()
        if first is None or first[1] != indent:
            raise ReadError(f"line {first[0] if first else len(self.lines)}: expected a block indented by {indent}")
        return self.sequence(indent) if first[2].startswith("- ") or first[2] == "-" else self.mapping(indent, first[2], False)

    def sequence(self, indent: int) -> List[Node]:
        items: List[Node] = []
        while True:
            line = self.content()
            if line is None or line[1] < indent:
                return items
            number, at, text = line
            if at != indent or not text.startswith("- "):
                raise ReadError(f"line {number}: expected a list item indented by {indent}")
            rest = text[2:]
            if KEY.fullmatch(rest):
                items.append(self.mapping(indent + 2, rest, True))
            else:
                self.index += 1
                items.append(scalar(rest, number))

    def mapping(self, indent: int, first: str, after_dash: bool) -> Dict[str, Node]:
        result: Dict[str, Node] = {}
        started = False
        while True:
            line = self.content()
            if line is None:
                return result
            number, at, text = line
            if started or not after_dash:
                if at < indent:
                    return result
                if at != indent:
                    raise ReadError(f"line {number}: unexpected indentation")
            else:
                text = first
            started = True
            match = KEY.fullmatch(text)
            if match is None:
                if at == indent - 2 and text.startswith("- "):
                    return result
                raise ReadError(f"line {number}: expected key: value, found {text}")
            key, value = match.group("key"), (match.group("value") or "").strip()
            # GitHub refuses two keys of a mapping that differ only in letter case (actions/runner, TemplateReader.cs: a HashSet with StringComparer.OrdinalIgnoreCase, "already defined"), so inputs and variable names can be looked up in any letter case.
            if key.lower() in (name.lower() for name in result):
                raise ReadError(f"line {number}: the key {key} twice, in any letter case")
            self.index += 1
            if value in ("", "#") or value.startswith("# "):
                below = self.content()
                result[key] = self.block(below[1]) if below is not None and below[1] > indent else ""
            elif re.fullmatch(r"\|[-+]?", value):
                result[key] = self.block_scalar(indent)
            elif value.startswith("["):
                inner = value[1 : value.index("]")] if "]" in value else None
                if inner is None or "[" in inner:
                    raise ReadError(f"line {number}: a list this reader does not read: {value}")
                result[key] = [scalar(item, number) for item in inner.split(",") if item.strip()]
            elif re.fullmatch(r"\{\}(\s+#.*)?", value):
                result[key] = {}
            else:
                result[key] = scalar(value, number)

    def block_scalar(self, indent: int) -> str:
        lines: List[str] = []
        while self.index < len(self.lines):
            line = self.lines[self.index].rstrip()
            if line.strip() and len(line) - len(line.lstrip(" ")) <= indent:
                break
            lines.append(line)
            self.index += 1
        while lines and not lines[-1].strip():
            lines.pop()
        margin = min((len(line) - len(line.lstrip(" ")) for line in lines if line.strip()), default=0)
        return "\n".join(line[margin:] for line in lines)


def read(text: str) -> Dict[str, Node]:
    reader = Reader(text)
    workflow = reader.block(0)
    rest = reader.content()
    if rest is not None:
        raise ReadError(f"line {rest[0]}: text this reader does not read")
    if not isinstance(workflow, dict):
        raise ReadError("a workflow is a mapping")
    return workflow


# Accessors that give an empty value of the expected type where a key is missing, and refuse a value of another type.


def mapping(node: Optional[Node], what: str) -> Dict[str, Node]:
    if node is None or node == "":
        return {}
    if not isinstance(node, dict):
        raise ReadError(f"{what} is not a mapping")
    return node


def text(node: Optional[Node], what: str) -> str:
    if node is None:
        return ""
    if not isinstance(node, str):
        raise ReadError(f"{what} is not a single value")
    return node


def jobs(workflow: Dict[str, Node]) -> Dict[str, Dict[str, Node]]:
    return {name: mapping(job, f"job {name}") for name, job in mapping(workflow.get("jobs"), "jobs").items()}


def steps(job: Dict[str, Node], name: str) -> List[Dict[str, Node]]:
    listed = job.get("steps", [])
    if not isinstance(listed, list):
        raise ReadError(f"the steps of job {name} are not a list")
    return [mapping(step, f"a step of job {name}") for step in listed]


def needs(job: Dict[str, Node]) -> List[str]:
    value = job.get("needs", [])
    return [value] if isinstance(value, str) else [text(item, "needs") for item in value] if isinstance(value, list) else []


def matrix_values(job: Dict[str, Node], name: str, key: str) -> List[str]:
    """Every value that a job's matrix gives `key`, in its own list and in its include entries; refuses a value from an expression."""
    matrix = mapping(mapping(job.get("strategy"), f"the strategy of job {name}").get("matrix"), f"the matrix of job {name}")
    values: List[str] = []
    own = matrix.get(key)
    entries = [own] if isinstance(own, str) else list(own) if isinstance(own, list) else []
    entries += [mapping(item, "an include entry").get(key) for item in matrix.get("include", []) or []]  # type: ignore[union-attr]
    for entry in entries:
        if entry is None:
            continue
        value = text(entry, f"matrix.{key} of job {name}")
        if "${{" in value:
            raise ReadError(f"job {name}: its matrix gives {key} the value of an expression")
        if value not in values:
            values.append(value)
    return values


def script(step: Dict[str, Node]) -> List[str]:
    """A step's script, line by line, each without the indentation."""
    return [line.strip() for line in text(step.get("run"), "a run: script").split("\n")]


def step_input(step: Dict[str, Node], name: str) -> Optional[Node]:
    """The input `name` (in lower case) that a step gives its action (with:), found in any letter case, else None: the runner hands each input to the action as the environment variable INPUT_<NAME>, the name in upper case (actions/runner, src/Runner.Worker/Handlers/Handler.cs, AddInputsToEnvironment), so the action reads Name: as name:. The reader admits only ASCII letters, digits, "_", "." and "-" in a key, and refuses two keys of a mapping that differ only in letter case, so at most one input matches."""
    return next((value for key, value in mapping(step.get("with"), "with").items() if key.lower() == name), None)


def uses_ref(step: Dict[str, Node], action: Tuple[str, Optional[str]]) -> Optional[str]:
    """The ref after the @ when the step uses `action` (its owner, repository and path compared without regard to letter case), else None."""
    match = re.fullmatch(r"([^/@]+/[^/@]+)(?:/([^@]*))?@(.*)", text(step.get("uses"), "uses"), re.DOTALL)
    repository, path = action
    if match is None or match.group(1).lower() != repository or (path is not None and (match.group(2) or "").strip("/").lower() != path):
        return None
    return match.group(3)


def sets(node: Optional[Node], key: str) -> bool:
    """Whether a mapping anywhere in `node` has the key `key` (in upper case), in any letter case, apart from the inputs that a step gives its action (with:), which reach no shell. Windows reads the names of environment variables in any letter case (actions/runner, src/Runner.Common/Util/VarUtil.cs, EnvironmentVariableKeyComparer), so there bash_env: sets BASH_ENV; on Linux and macOS another letter case only refuses more."""
    if isinstance(node, dict):
        return any(name.upper() == key for name in node) or any(sets(value, key) for name, value in node.items() if name != "with")
    return isinstance(node, list) and any(sets(item, key) for item in node)


def guard_problems(workflow: Dict[str, Node], job: Dict[str, Node], name: str) -> List[str]:
    """What can keep the first step of a job that downloads an artifact or uploads a SARIF file, its guard, from stopping the job: an if: of its own can skip it; continue-on-error: on it or on the job lets the job or the run go on after it failed; a shell: of its own, or the job's or the workflow's defaults: run: shell:, can run something else than its script; and BASH_ENV or SHELLOPTS, in any letter case, in an env: that reaches it (the workflow's, or any in the job: its own, its steps', its container's) makes bash run other code first or read the script without running it."""
    problems = []
    if "continue-on-error" in job:
        problems.append(JOB_CONTINUES)
    listed = steps(job, name)
    first = listed[0] if listed else {}
    problems += [problem for key, problem in (("if", GUARD_IF), ("continue-on-error", GUARD_CONTINUES), ("shell", GUARD_SHELL)) if key in first]
    for node, what in ((job, "the job"), (workflow, "the workflow")):
        if "shell" in mapping(mapping(node.get("defaults"), f"the defaults of {what}").get("run"), f"the defaults of {what}"):
            problems.append(f"{what} sets defaults: run: shell:, which can run something else than the first step's script")
    # The env: mappings that reach the first step, each refused if given by an expression, whose variables this reader cannot see.
    container = job.get("container")
    workflow_env = mapping(workflow.get("env"), "the env of the workflow")
    for env in (job.get("env"), first.get("env"), container.get("env") if isinstance(container, dict) else None):
        mapping(env, "an env: that reaches the first step")
    for variable, effect in SHELL_VARIABLES.items():
        if sets(workflow_env, variable) or sets(job, variable):
            problems.append(f"{variable} is set in an env: that reaches its first step, with which bash {effect}")
    return problems


# The rules.


def uses_problem(uses: str) -> Optional[str]:
    """Why a step's uses: is not an action in the form in which the rules recognise one (uses_ref), if it is not: a local action or a Docker image, inside which no rule looks; another spelling than <owner>/<repository>[/<path>]@<ref> with one / between its parts (by the runner's source, actions\\download-artifact@… runs download-artifact); a part that is . or .. (github/codeql-action/./init@… runs CodeQL's init, whose path the rules compare as written); or a repository whose name ends in .git, which the rules do not take for the repository and whose resolution by GitHub nobody has shown."""
    if LOCAL_ACTION.match(uses):
        return "is a local action, inside which no rule looks"
    if DOCKER_IMAGE.match(uses):
        return "is a Docker image, inside which no rule looks"
    form = ACTION_FORM.fullmatch(uses)
    if form is None:
        return "is not <owner>/<repository>[/<path>]@<ref> with one / between its parts, the form in which the rules recognise an action"
    parts = form.group(1).split("/")
    if any(part in (".", "..") for part in parts):
        return "has a part . or .., which the runner keeps in the action's path, while the rules compare the path as written"
    if parts[1].lower().endswith(".git"):
        return "names its repository with .git at its end, which the rules do not take for the repository"
    return None


def uses_problems(workflow: Dict[str, Node]) -> List[str]:
    """Each job that calls another workflow (its own uses:), whose steps no rule reads, and each step whose uses: uses_problem refuses."""
    problems = []
    for name, job in jobs(workflow).items():
        if "uses" in job:
            problems.append(f"job {name}: it calls the workflow {text(job.get('uses'), 'uses')}, whose steps no rule reads")
        for number, step in enumerate(steps(job, name), start=1):
            if "uses" in step:
                uses = text(step.get("uses"), "uses")
                problem = uses_problem(uses)
                if problem is not None:
                    problems.append(f"job {name}, step {number}: {uses} {problem}")
    return problems


def cache_problems(workflow: Dict[str, Node]) -> List[str]:
    """Each CodeQL init step that leaves a cache of CodeQL on, or is not pinned to a full commit SHA."""
    problems = []
    for name, job in jobs(workflow).items():
        for number, step in enumerate(steps(job, name), start=1):
            ref = uses_ref(step, CODEQL_INIT)
            if ref is None:
                continue
            if not FULL_SHA.fullmatch(ref):
                problems.append(f"job {name}, step {number}: its CodeQL init step is not pinned to a full commit SHA (40 lower-case hexadecimal digits)")
            for (section, key), value in NO_CACHE:
                # An input in any letter case, as the action reads it; a variable in its exact letter case, as Linux, where these jobs run, reads it.
                found = step_input(step, key) if section == "with" else mapping(step.get(section), section).get(key)
                if text(found, key) != value:
                    problems.append(f"job {name}, step {number}: its CodeQL init step does not set {key}: {value} in its {section}:")
    return problems


Read = Tuple[str, Optional[str]]  # an output that a consuming job reads, and the matrix value of the run that reads it, if it reads one per run


def needed_outputs(expression: str, name: str, job: Dict[str, Node]) -> Union[Tuple[str, List[Read]], str]:
    """The job that `expression` reads from and the outputs it reads (one per run of the consuming job's matrix for an index by matrix value), or why it is not an output of a job that the consuming job needs."""
    plain = re.fullmatch(r"\$\{\{\s*needs\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)\s*\}\}", expression)
    per_run = re.fullmatch(r"\$\{\{\s*needs\.([A-Za-z0-9_-]+)\.outputs\[\s*format\(\s*'\{0\}([A-Za-z0-9_-]*)'\s*,\s*matrix\.([A-Za-z0-9_-]+)\s*\)\s*\]\s*\}\}", expression)
    match = plain or per_run
    if match is None:
        return f"{expression} is not an output of a job it needs"
    if match.group(1) not in needs(job):
        return f"{expression} is an output of the job {match.group(1)}, which it does not need"
    if plain is not None:
        return plain.group(1), [(plain.group(2), None)]
    values = matrix_values(job, name, per_run.group(3))
    if not values:
        return f"{expression} reads matrix.{per_run.group(3)}, which its matrix does not give"
    return per_run.group(1), [(f"{value}{per_run.group(2)}", value) for value in values]


def producing_step(producer: str, job: Dict[str, Node], read: Read, field: str) -> Union[Tuple[int, Dict[str, Node]], str]:
    """The step (with its index) whose output `field` the producing job's output passes on: `${{ steps.<id>.outputs.<field> }}` in a job without a matrix, and in a matrix job only `${{ matrix.<key> == '<value>' && steps.<id>.outputs.<field> || '' }}`, with the reading run's value, so that no other run sets it."""
    output, value = read
    expression = text(mapping(job.get("outputs"), f"the outputs of job {producer}").get(output), output)
    if not expression:
        return f"the job {producer} has no output {output}"
    if "matrix" not in mapping(job.get("strategy"), "strategy"):
        match = re.fullmatch(rf"\$\{{\{{\s*steps\.([A-Za-z0-9_-]+)\.outputs\.{field}\s*\}}\}}", expression)
        if match is None:
            return f"the output {output} of the job {producer} is not the {field} output of one of its steps"
        step_id = match.group(1)
    else:
        match = re.fullmatch(rf"\$\{{\{{\s*matrix\.([A-Za-z0-9_-]+)\s*==\s*'([^']*)'\s*&&\s*steps\.([A-Za-z0-9_-]+)\.outputs\.{field}\s*\|\|\s*''\s*\}}\}}", expression)
        if match is None or match.group(2) != value or value not in matrix_values(job, producer, match.group(1)):
            return f"the output {output} of the matrix job {producer} is not set by the run of its matrix value {value or '(none read)'} alone"
        step_id = match.group(3)
    for index, step in enumerate(steps(job, producer)):
        if text(step.get("id"), "id") == step_id:
            return index, step
    return f"the job {producer} has no step {step_id}"


def stops_unless_number(lines: Sequence[str], variable: str) -> bool:
    """Whether a script ends the job unless the variable holds a positive whole number: a case that exits for '' | 0* | *[!0-9]*."""
    start = list(lines).index(f'case "${variable}" in') if f'case "${variable}" in' in lines else -1
    if start < 0 or start + 1 >= len(lines) or lines[start + 1] != "'' | 0* | *[!0-9]*)":
        return False
    end = list(lines).index(";;", start) if ";;" in lines[start:] else len(lines)
    return "exit 1" in lines[start + 2 : end]


def stops_unless_sha256(lines: Sequence[str], variable: str) -> bool:
    """Whether a script ends the job unless the variable holds a SHA-256 in lowercase hexadecimal."""
    test = f'if ! [[ "${variable}" =~ ^[0-9a-f]{{64}}$ ]]; then'
    if test not in lines:
        return False
    start = list(lines).index(test)
    end = list(lines).index("fi", start) if "fi" in lines[start:] else len(lines)
    return "exit 1" in lines[start + 1 : end]


def first_step_checks(job: Dict[str, Node], name: str, expression: str, stops: Callable[[Sequence[str], str], bool]) -> bool:
    """Whether the job's first step reads `expression` into a variable of its env: and ends the job unless `stops` says the value is good."""
    listed = steps(job, name)
    if not listed:
        return False
    first = listed[0]
    return any(text(value, variable) == expression and stops(script(first), variable) for variable, value in mapping(first.get("env"), "env").items())


def upload_problem(producer: str, output: str, step: Dict[str, Node]) -> Optional[str]:
    """Why the step whose output a producing job's output passes on is not an actions/upload-artifact step pinned to a full commit SHA, if it is not."""
    ref = uses_ref(step, UPLOAD)
    if ref is None:
        return f"the output {output} of the job {producer} does not come from actions/upload-artifact"
    if not FULL_SHA.fullmatch(ref):
        return f"the output {output} of the job {producer} comes from an actions/upload-artifact step that is not pinned to a full commit SHA (40 lower-case hexadecimal digits)"
    return None


def download_problems(workflow: Dict[str, Node]) -> Dict[str, List[str]]:
    """What is wrong with each download-artifact step, by job and step."""
    every = jobs(workflow)
    result: Dict[str, List[str]] = {}
    for name, job in every.items():
        for number, step in enumerate(steps(job, name), start=1):
            ref = uses_ref(step, DOWNLOAD)
            if ref is None:
                continue
            problems = result.setdefault(f"{name}, step {number}", [])
            if not FULL_SHA.fullmatch(ref):
                problems.append("is not pinned to a full commit SHA (40 lower-case hexadecimal digits)")
            problems += [f"{reason} ({key}:)" for key, reason in REFUSED_INPUTS if step_input(step, key) is not None]
            ids = text(step_input(step, "artifact-ids"), "artifact-ids")
            source = needed_outputs(ids, name, job) if ids else "gives no artifact-ids, so it downloads every artifact of the run"
            if isinstance(source, str):
                problems.append(source)
            else:
                producer, reads = source
                for read in reads:
                    found = producing_step(producer, every.get(producer, {}), read, "artifact-id")
                    problem = found if isinstance(found, str) else upload_problem(producer, read[0], found[1])
                    if problem is not None:
                        problems.append(problem)
                if not first_step_checks(job, name, ids, stops_unless_number):
                    problems.append(f"its job's first step does not stop the job unless {ids} is a number")
            problems += guard_problems(workflow, job, name)
    return result


def as_in_script(path: str) -> str:
    """A path as a step's input gives it and as a script names it."""
    return re.sub(r"^\$\{\{\s*runner\.temp\s*\}\}", "$RUNNER_TEMP", path)


def sarif_problems(workflow: Dict[str, Node]) -> Dict[str, List[str]]:
    """What is wrong with each job that uploads a SARIF file to code scanning."""
    every = jobs(workflow)
    result: Dict[str, List[str]] = {}
    for name, job in every.items():
        listed = steps(job, name)
        uploads = [index for index, step in enumerate(listed) if uses_ref(step, UPLOAD_SARIF) is not None]
        if not uploads:
            continue
        problems = result.setdefault(name, [])
        if not NOT_CANCELLED.fullmatch(text(job.get("if"), "if")):
            problems.append("it does not run with if: ${{ !cancelled() }}, so GitHub skips it when its analysis failed")
        problems += guard_problems(workflow, job, name)
        for at in uploads:
            if not FULL_SHA.fullmatch(uses_ref(listed[at], UPLOAD_SARIF) or ""):
                problems.append("its upload-sarif step is not pinned to a full commit SHA (40 lower-case hexadecimal digits)")
            sarif = as_in_script(text(step_input(listed[at], "sarif_file"), "sarif_file"))
            check = listed[at - 1] if at > 0 else {}
            env = list(mapping(check.get("env"), "env").items())
            if len(env) != 1 or text(check.get("run"), "run") != f'echo "${env[0][0]}  {sarif}" | sha256sum --check --strict':
                problems.append(f"the step before its upload does not check {sarif} with sha256sum --check --strict")
                continue
            variable, expression = env[0][0], text(env[0][1], "env")
            if "if" in check or "continue-on-error" in check:
                problems.append("the step that checks the SHA-256 has an if: or a continue-on-error: of its own")
            if not first_step_checks(job, name, expression, stops_unless_sha256):
                problems.append(f"its first step does not stop the job unless {expression} is a SHA-256")
            source = needed_outputs(expression, name, job)
            if isinstance(source, str):
                problems.append(source)
                continue
            producer, reads = source
            producer_steps = steps(every.get(producer, {}), producer)
            for read in reads:
                found = producing_step(producer, every.get(producer, {}), read, "sha256")
                if isinstance(found, str):
                    problems.append(found)
                    continue
                index, hashing = found
                upload = producer_steps[index + 1] if index + 1 < len(producer_steps) else {}
                uploaded = as_in_script(text(step_input(upload, "path"), "path"))
                lines = script(hashing)
                if not (uses_ref(upload, UPLOAD) is not None and any(f'sha256sum "{uploaded}"' in line for line in lines) and any('"sha256=' in line and '>> "$GITHUB_OUTPUT"' in line for line in lines)):
                    problems.append(f"the output {read[0]} of the job {producer} is not the SHA-256 of the file that its next step uploads")
                elif (problem := upload_problem(producer, read[0], upload)) is not None:
                    problems.append(problem)
    return result


class Passage(NamedTuple):
    """A text of a workflow that the Python rules read: a run: script, a shell: or the value of a variable of an env:. Where it stands, its kind ("run", "shell" or "env"), the variable (an env:'s only), and the text."""

    where: str
    kind: str
    variable: str
    value: str


def passages(workflow: Dict[str, Node]) -> List[Passage]:
    """Every run: script, shell: and value of an env: of a workflow: the workflow's defaults: run: shell: and env:, and in each job its defaults: run: shell:, its env:, its container's env:, and each step's shell:, env: and run: script. A shell: runs every script of its step, job or workflow, and a script can run Python through a variable that an env: sets."""
    found: List[Passage] = []

    def env(node: Dict[str, Node], what: str, where: str) -> None:
        for key, value in mapping(node.get("env"), f"the env of {what}").items():
            found.append(Passage(f"{where} {key}", "env", key, text(value, f"{where} {key}")))

    def shell_and_env(node: Dict[str, Node], what: str, prefix: str) -> None:
        run = mapping(mapping(node.get("defaults"), f"the defaults of {what}").get("run"), f"the defaults of {what}")
        if "shell" in run:
            found.append(Passage(f"{prefix}defaults: run: shell:", "shell", "", text(run["shell"], f"the shell of {what}")))
        env(node, what, f"{prefix}env:")

    shell_and_env(workflow, "the workflow", "the workflow's ")
    for name, job in jobs(workflow).items():
        shell_and_env(job, f"job {name}", f"job {name}: its ")
        container = job.get("container")
        if isinstance(container, dict):
            env(container, f"the container of job {name}", f"job {name}: its container's env:")
        for number, step in enumerate(steps(job, name), start=1):
            where = f"job {name}, step {number}: its "
            if "shell" in step:
                found.append(Passage(f"{where}shell:", "shell", "", text(step["shell"], f"{where}shell:")))
            env(step, f"job {name}, step {number}", f"{where}env:")
            if "run" in step:
                found.append(Passage(f"{where}run: script", "run", "", text(step["run"], f"{where}run: script")))
    return found


def python_calls(workflow: Dict[str, Node]) -> List[Tuple[str, str, bool]]:
    """Every line of a run: script, a shell: or a value of an env: of a workflow (passages) that names a Python interpreter: where it stands, the line, and whether -I follows every name of Python on it."""
    found: List[Tuple[str, str, bool]] = []
    for passage in passages(workflow):
        for line in passage.value.split("\n"):
            names = list(PYTHON_NAME.finditer(line))
            if names:
                found.append((passage.where, line.strip(), all(ISOLATED.match(line, name.end()) for name in names)))
    return found


def python_problems(workflow: Dict[str, Node]) -> List[str]:
    """Each line of a run: script, shell: or value of an env: that names Python without -I, isolated mode, as the next argument."""
    return [f"{where} names Python without -I (isolated mode) as the next argument: {line}" for where, line, isolated in python_calls(workflow) if not isolated]


def expression_problems(workflow: Dict[str, Node]) -> List[str]:
    """Each line of a run: script or a shell: that holds an expression: GitHub puts the expression's value into the text before the shell reads it, so the expression could name Python where the rule cannot see it."""
    return [f"{passage.where} holds an expression (${{{{ … }}}}), whose value the rule cannot read: {line.strip()}" for passage in passages(workflow) if passage.kind != "env" for line in passage.value.split("\n") if "${{" in line]


def safe_path_problems(workflow: Dict[str, Node]) -> List[str]:
    """Each job whose env: and the workflow's leave PYTHONSAFEPATH unset or set otherwise than to "1", so that a Python that a tool starts by itself, without -I or -E, would put its working folder first on its module path (Python 3.11 and later read PYTHONSAFEPATH); each env: that sets PYTHONSAFEPATH, in any letter case, otherwise than PYTHONSAFEPATH: "1" (Windows reads the names of environment variables in any letter case, Linux only as written); and each line of a run: script or a shell: that names it, in any letter case, which could unset or change it, for the later steps too through $GITHUB_ENV."""
    problems = []
    workflow_env = mapping(workflow.get("env"), "the env of the workflow")
    for name, job in jobs(workflow).items():
        envs = (mapping(job.get("env"), f"the env of job {name}"), workflow_env)
        if not any(text(env.get(SAFE_PATH), SAFE_PATH) == "1" for env in envs):
            problems.append(f'job {name}: neither its env: nor the workflow\'s sets {SAFE_PATH}: "1"')
    for passage in passages(workflow):
        if passage.kind == "env":
            if passage.variable.upper() == SAFE_PATH and (passage.variable, passage.value) != (SAFE_PATH, "1"):
                problems.append(f'{passage.where} is {passage.value!r}: an env: may set {SAFE_PATH}, spelled so, only to "1"')
        else:
            problems += [f"{passage.where} names {SAFE_PATH}, which only an env: may set: {line.strip()}" for line in passage.value.split("\n") if SAFE_PATH in line.upper()]
    return problems


class SharedWorkflowTests(unittest.TestCase):
    def test_the_shared_workflows_restore_no_codeql_cache_and_pass_artifacts_only_by_id_and_sarif_files_only_checked(self) -> None:
        found = []
        for file in SHARED:
            workflow = read((WORKFLOWS / file).read_text(encoding="utf-8"))
            with self.subTest(workflow=file):
                self.assertEqual(uses_problems(workflow), [])
                self.assertEqual(cache_problems(workflow), [])
                downloads = download_problems(workflow)
                self.assertEqual({where: problems for where, problems in downloads.items() if problems}, {})
                found += [f"{file}: {where}" for where in downloads]
                if file == SARIF_CHECKED:
                    uploads = sarif_problems(workflow)
                    self.assertEqual({job: problems for job, problems in uploads.items() if problems}, {})
                    self.assertTrue(uploads, "codeql.yml uploads no SARIF file that this reader finds")
                    self.assertTrue(any(uses_ref(step, CODEQL_INIT) is not None for name, job in jobs(workflow).items() for step in steps(job, name)), "codeql.yml has no CodeQL init step that this reader finds")
        # Both workflows hand on artifacts; if the reader stopped finding their downloads, the checks above would pass without checking anything.
        self.assertTrue(any(where.startswith("codeql.yml: ") for where in found), found)
        self.assertTrue(any(where.startswith("scorecard.yml: ") for where in found), found)

    def test_the_shared_workflows_run_python_only_in_isolated_mode(self) -> None:
        self.maxDiff = None
        found = {}
        for file in PYTHON_CHECKED:
            workflow = read((WORKFLOWS / file).read_text(encoding="utf-8"))
            with self.subTest(workflow=file):
                found[file] = len(python_calls(workflow))
                self.assertEqual(python_problems(workflow), [])
                self.assertEqual(expression_problems(workflow), [])
                self.assertEqual(uses_problems(workflow), [])
                if file in RUN_PYTHON:
                    self.assertEqual(safe_path_problems(workflow), [])
        # These workflows run Python; if the rule stopped finding it there, the check above would pass without checking anything.
        for file in RUN_PYTHON:
            self.assertGreater(found.get(file, 0), 0, f"{file}: the rule finds no Python")


SHA = "9000827ccba6bdab643e8b6fd33ac0654aef8333"
NUMBER_GUARD = """        run: |
          case "${variable}" in
            '' | 0* | *[!0-9]*)
              exit 1
              ;;
          esac"""

EXAMPLE_INIT = f"""name: Example
jobs:
  analysis:
    runs-on: ubuntu-24.04
    steps:
      - name: Initialize CodeQL
        uses: github/codeql-action/init@{SHA} # v4.39.3
        env:
          CODEQL_OVERLAY_DATABASE_MODE: none
        with:
          languages: python
          trap-caching: false
          dependency-caching: "false" # quoted: the same text for the action
      - uses: github/codeql-action/init@{SHA}
        env:
          CODEQL_OVERLAY_DATABASE_MODE: overlay
        with:
          trap-caching: true
      - uses: github/codeql-action/analyze@{SHA}
"""


def example_downloads() -> str:
    guard = lambda variable: NUMBER_GUARD.replace("{variable}", variable)  # noqa: E731
    return f"""name: Example
jobs:
  build:
    runs-on: ubuntu-24.04
    outputs:
      artifact-id: ${{{{ steps.upload.outputs.artifact-id }}}}
      from-run: ${{{{ steps.record.outputs.artifact-id }}}}
    steps:
      - id: upload
        uses: actions/upload-artifact@{SHA} # v7.0.2
      - id: record
        run: echo "artifact-id=1" >> "$GITHUB_OUTPUT"
  good:
    needs: build
    runs-on: ubuntu-24.04
    steps:
      - env:
          ID: ${{{{ needs.build.outputs.artifact-id }}}}
{guard("ID")}
      - uses: actions/download-artifact@{SHA} # v8.0.2
        with:
          artifact-ids: ${{{{ needs.build.outputs.artifact-id }}}}
  by-name:
    needs: [build]
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/download-artifact@{SHA}
        with:
          name: package
          pattern: pack*
          repository: someone/else
          run-id: "1"
  not-needed:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/download-artifact@{SHA}
        with:
          artifact-ids: ${{{{ needs.build.outputs.artifact-id }}}}
  not-an-upload:
    needs:
      - build
    runs-on: ubuntu-24.04
    steps:
      - env:
          ID: ${{{{ needs.build.outputs.from-run }}}}
{guard("ID")}
      - uses: actions/download-artifact@{SHA}
        with:
          artifact-ids: ${{{{ needs.build.outputs.from-run }}}}
  unchecked:
    needs: build
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{SHA}
      - uses: actions/download-artifact@{SHA}
        with:
          artifact-ids: ${{{{ needs.build.outputs.artifact-id }}}}
  matrix-build:
    strategy:
      matrix:
        part: [one, two]
        include:
          - part: three
    runs-on: ubuntu-24.04
    outputs:
      one-artifact-id: ${{{{ matrix.part == 'one' && steps.upload.outputs.artifact-id || '' }}}}
      two-artifact-id: ${{{{ matrix.part == 'one' && steps.upload.outputs.artifact-id || '' }}}}
      three-artifact-id: ${{{{ matrix.part == 'three' && steps.upload.outputs.artifact-id || '' }}}}
      shared: ${{{{ steps.upload.outputs.artifact-id }}}}
    steps:
      - id: upload
        uses: actions/upload-artifact@{SHA}
  matrix-use:
    needs: matrix-build
    strategy:
      matrix:
        part: [one, two, three]
    runs-on: ubuntu-24.04
    steps:
      - env:
          ID: ${{{{ needs.matrix-build.outputs[format('{{0}}-artifact-id', matrix.part)] }}}}
{guard("ID")}
      - uses: actions/download-artifact@{SHA}
        with:
          artifact-ids: ${{{{ needs.matrix-build.outputs[format('{{0}}-artifact-id', matrix.part)] }}}}
  matrix-shared:
    needs: matrix-build
    runs-on: ubuntu-24.04
    steps:
      - env:
          ID: ${{{{ needs.matrix-build.outputs.shared }}}}
{guard("ID")}
      - uses: actions/download-artifact@{SHA}
        with:
          artifact-ids: ${{{{ needs.matrix-build.outputs.shared }}}}
"""


EXAMPLE_SARIF = f"""name: Example
jobs:
  analysis:
    strategy:
      matrix:
        language: [actions, python]
    runs-on: ubuntu-24.04
    outputs:
      actions-artifact-id: ${{{{ matrix.language == 'actions' && steps.upload.outputs.artifact-id || '' }}}}
      actions-sha256: ${{{{ matrix.language == 'actions' && steps.sarif.outputs.sha256 || '' }}}}
      python-artifact-id: ${{{{ matrix.language == 'python' && steps.upload.outputs.artifact-id || '' }}}}
      python-sha256: ${{{{ matrix.language == 'python' && steps.sarif.outputs.sha256 || '' }}}}
    steps:
      - name: Record the SHA-256 of the results
        id: sarif
        run: |
          sha256=$(sha256sum "$RUNNER_TEMP/codeql-sarif/upload.sarif" | cut -d ' ' -f 1)
          echo "sha256=$sha256" >> "$GITHUB_OUTPUT"
      - id: upload
        uses: actions/upload-artifact@{SHA}
        with:
          path: ${{{{ runner.temp }}}}/codeql-sarif/upload.sarif
  analyze:
    needs: analysis
    if: ${{{{ !cancelled() }}}}
    strategy:
      matrix:
        language: [actions, python]
    runs-on: ubuntu-24.04
    steps:
      - name: Stop unless the analysis of this language succeeded
        env:
          ARTIFACT_ID: ${{{{ needs.analysis.outputs[format('{{0}}-artifact-id', matrix.language)] }}}}
          SHA256: ${{{{ needs.analysis.outputs[format('{{0}}-sha256', matrix.language)] }}}}
        run: |
          case "$ARTIFACT_ID" in
            '' | 0* | *[!0-9]*)
              echo "::error::no artifact ID"
              exit 1
              ;;
          esac
          if ! [[ "$SHA256" =~ ^[0-9a-f]{{64}}$ ]]; then
            echo "::error::no SHA-256"
            exit 1
          fi
      - uses: actions/download-artifact@{SHA}
        with:
          artifact-ids: ${{{{ needs.analysis.outputs[format('{{0}}-artifact-id', matrix.language)] }}}}
          path: ${{{{ runner.temp }}}}/codeql-sarif
      - name: Check the results against the SHA-256 that their analysis recorded
        env:
          SHA256: ${{{{ needs.analysis.outputs[format('{{0}}-sha256', matrix.language)] }}}}
        run: echo "$SHA256  $RUNNER_TEMP/codeql-sarif/upload.sarif" | sha256sum --check --strict
      - uses: github/codeql-action/upload-sarif@{SHA}
        with:
          sarif_file: ${{{{ runner.temp }}}}/codeql-sarif/upload.sarif
"""
CHECK_STEP = """      - name: Check the results against the SHA-256 that their analysis recorded
        env:
          SHA256: ${{ needs.analysis.outputs[format('{0}-sha256', matrix.language)] }}
        run: echo "$SHA256  $RUNNER_TEMP/codeql-sarif/upload.sarif" | sha256sum --check --strict
"""
ID_GUARD = NUMBER_GUARD.replace("{variable}", "ID")
# A job that downloads by the ID of a needed job's upload, behind a guard that stops it unless the ID is a number.
EXAMPLE_GUARD = f"""name: Example
jobs:
  build:
    runs-on: ubuntu-24.04
    outputs:
      artifact-id: ${{{{ steps.upload.outputs.artifact-id }}}}
    steps:
      - id: upload
        uses: actions/upload-artifact@{SHA}
  use:
    needs: build
    runs-on: ubuntu-24.04
    steps:
      - name: Stop unless the ID is a number
        env:
          ID: ${{{{ needs.build.outputs.artifact-id }}}}
{ID_GUARD}
      - uses: actions/download-artifact@{SHA}
        with:
          artifact-ids: ${{{{ needs.build.outputs.artifact-id }}}}
"""
# Where lines go into the two examples whose guards the rules check: after the workflow's name, among the consuming job's keys, among its first step's keys, and into that step's env:.
GUARD_PLACES = {
    "a download": (EXAMPLE_GUARD, "    needs: build\n", "      - name: Stop unless the ID is a number\n"),
    "an upload to code scanning": (EXAMPLE_SARIF, "    needs: analysis\n", "      - name: Stop unless the analysis of this language succeeded\n"),
}


def variable_problem(variable: str) -> str:
    return f"{variable} is set in an env: that reaches its first step, with which bash {SHELL_VARIABLES[variable]}"


# Each way to keep a guard from stopping its job: where its lines go, the lines, and the problem that the rules report. The variables count in any letter case, because Windows reads their names so.
GUARD_BREAKS = (
    ("step", "        if: ${{ github.event_name == 'push' }}\n", GUARD_IF),
    ("step", "        continue-on-error: true\n", GUARD_CONTINUES),
    ("job", "    continue-on-error: ${{ github.event_name != 'push' }}\n", JOB_CONTINUES),
    ("step", "        shell: true {0}\n", GUARD_SHELL),
    ("job", "    defaults:\n      run:\n        shell: true {0}\n", "the job sets defaults: run: shell:, which can run something else than the first step's script"),
    ("workflow", "defaults:\n  run:\n    shell: true {0}\n", "the workflow sets defaults: run: shell:, which can run something else than the first step's script"),
    ("workflow", "env:\n  BASH_ENV: /etc/hostname\n", variable_problem("BASH_ENV")),
    ("job", "    env:\n      BASH_ENV: /etc/hostname\n", variable_problem("BASH_ENV")),
    ("env", "          SHELLOPTS: noexec\n", variable_problem("SHELLOPTS")),
    ("job", "    container:\n      image: ubuntu:24.04\n      env:\n        SHELLOPTS: noexec\n", variable_problem("SHELLOPTS")),
    ("workflow", "env:\n  bash_env: /etc/hostname\n", variable_problem("BASH_ENV")),
    ("job", "    env:\n      Shellopts: noexec\n", variable_problem("SHELLOPTS")),
    ("env", "          Bash_Env: /etc/hostname\n", variable_problem("BASH_ENV")),
    ("job", "    container:\n      image: ubuntu:24.04\n      env:\n        shellopts: noexec\n", variable_problem("SHELLOPTS")),
)

# Python run as the shared workflows run it, in isolated mode, and words that only look like a name of Python: packages, files, a folder and a here-document's delimiter in upper case. A step's name is not checked.
EXAMPLE_PYTHON = """name: Example
jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - name: Python in isolated mode
        env:
          TOOL: tool
        run: |
          python3 -I -m unittest discover --start-directory .github/supply-chain --pattern 'test_*.py'
          case "$GITHUB_EVENT_NAME" in
            pull_request) python3 -I .github/dco/check_dco.py --event "$GITHUB_EVENT_PATH" ;;
          esac
          python3 -I -m venv "$RUNNER_TEMP/tool"
          "$RUNNER_TEMP/tool/bin/python" -I -m pip --version
          /usr/bin/python3.12 -I - "$RUNNER_TEMP/data" <<'PY'
          print("data")
          PY
          python3 -I -c 'import sys' && py -I -c 'import sys'
          sudo apt-get install --yes python3-venv python3.12-dev
          "$RUNNER_TEMP/python/bin/tool" --check check_dco.py pip-audit
"""
# Each way to run Python without -I, isolated mode, as the next argument: the line of the example's script that it replaces, and the new line.
PYTHON_BREAKS = (
    ("a module (-m)", "python3 -I -m unittest", "python3 -m unittest"),
    ("a script", "pull_request) python3 -I .github", "pull_request) python3 .github"),
    ("a virtual environment", "python3 -I -m venv", "python3 -m venv"),
    ("an environment's own Python, quoted", '"$RUNNER_TEMP/tool/bin/python" -I -m pip', '"$RUNNER_TEMP/tool/bin/python" -m pip'),
    ("a program on standard input, by its path and version", "/usr/bin/python3.12 -I -", "/usr/bin/python3.12 -"),
    ("code (-c), after a call in isolated mode", "&& py -I -c", "&& py -c"),
    ("another letter case", "python3 -I -m venv", "Python3 -m venv"),
    ("Windows' file name", "python3 -I -m venv", "python.exe -m venv"),
    ("another interpreter of Python", "python3 -I -m venv", "pypy3 -m venv"),
    ("through another program", "python3 -I -m venv", "env python3 -m venv"),
    ("in a script that another shell runs", "python3 -I -m venv", "bash -c 'python3 -m venv'"),
    ("through a variable", "python3 -I -m venv", 'python=python3; "$python" -I -m venv'),
    ("in prose", "sudo apt-get install --yes python3-venv python3.12-dev", "echo 'this step needs python3'"),
    # Isolated too, but in a form that the rule does not read: it wants -I first, on its own.
    ("Windows' launcher with a version first", "&& py -I -c", "&& py -3 -I -c"),
    ("another option first", "python3 -I -m venv", "python3 -E -I -m venv"),
    ("-I joined to another option", "python3 -I -m venv", "python3 -Im venv"),
)


def inserted(workflow: str, after: str, lines: str) -> str:
    """`workflow` with `lines` inserted after the one occurrence of `after`."""
    return replaced(workflow, after, after + lines)


def replaced(workflow: str, old: str, new: str) -> str:
    """`workflow` with the one occurrence of `old` replaced by `new`."""
    if workflow.count(old) != 1:
        raise AssertionError(f"not exactly one {old!r} in the example")
    return workflow.replace(old, new)


def broken_guard(example: str, job: str, step: str, place: str, lines: str) -> str:
    after = {"workflow": "name: Example\n", "job": job, "step": step, "env": step + "        env:\n"}[place]
    return inserted(example, after, lines)


class RuleTests(unittest.TestCase):
    def test_find_a_codeql_init_step_that_leaves_a_cache_on(self) -> None:
        self.assertEqual(
            cache_problems(read(EXAMPLE_INIT)),
            [
                "job analysis, step 2: its CodeQL init step does not set trap-caching: false in its with:",
                "job analysis, step 2: its CodeQL init step does not set dependency-caching: false in its with:",
                "job analysis, step 2: its CodeQL init step does not set CODEQL_OVERLAY_DATABASE_MODE: none in its env:",
            ],
        )

    def test_find_every_download_that_is_not_by_the_id_of_a_needed_jobs_upload(self) -> None:
        missing = "gives no artifact-ids, so it downloads every artifact of the run"
        unchecked = "its job's first step does not stop the job unless ${{ needs.build.outputs.artifact-id }} is a number"
        self.assertEqual(
            download_problems(read(example_downloads())),
            {
                "good, step 2": [],
                "by-name, step 1": ["downloads an artifact by its name (name:)", "downloads the artifacts whose names match a pattern (pattern:)", "downloads from another repository (repository:)", "downloads from another run (run-id:)", missing],
                "not-needed, step 1": ["${{ needs.build.outputs.artifact-id }} is an output of the job build, which it does not need"],
                "not-an-upload, step 2": ["the output from-run of the job build does not come from actions/upload-artifact"],
                "unchecked, step 2": [unchecked],
                # The run of "two" reads an output that the run of "one" sets; "three" comes from an include entry.
                "matrix-use, step 2": ["the output two-artifact-id of the matrix job matrix-build is not set by the run of its matrix value two alone"],
                # A matrix job's runs share one set of outputs: an output that every run sets belongs to none of them.
                "matrix-shared, step 2": ["the output shared of the matrix job matrix-build is not set by the run of its matrix value (none read) alone"],
            },
        )

    def test_pass_an_upload_to_code_scanning_that_checks_the_file_against_its_analysiss_sha256(self) -> None:
        workflow = read(EXAMPLE_SARIF)
        self.assertEqual(sarif_problems(workflow), {"analyze": []})
        self.assertEqual(download_problems(workflow), {"analyze, step 2": []})

    def test_find_an_upload_to_code_scanning_that_could_take_another_file(self) -> None:
        other_expression = "${{ needs.analysis.outputs.python-sha256 }}"
        broken = {
            "without the check": (EXAMPLE_SARIF.replace(CHECK_STEP, ""), ["the step before its upload does not check $RUNNER_TEMP/codeql-sarif/upload.sarif with sha256sum --check --strict"]),
            "with a step between the check and the upload": (EXAMPLE_SARIF.replace(CHECK_STEP, CHECK_STEP + "      - run: cp other.sarif \"$RUNNER_TEMP/codeql-sarif/upload.sarif\"\n"), ["the step before its upload does not check $RUNNER_TEMP/codeql-sarif/upload.sarif with sha256sum --check --strict"]),
            "checking another file": (EXAMPLE_SARIF.replace('"$SHA256  $RUNNER_TEMP/codeql-sarif/upload.sarif"', '"$SHA256  $RUNNER_TEMP/codeql-sarif/other.sarif"'), ["the step before its upload does not check $RUNNER_TEMP/codeql-sarif/upload.sarif with sha256sum --check --strict"]),
            "with a check that need not run": (EXAMPLE_SARIF.replace(CHECK_STEP, CHECK_STEP.replace("        env:", "        continue-on-error: true\n        env:")), ["the step that checks the SHA-256 has an if: or a continue-on-error: of its own"]),
            "against one language's SHA-256 for every language": (
                EXAMPLE_SARIF.replace(CHECK_STEP, CHECK_STEP.replace("${{ needs.analysis.outputs[format('{0}-sha256', matrix.language)] }}", other_expression)),
                [f"its first step does not stop the job unless {other_expression} is a SHA-256", "the output python-sha256 of the matrix job analysis is not set by the run of its matrix value (none read) alone"],
            ),
            "whose first step does not check the SHA-256": (EXAMPLE_SARIF.replace('          if ! [[ "$SHA256" =~ ^[0-9a-f]{64}$ ]]; then\n            echo "::error::no SHA-256"\n            exit 1\n          fi\n', ""), ["its first step does not stop the job unless ${{ needs.analysis.outputs[format('{0}-sha256', matrix.language)] }} is a SHA-256"]),
            "whose analysis hashes another file than it uploads": (
                EXAMPLE_SARIF.replace('sha256sum "$RUNNER_TEMP/codeql-sarif/upload.sarif"', 'sha256sum "$RUNNER_TEMP/other.sarif"'),
                ["the output actions-sha256 of the job analysis is not the SHA-256 of the file that its next step uploads", "the output python-sha256 of the job analysis is not the SHA-256 of the file that its next step uploads"],
            ),
            "that a failed analysis skips": (EXAMPLE_SARIF.replace("    if: ${{ !cancelled() }}\n", ""), ["it does not run with if: ${{ !cancelled() }}, so GitHub skips it when its analysis failed"]),
            "whose upload is not pinned to a commit": (EXAMPLE_SARIF.replace(f"github/codeql-action/upload-sarif@{SHA}", "github/codeql-action/upload-sarif@v4"), ["its upload-sarif step is not pinned to a full commit SHA (40 lower-case hexadecimal digits)"]),
            "whose analysis keeps the file with an action that is not pinned to a commit": (
                EXAMPLE_SARIF.replace(f"actions/upload-artifact@{SHA}", "actions/upload-artifact@v7"),
                [f"the output {language}-sha256 of the job analysis comes from an actions/upload-artifact step that is not pinned to a full commit SHA (40 lower-case hexadecimal digits)" for language in ("actions", "python")],
            ),
        }
        for name, (workflow, expected) in broken.items():
            with self.subTest(name):
                self.assertNotEqual(workflow, EXAMPLE_SARIF)
                self.assertEqual(sarif_problems(read(workflow)).get("analyze"), expected)

    def test_recognise_the_actions_in_any_letter_case_and_fail_on_a_ref_that_is_not_a_commit(self) -> None:
        # GitHub finds an action's owner and repository whatever their letter case, so it runs these steps as the actions they name.
        download = f"      - uses: actions/download-artifact@{SHA}\n"
        self.assertEqual(download_problems(read(EXAMPLE_GUARD)), {"use, step 2": []})
        for spelling, expected in {
            f"Actions/Download-Artifact@{SHA}": ["downloads an artifact by its name (name:)"],
            f"ACTIONS/download-artifact/sub/@{SHA}": ["downloads an artifact by its name (name:)"],
            "actions/download-artifact@v8.0.2": ["is not pinned to a full commit SHA (40 lower-case hexadecimal digits)", "downloads an artifact by its name (name:)"],
            f"actions/download-artifact@{SHA.upper()}": ["is not pinned to a full commit SHA (40 lower-case hexadecimal digits)", "downloads an artifact by its name (name:)"],
        }.items():
            with self.subTest(spelling):
                workflow = EXAMPLE_GUARD.replace(download + "        with:\n", f"      - uses: {spelling}\n        with:\n          name: package\n")
                self.assertEqual(download_problems(read(workflow)), {"use, step 2": expected})
        for spelling, expected in {f"Actions/Upload-Artifact@{SHA}": [], "actions/upload-artifact@main": ["the output artifact-id of the job build comes from an actions/upload-artifact step that is not pinned to a full commit SHA (40 lower-case hexadecimal digits)"]}.items():
            with self.subTest(spelling):
                self.assertEqual(download_problems(read(EXAMPLE_GUARD.replace(f"actions/upload-artifact@{SHA}", spelling))), {"use, step 2": expected})
        init = "name: Example\njobs:\n  analysis:\n    steps:\n      - uses: {}\n        with:\n          languages: python\n"
        for spelling, pinned in {f"GitHub/CodeQL-Action/init@{SHA}": True, f"github/codeql-action/INIT@{SHA}": True, "github/codeql-action/init@v4": False}.items():
            with self.subTest(spelling):
                problems = cache_problems(read(init.format(spelling)))
                self.assertEqual(len(problems), 3 if pinned else 4, problems)
        upload_sarif = f"github/codeql-action/upload-sarif@{SHA}"
        self.assertEqual(sarif_problems(read(EXAMPLE_SARIF.replace(upload_sarif, f"GitHub/CodeQL-Action/Upload-SARIF@{SHA}"))), {"analyze": []})
        self.assertEqual(sarif_problems(read(EXAMPLE_SARIF.replace(CHECK_STEP, "").replace(upload_sarif, f"GITHUB/codeql-action/upload-sarif@{SHA}"))), {"analyze": ["the step before its upload does not check $RUNNER_TEMP/codeql-sarif/upload.sarif with sha256sum --check --strict"]})

    def test_find_a_step_that_uses_a_local_action_a_docker_image_or_a_spelling_that_the_rules_do_not_recognise(self) -> None:
        download = f"      - uses: actions/download-artifact@{SHA}\n"
        self.assertEqual(uses_problems(read(EXAMPLE_GUARD)), [])
        # GitHub finds an action's owner and repository in any letter case, and so do the rules.
        self.assertEqual(uses_problems(read(replaced(EXAMPLE_GUARD, download, f"      - uses: Actions/Download-Artifact@{SHA}\n"))), [])
        local = "is a local action, inside which no rule looks"
        docker = "is a Docker image, inside which no rule looks"
        form = "is not <owner>/<repository>[/<path>]@<ref> with one / between its parts, the form in which the rules recognise an action"
        for uses, problem in (
            ("./.github/actions/download", local),
            (".\\.github\\actions\\download", local),
            ("$/.github/actions/download", local),
            ("docker://docker.io/library/alpine:3.22", docker),
            ("DOCKER://docker.io/library/alpine:3.22", docker),
            # GitHub takes \ for / and leaves empty parts out, so each of these runs download-artifact.
            (f"actions\\download-artifact@{SHA}", form),
            (f"actions//download-artifact@{SHA}", form),
            (f"/actions/download-artifact@{SHA}", form),
            (f"actions/download-artifact/@{SHA}", form),
            ("actions/download-artifact", form),
        ):
            with self.subTest(uses):
                self.assertEqual(uses_problems(read(replaced(EXAMPLE_GUARD, download, f"      - uses: {uses}\n"))), [f"job use, step 2: {uses} {problem}"])
        # Such a spelling escapes the download rules, which do not recognise it as download-artifact: this rule is what refuses it.
        by_name = read(replaced(EXAMPLE_GUARD, download + "        with:\n", f"      - uses: actions\\download-artifact@{SHA}\n        with:\n          name: package\n"))
        self.assertEqual(download_problems(by_name), {})
        self.assertEqual(len(uses_problems(by_name)), 1)
        # A repository whose name ends in .git, whose resolution by GitHub nobody has shown, and which the rules do not take for the repository.
        dot_git = "names its repository with .git at its end, which the rules do not take for the repository"
        for uses in (f"actions/download-artifact.git@{SHA}", f"actions/download-artifact.GIT@{SHA}"):
            with self.subTest(uses):
                self.assertEqual(uses_problems(read(replaced(EXAMPLE_GUARD, download, f"      - uses: {uses}\n"))), [f"job use, step 2: {uses} {dot_git}"])

    def test_find_a_part_of_an_actions_path_that_is_a_dot_and_a_job_that_calls_another_workflow(self) -> None:
        # The runner keeps . and .. in an action's path and joins it to the action's folder unnormalised, so each of these runs CodeQL's init or upload-sarif, while the cache and SARIF rules, which compare the path as written, would not check it.
        dots = "has a part . or .., which the runner keeps in the action's path, while the rules compare the path as written"
        init = "name: Example\njobs:\n  analysis:\n    steps:\n      - uses: {}\n        with:\n          languages: python\n"
        upload_sarif = f"github/codeql-action/upload-sarif@{SHA}"
        for action in ("init", "upload-sarif"):
            for path in (f"./{action}", f"{action}/.", f"analyze/../{action}"):
                uses = f"github/codeql-action/{path}@{SHA}"
                with self.subTest(uses):
                    if action == "init":
                        workflow = read(init.format(uses))
                        self.assertEqual(cache_problems(workflow), [])
                    else:
                        workflow = read(replaced(EXAMPLE_SARIF, upload_sarif, uses))
                        self.assertEqual(sarif_problems(workflow), {})
                    self.assertEqual(uses_problems(workflow), [f"job {'analysis' if action == 'init' else 'analyze'}, step {1 if action == 'init' else 4}: {uses} {dots}"])
        # Parts that only begin with a dot are names like any other.
        self.assertEqual(uses_problems(read(init.format(f"github/codeql-action/.github/init@{SHA}"))), [])
        # A job that calls another workflow passes every other rule, whatever that workflow's steps do.
        called = "name: Example\njobs:\n  called:\n    uses: ./.github/workflows/called.yml\n"
        workflow = read(called)
        self.assertEqual((download_problems(workflow), cache_problems(workflow), sarif_problems(workflow)), ({}, [], {}))
        self.assertEqual(uses_problems(workflow), ["job called: it calls the workflow ./.github/workflows/called.yml, whose steps no rule reads"])

    def test_read_the_inputs_of_an_action_in_any_letter_case(self) -> None:
        # The runner hands each input to the action as INPUT_<NAME>, the name in upper case, so download-artifact reads these as its own inputs.
        refused = dict(REFUSED_INPUTS)
        for spelling, key in (("Name", "name"), ("PATTERN", "pattern"), ("GitHub-Token", "github-token"), ("Repository", "repository"), ("Run-ID", "run-id")):
            with self.subTest(spelling):
                workflow = inserted(EXAMPLE_GUARD, "        with:\n", f"          {spelling}: x\n")
                self.assertEqual(download_problems(read(workflow)), {"use, step 2": [f"{refused[key]} ({key}:)"]})
        # The inputs that the rules require, in another letter case, are the same inputs.
        self.assertEqual(download_problems(read(replaced(EXAMPLE_GUARD, "          artifact-ids: ", "          Artifact-IDs: "))), {"use, step 2": []})
        init = replaced(replaced(EXAMPLE_INIT, "          trap-caching: false\n", "          Trap-Caching: false\n"), '          dependency-caching: "false"', '          DEPENDENCY-CACHING: "false"')
        self.assertEqual(cache_problems(read(init)), cache_problems(read(EXAMPLE_INIT)))
        uploaded = "path: ${{ runner.temp }}/codeql-sarif/upload.sarif\n"
        self.assertEqual(sarif_problems(read(replaced(replaced(EXAMPLE_SARIF, "          sarif_file: ", "          Sarif_File: "), uploaded, f"PATH{uploaded[4:]}"))), {"analyze": []})
        # A variable is read in its exact letter case, as Linux, where these jobs run, reads it: in lower case it does not reach CodeQL there.
        lower = replaced(EXAMPLE_INIT, "          CODEQL_OVERLAY_DATABASE_MODE: none\n", "          codeql_overlay_database_mode: none\n")
        self.assertIn("job analysis, step 1: its CodeQL init step does not set CODEQL_OVERLAY_DATABASE_MODE: none in its env:", cache_problems(read(lower)))

    def test_find_every_way_to_keep_a_guard_from_stopping_its_job(self) -> None:
        for kind, (example, job, step) in GUARD_PLACES.items():
            consuming = "use" if example is EXAMPLE_GUARD else "analyze"
            for place, lines, expected in GUARD_BREAKS:
                with self.subTest(kind=kind, place=place, lines=lines):
                    workflow = read(broken_guard(example, job, step, place, lines))
                    self.assertEqual(download_problems(workflow).get(f"{consuming}, step 2"), [expected])
                    if example is EXAMPLE_SARIF:
                        self.assertEqual(sarif_problems(workflow).get("analyze"), [expected])
            with self.subTest(kind=kind, place="an env: given by an expression"):
                workflow = read(broken_guard(example, job, step, "job", "    env: ${{ fromJSON(vars.ENVIRONMENT) }}\n"))
                with self.assertRaises(ReadError):
                    download_problems(workflow)
        # Settings that change nothing in how the guard runs: other variables and defaults, and inputs of an action, which reach no shell.
        harmless = inserted(inserted(EXAMPLE_GUARD, "name: Example\n", "env:\n  OTHER: value\ndefaults:\n  run:\n    working-directory: src\n"), "    needs: build\n", "    env:\n      OTHER: value\n")
        harmless = inserted(harmless, "        with:\n", "          env: production\n          BASH_ENV: an input of the action\n")
        self.assertEqual(download_problems(read(harmless)), {"use, step 2": []})

    def test_find_every_python_call_that_is_not_in_isolated_mode(self) -> None:
        problem = "{} names Python without -I (isolated mode) as the next argument: {}"
        workflow = read(EXAMPLE_PYTHON)
        self.assertEqual(python_problems(workflow), [])
        self.assertEqual(len(python_calls(workflow)), 6, python_calls(workflow))
        for what, old, new in PYTHON_BREAKS:
            with self.subTest(what):
                broken = replaced(EXAMPLE_PYTHON, old, new)
                line = next(line.strip() for line in broken.split("\n") if new in line)
                self.assertEqual(python_problems(read(broken)), [problem.format("job test, step 1: its run: script", line)])
        # More names of Python, each the name of one interpreter: builds with ABI flags (t free-threaded, d debug, m before Python 3.8), Debian's debug builds (-dbg), Windows' debug builds (_d) and pythonw.
        venv = "python3 -I -m venv"
        for name in ("python3t", "python3.13t", "python3.13td", "python3.7m", "python3-dbg", "python3.13-dbg", "python_d", "python_d.exe", "pythonw_d.exe", "pythonw3.13t.exe"):
            with self.subTest(name):
                self.assertEqual(python_problems(read(replaced(EXAMPLE_PYTHON, venv, f"{name} -m venv"))), [problem.format("job test, step 1: its run: script", f'{name} -m venv "$RUNNER_TEMP/tool"')])
                self.assertEqual(python_problems(read(replaced(EXAMPLE_PYTHON, venv, f"{name} -I -m venv"))), [])
        # A backslash ends the name of a folder as a slash does: in C:\\Python312\\python.exe, Python312 is a folder and python.exe the interpreter.
        for path in ("C:\\Python312\\python.exe", '"C:\\Program Files\\Python313\\python.exe"'):
            with self.subTest(path):
                self.assertEqual(python_problems(read(replaced(EXAMPLE_PYTHON, venv, f"{path} -I -m venv"))), [])
                self.assertEqual(python_problems(read(replaced(EXAMPLE_PYTHON, venv, f"{path} -m venv"))), [problem.format("job test, step 1: its run: script", f'{path} -m venv "$RUNNER_TEMP/tool"')])
        # A shell: or an env: can name Python too: a shell: runs every script of its step, its job or its workflow, and a script can run Python through a variable of an env:.
        step = "      - name: Python in isolated mode\n"
        job = "    runs-on: ubuntu-24.04\n"
        for what, (after, lines, where, value) in {
            "a step's shell:": (step, "        shell: python {0}\n", "job test, step 1: its shell:", "python {0}"),
            "a job's defaults: run: shell:": (job, "    defaults:\n      run:\n        shell: python3 {0}\n", "job test: its defaults: run: shell:", "python3 {0}"),
            "the workflow's defaults: run: shell:": ("name: Example\n", "defaults:\n  run:\n    shell: python3 {0}\n", "the workflow's defaults: run: shell:", "python3 {0}"),
            "a step's env:": ("        env:\n", "          PYTHON: python3\n", "job test, step 1: its env: PYTHON", "python3"),
            "a job's env:": (job, "    env:\n      TOOL: python3 -m tool\n", "job test: its env: TOOL", "python3 -m tool"),
            "the env: of a job's container": (job, "    container:\n      image: ubuntu:24.04\n      env:\n        TOOL: python3 -m tool\n", "job test: its container's env: TOOL", "python3 -m tool"),
            "the workflow's env:": ("name: Example\n", "env:\n  TOOL: py -3 tool.py\n", "the workflow's env: TOOL", "py -3 tool.py"),
        }.items():
            with self.subTest(what):
                self.assertEqual(python_problems(read(inserted(EXAMPLE_PYTHON, after, lines))), [problem.format(where, value)])
        for lines in ("        shell: python3 -I {0}\n", "        shell: bash\n"):
            with self.subTest(lines):
                self.assertEqual(python_problems(read(inserted(EXAMPLE_PYTHON, step, lines))), [])
        self.assertEqual(python_problems(read(inserted(EXAMPLE_PYTHON, job, "    container:\n      image: ubuntu:24.04\n      env:\n        TOOL: python3 -I -m tool\n"))), [])

    def test_refuse_an_expression_in_a_script_or_a_shell(self) -> None:
        # GitHub puts the value of an expression into a run: script or a shell: before the shell reads it, so an expression could name Python where the rule cannot see it.
        problem = "{} holds an expression (${{{{ … }}}}), whose value the rule cannot read: {}"
        self.assertEqual(expression_problems(read(EXAMPLE_PYTHON)), [])
        step = "      - name: Python in isolated mode\n"
        job = "    runs-on: ubuntu-24.04\n"
        for what, (broken, where, line) in {
            "a run: script": (replaced(EXAMPLE_PYTHON, "python3 -I -m venv", "${{ matrix.python }} -I -m venv"), "job test, step 1: its run: script", '${{ matrix.python }} -I -m venv "$RUNNER_TEMP/tool"'),
            "a step's shell:": (inserted(EXAMPLE_PYTHON, step, "        shell: ${{ matrix.shell }}\n"), "job test, step 1: its shell:", "${{ matrix.shell }}"),
            "a job's defaults: run: shell:": (inserted(EXAMPLE_PYTHON, job, "    defaults:\n      run:\n        shell: ${{ matrix.shell }} {0}\n"), "job test: its defaults: run: shell:", "${{ matrix.shell }} {0}"),
            "the workflow's defaults: run: shell:": (inserted(EXAMPLE_PYTHON, "name: Example\n", "defaults:\n  run:\n    shell: ${{ vars.SHELL }} {0}\n"), "the workflow's defaults: run: shell:", "${{ vars.SHELL }} {0}"),
        }.items():
            with self.subTest(what):
                self.assertEqual(expression_problems(read(broken)), [problem.format(where, line)])
        # An env: may hold one (codeql.yml and scorecard.yml hand artifact IDs to their scripts so); what it gives a script is one of the rule's limits, which the header lists.
        self.assertEqual(expression_problems(read(inserted(EXAMPLE_PYTHON, "        env:\n", "          PYTHON: ${{ matrix.python }}\n"))), [])

    def test_find_a_local_action_a_docker_image_or_a_called_workflow_in_a_workflow_that_runs_python(self) -> None:
        # The Python rule reads none of them, so the shared workflows that it checks must not use any (uses_problems, as in codeql.yml and scorecard.yml).
        for uses, problem in (("./.github/actions/python", "is a local action, inside which no rule looks"), ("docker://docker.io/library/python:3.13", "is a Docker image, inside which no rule looks")):
            with self.subTest(uses):
                workflow = read(inserted(EXAMPLE_PYTHON, "    steps:\n", f"      - uses: {uses}\n"))
                self.assertEqual(python_problems(workflow), [])
                self.assertEqual(uses_problems(workflow), [f"job test, step 1: {uses} {problem}"])
        workflow = read(EXAMPLE_PYTHON + "  called:\n    uses: ./.github/workflows/python.yml\n")
        self.assertEqual(python_problems(workflow), [])
        self.assertEqual(uses_problems(workflow), ["job called: it calls the workflow ./.github/workflows/python.yml, whose steps no rule reads"])

    def test_find_a_job_that_runs_python_without_a_safe_path(self) -> None:
        missing = 'job test: neither its env: nor the workflow\'s sets PYTHONSAFEPATH: "1"'
        otherwise = '{} is {!r}: an env: may set PYTHONSAFEPATH, spelled so, only to "1"'
        named = "{} names PYTHONSAFEPATH, which only an env: may set: {}"
        job = "    runs-on: ubuntu-24.04\n"
        safe = inserted(EXAMPLE_PYTHON, job, '    env:\n      PYTHONSAFEPATH: "1"\n')
        self.assertEqual(safe_path_problems(read(EXAMPLE_PYTHON)), [missing])
        self.assertEqual(safe_path_problems(read(safe)), [])
        self.assertEqual(safe_path_problems(read(inserted(EXAMPLE_PYTHON, "name: Example\n", 'env:\n  PYTHONSAFEPATH: "1"\n'))), [])
        # Linux reads the names of environment variables in their letter case, so only PYTHONSAFEPATH sets it there.
        self.assertEqual(safe_path_problems(read(inserted(EXAMPLE_PYTHON, job, '    env:\n      PythonSafePath: "1"\n'))), [missing, otherwise.format("job test: its env: PythonSafePath", "1")])
        # Nothing else may set it, or unset it: no other value in any env:, and no script or shell: that names it (which could also change it for the later steps through $GITHUB_ENV).
        for what, (broken, problem) in {
            "a step's env:": (inserted(safe, "        env:\n", '          PYTHONSAFEPATH: ""\n'), otherwise.format("job test, step 1: its env: PYTHONSAFEPATH", "")),
            "the env: of a job's container": (inserted(safe, job, '    container:\n      image: ubuntu:24.04\n      env:\n        PYTHONSAFEPATH: "0"\n'), otherwise.format("job test: its container's env: PYTHONSAFEPATH", "0")),
            "the workflow's env:": (inserted(safe, "name: Example\n", "env:\n  pythonsafepath: \"\"\n"), otherwise.format("the workflow's env: pythonsafepath", "")),
            "a run: script": (replaced(safe, "          python3 -I -c 'import sys'", '          echo "PYTHONSAFEPATH=" >> "$GITHUB_ENV"\n          python3 -I -c \'import sys\''), named.format("job test, step 1: its run: script", 'echo "PYTHONSAFEPATH=" >> "$GITHUB_ENV"')),
            "a step's shell:": (inserted(safe, "      - name: Python in isolated mode\n", "        shell: env -u PYTHONSAFEPATH bash -e {0}\n"), named.format("job test, step 1: its shell:", "env -u PYTHONSAFEPATH bash -e {0}")),
        }.items():
            with self.subTest(what):
                self.assertEqual(safe_path_problems(read(broken)), [problem])

    def test_refuse_what_the_reader_cannot_read(self) -> None:
        # A character that YAML parsers take as a line break ends the guard's script, and the text after it becomes a key of the step.
        guard_end = "            exit 1\n          fi\n"
        # YAML joins the lines of a folded block scalar into one: a guard whose first line is a comment runs as one comment, and exits 0.
        guard_run = "        run: |\n"
        folded = {f"a folded block scalar ({indicator})": replaced(EXAMPLE_GUARD, guard_run, f"        run: {indicator}\n") for indicator in (">", ">-", ">+", ">2", ">-2", ">2+")}
        folded["a folded guard whose first line is a comment"] = replaced(EXAMPLE_GUARD, guard_run, "        run: >\n          # stop unless the ID is a number\n")
        folded["a uses: as a folded block scalar"] = replaced(EXAMPLE_GUARD, f"      - uses: actions/download-artifact@{SHA}\n", f"      - uses: >-\n          actions/download-artifact@{SHA}\n")
        folded["a list item as a folded block scalar"] = "jobs:\n  test:\n    needs:\n      - >-\n        build\n"
        for name, workflow in {
            **folded,
            "a tab": "jobs:\n\ttest: {}\n",
            "a key twice": "jobs:\n  test:\n    runs-on: a\n    runs-on: b\n",
            # GitHub refuses them too; the rules read inputs in any letter case.
            "an input twice, in another letter case": replaced(EXAMPLE_GUARD, "          artifact-ids: ", "          name: package\n          Name: "),
            "a variable twice, in another letter case": inserted(EXAMPLE_GUARD, "          ID: ${{ needs.build.outputs.artifact-id }}\n", "          id: '1'\n"),
            "a value continued on the next line": "jobs:\n  test:\n    name: a\n      b\n",
            "an anchor": "jobs:\n  test: &job\n    runs-on: a\n",
            "a nested flow list": "jobs:\n  test:\n    needs: [[a]]\n",
            "an escape": 'jobs:\n  test:\n    name: "a\\u0062"\n',
            "a matrix value from an expression": None,
            "U+0085 (next line) in a script": EXAMPLE_SARIF.replace(guard_end, guard_end[:-1] + "\u0085        if: ${{ false }}\n"),
            "U+2028 (line separator) in a script": EXAMPLE_SARIF.replace(guard_end, guard_end[:-1] + "\u2028        if: ${{ false }}\n"),
            "U+2029 (paragraph separator) in a comment": "# a\u2029jobs: {}\njobs:\n  test: {}\n",
            "a carriage return that does not end a line": "jobs:\n  test:\n    name: a\r    if: ${{ false }}\n",
            "another control character (escape)": "jobs:\n  test:\n    name: a\x1b[8m b\n",
            "a format character (zero width space)": "jobs:\n  test:\n    na\u200bme: a\n",
            "a format character (right-to-left override)": "jobs:\n  test:\n    name: a # \u202eb\n",
            "a format character (byte order mark)": "\ufeffjobs:\n  test: {}\n",
            "a space other than ASCII's (no-break space)": "jobs:\n  test:\n    name:\u00a0a\n",
            "a space other than ASCII's (ideographic space)": "jobs:\n  test:\n\u3000\u3000name: a\n",
        }.items():
            with self.subTest(name):
                if workflow is None:
                    job = read("jobs:\n  test:\n    strategy:\n      matrix:\n        part: ${{ fromJSON(vars.PARTS) }}\n")["jobs"]["test"]  # type: ignore[index]
                    with self.assertRaises(ReadError):
                        matrix_values(job, "test", "part")  # type: ignore[arg-type]
                else:
                    self.assertNotEqual(workflow, EXAMPLE_SARIF)
                    with self.assertRaises(ReadError):
                        read(workflow)

    def test_read_the_layout_that_the_workflows_use(self) -> None:
        workflow = read(
            "name: Example # a comment\non:\n  pull_request:\n  merge_group:\n    types: [checks_requested]\n  schedule:\n    - cron: \"23 6 * * 2\"\npermissions: {}\n"
            "jobs:\n  test:\n    needs: [a, b]\n    steps:\n      - name: One\n        run: |\n          # a comment of the script\n          echo 'a: b' # not a comment of YAML\n\n          exit 0\n      - uses: x@y\n        with:\n          config: |\n            paths-ignore:\n              - a\n"
        )
        self.assertEqual(workflow["name"], "Example")
        self.assertEqual(workflow["on"], {"pull_request": "", "merge_group": {"types": ["checks_requested"]}, "schedule": [{"cron": "23 6 * * 2"}]})
        self.assertEqual(workflow["permissions"], {})
        test = jobs(workflow)["test"]
        self.assertEqual(needs(test), ["a", "b"])
        listed = steps(test, "test")
        self.assertEqual(listed[0]["run"], "# a comment of the script\necho 'a: b' # not a comment of YAML\n\nexit 0")
        self.assertEqual(mapping(listed[1]["with"], "with"), {"config": "paths-ignore:\n  - a"})


if __name__ == "__main__":
    unittest.main()
