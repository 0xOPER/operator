#!/usr/bin/env python3
"""derive -- a sealed baseline for a repository, found rather than written.

`derive.py rows <work-repo>` reads the tree at a commit (no checkout) and names
the runners it knows how to find: pytest and unittest, the test, check and
lint targets of a Makefile, the test, lint and typecheck scripts of a
package.json, cargo and go; and the linters and type checks a tree configures:
ruff, flake8 and mypy, TypeScript's tsc, go vet and cargo clippy. For each it
writes a contract row with an oracle. A linter with no config in the tree is
not derived: the engine does not guess a project's law.

What the oracle pins, per runner, and no more:
- pytest and unittest: the test directory and the config (the whole suite).
- a Makefile target, a package.json script: the manifest (and the lockfile).
  For the `test` ones, also the test paths the recipe or the script names,
  when it names them: paths of the tree that are test-named. A check or lint
  target names the code under check, and that is never pinned.
- cargo: Cargo.toml, the lockfile, the path of every [[test]] and [[bench]]
  target the manifest declares, and `tests` when the tree has it. The unit
  tests inside `src` are the work itself and are not pinned.
- go: go.mod, go.sum, and every `*_test.go` (the language's own test law).
- a linter or a type check: the config it reads, and the lockfile where the
  toolchain has one.

So for make, npm, cargo and go the oracle is not the tests: what it does not
name, a worker can change. The pin says whether the row can still fail.

`derive.py pin <program-dir> <run-parent> --at <commit>` runs every derived row
twice at the commit, through the same jail every check runs in: once on the
tree, which says which rows are red there (the known-red baseline: a known red
is still a red; the gate reads each row's result and never the baseline, so a
row red at the base and still red keeps its task open until it is fixed, or the
owner takes the row out of the contract), and once on a hollow twin of it, the
same paths with every
file outside the row's oracle emptied. A row that stays green on the hollow
twin cannot fail on wrong work by itself, and the pin prints that it does (a
linter or a type check reads its one-line twin instead: nothing is wrong with
an empty file, and a body that is no parser's code is). The pin reports and
files nothing; run.py start holds its record (run.json's
derived_hollow), and there the `reviewed-only` label reads hollow_green
(docs/charter.md section 8, bin/contract.py).

A derived row is a starting point. One that needs what the jail does not have
(an installed tree, a toolchain) is red at the pin and says so.

usage: derive.py rows <work-repo> [--at <commit>] --seat <seat> --reviewer <seat> [--json]
       derive.py pin <program-dir> <run-parent> --at <commit> [--json]
       derive.py --selftest | --first-level
exit: 0 ok, 1 a finding, 2 usage or VOID
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bin", "lib"))
from jail import run_with_git  # noqa: E402
sys.path.insert(0, os.path.join(ROOT, "bin"))

PYTEST_CONFIGS = ("pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml", "conftest.py")
TEST_FILE_RE = re.compile(r"(?:^|/)test_[^/]*\.py$")
MAKE_TARGET_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*):")
MAKE_TARGETS = ("test", "check", "lint")
NPM_SCRIPTS = ("test", "lint", "typecheck")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")   # a seat's name, as bin/team.py spells it
TEST_DIRS = ("test", "tests", "__tests__", "spec", "specs", "e2e")
TEST_NAMED_RE = re.compile(r"^(?:test_[^/]*|[^/]*_test|[^/]*\.(?:test|spec))\.(?:py|go|rs|js|jsx|mjs|cjs"
                           r"|ts|tsx|java|rb|php)$|^(?:[-_]?tests?(?:_[^/]*)?|[^/]*_tests?)\.(?:sh|py)$")
TOKEN_RE = re.compile(r"[^\s;&|`$(){}<>\"']+")
STAGE = "verify"
TIMEOUT = 600
# every id detect() can name. run.py reads it to know which contract rows are derived
DERIVED_IDS = frozenset(("tests.pytest", "tests.unittest", "make.test", "make.check",
                         "make.lint", "npm.test", "npm.lint", "npm.typecheck",
                         "cargo.test", "go.test", "lint.ruff", "lint.flake8",
                         "type.mypy", "type.tsc", "lint.cargo", "vet.go"))


class Void(Exception):
    pass


class Finding(Exception):
    pass


def git_env(commit=False):
    ldir = os.path.join(ROOT, "bin", "lib")
    if ldir not in sys.path:
        sys.path.insert(0, ldir)
    import jail as _jail
    return _jail.engine_env(commit)


def sh(argv, cwd=None):
    env = git_env() if argv and os.path.basename(argv[0]) == "git" else None
    if env is not None:
        return run_with_git(argv, vclass=Void, capture_output=True, text=True, cwd=cwd,
                            stdin=subprocess.DEVNULL, env=env)
    return subprocess.run(argv, capture_output=True, text=True, cwd=cwd, stdin=subprocess.DEVNULL, env=env)


def _git(repo, *args, binary=False):
    r = run_with_git(["git", "-C", repo, *args], vclass=Void, capture_output=True,
                     stdin=subprocess.DEVNULL, env=git_env())
    if r.returncode != 0:
        raise Void(f"git {' '.join(args[:2])} refused in {repo}: "
                   f"{(r.stderr or b'').decode('utf-8', 'replace').strip()[:160]}")
    return r.stdout if binary else r.stdout.decode("utf-8", "replace")


def tree_of(repo, at=None):
    """(the files at the commit, a reader of one file's bytes at the commit)."""
    commit = _git(repo, "rev-parse", "--verify", f"{at or 'HEAD'}^{{commit}}").strip()
    names = [ln for ln in _git(repo, "ls-tree", "-r", "--name-only", "-z", commit).split("\0") if ln]

    def read(path):
        try:
            return _git(repo, "show", f"{commit}:{path}")
        except Void:
            return ""

    return commit, set(names), read


def _tests_dir(files):
    """The Python test directory, by its files: `tests` before `test`."""
    for d in ("tests", "test"):
        if any(f.startswith(d + "/") and TEST_FILE_RE.search(f) for f in files):
            return d
    return None


def _dirs_of(files):
    """Every directory of the tree, by its files."""
    out = set()
    for f in files:
        parts = f.split("/")
        out.update("/".join(parts[:i]) for i in range(1, len(parts)))
    return out


def named_test_paths(text, files, dirs):
    """The test paths a recipe or a script names. A token is one when it is a
    path of the tree (a glob counts as far as its first directory that exists)
    and it is a test path by name: a test directory (everything under it
    rides), or a test file by its shape -- on its own, or among the files
    directly inside the directory the token names. Source is never taken: a
    directory the command only changes into, or checks, would blind the row to
    the work it is held to."""
    out, ordered = [], sorted(files)
    for token in TOKEN_RE.findall(text):
        path = token.split("::", 1)[0].rstrip(":,/")
        if not path or path[0] in "-/~=@+" or "=" in path:
            continue
        best = ""
        for part in (p for p in path.split("/") if p not in ("", ".")):
            if any(c in part for c in "*?["):
                break
            cand = f"{best}/{part}" if best else part
            if cand not in dirs and cand not in files:
                break
            best = cand
        if not best:
            continue
        parts = best.split("/")
        # a directory counts its own name; a file its name or its directories
        named_dir = any(p in TEST_DIRS for p in (parts if best in dirs else parts[:-1]))
        if named_dir or TEST_NAMED_RE.fullmatch(parts[-1]):
            hits = [best]
        elif best in dirs:   # a directory that is not test-named: its test files, on their own
            hits = [f for f in ordered if TEST_NAMED_RE.fullmatch(f.rsplit("/", 1)[-1])
                    and f.startswith(best + "/") and "/" not in f[len(best) + 1:]]
        else:
            hits = []
        out += [h for h in hits if h not in out]
    return out


def make_recipe(text, target):
    """The recipe of a Makefile target: its tab-indented lines, as one text."""
    out, on = [], False
    for ln in text.splitlines():
        m = MAKE_TARGET_RE.match(ln)
        if m:
            on = m.group(1) == target
        elif on and ln.startswith("\t"):
            out.append(ln[1:])
    return "\n".join(out)


def cargo_test_paths(manifest, files, dirs):
    """The test targets Cargo.toml names by path: every [[test]] and [[bench]]."""
    try:
        doc = tomllib.loads(manifest)
    except (TypeError, ValueError):
        return []
    out = []
    for table in ("test", "bench"):
        targets = doc.get(table)
        if not isinstance(targets, list):
            continue
        for target in targets:
            path = target.get("path") if isinstance(target, dict) else None
            if not isinstance(path, str):
                continue
            path = os.path.normpath(path)
            if path.startswith(("..", "/")) or path in out or (path not in files and path not in dirs):
                continue
            out.append(path)
    return out


def _section(body, name):
    """Whether an ini-style file holds the section `name` itself (not a override of it)."""
    return re.search(r"(?m)^\[" + re.escape(name) + r"\]", body) is not None


def _linters(files, read):
    """The linters and type checks a tree configures, each pinning the config it
    reads. ruff, flake8 and mypy are derived only when a config names them; tsc
    comes with tsconfig.json, go vet with go.mod and cargo clippy with Cargo.toml."""
    out = []
    pyproject, setup_cfg, tox_ini = read("pyproject.toml"), read("setup.cfg"), read("tox.ini")
    ruff = [c for c in ("ruff.toml", ".ruff.toml") if c in files] or (
        ["pyproject.toml"] if "[tool.ruff" in pyproject else [])
    if ruff:
        out.append({"id": "lint.ruff", "cmd": "python3 -m ruff check .", "oracle": ruff,
                    "what": "the ruff linter"})
    flake8 = ([".flake8"] if ".flake8" in files else []) + [
        c for c, body in (("setup.cfg", setup_cfg), ("tox.ini", tox_ini)) if _section(body, "flake8")]
    if flake8:
        out.append({"id": "lint.flake8", "cmd": "python3 -m flake8", "oracle": flake8,
                    "what": "the flake8 linter"})
    mypy = (["mypy.ini"] if "mypy.ini" in files else []) + (
        ["pyproject.toml"] if "[tool.mypy" in pyproject else []) + [
            c for c, body in (("setup.cfg", setup_cfg),) if _section(body, "mypy")]
    if mypy:
        out.append({"id": "type.mypy", "cmd": "python3 -m mypy .", "oracle": mypy,
                    "what": "the mypy type check"})
    if "tsconfig.json" in files:
        out.append({"id": "type.tsc", "cmd": "./node_modules/.bin/tsc --noEmit -p tsconfig.json",
                    "oracle": ["tsconfig.json"], "what": "the TypeScript type check"})
    if "Cargo.toml" in files:
        out.append({"id": "lint.cargo", "cmd": "cargo clippy --quiet",
                    "oracle": ["Cargo.toml"] + [c for c in ("Cargo.lock", "clippy.toml",
                                                            ".clippy.toml") if c in files],
                    "what": "cargo clippy"})
    if "go.mod" in files:
        out.append({"id": "vet.go", "cmd": "go vet ./...",
                    "oracle": ["go.mod"] + (["go.sum"] if "go.sum" in files else []),
                    "what": "go vet"})
    return out


def detect(files, read):
    """The rows a tree carries. Each: id, cmd, oracle, what (a word for people)."""
    found = []
    dirs = _dirs_of(files)
    tdir = _tests_dir(files)
    if tdir:
        cfg = [c for c in PYTEST_CONFIGS if c in files]
        pyproject = read("pyproject.toml")
        if cfg or "[tool.pytest" in pyproject:
            oracle = [tdir] + cfg + (["pyproject.toml"] if "[tool.pytest" in pyproject else [])
            found.append({"id": "tests.pytest", "cmd": f"python3 -m pytest -q {tdir}",
                          "oracle": oracle, "what": "the pytest suite"})
        else:
            found.append({"id": "tests.unittest",
                          "cmd": f"python3 -m unittest discover -s {tdir} -p 'test_*.py'",
                          "oracle": [tdir], "what": "the unittest suite"})
    if "Makefile" in files:
        targets = []
        for ln in read("Makefile").splitlines():
            m = MAKE_TARGET_RE.match(ln)
            if m and m.group(1) not in targets:
                targets.append(m.group(1))
        for t in MAKE_TARGETS:
            if t in targets:
                # the manifest is the oracle; a `test` target's recipe names
                # the tests it runs, and those ride too when they are in the
                # tree. A check or lint target names the code under check
                named = named_test_paths(make_recipe(read("Makefile"), t), files, dirs) if t == "test" else []
                found.append({"id": f"make.{t}", "cmd": f"make {t}", "oracle": _with(["Makefile"], named),
                              "what": f"the Makefile's {t} target"})
    if "package.json" in files:
        try:
            package = json.loads(read("package.json"))
        except ValueError:
            package = None
        scripts = package.get("scripts") if isinstance(package, dict) else None
        if isinstance(scripts, dict):
            lock = [lk for lk in ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
                                  "yarn.lock") if lk in files]
            for s in NPM_SCRIPTS:
                if isinstance(scripts.get(s), str) and scripts[s].strip():
                    named = named_test_paths(scripts[s], files, dirs) if s == "test" else []
                    found.append({"id": f"npm.{s}", "cmd": f"npm run {s}",
                                  "oracle": _with(["package.json"] + lock, named), "what": f"the package's {s} script"})
    if "Cargo.toml" in files:
        # the manifest and the lockfile; then the tests: the targets the
        # manifest names by path, and cargo's own tests/ when the tree has it.
        # The unit tests inside src are the work itself
        oracle = ["Cargo.toml"] + (["Cargo.lock"] if "Cargo.lock" in files else [])
        if "tests" in dirs:
            oracle.append("tests")
        oracle = _with(oracle, cargo_test_paths(read("Cargo.toml"), files, dirs))
        found.append({"id": "cargo.test", "cmd": "cargo test", "oracle": oracle, "what": "the cargo suite"})
    if "go.mod" in files:
        oracle = ["go.mod"] + (["go.sum"] if "go.sum" in files else [])
        if any(f.endswith("_test.go") for f in files):
            oracle.append("**/*_test.go")   # the language's own law: a test is a _test.go file
        found.append({"id": "go.test", "cmd": "go test ./...", "oracle": oracle, "what": "the go suite"})
    found += _linters(files, read)
    return found


def _with(oracle, paths):
    """`oracle` plus the paths it doesn't cover yet: a directory covers what's under it."""
    return oracle + [p for p in paths if not any(p == k or p.startswith(k + "/") for k in oracle)]


def rows_of(found, seat, reviewer):
    """Derived rows as contract rows (the shape bin/contract.py validates)."""
    return [{"id": r["id"], "stage": STAGE, "desc": f"derived: {r['what']}", "kind": "run",
             "seat": seat, "reviewer": reviewer, "deps": [], "cmd": r["cmd"],
             "timeout": TIMEOUT, "oracle": list(r["oracle"]), "ro": []} for r in found]


def to_toml(rows):
    out = []
    for r in rows:
        out.append("[[row]]")
        out.append(f'id = "{r["id"]}"')
        out.append(f'stage = "{r["stage"]}"')
        out.append(f'desc = "{r["desc"]}"')
        out.append('kind = "run"')
        out.append(f'seat = {json.dumps(r["seat"])}')
        out.append(f'reviewer = {json.dumps(r["reviewer"])}')
        out.append(f'cmd = {json.dumps(r["cmd"])}')
        out.append(f"timeout = {r['timeout']}")
        out.append("oracle = [" + ", ".join(json.dumps(o) for o in r["oracle"]) + "]")
        out.append("")
    return "\n".join(out)


def hollow_twin(repo, commit, keep, match_glob, body=b"", room=None):
    """A hollow twin of the tree at `commit` (docs/charter.md section 8): the
    same paths, in a scratch clone, with every file outside `keep` emptied to
    zero bytes, or holding `body` (the one-line twin: bin/contract.py's
    HOLLOW_LINE). Links and submodules stay as they are (an emptied link exports
    nothing). Returns (clone, commit, files emptied); the clone carries the
    export line a check's export needs."""
    import contract as contract_mod
    own_room = room is None
    if own_room:
        room = tempfile.mkdtemp(prefix="derive-hollow.")
    clone = os.path.join(room, "r")

    def git(*args, stdin=None):
        r = run_with_git(["git", "-C", clone, *args], vclass=Void, input=stdin,
                         capture_output=True, env=git_env(commit=True))
        if r.returncode != 0:
            raise Void(f"git {' '.join(args[:2])} failed on the hollow twin: "
                       f"{(r.stderr or b'').decode('utf-8', 'replace').strip()[:160]}")
        return r.stdout

    def kept(path):
        text = path.decode("utf-8", "surrogateescape")
        return any(text == k or text.startswith(k + "/")
                   or (any(c in k for c in "*?[") and match_glob(text, k)) for k in keep or ())

    try:
        r = subprocess.run(["git", "clone", "--quiet", "--no-checkout", "--shared", repo, clone],
                           capture_output=True, stdin=subprocess.DEVNULL, env=git_env(commit=True))
        if r.returncode != 0:
            raise Void(f"the hollow twin's clone refused: {(r.stderr or b'').decode('utf-8', 'replace').strip()[:160]}")
        empty = git("hash-object", "-w", "--stdin", stdin=body).strip()
        rows, hollowed = [], 0
        for rec in git("ls-tree", "-r", "-z", commit).split(b"\0"):
            if not rec:
                continue
            head, path = rec.split(b"\t", 1)
            mode, _kind, oid = head.split()
            if mode in (b"100644", b"100755") and not kept(path):
                oid, hollowed = empty, hollowed + 1
            rows.append(mode + b" " + oid + b"\t" + path + b"\n")
        git("read-tree", commit)
        git("update-index", "--index-info", stdin=b"".join(rows))
        tree = git("write-tree").decode("ascii").strip()
        twin = git("commit-tree", tree, "-p", commit, "-m",
                   "hollow twin: every file outside the oracle emptied" if not body
                   else "one-line twin: every file outside the oracle one line of text").decode("ascii").strip()
        info = os.path.join(clone, ".git", "info")
        os.makedirs(info, exist_ok=True)
        with open(os.path.join(info, "attributes"), "w", encoding="utf-8") as f:
            f.write(contract_mod.ATTRIBUTES + "\n")
        return clone, twin, hollowed
    except BaseException:
        if own_room:
            shutil.rmtree(room, ignore_errors=True)
        raise


def hollow_of(row, prog, repo, commit):
    """What the row does on its hollow twin of the commit: the pin's oracle and
    runner configs over a tree whose every other file is empty -- or, for a
    linter or a type check, holds one line of text (bin/contract.py,
    twin_marks: nothing is wrong with an empty file). A row that stays green
    (`hollow_green`) cannot fail on wrong work by itself. The fact only, in the
    record the pin returns: the reviewed-only label reads it where run.py start
    holds that record (bin/contract.py, pin_twin). The twin's clone is gone
    when this returns, and nothing is filed."""
    import contract as contract_mod
    room = None
    try:
        room = tempfile.mkdtemp(prefix="derive-hollow.")
        body = b"" if "twin" in contract_mod.twin_marks(row) else contract_mod.HOLLOW_LINE
        clone, twin, _hollowed = hollow_twin(repo, commit, row["oracle"], contract_mod._match_repo_glob,
                                             body, room=room)
        saved = os.environ.get("CONTRACT_REPO")
        os.environ["CONTRACT_REPO"] = clone
        try:
            rc, _runfile, _cid, _ = contract_mod.run_check(row, prog, clone, twin, "derive-hollow", {},
                                                           "derive-hollow", record_log=False,
                                                           check_seat_writes=False)
        finally:
            if saved is None:
                os.environ.pop("CONTRACT_REPO", None)
            else:
                os.environ["CONTRACT_REPO"] = saved
        return {"hollow_rc": rc, "hollow_green": rc == 0}
    except (contract_mod.Void, contract_mod.Finding, Void, OSError) as e:
        return {"hollow_rc": None, "hollow_green": None, "hollow_why": str(e)[:200]}
    finally:
        if room:
            shutil.rmtree(room, ignore_errors=True)


def pin(prog, parent, at=None, run_dir=None):
    """Every derived row, run at the commit through the check jail: once on the
    tree, once on its hollow twin (hollow_of). `run_dir` reads the run's plan
    (a `start --goal` seeds the derived rows there) instead of the signed table.
    Returns [{id, rc, known_red, hollow_rc, hollow_green}] and never files a result."""
    import contract as contract_mod
    doc = contract_mod.load(prog, run_dir=run_dir)   # a broken table is a finding before any row runs
    commit, _files, _read = tree_of(parent, at)
    derived = [r["id"] for r in detect(_files, _read)]
    saved = {k: os.environ.get(k) for k in ("CONTRACT_PIN", "CONTRACT_REPO")}
    os.environ["CONTRACT_PIN"] = commit
    os.environ["CONTRACT_REPO"] = parent
    out = []
    try:
        for rid in derived:
            row = doc["by_id"].get(rid)
            if row is None:
                out.append({"id": rid, "rc": None, "known_red": None, "why": "not in the contract"})
                continue
            try:
                rc, _runfile, _cid, _ = contract_mod.run_check(row, prog, parent, commit, "derive", {},
                                                               "derive", record_log=False)
                out.append({"id": rid, "rc": rc, "known_red": rc != 0, **hollow_of(row, prog, parent, commit)})
            except (contract_mod.Void, contract_mod.Finding) as e:
                out.append({"id": rid, "rc": None, "known_red": None, "why": str(e)[:200]})
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return out


def flag(argv, name, default=None):
    if name in argv and argv.index(name) + 1 < len(argv):
        return argv[argv.index(name) + 1]
    return default


def main(argv):
    if argv[1:] == ["--selftest"]:
        return selftest()
    if argv[1:] == ["--first-level"]:
        return first_level()
    if len(argv) >= 2 and argv[1] == "rows" and argv[2:]:
        repo, at = argv[2], flag(argv, "--at")
        seat, reviewer = flag(argv, "--seat"), flag(argv, "--reviewer")
        if not seat or not reviewer:
            print("derive: --seat and --reviewer name who a derived row holds and who judges it",
                  file=sys.stderr)
            return 2
        # both land in TOML: a name is a name (bin/team.py's law), never markup
        if not all(NAME_RE.fullmatch(v) for v in (seat, reviewer)):
            print("derive: --seat and --reviewer are seat names, [a-z0-9][a-z0-9._-]{0,63} "
                  "as team.toml spells them", file=sys.stderr)
            return 2
        try:
            _commit, files, read = tree_of(repo, at)
        except Void as e:
            print(f"derive: VOID, {e}", file=sys.stderr)
            return 2
        rows = rows_of(detect(files, read), seat, reviewer)
        if "--json" in argv:
            print(json.dumps({"rows": rows}, sort_keys=True))
        else:
            print(to_toml(rows) if rows else "# derive: no runner this tool knows was found")
        return 0
    if len(argv) >= 4 and argv[1] == "pin":
        import contract as contract_mod
        prog, parent, at = argv[2], argv[3], flag(argv, "--at")
        if not os.path.isdir(os.path.join(parent, ".git")):
            print("derive: VOID, the run parent must be an engine-initialized git tree", file=sys.stderr)
            return 2
        try:
            out = pin(prog, parent, at)
        except contract_mod.Finding as e:
            print(f"derive: {e}", file=sys.stderr)
            return 1
        except (Void, contract_mod.Void) as e:
            print(f"derive: VOID, {e}", file=sys.stderr)
            return 2
        if "--json" in argv:
            print(json.dumps({"pin": out}, sort_keys=True))
        else:
            if not out:
                print("  (no derived row in this contract)")
            for r in out:
                state = "red at the pin" if r.get("known_red") else (
                    "green at the pin" if r.get("known_red") is False else f"couldn't speak: {r.get('why')}")
                twin = ("; STAYS GREEN on a hollow twin: by itself it cannot fail on wrong work"
                        if r.get("hollow_green") else
                        "; fails on a hollow twin" if r.get("hollow_green") is False else
                        f"; the hollow twin couldn't speak: {r.get('hollow_why')}" if "hollow_why" in r else "")
                print(f"  {r['id']}: {state}{twin}")
        return 0
    print("usage: derive.py rows <work-repo> [--at <commit>] --seat <seat> --reviewer <seat> [--json] |\n"
          "       derive.py pin <program-dir> <run-parent> --at <commit> [--json] | "
          "--selftest | --first-level", file=sys.stderr)
    return 2


# --- selftest ----------------------------------------------------------------------------


def _commit_all(repo, msg):
    for a in (["add", "-A"], ["commit", "-qm", msg]):
        subprocess.run(["git", "-C", repo, *a], capture_output=True, env=git_env(commit=True),
                       check=True)


def selftest():
    """The room suite: what a tree carries, the rows it becomes, and that
    those rows load and lint as a contract."""
    import shutil
    import tempfile
    ok, bad = [0], [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    def write(repo, path, text):
        full = os.path.join(repo, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(text)

    base = tempfile.mkdtemp(prefix="derive-st.")
    try:
        def repo_of(files):
            r = os.path.join(base, f"r{len(os.listdir(base))}")
            os.makedirs(r)
            subprocess.run(["git", "init", "-q", r], capture_output=True, check=True)
            for p, t in files.items():
                write(r, p, t)
            _commit_all(r, "base")
            return r

        def ids(repo):
            return [r["id"] for r in detect(*tree_of(repo)[1:])]

        # A pytest by its config, with its test directory and config pinned
        r = repo_of({"pytest.ini": "[pytest]\n", "tests/test_a.py": "def test_a():\n    pass\n",
                     "src/a.py": "x = 1\n"})
        got = detect(*tree_of(r)[1:])
        check([g["id"] for g in got] == ["tests.pytest"] and got[0]["cmd"] == "python3 -m pytest -q tests"
              and got[0]["oracle"] == ["tests", "pytest.ini"],
              f"A a pytest tree is one row, its suite and config pinned: {got}")
        # unittest when nothing names pytest
        r = repo_of({"tests/test_a.py": "import unittest\n", "test/test_b.py": "import unittest\n"})
        got = detect(*tree_of(r)[1:])
        check([g["id"] for g in got] == ["tests.unittest"] and "unittest discover -s tests" in got[0]["cmd"]
              and got[0]["oracle"] == ["tests"], f"B a tree with tests and no pytest config is unittest: {got}")
        # pyproject's table counts as pytest config
        r = repo_of({"pyproject.toml": "[tool.pytest.ini_options]\nx = 1\n", "tests/test_a.py": "x = 1\n"})
        got = detect(*tree_of(r)[1:])
        check(got and got[0]["id"] == "tests.pytest" and "pyproject.toml" in got[0]["oracle"],
              f"B a pyproject table is pytest config: {got}")
        # Makefile targets
        r = repo_of({"Makefile": ".PHONY: test lint\nall: build\n\ntest:\n\tpython3 -m pytest\n\nlint:\n\truff check .\n"})
        check(ids(r) == ["make.test", "make.lint"], f"C the Makefile's test and lint targets: {ids(r)}")
        # package.json scripts
        r = repo_of({"package.json": json.dumps({"scripts": {"test": "jest", "build": "tsc", "lint": "eslint ."}}),
                     "package-lock.json": "{}\n"})
        got = detect(*tree_of(r)[1:])
        check([g["id"] for g in got] == ["npm.test", "npm.lint"]
              and got[0]["oracle"] == ["package.json", "package-lock.json"],
              f"D the package's test and lint scripts, its manifest and lockfile pinned: {got}")
        # a broken package.json is no finding: nothing is derived from it
        r = repo_of({"package.json": "{not json"})
        check(ids(r) == [], "D a package.json that doesn't parse derives nothing")
        r = repo_of({"package.json": "[1]", "go.mod": "module x\n"})
        check(ids(r) == ["go.test", "vet.go"], "D a non-object package.json leaves the Go rows intact")
        # non-string or blank package.json scripts derive nothing
        r = repo_of({"package.json": json.dumps({"scripts": {"lint": 123}})})
        check(ids(r) == [], f"D a non-string package.json script derives nothing: {ids(r)}")
        r = repo_of({"package.json": json.dumps({"scripts": {"lint": "   "}})})
        check(ids(r) == [], f"D a blank package.json script derives nothing: {ids(r)}")
        # cargo and go: the suite, and the linter each toolchain ships
        r = repo_of({"Cargo.toml": "[package]\nname = 'x'\n"})
        check(ids(r) == ["cargo.test", "lint.cargo"], f"E a cargo tree: {ids(r)}")
        targets = cargo_test_paths("test = true\n[[bench]]\npath = 'timing.rs'\n", {"timing.rs"}, set())
        check(targets == ["timing.rs"], f"E a malformed test table leaves the bench target intact: {targets}")
        r = repo_of({"go.mod": "module x\n", "go.sum": ""})
        got = detect(*tree_of(r)[1:])
        check([g["id"] for g in got] == ["go.test", "vet.go"]
              and got[0]["oracle"] == ["go.mod", "go.sum"]
              and [g["oracle"] for g in got] == [["go.mod", "go.sum"], ["go.mod", "go.sum"]],
              f"E a go tree with its sum: {got}")

        def oracle_of(repo):
            return {g["id"]: g["oracle"] for g in detect(*tree_of(repo)[1:])}

        # E1 what a manifest row pins beyond the manifest (review F10): the test
        # paths a `test` target's recipe or a `test` script names, when they are
        # in the tree and test-named. The code the command changes into is never
        # pinned; a check or lint target's paths are the code under check; a
        # source directory yields its test files only, never its source
        r = repo_of({"Makefile": ".PHONY: test lint\n\ntest:\n\tcd src && python3 -m pytest -q tests/unit\n\n"
                                "lint:\n\truff check tests\n",
                     "src/a.py": "x = 1\n", "tests/unit/test_a.py": "x = 1\n", "tests/run.sh": "true\n"})
        got = oracle_of(r)
        check(got.get("make.test") == ["Makefile", "tests/unit"] and got.get("make.lint") == ["Makefile"],
              f"E1 a test target's named test paths ride; source and a lint target's paths don't: {got}")
        r = repo_of({"Makefile": "test:\n\t./tests/run.sh --fast\n\tcd src && python manage.py test app\n",
                     "src/a.py": "x = 1\n", "tests/run.sh": "true\n", "app/tests.py": "x = 1\n",
                     "app/models.py": "x = 1\n"})
        got = oracle_of(r)
        check(got == {"make.test": ["Makefile", "tests/run.sh", "app/tests.py"]},
              f"E1b a test script in a test directory, and a source directory's test files alone: {got}")
        r = repo_of({"Makefile": "test:\n\tcd src && python -m unittest\n", "src/a.py": "x = 1\n"})
        check(oracle_of(r) == {"make.test": ["Makefile"]},
              f"E1c a recipe that names no test path pins the manifest alone: {oracle_of(r)}")
        r = repo_of({"package.json": json.dumps({"scripts": {"test": "jest tests/unit --coverage",
                                                             "lint": "eslint tests"}}),
                     "tests/unit/a.test.js": "x", "src/a.js": "x"})
        got = oracle_of(r)
        check(got.get("npm.test") == ["package.json", "tests/unit"] and got.get("npm.lint") == ["package.json"],
              f"E2 a test script's named test paths ride; a lint script's don't: {got}")
        r = repo_of({"package.json": json.dumps({"scripts": {"test": "jest"}}), "__tests__/a.test.js": "x"})
        check(oracle_of(r) == {"npm.test": ["package.json"]},
              f"E2b a script that names no path pins the manifest alone (jest's own convention is not read): {oracle_of(r)}")
        # E3 cargo: the manifest and lockfile, cargo's own tests/, and the test
        # targets the manifest names by path. E4 go: every _test.go
        r = repo_of({"Cargo.toml": "[package]\nname = 'x'\n[[test]]\nname = 'a'\npath = 'tests/a.rs'\n"
                                   "[[bench]]\nname = 'b'\npath = './benches/b.rs'\n",
                     "src/lib.rs": "", "tests/a.rs": "", "benches/b.rs": ""})
        check(oracle_of(r).get("cargo.test") == ["Cargo.toml", "tests", "benches/b.rs"],
              f"E3 a cargo tree pins its tests directory and the targets the manifest names: {oracle_of(r)}")
        r = repo_of({"Cargo.toml": "[package]\nname = 'x'\n[[test]]\nname = 'c'\npath = 'integration/c.rs'\n"
                                   "[[test]]\nname = 'gone'\npath = '../outside.rs'\n",
                     "src/lib.rs": "", "integration/c.rs": "", "integration/helper.rs": ""})
        check(oracle_of(r).get("cargo.test") == ["Cargo.toml", "integration/c.rs"],
              f"E3b a declared test target's path rides; one outside the tree doesn't; src is the work: {oracle_of(r)}")
        r = repo_of({"Cargo.toml": "[package]\nname = 'x'\n[[test]]\nname = 'a'\npath = 'nope.rs'\n"})
        check(oracle_of(r).get("cargo.test") == ["Cargo.toml"],
              f"E3c a declared test path that isn't in the tree is not pinned: {oracle_of(r)}")
        r = repo_of({"go.mod": "module x\n", "go.sum": "", "pkg/a.go": "", "pkg/a_test.go": "", "cmd/main.go": ""})
        check(oracle_of(r).get("go.test") == ["go.mod", "go.sum", "**/*_test.go"],
              f"E4 a go tree pins every _test.go: {oracle_of(r)}")

        # K linters and type checks as their own rows, each pinning the config it reads
        r = repo_of({"pyproject.toml": "[tool.ruff]\nline-length = 100\n\n[tool.mypy]\nstrict = true\n",
                     "tests/test_a.py": "x = 1\n", "tsconfig.json": "{}\n", "go.mod": "module x\n",
                     "go.sum": "", "Cargo.toml": "[package]\nname = 'x'\n", "Cargo.lock": "",
                     ".flake8": "[flake8]\nmax-line-length = 100\n"})
        got = detect(*tree_of(r)[1:])
        check([(g["id"], g["cmd"], g["oracle"]) for g in got
               if g["id"].split(".")[0] in ("lint", "type", "vet")] == [
                ("lint.ruff", "python3 -m ruff check .", ["pyproject.toml"]),
                ("lint.flake8", "python3 -m flake8", [".flake8"]),
                ("type.mypy", "python3 -m mypy .", ["pyproject.toml"]),
                ("type.tsc", "./node_modules/.bin/tsc --noEmit -p tsconfig.json", ["tsconfig.json"]),
                ("lint.cargo", "cargo clippy --quiet", ["Cargo.toml", "Cargo.lock"]),
                ("vet.go", "go vet ./...", ["go.mod", "go.sum"])],
              f"K a tree's linters and type checks are rows, each pinning its config: {got}")
        r = repo_of({"setup.cfg": "[flake8]\nmax-line-length = 120\n\n[mypy]\nignore_missing_imports = True\n",
                     "tox.ini": "[flake8]\nmax-line-length = 80\n", "ruff.toml": "line-length = 90\n",
                     "mypy.ini": "[mypy]\nstrict = True\n"})
        got = detect(*tree_of(r)[1:])
        check([(g["id"], g["oracle"]) for g in got] == [
                ("lint.ruff", ["ruff.toml"]),
                ("lint.flake8", ["setup.cfg", "tox.ini"]),
                ("type.mypy", ["mypy.ini", "setup.cfg"])],
              f"K the ini configs count, and a dedicated file outranks pyproject: {got}")
        r = repo_of({"tests/test_a.py": "x = 1\n", "pyproject.toml": "[tool.black]\nline-length = 88\n"})
        check(ids(r) == ["tests.unittest"], "K a linter with no config in the tree is not derived")
        # nothing
        r = repo_of({"README.md": "hi\n"})
        check(ids(r) == [], "F a tree with no runner derives no row")
        # every id a tree can derive is in DERIVED_IDS, and nothing else is
        r = repo_of({"pytest.ini": "[pytest]\n", "tests/test_a.py": "x = 1\n",
                     "Makefile": ".PHONY: test check lint\nall: build\n\ntest:\n\ttrue\n\n"
                                 "check:\n\ttrue\n\nlint:\n\ttrue\n",
                     "package.json": json.dumps({"scripts": {"test": "jest", "lint": "eslint .",
                                                             "typecheck": "tsc"}}),
                     "Cargo.toml": "[package]\nname = 'x'\n", "go.mod": "module x\n",
                     "pyproject.toml": "[tool.ruff]\n[tool.mypy]\n", "tsconfig.json": "{}\n",
                     ".flake8": "[flake8]\n"})
        check(set(ids(r)) | set(ids(repo_of({"tests/test_a.py": "x = 1\n"}))) == set(DERIVED_IDS)
              and len(ids(r)) == 15,
              f"L every id a tree can derive is in DERIVED_IDS: {ids(r)}")
        # --at reads that commit, not the working tree
        r = repo_of({"pytest.ini": "[pytest]\n", "tests/test_a.py": "x = 1\n"})
        write(r, "pytest.ini", "[pytest]\naddopts = -x\n")
        check(tree_of(r, "HEAD")[1] == {"pytest.ini", "tests/test_a.py"} and ids(r) == ["tests.pytest"],
              "G a commit is read, never the working tree")
        # the rows load and lint as a contract
        import contract as contract_mod
        r = repo_of({"pytest.ini": "[pytest]\n", "tests/test_a.py": "x = 1\n",
                     "Makefile": "test:\n\ttrue\n"})
        prog = os.path.join(base, "prog")
        os.makedirs(os.path.join(prog, "roles"))
        rows = rows_of(detect(*tree_of(r)[1:]), "writer", "reviewer")
        with open(os.path.join(prog, "contract.toml"), "w", encoding="utf-8") as f:
            f.write("schema = 2\n\n" + to_toml(rows))
        with open(os.path.join(prog, "team.toml"), "w", encoding="utf-8") as f:
            f.write('schema = 1\nname = "d"\n[seat.writer]\nrole = "roles/w.md"\nadapter = "stub"\n'
                    'write = ["src/**"]\n[seat.reviewer]\nrole = "roles/w.md"\nadapter = "stub"\n')
        with open(os.path.join(prog, "roles", "w.md"), "w", encoding="utf-8") as f:
            f.write("w\n")
        try:
            doc = contract_mod.load(prog)
            check(sorted(doc["by_id"]) == ["make.test", "tests.pytest"]
                  and all(doc["by_id"][k]["evidence"] == "sealed" for k in doc["by_id"]),
                  f"H the derived rows load as a contract, every one sealed: {sorted(doc['by_id'])}")
        except (contract_mod.Finding, contract_mod.Void) as e:
            check(False, f"H the derived rows load as a contract: {e}")
        out = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "contract.py"), "lint", prog],
                             capture_output=True, text=True, stdin=subprocess.DEVNULL)
        check(out.returncode == 0 and "findings=0" in out.stdout,
              f"H the derived rows lint clean: rc={out.returncode} {out.stdout.strip()[-120:]}")
        # H2 the rows with a glob or a directory in their oracle (go, cargo) and
        # the manifest rows load and lint as a contract too
        r = repo_of({"go.mod": "module x\n", "pkg/a.go": "", "pkg/a_test.go": "",
                     "Cargo.toml": "[package]\nname = 'x'\n", "tests/a.rs": "",
                     "Makefile": "test:\n\ttrue\n",
                     "package.json": json.dumps({"scripts": {"test": "true", "lint": "true", "typecheck": "true"}}),
                     "src/a.py": "x = 1\n"})
        prog2 = os.path.join(base, "prog2")
        os.makedirs(os.path.join(prog2, "roles"))
        with open(os.path.join(prog2, "contract.toml"), "w", encoding="utf-8") as f:
            f.write("schema = 2\n\n" + to_toml(rows_of(detect(*tree_of(r)[1:]), "writer", "reviewer")))
        for name in ("team.toml", os.path.join("roles", "w.md")):
            shutil.copy(os.path.join(prog, name), os.path.join(prog2, name))
        try:
            doc2 = contract_mod.load(prog2)
            # go.mod and Cargo.toml each bring the suite and the linter of their toolchain
            check(sorted(doc2["by_id"]) == ["cargo.test", "go.test", "lint.cargo", "make.test", "npm.lint",
                                            "npm.test", "npm.typecheck", "vet.go"]
                  and all(v["evidence"] == "sealed" for v in doc2["by_id"].values()),
                  f"H2 the hollow-by-construction rows load, each labelled sealed: {sorted(doc2['by_id'])}")
        except (contract_mod.Finding, contract_mod.Void) as e:
            check(False, f"H2 the rows with a glob oracle load as a contract: {e}")
        out = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "contract.py"), "lint", prog2],
                             capture_output=True, text=True, stdin=subprocess.DEVNULL)
        check(out.returncode == 0 and "findings=0" in out.stdout,
              f"H2 and lint clean: rc={out.returncode} {out.stdout.strip()[-120:]}")
        # I the hollow twin (docs/charter.md section 8): the same paths, every
        # file outside the oracle emptied to zero bytes, links as they were
        r = repo_of({"src/a.py": "x = 1\n", "src/b.py": "y = 2\n", "tests/test_a.py": "assert 1\n",
                     "tests/data.json": "[1]\n"})
        os.symlink("a.py", os.path.join(r, "src", "link.py"))
        _commit_all(r, "link")
        head, _files, _read = tree_of(r)
        clone, twin, hollowed = hollow_twin(r, head, ["tests"], contract_mod._match_repo_glob)
        clone_l, twin_l, hollowed_l = hollow_twin(r, head, ["tests"], contract_mod._match_repo_glob,
                                                  body=contract_mod.HOLLOW_LINE)
        try:
            shown = subprocess.run(["git", "-C", clone, "ls-tree", "-r", twin],
                                   capture_output=True, text=True).stdout
            shown_l = subprocess.run(["git", "-C", clone_l, "ls-tree", "-r", twin_l],
                                     capture_output=True, text=True).stdout
            nothing = subprocess.run(["git", "-C", clone, "hash-object", "--stdin"], input=b"",
                                     capture_output=True).stdout.decode().strip()
            one_line = subprocess.run(["git", "-C", clone_l, "hash-object", "--stdin"],
                                      input=contract_mod.HOLLOW_LINE, capture_output=True).stdout.decode().strip()
            oids = {ln.split("\t")[1]: ln.split()[2] for ln in shown.splitlines()}
            oids_l = {ln.split("\t")[1]: ln.split()[2] for ln in shown_l.splitlines()}
            check(hollowed == 2 and len(oids) == 5 and oids["src/a.py"] == nothing and oids["src/b.py"] == nothing
                  and oids["tests/test_a.py"] != nothing and oids["tests/data.json"] != nothing
                  and shown.count("120000 blob") == 1
                  and open(os.path.join(clone, ".git", "info", "attributes")).read().strip() == contract_mod.ATTRIBUTES,
                  f"I the hollow twin empties what's outside the oracle and keeps the links: {oids}")
            # I2 the one-line twin (a linter's): the same paths, every file outside the
            # oracle holding the engine's one line of text
            check(hollowed_l == 2 and len(oids_l) == 5 and oids_l["src/a.py"] == one_line
                  and oids_l["src/b.py"] == one_line and one_line != nothing
                  and oids_l["tests/test_a.py"] != one_line and oids_l["tests/data.json"] != one_line,
                  f"I2 the one-line twin gives what's outside the oracle one line of text: {oids_l}")
        finally:
            shutil.rmtree(os.path.dirname(clone), ignore_errors=True)
            shutil.rmtree(os.path.dirname(clone_l), ignore_errors=True)
        # J the names a caller gives are names (review F16: --seat 'w"]...' used
        # to land in the TOML as markup): a seat name or no rows
        r = repo_of({"Makefile": "test:\n\ttrue\n"})
        me = os.path.abspath(__file__)
        for bad_seat in ('w"]\nreviewer = "x', "w\\", "W", "w x", "w" * 65, "w/x", ""):
            out = subprocess.run([sys.executable, "-I", me, "rows", r, "--seat", bad_seat, "--reviewer", "r"],
                                 capture_output=True, text=True, stdin=subprocess.DEVNULL)
            check(out.returncode == 2 and not out.stdout,
                  f"J --seat {bad_seat!r} isn't a seat name: rc={out.returncode} {out.stderr.strip()[-80:]}")
        out = subprocess.run([sys.executable, "-I", me, "rows", r, "--seat", "w", "--reviewer", 'r" #'],
                             capture_output=True, text=True, stdin=subprocess.DEVNULL)
        check(out.returncode == 2 and not out.stdout,
              f"J --reviewer 'r\" #' isn't a seat name: rc={out.returncode} {out.stderr.strip()[-80:]}")
        out = subprocess.run([sys.executable, "-I", me, "rows", r, "--seat", "w.1_x", "--reviewer", "r-2", "--json"],
                             capture_output=True, text=True, stdin=subprocess.DEVNULL)
        check(out.returncode == 0 and json.loads(out.stdout)["rows"][0]["seat"] == "w.1_x",
              f"J a well-formed seat name is taken as it is: rc={out.returncode}")
        # J2 pin reports usage, missing input and invalid contracts before running any row.
        bad_prog = os.path.join(base, "bad-prog")
        write(bad_prog, "contract.toml", "schema = 2\n")
        for args, rc, why in (([prog], 2, "usage: derive.py"),
                              ([base, r], 2, "derive: VOID, no contract.toml"),
                              ([bad_prog, r], 1, "derive: the contract names no rows")):
            out = subprocess.run([sys.executable, "-I", me, "pin", *args],
                                 capture_output=True, text=True, stdin=subprocess.DEVNULL)
            check(out.returncode == rc and out.stderr.startswith(why) and not out.stdout,
                  f"J2 pin expected {why!r}: rc={out.returncode} {out.stderr.strip()[-120:]}")
        # K hollow_of and hollow_twin leave no derive-hollow.* temp dir on Void (M3-F28)
        k_tmp = os.path.join(base, "k-tmp")
        os.makedirs(k_tmp)
        old_tempdir = tempfile.tempdir
        tempfile.tempdir = k_tmp
        try:
            k_row = rows_of([{"id": "tests.unittest", "cmd": "true", "oracle": ["tests"], "what": "u"}],
                            "w", "r")[0]
            k_res = hollow_of(k_row, base, os.path.join(base, "no-such-repo"), "0" * 40)
            try:
                hollow_twin(os.path.join(base, "no-such-repo"), "0" * 40, ["tests"],
                            contract_mod._match_repo_glob)
                k_twin_void = False
            except Void:
                k_twin_void = True
            check(k_res["hollow_rc"] is None and k_twin_void and os.listdir(k_tmp) == [],
                  f"K hollow_of and hollow_twin leave no temp dir on Void: left={os.listdir(k_tmp)} res={k_res}")
        finally:
            tempfile.tempdir = old_tempdir
        # K2 (M2-F13) _git and hollow_twin scrub ambient GIT_DIR and GIT_CONFIG_*
        r_k2 = repo_of({"Makefile": "test:\n\ttrue\n", "src/a.py": "x = 1\n"})
        mark_k2 = os.path.join(base, "derive-cfg-fired")
        gkeys_k2 = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
                    "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0")
        old_gk2 = {k: os.environ.get(k) for k in gkeys_k2}
        try:
            os.environ["GIT_DIR"] = k_tmp
            os.environ["GIT_WORK_TREE"] = k_tmp
            os.environ["GIT_INDEX_FILE"] = os.path.join(k_tmp, "idx")
            os.environ["GIT_CONFIG_COUNT"] = "1"
            os.environ["GIT_CONFIG_KEY_0"] = "core.fsmonitor"
            os.environ["GIT_CONFIG_VALUE_0"] = f"sh -c 'touch {mark_k2}'"
            try:
                sha_k2, files_k2, read_k2 = tree_of(r_k2)
                room_k2 = os.path.join(base, "k2-room")
                os.makedirs(room_k2)
                twin_k2 = hollow_twin(r_k2, sha_k2, ["Makefile"], contract_mod._match_repo_glob, room=room_k2)
                check(len(sha_k2) == 40 and "src/a.py" in files_k2
                      and read_k2("src/a.py") == "x = 1\n"
                      and len(twin_k2[1]) == 40 and twin_k2[2] == 1
                      and not os.path.exists(mark_k2),
                      f"K2 derive git calls ignore ambient GIT_DIR and GIT_CONFIG_*: {twin_k2}")
            except (Void, Finding) as e:
                check(False, f"K2 ambient GIT_DIR reached derive git: {e}")
        finally:
            for k, v in old_gk2.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print(f"selftest: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "selftest: FAIL")
    return 0 if ok[0] and not bad[0] else 1


def first_level():
    """The pin, through the real check jail: a suite that passes is green at
    the commit, a suite with a failing test is the known-red baseline, and
    nothing is filed."""
    import shutil
    import tempfile
    import contract as contract_mod
    import spawn as spawn_mod
    ok, bad = [0], [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    base = tempfile.mkdtemp(prefix="derive-fl.")
    old = os.environ.get("OPERATOR_HOME")
    try:
        home = os.path.join(base, "home")
        os.makedirs(home)
        os.environ["OPERATOR_HOME"] = home
        prog = os.path.join(base, "prog")
        os.makedirs(os.path.join(prog, "roles"))
        with open(os.path.join(prog, "team.toml"), "w", encoding="utf-8") as f:
            f.write('schema = 1\nname = "d"\n[seat.writer]\nrole = "roles/w.md"\nadapter = "stub"\n'
                    'write = ["src/**"]\n[seat.reviewer]\nrole = "roles/w.md"\nadapter = "stub"\n')
        with open(os.path.join(prog, "roles", "w.md"), "w", encoding="utf-8") as f:
            f.write("w\n")
        # unittest only: pytest is not a dependency of this suite
        # a linter the tree configures is its own row: red at the pin in a jail
        # without the tool, and said so (a derived row is a starting point)
        rd, parent, sha = spawn_mod._world(home, "d1", {
            "pyproject.toml": "[tool.mypy]\nstrict = true\n",
            "src/a.py": "def add(a, b):\n    return a + b\n",
            "tests/test_add.py": "import os, sys, unittest\n"
                                 "sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))\n"
                                 "from src.a import add\n\n"
                                 "class T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(1, 2), 3)\n",
            "tests/test_bad.py": "import unittest\n\n"
                                 "class T(unittest.TestCase):\n    def test_bad(self):\n        self.fail('known red')\n"})
        # the world's base commit carries everything; a second commit adds the red test
        subprocess.run(["git", "-C", parent, "rm", "-q", "tests/test_bad.py"], capture_output=True, check=True)
        subprocess.run(["git", "-C", parent, "add", "-A"], capture_output=True, check=True)
        ge = {**os.environ, "GIT_AUTHOR_NAME": "d", "GIT_COMMITTER_NAME": "d",
              "GIT_AUTHOR_EMAIL": "d@x", "GIT_COMMITTER_EMAIL": "d@x"}
        subprocess.run(["git", "-C", parent, "commit", "-qm", "green first"], capture_output=True, env=ge,
                       check=True)
        green_sha = subprocess.run(["git", "-C", parent, "rev-parse", "HEAD"], capture_output=True,
                                   text=True).stdout.strip()
        with open(os.path.join(parent, "tests", "test_bad.py"), "w", encoding="utf-8") as f:
            f.write("import unittest\n\n\nclass T(unittest.TestCase):\n    def test_bad(self):\n        self.fail('known red')\n")
        subprocess.run(["git", "-C", parent, "add", "-A"], capture_output=True, check=True)
        subprocess.run(["git", "-C", parent, "commit", "-qm", "red second"], capture_output=True, env=ge,
                       check=True)
        with open(os.path.join(prog, "contract.toml"), "w", encoding="utf-8") as f:
            f.write("schema = 2\n\n" + to_toml(rows_of(detect(*tree_of(parent)[1:]), "writer", "reviewer")))
        try:
            doc = contract_mod.load(prog)
            check(sorted(doc["by_id"]) == ["tests.unittest", "type.mypy"],
                  f"L0 the tree derives its unittest row and its configured type check: {sorted(doc['by_id'])}")
            commits_before = subprocess.run(["git", "-C", parent, "rev-list", "--all", "--count"],
                                            capture_output=True, text=True).stdout.strip()

            def twin_rooms():
                return sorted(d for d in os.listdir(tempfile.gettempdir()) if d.startswith("derive-hollow."))
            rooms_before = twin_rooms()
            at_green = pin(prog, parent, green_sha)
            check(at_green and at_green[0]["id"] == "tests.unittest" and at_green[0]["known_red"] is False,
                  f"L1 a passing suite is green at the commit: {at_green}")
            # L1b the same suite on a hollow twin of the commit (its source
            # emptied, the tests the pin's) fails: it can fail on wrong work
            check(at_green and at_green[0].get("hollow_green") is False,
                  f"L1b the same suite fails on a hollow twin, so it can fail on wrong work: {at_green}")
            by_id_g = {r["id"]: r for r in at_green}
            check(by_id_g.get("type.mypy", {}).get("known_red") is True,
                  f"L1c a configured type check is its own row, red at the pin without the tool: {at_green}")
            at_red = pin(prog, parent)
            check(at_red and at_red[0]["known_red"] is True,
                  f"L2 a failing test is the known-red baseline, said not hidden: {at_red}")
            # L4 a row that cannot fail: a suite that asserts nothing is green at
            # the pin and STAYS GREEN on the hollow twin, and the pin says so.
            # It labels nothing and files nothing (the label is M3's)
            prog_h = os.path.join(base, "prog-hollow")
            os.makedirs(os.path.join(prog_h, "roles"))
            with open(os.path.join(prog_h, "team.toml"), "w", encoding="utf-8") as f:
                f.write('schema = 1\nname = "d"\n[seat.writer]\nrole = "roles/w.md"\nadapter = "stub"\n'
                        'write = ["src/**"]\n[seat.reviewer]\nrole = "roles/w.md"\nadapter = "stub"\n')
            with open(os.path.join(prog_h, "roles", "w.md"), "w", encoding="utf-8") as f:
                f.write("w\n")
            rd_h, parent_h, _ = spawn_mod._world(home, "d-hollow", {
                "src/a.py": "def add(a, b):\n    return a + b\n",
                "tests/test_nothing.py": "import unittest\n\n\nclass T(unittest.TestCase):\n"
                                         "    def test_nothing(self):\n        self.assertTrue(True)\n"})
            with open(os.path.join(prog_h, "contract.toml"), "w", encoding="utf-8") as f:
                f.write("schema = 2\n\n" + to_toml(rows_of(detect(*tree_of(parent_h)[1:]), "writer", "reviewer")))
            at_hollow = pin(prog_h, parent_h)
            check(at_hollow and at_hollow[0].get("known_red") is False and at_hollow[0].get("hollow_green") is True,
                  f"L4 a suite that asserts nothing stays green on a hollow twin, and the pin says so: {at_hollow}")
            commits_after = subprocess.run(["git", "-C", parent, "rev-list", "--all", "--count"],
                                           capture_output=True, text=True).stdout.strip()
            check(commits_after == commits_before and twin_rooms() == rooms_before,
                  f"L4b the twin lived in a scratch clone, since removed: the run parent holds "
                  f"{commits_after} commits as before, the temp dir {len(twin_rooms())} twin rooms")
            log = os.path.join(home, "call-log.tsv")
            check(not os.path.exists(log) or "check:tests.unittest" not in open(log).read(),
                  "L3 the pin files no result: the baseline is reported, never recorded as a check")
            # L5 (the M3 review's N3) a linter's twin is the one-line one: a check that
            # passes empty files, as a linter does, stays green on the hollow twin of the
            # commit; under a derived linter's id it reads the one-line twin instead and
            # fails there, so the pin no longer says it cannot fail on wrong work
            prog_l = os.path.join(base, "prog-lint")
            shutil.copytree(prog_h, prog_l)
            LROW = ('[[row]]\nid = "{rid}"\nstage = "verify"\ndesc = "a check that passes empty files"\n'
                    'kind = "run"\nseat = "writer"\nreviewer = "reviewer"\n'
                    'cmd = "python3 -m compileall -q src"\noracle = ["pyproject.toml"]\n')
            with open(os.path.join(prog_l, "contract.toml"), "w", encoding="utf-8") as f:
                f.write("schema = 2\n\n" + LROW.format(rid="type.mypy") + LROW.format(rid="compile.check"))
            doc_l = contract_mod.load(prog_l)
            old_pin_l, old_repo_l = os.environ.get("CONTRACT_PIN"), os.environ.get("CONTRACT_REPO")
            os.environ["CONTRACT_PIN"], os.environ["CONTRACT_REPO"] = green_sha, parent
            try:
                h_lint = hollow_of(doc_l["by_id"]["type.mypy"], prog_l, parent, green_sha)
                h_plain = hollow_of(doc_l["by_id"]["compile.check"], prog_l, parent, green_sha)
            finally:
                for k, v in (("CONTRACT_PIN", old_pin_l), ("CONTRACT_REPO", old_repo_l)):
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            check(h_lint == {"hollow_rc": 1, "hollow_green": False}
                  and h_plain == {"hollow_rc": 0, "hollow_green": True},
                  f"L5 a linter reads the one-line twin and fails on it; another row reads the "
                  f"empty one and passes: {h_lint} {h_plain}")
        finally:
            for k in ("CONTRACT_PIN", "CONTRACT_REPO"):
                os.environ.pop(k, None)
    finally:
        if old is None:
            os.environ.pop("OPERATOR_HOME", None)
        else:
            os.environ["OPERATOR_HOME"] = old
        shutil.rmtree(base, ignore_errors=True)
    print(f"first-level: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "first-level: FAIL")
    return 0 if ok[0] and not bad[0] else 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Finding as e:
        print(f"derive: {e}", file=sys.stderr)
        sys.exit(1)
    except Void as e:
        print(f"derive: VOID, {e}", file=sys.stderr)
        sys.exit(2)
    except OSError as e:
        print(f"derive: VOID, {e}", file=sys.stderr)
        sys.exit(2)
