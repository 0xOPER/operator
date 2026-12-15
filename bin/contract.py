#!/usr/bin/env python3
"""contract -- loads a program's contract.toml, runs every check through one run_check,
and files each result in the call log keyed by row id, commit and arm ruling hash.

The loader refuses what it doesn't name: unknown keys, kinds this wave doesn't run,
ids out of shape, deps that don't exist or loop, oracles that nest (a nested read-only
bind can be swapped by renaming its parent), and setups whose lock lines reach outside
their inputs. Whole-table validation runs before any evaluation, and a broken table is
VOID (rc 2), never a verdict. A green result matches only its own key: an amend or a
re-arm changes the key and the row re-runs. `advance` evaluates the first stage that
isn't green on the tip under one program lock (flock -n; busy is rc 3), `done` evaluates
every stage and prints the label mix.

run_check is the only way a check runs: a fresh jail, no network, no credentials, a
writable throwaway export of the row's commit (the repo's info/attributes must be the
pinned export line, so the export is the commit), the program tree read-only at $PROG,
oracle paths restored from the pinned commit and bound read-only over the export, listed
ro paths bound, generated passwd and hosts, a scrubbed env, stdin closed, the row's
timeout (at least 60), and output capped and drained so the check keeps its own exit
code. The capped output goes to a run file beside the program's call log.

[setup] runs inside a network-isolated bubblewrap jail containing only its declared
inputs and a fresh staging directory at /env; when setup.network is non-empty, its
lonely loopback is bridged exclusively through bin/egress-proxy.py enforcing the
declared host allowlist. On exit 0, the staged /env directory swaps into <prog>/env
and binds read-only at /env for every subsequent contract row.

Evidence (docs/charter.md section 8): a green run row runs once more against each of
two hollow twins of the candidate, the same export with every body the seal does not
pin emptied, and again with every body replaced by one line of text (a check that
needs one byte of a file is red on the first and green on the second). A row that
stays green on either cannot fail on wrong work: its result carries the
reviewed-only label, which no row writes and nothing clears. The label rides the
row's result, the receipts the reviewer reads and the weakest link of every task
that rests on the row; it refuses nothing and blocks no promotion. An
expect_base_fail row that stays green on a twin fails on the base only because a
path is new, or a file has no body: it refuses, naming the two honest ways out. A row with a mutation
floor (its own min_mutation_kill, or the charter's [evidence]) must then kill that
share of the mutants of its changed source with its own tests. A derived row (one
derive names) brings a twin measured earlier: derive's pin runs it on a hollow twin
of the base commit when a run starts (run.json's derived_hollow), and a row that
stayed green there is reviewed-only at most, before it ever runs on a candidate. A
twin that did not run is unknown, never clean: the row is reviewed-only, it is named
on every line that shows the evidence, and a task whose machine rows are all unknown
closes nowhere: the promote gate, advance and done refuse it, naming the rows. A
known row among them closes on the weakest label, as any task does. No row writes
hollow_green or hollow_rc for itself: at validate that refuses, naming the law.

usage: contract.py <validate|lint|doctor|run|advance|done|setup|amend|forge> <program-dir> [row-id]
       contract.py advance|done <program-dir> --run <name>  (the run whose pin's record is read)
       contract.py --selftest | --first-level
env: CONTRACT_REPO the work repo (export source), CONTRACT_TIP the commit to evaluate
     (default HEAD), CONTRACT_ARM the arm ruling hash (default -), CALL_LOG_FILE,
     OPERATOR_HOME (via bin/call-log.sh)
exit: 0 green, 1 a finding or a red check, 2 usage or VOID, 3 the program is locked
"""
import ast
import fnmatch
import hashlib
import hmac
import json
import math
import os
import re
import resource
import select
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bin"))
sys.path.insert(0, os.path.join(ROOT, "bin", "lib"))
from jail import (bwrap_args, generated_etc, nvidia_nodes, run_capped,  # noqa: E402
                  run_with_git)

SCHEMA = 2
SETUP_KEYS = {"cmd": str, "inputs": list, "network": list, "timeout": int}
ROW_KEYS = {"id": str, "stage": str, "desc": str, "kind": str, "seat": str, "reviewer": str,
            "deps": list, "cmd": str, "timeout": int, "oracle": list, "oracle_from": str,
            "ro": list, "control": str, "driver": str, "evidence": str,
            "file": str, "columns": int, "rows_min": int,
            "require": list, "forbid": list, "gpu": bool,
            "expect_base_fail": bool, "mutable_configs": list,
            "runner": str, "min_tests": int, "test_paths": list,
            "diff_base": str, "env": str, "min_mutation_kill": float, "must": bool}
KINDS = ("run", "ruling", "tsv", "git")
EVIDENCE = ("sealed", "author-reachable", "human")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
STAGE_RE = re.compile(r"^[a-z][a-z0-9-]*$")
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
ORACLE_PAT_RE = re.compile(r"^[A-Za-z0-9._*][A-Za-z0-9._/*-]{0,255}$")
TIMEOUT_MIN, TIMEOUT_DEFAULT = 60, 600
OUT_CAP = 1024 * 1024
ATTRIBUTES = "* -export-ignore -export-subst -text -eol -ident -working-tree-encoding -filter"
FSIZE = 512 * 1024 * 1024         # RLIMIT_FSIZE outside the jail, as spawn's jails
NPROC = 64                        # prlimit --nproc inside, as spawn's jails
AS_FLOOR = 3 * 1024 * 1024 * 1024
TSV_MAX_BYTES = 16 * 1024 * 1024  # cap engine-side TSV reads so a bloated candidate cannot OOM
RUNNER_CONFIG_NAMES = (
    "pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml",
    "pyproject.toml", "setup.cfg", "setup.py", "tox.ini", "noxfile.py",
    "conftest.py", ".coveragerc", "sitecustomize.py", "usercustomize.py",
    "Makefile", "GNUmakefile", "Cargo.toml", "build.rs",
    "package.json", "tsconfig.json",
    "**/conftest.py", "**/*.pth", "jest.config.*", "vitest.config.*", ".mocharc.*",
    # the linters' and type checks' own (the M3 review's N3), each from the tool's
    # discovery: ruff reads the closest ruff.toml, .ruff.toml or pyproject.toml up
    # the tree and the ignore files of every directory; flake8, mypy and clippy read
    # one file at the root; cargo its .cargo/config; tsc each project's tsconfig
    "ruff.toml", ".ruff.toml", "**/ruff.toml", "**/.ruff.toml", "**/pyproject.toml",
    ".gitignore", "**/.gitignore", ".ignore", "**/.ignore",
    ".prettierignore", "**/.prettierignore",
    ".flake8", "mypy.ini", ".mypy.ini", "clippy.toml", ".clippy.toml",
    ".cargo/config.toml", ".cargo/config", "**/tsconfig.json",
    # go reads its module and its sums (the M3 review's N4)
    "go.mod", "go.sum",
)
# the derived rows that look for what is wrong in a body (bin/derive.py, _linters): a
# linter or a type check finds nothing wrong with an empty file, so its empty twin says
# nothing about whether it tests the work; the one-line twin, a body no parser reads as
# code, is the one that does (the M3 review's N3)
LINT_IDS = frozenset(("lint.ruff", "lint.flake8", "type.mypy", "type.tsc", "lint.cargo", "vet.go"))
TRIVIAL_CMDS = {"true", "false", ":", "pass", "exit 0", "exit 1", "echo ok"}
# --- evidence (docs/charter.md section 8) ---
REVIEWED_ONLY = "reviewed-only"                 # no row writes it: the engine sets it on a result
TWIN_GREEN, TWIN_RED = "hollow-green", "hollow-red"   # what the hollow twin did; rides the row
# the one-line twin (the review's F1): the same twin with every body one line of text, so a
# check that needs one byte of a file, and not its empty absence, is caught too
LINE_GREEN, LINE_RED = "line-green", "line-red"       # what the one-line twin did; rides the row
# the oracle twin (the second review's M3-F17): the candidate's export with every oracle body
# one line of text, so a green that stays green there never read what the seal pins, and the
# pin decided nothing; `sealed` means the check was shown to read the pinned oracle
ORACLE_GREEN, ORACLE_RED = "oracle-green", "oracle-red"   # what the oracle twin did; rides the row
# a twin that timed out (rc 124 to 127) or died by signal/OOM (rc < 0 or rc >= 128) is a
# third verdict, named, never a red: a timed-out or signal-killed mutant is not a kill
# (the M3 review's N6), and the same ruling holds for a twin (the second review's step 4;
# M2-F31). An unmeasured twin is never clean: the row reads reviewed-only and the line
# names the twin
TWIN_TIMEOUT, LINE_TIMEOUT, ORACLE_TIMEOUT = "hollow-timeout", "line-timeout", "oracle-timeout"
# one line of prose with every lower-case letter and digit in it, and no parser's code: a
# check that needs a byte, a line, a letter or a digit of an unpinned file is green on it
HOLLOW_LINE = b"hollow twin 0123456789 the quick brown fox jumps over the lazy dog\n"
TWIN_MARKS = ("twin", "line")    # the verdicts a twinned green is filed with, one per twin
BARE_PREDICATES = ("test", "[")   # the one existence-class shape load can name exactly
SHELL_META = (";", "|", "&", "(", ")", "<", ">", "$", "`", "\n", "\r")
TWO_WAYS_OUT = ("Two honest ways out: anchor the row with a `control` twin, or drop "
                "expect_base_fail and let the row carry the reviewed-only label")
EXIST_CLASS = ("expect_base_fail is an existence-class anchor here: the check stayed green "
               "on a hollow twin of the candidate (the same paths, every body the seal does "
               "not pin emptied), so on the base it fails only because a path is new. "
               + TWO_WAYS_OUT)
ONE_BYTE_CLASS = ("expect_base_fail is a one-byte anchor here: the check stayed green on the "
                  "one-line twin of the candidate (the same paths, every body the seal does "
                  "not pin replaced by one line of text), so on the base it fails only because "
                  "a file has no body. " + TWO_WAYS_OUT)
# --- the mutation floor (docs/charter.md section 8) ---
MUTANT_CAP = 40          # mutants one row runs, at most
MUTATION_WALL = 600      # seconds of mutant runs one row spends, at most
MUTANT_SLOW = 4          # a mutant's own deadline: this many times the candidate's rung
MUTANT_TIMEOUT_MIN = 10  # ... and never fewer seconds
MUTANT_SAMPLE_MIN = 5    # the fewest mutants the wall may size a sample to: under five
                         # measures nothing (the author of a slow suite picks the mutant)
RUNGS = (0.25, 0.5, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512)   # coarse run times, in seconds
NOT_A_KILL = (124, 125, 126, 127)   # a run's rc that kills no mutant: the clock's (124, 125)
                         # and a runner that is not there (126, 127); reported, never a kill
WALL_GRACE = 6           # seconds: run_capped's TERM-to-KILL grace and one more. A mutant is
                         # started only with this much room left in the wall, and its deadline
                         # is cut to fit; the wall is read again after the last mutant
TEST_FILE_RE = re.compile(r"(?:^|/)(?:test_[^/]*\.py|[^/]*_test\.py|conftest\.py)$")


def as_cap():
    try:
        _, hard = resource.getrlimit(resource.RLIMIT_AS)
    except (OSError, ValueError):
        return AS_FLOOR
    return AS_FLOOR if hard in (resource.RLIM_INFINITY, -1) else min(AS_FLOOR, hard)


def flag(argv, name, default=None):
    if name in argv and argv.index(name) + 1 < len(argv):
        return argv[argv.index(name) + 1]
    return default


class Void(Exception):
    pass


class Finding(Exception):
    pass


def die(msg, code):
    print(f"contract: {msg}", file=sys.stderr)
    sys.exit(code)


def git_env(commit=False):
    import jail as _jail
    return _jail.engine_env(commit)


def sh(argv, **kw):
    if argv and os.path.basename(argv[0]) == "git":
        if "env" not in kw:
            kw["env"] = git_env()
        return run_with_git(argv, vclass=Void, capture_output=True, text=True,
                            stdin=subprocess.DEVNULL, **kw)
    return subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL, **kw)


# --- loading and validation ----------------------------------------------------------

def check_path_list(name, values, what):
    for v in values:
        if not isinstance(v, str) or not v or "\x00" in v or any(ord(c) < 0x20 for c in v):
            raise Finding(f"{name}: {what} must be non-empty strings without control characters")
        if v.startswith("/") or v.split("/")[0] in ("..", "-e", ".", "./") or "//" in v or "/../" in f"/{v}/":
            raise Finding(f"{name}: {what} can't name {v!r}: repo-relative only, no traversal, no -e . ./")
        if v.endswith("/") or v.endswith("/."):
            raise Finding(f"{name}: {what} can't name {v!r}: a trailing slash changes its bind")


def check_oracle_list(rid, oracle):
    for o in oracle:
        if not isinstance(o, str) or not o or "\x00" in o or any(ord(c) < 0x20 for c in o):
            raise Finding(f"row {rid}: oracle paths must be non-empty strings without control characters")
        if o.startswith("/") or o.startswith("-") or o.endswith("/") or "//" in o \
                or any(part in ("..", ".") for part in o.split("/")) \
                or not ORACLE_PAT_RE.fullmatch(o):
            raise Finding(f"row {rid}: invalid oracle pattern {o!r}")


def _disk_prog_key(prog):
    h = hashlib.sha256()
    skip_dirs = {"runs", "rulings", "env", "env.old", "__pycache__", ".git"}
    for root_d, dirs, files in os.walk(prog):
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
        for fn in sorted(files):
            fp = os.path.join(root_d, fn)
            if os.path.islink(fp) or not os.path.isfile(fp):
                continue
            rel = os.path.relpath(fp, prog).replace(os.sep, "/")
            h.update(rel.encode("utf-8") + b"\0")
            with open(fp, "rb") as f:
                h.update(hashlib.sha256(f.read()).digest() + b"\n")
    return h.hexdigest()[:16]


def _charter_environments(prog):
    """The environments the program's charter signs (docs/charter.md); {} without one.
    A broken charter is a finding here, where the rows that name it are loaded."""
    if not os.path.isfile(os.path.join(prog, "charter.toml")):
        return {}
    import environment as env_mod
    try:
        return env_mod.specs(prog)
    except env_mod.Finding as e:
        raise Finding(str(e))


def _charter_evidence(prog):
    """The charter's `[evidence]` table, {} for a charter without one and None for a
    program without a charter: the degenerate charter, where nothing new runs. A
    program without a charter.toml is answered before anything is imported, as
    _charter_environments answers it: every contract load asks, and importing
    environment.py to hear "no charter" costs each asking process its compile."""
    if not os.path.isfile(os.path.join(prog, "charter.toml")):
        return None
    import environment as env_mod
    doc = env_mod.charter(prog)
    if doc is None:
        return None
    ev = doc.get("evidence") or {}
    return ev if isinstance(ev, dict) else {}


def _bare_predicate(cmd):
    """True when `cmd` is one `test`/`[` command over literal operands: the existence
    class load can name exactly, since such a command can only ask whether a path or
    a literal is so. A substitution, a pipe, a chain or another tool is left to the
    measurement (the hollow twin), which is the lint; this is its exact subset."""
    if any(ch in cmd for ch in SHELL_META):
        return False
    try:
        toks = shlex.split(cmd)
    except ValueError:
        return False
    return bool(toks) and os.path.basename(toks[0]) in BARE_PREDICATES


def hollow_export(export, keep, body=b""):
    """The hollow twin of a built export: every regular file loses its body and
    keeps its path and mode, except what `keep` names -- (files, paths), the paths
    the seal pins (the oracle, the row's own tests). A kept path is a file, a
    directory or a glob. Links are left alone and never followed. With `body`
    (the one-line twin) every body becomes that text instead of nothing: a check
    that needs one byte of a file is red on an empty tree and green here. Returns
    how many bodies were replaced."""
    files_k, paths_k = keep
    n = 0
    for root_d, dirs, files in os.walk(export):
        dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(root_d, d)))
        for fn in files:
            fp = os.path.join(root_d, fn)
            if os.path.islink(fp) or not os.path.isfile(fp):
                continue
            rel = os.path.relpath(fp, export).replace(os.sep, "/")
            if _kept(rel, *keep):
                continue
            if not body and os.path.getsize(fp) == 0:
                continue
            fd = os.open(fp, os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0))
            if body:
                os.write(fd, body)
            os.close(fd)
            n += 1
    return n


def _kept(rel, files_k, paths_k):
    """Whether the seal pins `rel`: a kept file, or under a kept path -- which may be
    a glob naming a directory, the way an oracle pattern does."""
    if rel in files_k:
        return True
    parts = rel.split("/")
    for k in paths_k:
        if any(c in k for c in "*?["):
            if any(_match_repo_glob("/".join(parts[:i]), k) for i in range(1, len(parts) + 1)):
                return True
        elif rel == k or rel.startswith(k + "/"):
            return True
    return False


# --- the mutation floor: the row's own tests against mutants of the changed source ---

_MUTAGEN = None


def test_named_entry(entry):
    """Whether a `test_paths` entry is test-named (the M3 review's F7): a test file by
    the tree's own names (TEST_FILE_RE here; derive's TEST_NAMED_RE for the other
    languages it derives from), or a path with one of derive's test directories in it.
    Source never is: `src/calc.py` is a file and no test file, and `src` holds no test
    directory. An entry named here is kept whole on the hollow twin and never mutated,
    so it cannot be the work under check."""
    if TEST_FILE_RE.search(entry):
        return True
    import derive
    name = entry.rsplit("/", 1)[-1]
    if "." in name:
        return bool(derive.TEST_NAMED_RE.fullmatch(name))
    return any(part in derive.TEST_DIRS for part in entry.split("/"))


def tests_kept(test_paths):
    """The row's own tests among its `test_paths`: what the twin keeps and the floor
    leaves unmutated. Only what is test-named (load refuses the rest by name; a row
    that reached the twin some other way keeps nothing else)."""
    return [p for p in test_paths or () if test_named_entry(p)]


def _mutagen():
    """scripts/ast-mutants.py's generator, loaded once: the deterministic generator
    the project already scores itself with."""
    global _MUTAGEN
    if _MUTAGEN is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "ast_mutants", os.path.join(ROOT, "scripts", "ast-mutants.py"))
        _MUTAGEN = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(_MUTAGEN)
    return _MUTAGEN


def changed_source(repo, base, commit, keep):
    """The candidate's changed Python source between `base` and `commit`, outside
    what `keep` names (the oracle, the row's own tests) and outside test files:
    [(path, bytes)], in path order."""
    r = subprocess.run(["git", "-C", repo, "diff-tree", "-r", "--no-renames",
                        "--name-only", base, commit],
                       capture_output=True, stdin=subprocess.DEVNULL, env=git_env())
    if r.returncode != 0:
        raise Void(f"git diff-tree {base[:12]}..{commit[:12]} failed")
    out = []
    names = r.stdout.decode("utf-8", "surrogateescape").splitlines()
    for rel in sorted(p for p in names if p.strip()):
        if not rel.endswith(".py") or TEST_FILE_RE.search(rel) or _kept(rel, *keep):
            continue
        blob = subprocess.run(["git", "-C", repo, "show", f"{commit}:{rel}"],
                              capture_output=True, stdin=subprocess.DEVNULL, env=git_env())
        if blob.returncode == 0:
            out.append((rel, blob.stdout))
    return out


def mutants_of(sources):
    """The generator's mutants over each source, in its own order, with the wide
    classes the evidence law measures by (arithmetic, constants, loops, returns,
    beside the comparisons and guards it scores the harness with). A source that
    is not utf-8 Python yields none."""
    gen = _mutagen()
    out = []
    for rel, raw in sources:
        try:
            out.extend(gen.generate_for_source(rel, raw.decode("utf-8"), wide=True))
        except (UnicodeDecodeError, SyntaxError, ValueError):
            continue
    return out


def mutant_budget(t_c, row_timeout=None):
    """(rung, how many mutants the wall cap allows), from the candidate's own
    measured run time: the run time taken up to a coarse rung, so timing noise
    moves the count rarely; then the wall cap over one mutant's deadline, the same
    number the run gives each mutant (mutant_deadline), so a sample in which every
    mutant hangs to its deadline still fits the wall (the M3 review's N6: sized
    over twice the rung, it promised what the wall could not give); and never past
    the cap. Never fewer than one."""
    rung = next((r for r in RUNGS if r >= t_c), RUNGS[-1])
    return rung, max(1, min(MUTANT_CAP, MUTATION_WALL // mutant_deadline(row_timeout or TIMEOUT_DEFAULT, rung)))


def mutant_deadline(row_timeout, rung):
    """One mutant's own deadline, in seconds: the row's, unless a few times the
    candidate's run is shorter, so a mutant that hangs cannot hold the floor for the
    row's whole timeout; and never fewer than MUTANT_TIMEOUT_MIN."""
    return int(min(row_timeout, max(MUTANT_TIMEOUT_MIN, MUTANT_SLOW * rung)))


def sample_mutants(mutants, n):
    """`n` of `mutants`, evenly spaced by position: the same list gives the same
    sample every time, first and last included. Fewer than `n` gives all of them."""
    if len(mutants) <= n:
        return list(mutants)
    if n == 1:
        return mutants[:1]
    last = len(mutants) - 1
    return [mutants[i] for i in sorted({round(i * last / (n - 1)) for i in range(n)})]


def judge_mutants(floor, killed, total, survived, timeouts=0, sampled="", not_run=0):
    """(rc, note, facts). Below the floor is red, and the note names the floor, the
    share and the surviving mutants' ids; at or above it is green with the count
    filed. A mutant is killed by a test that fails on it, never by the clock: a run
    that timed out (`timeouts`) or found no runner (`not_run`) kills nothing and is
    no survivor either; it is reported, and it stays in the total."""
    facts = {"mutants": str(total), "killed": str(killed)}
    if timeouts:
        facts["timeouts"] = str(timeouts)
    if not_run:
        facts["not_run"] = str(not_run)
    if sampled:
        facts["sampled"] = sampled
    share = killed / total
    if share >= floor:
        return 0, b"", facts
    ids = [f"{m['id']} ({m['file']}:{m['line']})" for m in survived]
    note = (f"\n[contract] mutation floor {floor:g} not met: the row's own tests killed "
            f"{killed} of {total} mutants ({share:.2f})"
            + ("; survived: " + ", ".join(ids[:12]) + (f" (+{len(ids) - 12} more)" if len(ids) > 12 else "")
               if ids else "")
            + (f"; {timeouts} timed out and {not_run} found no runner: the clock and a "
               "missing runner kill nothing, and survive nothing" if (timeouts or not_run) else "")
            + (f"; sampled {sampled.replace('of', ' of ')}, evenly spaced by position"
               if sampled else "") + "\n")
    return 1, note.encode("utf-8"), facts


def _apply_mutant(export, mutate, row_id):
    """One mutant of the candidate's source over the export: the same bytes with one
    span replaced, at the offsets the generator scored it."""
    rel, start, end, repl = mutate
    fp = os.path.join(export, rel)
    if os.path.islink(fp) or not os.path.isfile(fp):
        raise Void(f"row {row_id}: mutant target {rel!r} is not a regular file in the export")
    with open(fp, "rb") as f:
        raw = f.read()
    with open(fp, "wb") as f:
        f.write(raw[:start] + repl.encode("utf-8") + raw[end:])


def _mutation_floor(row, prog, repo, commit, arm, results, prog_key, base, keep, t_c):
    """The row's own tests against the mutants of its changed source, each one a
    full run_check on the candidate's export with one span replaced and nothing
    filed. `t_c` is the candidate's own run time, taken before any twin ran, and
    it alone sizes the sample. Returns what judge_mutants returns. A floor the
    wall cap cannot measure (a sample it sizes under MUTANT_SAMPLE_MIN, or one
    that runs out of wall), or one on a source the generator makes no mutant
    of, is red and says so: an unmeasured floor never reads as met."""
    muts = mutants_of(changed_source(repo, base, commit, keep))
    floor = row["mutation_floor"]
    if not muts:
        if floor > 0:
            # no mutant is not a met floor (the review's F2): nothing was measured
            note = (f"\n[contract] the floor is {floor:g} and the generator makes no mutant of "
                    "this source; unmeasured. The floor is measured on the changed Python "
                    "source (comparisons, guards, arithmetic, constants, loops, returns): "
                    "change some, or drop the floor from this row\n")
            return 1, note.encode("utf-8"), {"mutants": "0", "unmeasured": "no-mutant"}
        return 0, b"", {"mutants": "0"}
    rung, n = mutant_budget(t_c, row["timeout"])
    if n < MUTANT_SAMPLE_MIN:
        # the wall cannot measure this floor (the M3 review's F8): a sample this small is
        # the first mutants by position, known to whoever slows the suite
        note = (f"\n[contract] the wall cannot measure this floor: the candidate's own run "
                f"took {t_c:.0f} s, so the {MUTATION_WALL} s wall allows {n} mutant(s) of "
                f"{len(muts)}, and a sample under {MUTANT_SAMPLE_MIN} measures nothing; make "
                f"the suite faster or split the change; the floor is {floor:g}\n")
        return 1, note.encode("utf-8"), {"unmeasured": "sample-too-small"}
    picked = sample_mutants(muts, n)
    sampled = f"{len(picked)}of{len(muts)}" if len(picked) < len(muts) else ""
    deadline = mutant_deadline(row["timeout"], rung)
    t0 = time.monotonic()
    killed, timeouts, not_run, survived = 0, 0, 0, []
    for i, m in enumerate(picked, 1):
        left = MUTATION_WALL - (time.monotonic() - t0)
        if left <= WALL_GRACE:
            note = (f"\n[contract] the mutation floor ran out of its wall budget "
                    f"({MUTATION_WALL} s) after {i - 1} of {len(picked)} mutants "
                    f"({killed} killed): split the change or make the suite faster; "
                    f"the floor is {floor:g}\n")
            facts = {"mutants": str(i - 1), "killed": str(killed)}
            if sampled:
                facts["sampled"] = sampled
            return 1, note.encode("utf-8"), facts
        # a mutant never outlives the wall: its deadline is its own, cut to the room left
        budget = int(max(1, min(deadline, left - WALL_GRACE)))
        rc_m = run_check(dict(row, timeout=budget), prog, repo, commit, arm, results,
                         prog_key, record_log=False,
                         mutate=(m["file"], m["start_byte"], m["end_byte"], m["repl"]))[0]
        if rc_m == 0:
            survived.append(m)
        elif rc_m in (124, 125):
            timeouts += 1          # the clock is no test: a timeout kills nothing
        elif rc_m in (126, 127) or rc_m < 0:
            not_run += 1            # no runner, or a death by signal: nothing was tested
        else:
            killed += 1
    spent = time.monotonic() - t0
    if spent > MUTATION_WALL + WALL_GRACE:
        # read after the loop too: the last mutant's own time is inside the wall or the
        # floor is red, never green past the wall
        note = (f"\n[contract] the mutation floor ran past its wall budget ({MUTATION_WALL} s): "
                f"{spent:.0f} s over {len(picked)} mutants ({killed} killed); split the change "
                f"or make the suite faster; the floor is {floor:g}\n")
        return 1, note.encode("utf-8"), judge_mutants(floor, killed, len(picked), survived,
                                                     timeouts, sampled, not_run)[2]
    return judge_mutants(floor, killed, len(picked), survived, timeouts, sampled, not_run)


def _read_regular_bytes(path, what):
    if os.path.islink(path):
        raise Void(f"{what} at {path} is a symlink")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as e:
        raise Void(f"{what} at {path} can't be read: {e}")
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise Void(f"{what} at {path} is not a regular file")
        return f.read()


def verify_plan_chain(prog, run_dir):
    """Verify <run_dir>/plan/versions.tsv against signed <prog>/contract.toml (v0)
    and each numbered vNNNN.toml snapshot, plus active <run_dir>/plan/contract.toml.
    Returns (version, chain_sha, active_contract_path) or raises Void."""
    pdir = os.path.join(run_dir, "plan")
    if os.path.islink(pdir) or not os.path.isdir(pdir):
        raise Void(f"run plan directory {pdir} is not a real directory")
    base_bytes = _read_regular_bytes(os.path.join(prog, "contract.toml"), "signed contract.toml")
    prev_sha = hashlib.sha256(base_bytes).hexdigest()
    vtsv = _read_regular_bytes(os.path.join(pdir, "versions.tsv"), "plan versions.tsv")
    if not vtsv or not vtsv.endswith(b"\n"):
        raise Void("plan versions.tsv is empty or unterminated")
    try:
        lines = vtsv.decode("utf-8").splitlines()
    except UnicodeDecodeError as e:
        raise Void(f"plan versions.tsv is not UTF-8: {e}")
    last_plan_sha = None
    last_chain_sha = prev_sha
    for idx, ln in enumerate(lines, 1):
        parts = ln.split("\t")
        if len(parts) != 6:
            raise Void(f"plan versions.tsv line {idx} does not have 6 columns")
        ver_s, ts_s, verb_s, got_prev, plan_sha, chain_sha = parts
        if ver_s != str(idx):
            raise Void(f"plan versions.tsv line {idx} names version {ver_s!r}, want {idx}")
        if verb_s not in ("plan.set", "task.add", "reassign"):
            raise Void(f"plan versions.tsv line {idx} names unknown verb {verb_s!r}")
        if got_prev != prev_sha:
            raise Void(f"plan versions.tsv line {idx} breaks prev_sha chain")
        snap = os.path.join(pdir, f"v{idx:04d}.toml")
        snap_bytes = _read_regular_bytes(snap, f"plan snapshot v{idx:04d}.toml")
        if hashlib.sha256(snap_bytes).hexdigest() != plan_sha:
            raise Void(f"plan snapshot v{idx:04d}.toml hash does not match versions.tsv")
        want_chain = hashlib.sha256(
            f"{ver_s}\t{ts_s}\t{verb_s}\t{got_prev}\t{plan_sha}\n".encode("utf-8")
        ).hexdigest()
        if chain_sha != want_chain:
            raise Void(f"plan versions.tsv line {idx} breaks chain_sha")
        prev_sha = chain_sha
        last_plan_sha = plan_sha
        last_chain_sha = chain_sha
    active = os.path.join(pdir, "contract.toml")
    act_bytes = _read_regular_bytes(active, "active plan contract.toml")
    if hashlib.sha256(act_bytes).hexdigest() != last_plan_sha:
        raise Void("active plan contract.toml does not match latest chained version")
    return len(lines), last_chain_sha, active


def has_plan(run_dir):
    """True when `run_dir` carries a run-scoped plan directory (`<run>/plan`)."""
    return bool(run_dir) and os.path.lexists(os.path.join(run_dir, "plan"))


def _toml_key(k):
    return k if re.fullmatch(r"[A-Za-z0-9_-]+", k) else json.dumps(k, ensure_ascii=False)


def _toml_val(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if not math.isfinite(v):
            raise ValueError("row contains a non-finite float")
        return repr(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ", ".join(_toml_val(x) for x in v) + "]"
    raise ValueError(f"unsupported value type {type(v).__name__}")


def render_plan_toml(setup, raw_rows):
    """One plan version's TOML bytes: the signed [setup] and the rows as given. The
    door (ctl.py, a manager's plan.set/task.add) and the run's start (the owner's
    seeded first version) render through this one function, so both speak the shape
    contract.load reads."""
    lines = [f"schema = {SCHEMA}"]
    if isinstance(setup, dict) and setup:
        lines.append("\n[setup]")
        for k, v in setup.items():
            lines.append(f"{_toml_key(k)} = {_toml_val(v)}")
    for r in raw_rows:
        lines.append("\n[[row]]")
        for k, v in r.items():
            lines.append(f"{_toml_key(k)} = {_toml_val(v)}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _write_atomic_bytes(dst, data):
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=os.path.dirname(dst))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, dst)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_plan_version(prog, run_dir, verb, prev_ver, prev_sha, prev_tsv, cand_bytes):
    """Write the next hash-chained plan version under `<run>/plan/`: v0001 makes the
    directory (snapshot, active contract and versions.tsv land together under one
    rename); every version adds its snapshot, re-writes versions.tsv and the active
    contract, then verifies the chain it just wrote. Returns (version, chain_sha).
    One writer for the door's plan.set/task.add/reassign and the owner's start seed."""
    ver = prev_ver + 1
    if ver > 9999:
        raise Void("plan version ceiling (9999) reached")
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    plan_sha = hashlib.sha256(cand_bytes).hexdigest()
    chain_sha = hashlib.sha256(
        f"{ver}\t{ts}\t{verb}\t{prev_sha}\t{plan_sha}\n".encode("utf-8")
    ).hexdigest()
    tsv_bytes = prev_tsv + f"{ver}\t{ts}\t{verb}\t{prev_sha}\t{plan_sha}\t{chain_sha}\n".encode("utf-8")
    pdir = os.path.join(run_dir, "plan")
    snap_name = f"v{ver:04d}.toml"
    if prev_ver == 0:
        tmp_dir = tempfile.mkdtemp(prefix=".plan-init-", dir=run_dir)
        try:
            _write_atomic_bytes(os.path.join(tmp_dir, snap_name), cand_bytes)
            _write_atomic_bytes(os.path.join(tmp_dir, "contract.toml"), cand_bytes)
            _write_atomic_bytes(os.path.join(tmp_dir, "versions.tsv"), tsv_bytes)
            os.replace(tmp_dir, pdir)
        except BaseException:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise
    else:
        _write_atomic_bytes(os.path.join(pdir, snap_name), cand_bytes)
        _write_atomic_bytes(os.path.join(pdir, "versions.tsv"), tsv_bytes)
        _write_atomic_bytes(os.path.join(pdir, "contract.toml"), cand_bytes)
    verify_plan_chain(prog, run_dir)
    return ver, chain_sha


def load(prog, hollow=None, run_dir=None):
    """Parse and whole-table-validate. Returns the contract dict. Finding = a refused
    table (rc 1); Void = the shape of the world is wrong (rc 2). `hollow` is the pin's
    record of the derived rows' hollow twins (run.json's derived_hollow, empty when no
    twin ran): when a caller brings it, each derived row holds its verdict
    (_hold_pin_twin)."""
    path = verify_plan_chain(prog, run_dir)[2] if has_plan(run_dir) else os.path.join(prog, "contract.toml")
    if not os.path.isfile(path):
        raise Void(f"no contract.toml in {prog}")
    try:
        with open(path, "rb") as f:
            raw = f.read()
        doc = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise Finding(f"contract.toml doesn't parse: {e}")
    except OSError as e:
        raise Void(f"contract.toml can't be read: {e}")
    return _validate_loaded(prog, doc, hashlib.sha256(raw).hexdigest()[:16], hollow)


def raw_rows(prog, run_dir=None):
    """The rows as the plan (or contract.toml) holds them, by id, before load
    validates them: load fills engine keys into each row (mutation_floor, a
    derived row's pin_twin, a derived evidence class) that the door's plan.set
    and task.add refuse, so what a manager is shown to copy is this. {} when the
    file does not read; a row the engine derived is in no file and not here."""
    try:
        src = (verify_plan_chain(prog, run_dir)[2] if has_plan(run_dir)
               else os.path.join(prog, "contract.toml"))
        with open(src, "rb") as f:
            doc = tomllib.loads(f.read().decode("utf-8"))
    except (Finding, Void, OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return {}
    rows = doc.get("row") if isinstance(doc, dict) else None
    return {r["id"]: r for r in (rows if isinstance(rows, list) else [])
            if isinstance(r, dict) and isinstance(r.get("id"), str)}


ENGINE_ROW_KEYS = ("mutation_floor", "pin_twin", "evidence")   # load writes these; no door verb takes them


def load_candidate(prog, toml_bytes):
    """Validate engine-rendered candidate TOML bytes in memory against `prog` before any plan lands."""
    try:
        doc = tomllib.loads(toml_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise Finding(f"contract.toml doesn't parse: {e}")
    return _validate_loaded(prog, doc, hashlib.sha256(toml_bytes).hexdigest()[:16], None)


def _validate_loaded(prog, doc, prog_key, hollow):
    if type(doc.get("schema")) is not int or doc["schema"] != SCHEMA:
        raise Finding(f"schema must be the integer {SCHEMA}, not {doc.get('schema')!r}")
    for k in doc:
        if k not in ("schema", "setup", "row"):
            raise Finding(f"unknown top-level key {k!r}")
    setup = doc.get("setup", {})
    if not isinstance(setup, dict):
        raise Finding("[setup] must be a table")
    for k, v in setup.items():
        if k not in SETUP_KEYS:
            raise Finding(f"[setup] has unknown key {k!r}")
        if SETUP_KEYS[k] is list:
            if not isinstance(v, list) or not all(isinstance(i, str) for i in v):
                raise Finding(f"[setup] {k} must be a list of strings")
        elif SETUP_KEYS[k] is int:
            if type(v) is not int or v < TIMEOUT_MIN:
                raise Finding(f"[setup] {k} must be an integer >= {TIMEOUT_MIN}")
        elif not isinstance(v, SETUP_KEYS[k]) or not v:
            raise Finding(f"[setup] {k} must be a non-empty {SETUP_KEYS[k].__name__}")
    check_path_list("[setup]", setup.get("inputs", []), "an input")
    for h in setup.get("network", []):
        # '*' is the open-web research wildcard, and it rides ONLY the
        # template's own fetch command: a wildcard over an arbitrary shell
        # command is an unbounded hand (the review ran curl past it)
        if h == "*":
            if not str(setup.get("cmd", "")).startswith(
                    'python3 -I checks/fetch_sources.py '):
                raise Finding("[setup] network '*' rides the research "
                              "template's fetch_sources command only -- any "
                              "other setup names its hosts")
            raw_scmd = str(setup.get("cmd", ""))
            if any(ch in raw_scmd for ch in (";", "|", "&", "`", "$(" , ">", "<", "\n", "\r")):
                raise Finding("[setup] network '*' forbids shell chaining or redirection")
            continue
        if not HOST_RE.fullmatch(h):
            raise Finding(f"[setup] network names {h!r}, which is not a host name")
    if "cmd" in setup:
        try:
            toks = shlex.split(setup["cmd"])
        except ValueError as e:
            raise Finding(f"[setup] cmd doesn't parse as a command: {e}")
        if "*" in setup.get("network", []) and toks[:3] == ["python3", "-I", "checks/fetch_sources.py"]:
            if len(toks) != 5 or not all(re.fullmatch(r"[A-Za-z0-9._/-]+", t) for t in toks[3:]):
                raise Finding("[setup] network '*' requires exact 5-token fetch_sources invocation")
        inputs = set(setup.get("inputs", []))
        for i, t in enumerate(toks):
            if t in ("-e", "--editable"):
                raise Finding("[setup] cmd may not install editable: a lock line, not a tree")
            if t in ("-r", "--requirement"):
                if i + 1 >= len(toks):
                    raise Finding("[setup] cmd ends in a lock-line flag with no argument")
                lock = toks[i + 1]
                if lock not in inputs:
                    raise Finding(f"[setup] cmd names the lock line {lock!r}, which is outside inputs")
            if t in ("--index", "-i", "--index-url", "--extra-index-url") and i + 1 < len(toks) \
                    and not toks[i + 1].startswith(("https://", "http://")):
                raise Finding("[setup] cmd's package index must be a URL")
    rows = doc.get("row")
    if not isinstance(rows, list) or not rows:
        raise Finding("the contract names no rows: an empty contract gates nothing")
    seen, by_id = set(), {}
    for i, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise Finding(f"row {i} isn't a table")
        for k in row:
            if k not in ROW_KEYS and ("hollow" in k.lower() or k == "pin_twin"):
                raise Finding(f"row {i} has unknown key {k!r}: the hollow twin's verdict at the pin "
                              "is the engine's, measured by derive's pin and held by the run; "
                              "drop the key: no row writes hollow_green or hollow_rc for itself")
            if k not in ROW_KEYS:
                raise Finding(f"row {i} has unknown key {k!r}" + (
                    f": the {REVIEWED_ONLY} label is the engine's, computed from the "
                    "hollow twin's result; no row sets, clears or renames it"
                    if "reviewed" in k.lower() else ""))
        rid = row.get("id")
        if not isinstance(rid, str) or not ID_RE.fullmatch(rid):
            raise Finding(f"row {i} has id {rid!r}: [a-z0-9][a-z0-9._-]{{0,63}}")
        if rid == "setup":
            raise Finding("row id 'setup' is reserved for [setup]")
        if rid == "operate":
            raise Finding("row id 'operate' is reserved for the operator turn")
        if rid in seen:
            raise Finding(f"duplicate row id {rid}")
        seen.add(rid)
        kind = row.get("kind")
        if kind not in KINDS:
            raise Finding(f"row {rid}: kind must be one of {' '.join(KINDS)}, not {kind!r}")
        if row.get("driver") is not None and row["driver"] != "external":
            raise Finding(f"row {rid}: driver names how the check runs; only "
                          "'external' (the review path) exists")
        for f in ("stage", "seat", "desc"):
            if not isinstance(row.get(f), str) or not row[f]:
                raise Finding(f"row {rid}: {f} must be a non-empty string")
        if not STAGE_RE.fullmatch(row["stage"]) or row["stage"] == "done":
            raise Finding(f"row {rid}: stage {row['stage']!r} must be [a-z][a-z0-9-]* and not done")
        reviewer = row.get("reviewer")
        if not isinstance(reviewer, str) or not reviewer:
            raise Finding(f"row {rid}: reviewer is required")
        if reviewer == row["seat"]:
            raise Finding(f"row {rid}: the reviewer is the seat")
        deps = row.get("deps", [])
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            raise Finding(f"row {rid}: deps must be a list of row ids")
        row.setdefault("deps", [])
        oracle = row.get("oracle", [])
        if not isinstance(oracle, list) or not all(isinstance(o, str) for o in oracle):
            raise Finding(f"row {rid}: oracle must be a list of paths")
        check_oracle_list(rid, oracle)
        of = row.get("oracle_from")
        if of is not None and (not isinstance(of, str) or not ID_RE.fullmatch(of)):
            raise Finding(f"row {rid}: oracle_from must be a row id")
        ro = row.get("ro", [])
        if not isinstance(ro, list) or not all(isinstance(r, str) for r in ro):
            raise Finding(f"row {rid}: ro must be a list of paths")
        if "gpu" in row and not isinstance(row["gpu"], bool):
            raise Finding(f"row {rid}: gpu is true or absent")
        if "must" in row and not isinstance(row["must"], bool):
            raise Finding(f"row {rid}: must is true or absent")
        if "env" in row:
            if kind != "run" or row.get("driver") == "external":
                raise Finding(f"row {rid}: only a run row with its own cmd takes env")
            if not isinstance(row["env"], str) or not ID_RE.fullmatch(row["env"]):
                raise Finding(f"row {rid}: env must be an environment name: [a-z0-9][a-z0-9._-]{{0,63}}")
            if "gpu" in row:
                raise Finding(f"row {rid}: env and gpu name devices twice; an environment's "
                              "devices come from its signed spec")
        if "expect_base_fail" in row and not isinstance(row["expect_base_fail"], bool):
            raise Finding(f"row {rid}: expect_base_fail is true or absent")
        if ("expect_base_fail" in row and kind != "run") or (
                row.get("expect_base_fail") and row.get("driver") == "external"):
            raise Finding(f"row {rid}: only a runnable check row takes expect_base_fail")
        if "mutable_configs" in row:
            mc = row["mutable_configs"]
            if not isinstance(mc, list) or not all(isinstance(x, str) for x in mc):
                raise Finding(f"row {rid}: mutable_configs must be a list of paths")
            check_path_list(f"row {rid}", mc, "a mutable_configs path")
        if "runner" in row and row["runner"] not in ("pytest", "raw"):
            raise Finding(f"row {rid}: runner must be 'pytest' or 'raw'")
        if "min_tests" in row:
            mt = row["min_tests"]
            if not isinstance(mt, int) or isinstance(mt, bool) or mt < 0:
                raise Finding(f"row {rid}: min_tests must be a non-negative integer")
        if "test_paths" in row:
            tp = row["test_paths"]
            if not row.get("expect_base_fail"):
                raise Finding(f"row {rid}: test_paths requires expect_base_fail = true")
            if not isinstance(tp, list) or not tp or not all(isinstance(x, str) for x in tp):
                raise Finding(f"row {rid}: test_paths must be a non-empty list of paths")
            check_oracle_list(rid, tp)
            for p in tp:
                if not test_named_entry(p):
                    import derive
                    raise Finding(f"row {rid}: test_paths names tests, not source: {p!r} is neither "
                                  f"a test file nor under a test directory ({' '.join(derive.TEST_DIRS)}); "
                                  "a path named here is kept whole on the hollow twin and never "
                                  "mutated, so it cannot be the work under check")
        if "min_mutation_kill" in row:
            mk = row["min_mutation_kill"]
            if isinstance(mk, bool) or not isinstance(mk, (int, float)) or not 0 <= mk <= 1:
                raise Finding(f"row {rid}: min_mutation_kill is a share between 0 and 1, not {mk!r}")
            if not row.get("test_paths"):
                raise Finding(f"row {rid}: min_mutation_kill requires test_paths: "
                              "the floor is measured on the row's own tests")
        if "diff_base" in row:
            if kind != "git":
                raise Finding(f"row {rid}: only a git row takes diff_base")
            if row["diff_base"] not in ("step", "pin"):
                raise Finding(f"row {rid}: diff_base must be 'step' or 'pin'")
        if kind == "ruling":
            for f in ("cmd", "timeout", "oracle", "oracle_from", "control", "ro",
                      "file", "columns", "rows_min", "require", "forbid", "gpu"):
                if f in row:
                    raise Finding(f"row {rid}: a ruling row takes no {f}")
            for f in ("mutable_configs", "runner", "min_tests", "test_paths"):
                if f in row:
                    raise Finding(f"row {rid}: a ruling row takes no {f}")
        elif kind != "run" and "gpu" in row:
            raise Finding(f"row {rid}: only a run row takes gpu (its check is "
                          "the one place a device binds)")
        if kind == "tsv":
            # an engine-shaped check: the TSV's own shape is the claim
            if not isinstance(row.get("file"), str) or not row["file"] \
                    or "/" in row["file"] or row["file"].startswith("."):
                raise Finding(f"row {rid}: a tsv row names a top-level file")
            if not isinstance(row.get("columns"), int) or isinstance(row.get("columns"), bool) \
                    or not 1 <= row["columns"] <= 4096:
                raise Finding(f"row {rid}: columns must be an integer 1..4096")
            if "rows_min" in row and (not isinstance(row["rows_min"], int)
                                      or isinstance(row["rows_min"], bool)
                                      or row["rows_min"] < 0):
                raise Finding(f"row {rid}: rows_min must be a non-negative integer")
            for f in ("cmd", "oracle", "oracle_from", "require", "forbid"):
                if f in row:
                    raise Finding(f"row {rid}: a tsv row takes no {f} -- the engine "
                                  "generates the check")
        if kind == "git":
            # the DELIVERY's shape is the claim: required and forbidden paths
            # between the pin and the candidate, evaluated by the engine
            req = row.get("require", [])
            forb = row.get("forbid", [])
            for f, vals in (("require", req), ("forbid", forb)):
                if not isinstance(vals, list) or not all(isinstance(v, str) and v for v in vals):
                    raise Finding(f"row {rid}: {f} must be a list of path globs")
            if not req and not forb:
                raise Finding(f"row {rid}: a git row names require and/or forbid globs")
            for f in ("cmd", "oracle", "oracle_from", "file", "columns"):
                if f in row:
                    raise Finding(f"row {rid}: a git row takes no {f} -- the engine "
                                  "evaluates the delivery itself")
        if kind == "run" and row.get("driver") == "external" and any(
                k in row for k in ("oracle", "oracle_from", "evidence")):
            # a verdict closes this row and nothing of it runs here: an oracle pins
            # no check and a written label is the row's own say-so (the review's N2)
            raise Finding(f"row {rid}: a verdict closes an external row, so it takes no "
                          + ", ".join(k for k in ("oracle", "oracle_from", "evidence") if k in row)
                          + ": drop the key; its green is the verdict's own class, human when a "
                          "person's signed verdict verifies, reviewed-only otherwise")
        # the evidence label: what the row's pass is WORTH. The DEFAULT
        # derives from the shape -- an oracle-pinned row IS sealed by
        # construction; an explicit label must match the shape or it's a lie.
        ev = row.get("evidence") or (
            "human" if kind == "ruling" else (
                "sealed" if (oracle or row.get("oracle_from") is not None)
                else "author-reachable"))
        row["evidence"] = ev
        if ev not in EVIDENCE:
            raise Finding(f"row {rid}: evidence must be one of {' '.join(EVIDENCE)}"
                          + (f": no row writes the {REVIEWED_ONLY} label; the engine sets it "
                             "on a green result whose hollow twin stayed green"
                             if ev == REVIEWED_ONLY else ""))
        if kind == "ruling" and ev != "human":
            raise Finding(f"row {rid}: a ruling row must carry human evidence")
        if ev == "sealed" and not oracle and row.get("oracle_from") is None:
            raise Finding(f"row {rid}: sealed evidence NEEDS an oracle -- a sealed "
                          "row with nothing pinned is a labeling lie")
        if ev == "author-reachable" and (oracle or row.get("oracle_from") is not None):
            raise Finding(f"row {rid}: an oracle-pinned row is SEALED evidence; "
                          "an author-reachable row ships its checks in the tree")
        if ev == "human" and kind != "ruling":
            raise Finding(f"row {rid}: human evidence completes by a ruling; "
                          "kind must be ruling")
        if "evidence" in row and row.get("oracle") and ev == "human":
            raise Finding(f"row {rid}: human evidence takes no oracle")
        if kind == "run" and row.get("driver") == "external":
            # never sealed and never author-reachable: a verdict closed it, and
            # label_of gives the green the verdict's own class
            row["evidence"] = REVIEWED_ONLY
        row.setdefault("ro", [])
        row.setdefault("oracle", [])
        row.setdefault("timeout", TIMEOUT_DEFAULT)
        t = row.get("timeout", TIMEOUT_DEFAULT)
        if not isinstance(t, int) or isinstance(t, bool) or t < TIMEOUT_MIN:
            raise Finding(f"row {rid}: timeout must be an integer of at least {TIMEOUT_MIN}")
        if kind == "run" and row.get("driver") == "external":
            if "cmd" in row:
                raise Finding(f"row {rid}: driver=external runs through the review "
                              "path; it takes no cmd")
        elif kind == "run":
            cmd = row.get("cmd")
            if not isinstance(cmd, str) or not cmd.strip():
                raise Finding(f"row {rid}: a run row needs a cmd")
            check_path_list(f"row {rid}", ro, "an ro path")
            if row.get("expect_base_fail") and _bare_predicate(cmd):
                raise Finding(f"row {rid}: a bare test/[ predicate cannot carry "
                              "expect_base_fail: it fails on the base only because a path "
                              f"is new (an existence-class anchor). {TWO_WAYS_OUT}")
        by_id[rid] = row
    env_specs = _charter_environments(prog)
    charter_ev = _charter_evidence(prog)
    charter_floor = charter_ev.get("min_mutation_kill") if charter_ev else None
    for rid, row in by_id.items():
        if row.get("env"):
            # the row's check leaves the jail only for an environment the owner signed
            if row["env"] not in env_specs:
                raise Finding(f"row {rid}: env {row['env']!r} names no environment in "
                              f"charter.toml; declare [[environment.{row['env']}]] "
                              "(docs/charter.md), or drop env")
            wall = env_specs[row["env"]]["limits"]["wall"]
            if row["timeout"] > wall:
                raise Finding(f"row {rid}: timeout {row['timeout']} exceeds environment "
                              f"{row['env']}'s wall of {wall}s; lower the timeout or raise "
                              "the signed wall")
        # the mutation floor: the row's own ask, else the charter's default. Only a
        # row with its own tests has one, and never without a charter: evidence law
        # is the owner's to sign, and a row may ask for more of it, never less
        row["mutation_floor"] = None
        if row.get("test_paths"):
            if "min_mutation_kill" in row:
                floor = row["min_mutation_kill"]
                if charter_ev is None:
                    raise Finding(f"row {rid}: min_mutation_kill needs a charter.toml: the "
                                  "floor is evidence law the owner signs "
                                  "([evidence].min_mutation_kill, docs/charter.md)")
                if charter_floor is not None and floor < charter_floor:
                    raise Finding(f"row {rid}: min_mutation_kill {floor:g} is below the "
                                  f"charter's floor {charter_floor:g}; a row may ask for "
                                  "more evidence, never less")
                row["mutation_floor"] = float(floor)
            elif charter_floor is not None:
                row["mutation_floor"] = float(charter_floor)
        elif charter_floor is not None and row.get("expect_base_fail"):
            # the charter's floor reaches a row through its tests; an expect_base_fail row
            # that names none had no floor at all, and passed lint (the M3 review's N8)
            raise Finding(f"row {rid}: an expect_base_fail row with no test_paths has no "
                          f"mutation floor, and the charter's min_mutation_kill = {charter_floor:g} "
                          "reaches a row through its tests: name the row's tests "
                          "(test_paths = [\"tests\"]), or drop expect_base_fail")
    for rid, row in by_id.items():
        for d in row["deps"]:
            if d not in by_id:
                raise Finding(f"row {rid} depends on {d}, which doesn't exist")
        if row.get("oracle_from") is not None and row["oracle_from"] not in by_id:
            raise Finding(f"row {rid}: oracle_from names {row['oracle_from']}, which doesn't exist")
        # oracle_from RESOLVES at load: the borrowed oracle joins this row's
        # bound set (a validated-but-never-dereferenced key would make the
        # sealed label hollow -- the review round fired it), and a chain that
        # cycles refuses by name
        seen_of, src = {rid}, row.get("oracle_from")
        while src is not None:
            if src in seen_of:
                raise Finding(f"row {rid}: oracle_from chain cycles at {src}")
            seen_of.add(src)
            src_row = by_id.get(src)
            if src_row is None:
                raise Finding(f"row {rid}: oracle_from names {src}, which doesn't exist")
            for o in src_row.get("oracle", []):
                if o not in row["oracle"]:
                    row["oracle"] = row["oracle"] + [o]
            src = src_row.get("oracle_from")
        if row.get("evidence") == "sealed" and not row["oracle"]:
            raise Finding(f"row {rid}: sealed evidence via oracle_from resolved to an empty oracle")
        if row["kind"] == "run" and row.get("driver") != "external" \
                and row["oracle"] and row.get("runner") != "raw":
            cmd_pt = row["cmd"]
            if re.search(r"(?<![A-Za-z0-9_.-])pytest(?![A-Za-z0-9_])", cmd_pt) \
                    and _parse_pytest_cmd(cmd_pt, row.get("runner")) is None:
                raise Finding(
                    f"row {rid}: sealed pytest command {cmd_pt!r} uses shell syntax or "
                    "an unwrapped invocation that bypasses pytest-guard; write a direct "
                    "'[env K=V ...] [<python> -m] pytest ...' command (or set "
                    'runner = "raw" only if intentionally unguarded)')
        ctl = row.get("control")
        if ctl is not None:
            if not isinstance(ctl, str) or ctl not in by_id:
                raise Finding(f"row {rid}: control {ctl!r} doesn't exist")
            crow = by_id[ctl]
            if crow["kind"] != "run" or crow.get("driver") == "external":
                raise Finding(f"row {rid}: control {ctl!r} must be a runnable check row")
            cseen, ccur = {rid}, ctl
            while ccur is not None:
                if ccur in cseen:
                    raise Finding(f"row {rid}: control chain cycles at {ccur}")
                cseen.add(ccur)
                ccur = (by_id.get(ccur) or {}).get("control")
        colour, stack = {rid: 1}, [rid]
        while stack:
            for d in by_id[stack.pop()]["deps"]:
                if d not in colour:
                    colour[d] = 1
                    stack.append(d)
                elif colour.get(d) == 1 and d == rid:
                    raise Finding(f"row {rid} sits in a dependency loop")
    tgroups = {}
    for row in rows:
        gk = (row["seat"], row["stage"], tuple(row["deps"]))
        prev = tgroups.get(gk)
        if prev is not None and prev[1] != row.get("reviewer"):
            raise Finding(
                f"rows {prev[0]} and {row['id']} share ({row['seat']}, {row['stage']}, deps) "
                "and form one task, so they must name the same reviewer")
        tgroups.setdefault(gk, (row["id"], row.get("reviewer")))
    if hollow is not None:
        _hold_pin_twin(by_id, hollow)
    return {"setup": setup, "rows": [by_id[r["id"]] for r in rows], "by_id": by_id, "prog_key": prog_key}


def stages_of(contract):
    out = []
    for row in contract["rows"]:
        if row["stage"] not in out:
            out.append(row["stage"])
    return out


def tasks_of(contract):
    """Rows with the same seat, stage and deps form one task."""
    out = {}
    for row in contract["rows"]:
        key = (row["seat"], row["stage"], tuple(row["deps"]))
        out.setdefault(key, []).append(row["id"])
    return out


def label_of(row):
    # a git row is reviewed-only by its shape, forbid or not (the M3 review's N5): its
    # check is the diff's paths, the same on a hollow candidate
    if row["kind"] == "git":
        return REVIEWED_ONLY
    # a derived row whose hollow twin stayed green at the pin is reviewed-only at most:
    # it cannot fail on wrong work by itself, whatever this result did (pin_twin)
    if row.get("pin_twin") == TWIN_GREEN:
        return REVIEWED_ONLY
    if "pin_twin" in row and row["pin_twin"] is None:
        # ... and one whose twin did not run at the pin, or whose baseline was not
        # measured: unknown is the weakest label (the M3 review's F5)
        return REVIEWED_ONLY
    ev = row.get("evidence")
    if ev in EVIDENCE or ev == REVIEWED_ONLY:
        return ev
    if row["kind"] == "ruling":
        return "human"
    return "sealed" if row.get("oracle") else "author-reachable"


def pin_twin(record):
    """What the pin's record of a derived row says its hollow twin did (bin/derive.py,
    hollow_of: the base commit's paths, every file outside the row's oracle emptied):
    TWIN_GREEN when the twin stayed green, TWIN_RED when it ran and the row failed on it,
    None when it did not run or the record is not the engine's shape. A green needs rc 0
    and a red an rc that is a verdict of the check itself: a twin that timed out, lacked
    its runner, died by a signal or was killed for memory measured nothing (_twin_unmeasured,
    the law judge_twin holds; the M3 verification's F42), as a record that disagrees with
    itself is not believed. Unknown is never clean: the row is reviewed-only, and named on
    every line that shows the evidence (label_of, task_mix)."""
    if not isinstance(record, dict):
        return None
    green, rc = record.get("hollow_green"), record.get("hollow_rc")
    if green is True and type(rc) is int and rc == 0:
        return TWIN_GREEN
    if (green is False and type(rc) is int and rc != 0
            and not _twin_unmeasured(rc)):
        return TWIN_RED
    return None


def _hold_pin_twin(by_id, hollow):
    """The pin's record rides each derived row (docs/charter.md section 8). `hollow` is
    what run.py start held from derive's pin (run.json's derived_hollow: per row id the
    record the pin wrote, and empty when no twin ran). Only a row whose id derive
    names takes one, and only the verdict pin_twin reads of it: the row holds
    hollow-green, hollow-red or None. A row the record does not speak for, and a
    record of another shape, read as a twin that did not run."""
    import derive
    hollow = hollow if isinstance(hollow, dict) else {}
    for rid, row in by_id.items():
        if rid in derive.DERIVED_IDS:
            row["pin_twin"] = pin_twin(hollow.get(rid))


def twin_unrun_line(ids):
    """The sentence a line that shows the evidence carries when a derived row's hollow
    twin did not run at the pin."""
    return f"the hollow twin did not run for {' '.join(ids)} (unknown, never clean)"


def unrun_rows(rows):
    """The derived rows among `rows` whose hollow twin did not run at the pin, in table
    order; empty when there is none, or when no pin's record was held."""
    return [r["id"] for r in rows if "pin_twin" in r and r["pin_twin"] is None]


_PROV_RANK = {REVIEWED_ONLY: -1, "author-reachable": 0, "human": 1, "sealed": 2}
_RANK_PROV = {v: k for k, v in _PROV_RANK.items()}


def result_evidence(row, rc, facts=None):
    """The label a row's result carries: its own, or reviewed-only when a green result
    cannot fail on wrong work. A run row earns its label only when twin marks were
    filed and every twin mark it carries is its *_RED (allow-list: missing all marks,
    unknown verdicts, timeouts, and greens are reviewed-only). A git row is its own
    hollow twin, forbid or not: its check reads the diff's paths, the same whatever
    the bodies hold (the M3 review's N5). A tsv row never earns it: an emptied file
    is red by its own floor."""
    if rc != 0:
        return label_of(row)
    if row["kind"] == "git":
        return REVIEWED_ONLY
    if not twinnable(row):
        return label_of(row)
    marks = facts or {}
    # allow-list on twin verdicts: a twinnable green earns its label only when
    # every expected twin mark is present and its *_RED (M2-F31; item 6)
    if not all(m in marks for m in twin_marks(row)):
        return REVIEWED_ONLY
    if "twin" in marks and marks["twin"] != TWIN_RED:
        return REVIEWED_ONLY
    if "line" in marks and marks["line"] != LINE_RED:
        return REVIEWED_ONLY
    if "oracle" in marks and marks["oracle"] != ORACLE_RED:
        return REVIEWED_ONLY
    return label_of(row)


def twinnable(row):
    """A row with a command of its own runs against a twin. tsv and git rows are
    evaluated by the engine, and so is their twin: in the evaluators, by shape."""
    return row["kind"] == "run" and row.get("driver") != "external"


def twin_marks(row):
    """The marks a green of this row is filed with: the verdict of each twin it runs.
    A linter or a type check (LINT_IDS) runs the one-line twin in place of the empty
    one: nothing is wrong with an empty file, so its empty twin would stay green
    whatever the row measures. A row with an oracle runs the oracle twin too (the
    second review's M3-F17): the candidate's export with every oracle body one line
    of text, and a green that stays green there never read what the seal pins --
    a derived linter or type check with an oracle included ("the same for a derived
    row with an oracle"). A row with no oracle runs no oracle twin and files no mark
    for it."""
    if row["id"] in LINT_IDS:
        if row.get("oracle"):
            return ("line", "oracle")
        return ("line",)
    if row.get("oracle"):
        return TWIN_MARKS + ("oracle",)
    return TWIN_MARKS


def _twin_unmeasured(xrc):
    """An exit code that is not a verdict of the check itself: timeout or runner
    code (NOT_A_KILL), a direct death by signal (rc < 0), or a signal/OOM exit
    (rc >= 128). Nothing was measured (M2-F31)."""
    return xrc in NOT_A_KILL or xrc < 0 or xrc >= 128


def _unmeasured_note(label, xrc):
    if xrc < 0 or xrc > 128:
        sig = -xrc if xrc < 0 else xrc - 128
        try:
            sname = f"{sig}/{signal.Signals(sig).name}"
        except ValueError:
            sname = str(sig)
        return f"{label} did not end by its own exit (rc={xrc}, signal {sname})"
    return f"{label} did not end by its own exit (rc={xrc})"


def judge_twin(row, rc, trc, lrc=None, orc=None):
    """What a check's exit and its hollow twins' exits mean for the row: (rc, facts, note).
    A red candidate is never twinned and keeps its own rc. A green whose twin stayed
    green wears that twin's verdict (twin= for the empty twin, line= for the one-line
    one, oracle= for the oracle twin, whose every oracle body is one line of text); when
    the row claims expect_base_fail that is the lie the claim would tell (it fails on
    the base only because a path is new, or a file has no body), so the row refuses, and
    the note names the two honest ways out. Any other such row carries the reviewed-only
    label and stays green. A twin that did not end by its own exit (timeout/runner rc in
    NOT_A_KILL, death by signal rc < 0, or signal/OOM rc >= 128) is a third verdict,
    named (hollow-timeout, line-timeout, oracle-timeout), never hollow-red: it measured
    nothing, its note says so (naming the signal), and an unmeasured twin is never clean."""
    facts, note = {}, b""
    if rc != 0 or (trc is None and lrc is None and orc is None):
        return rc, facts, note
    if trc is not None:
        facts["twin"] = TWIN_GREEN if trc == 0 else (TWIN_TIMEOUT if _twin_unmeasured(trc) else TWIN_RED)
    if lrc is not None:
        facts["line"] = LINE_GREEN if lrc == 0 else (LINE_TIMEOUT if _twin_unmeasured(lrc) else LINE_RED)
    if orc is not None:
        facts["oracle"] = ORACLE_GREEN if orc == 0 else (ORACLE_TIMEOUT if _twin_unmeasured(orc)
                                                         else ORACLE_RED)
    if trc == 0 and row.get("expect_base_fail"):
        rc, note = 1, f"\n[contract] {EXIST_CLASS}\n".encode("utf-8")
    elif lrc == 0 and row.get("expect_base_fail"):
        rc, note = 1, f"\n[contract] {ONE_BYTE_CLASS}\n".encode("utf-8")
    unmeasured = [_unmeasured_note(lbl, xrc)
                  for lbl, xrc in (("hollow twin", trc), ("one-line twin", lrc), ("oracle twin", orc))
                  if xrc is not None and _twin_unmeasured(xrc)]
    if unmeasured:
        prefix = "\n" if not note else ""
        note += f"{prefix}[contract] {'; '.join(unmeasured)}; an unmeasured twin is never clean\n".encode("utf-8")
    return rc, facts, note


def effective_label_of(contract, rid, labels=None):
    """Weakest-link evidence across `rid` and all transitive `deps` (plus `control`).
    `labels` maps a row id to the label its result carries: a reviewed-only row is
    the weakest link of everything that rests on it."""
    by_id = contract["by_id"]
    if rid not in by_id:
        return "author-reachable"
    labels = labels or {}
    seen = set()
    stack = [rid]
    weakest = _PROV_RANK.get(labels.get(rid) or label_of(by_id[rid]), 0)
    while stack:
        cur = stack.pop()
        if cur in seen or cur not in by_id:
            continue
        seen.add(cur)
        r = by_id[cur]
        rk = _PROV_RANK.get(labels.get(cur) or label_of(r), 0)
        if rk < weakest:
            weakest = rk
        for d in r.get("deps") or ():
            if d not in seen:
                stack.append(d)
        ctl = r.get("control")
        if ctl and ctl not in seen:
            stack.append(ctl)
    return _RANK_PROV[weakest]


# --- results: call-log rows keyed by row, commit and arm -----------------------------

def call_log():
    return os.environ.get("CALL_LOG_FILE") or os.path.join(
        os.environ.get("OPERATOR_HOME", os.path.join(ROOT, "state")), "call-log.tsv")


def results_for(contract, commit, arm, pin=None, facts=None):
    """Reads the call log and maps (row, commit, arm) -> (rc, call_id), only after the
    chain verifies, so an edited or lazily forged row never yields a kept green. A
    same-user forger who recomputes the whole chain can still plant a row: that limit
    is the call log's own, stated in its header, and the engine runs as a non-production
    UID in CI to keep the window narrow. A row whose keys don't parse is left out.
    `facts` (a dict) receives each result's own keys, so a kept result keeps the
    twin verdict and the mutation count it was filed with."""
    log = call_log()
    if not os.path.isfile(log):
        return {}
    v = sh([os.path.join(ROOT, "bin", "call-log.sh"), "verify"])
    if v.returncode != 0:
        raise Void("the call log doesn't verify, so no stored result can be trusted")
    out = {}
    with open(log, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 10 or not parts[2].startswith("check:") or parts[3] == "-":
                continue
            keys = dict(kv.split("=", 1) for kv in parts[3].split(",") if "=" in kv)
            if keys.get("overlay") == "off":
                continue  # an overlay-off vacuous-proof row never certifies a contract check
            if pin:
                rdef = contract["by_id"].get(keys.get("row")) or {}
                is_sealed = bool(rdef.get("oracle") or rdef.get("expect_base_fail"))
                if ("pin" in keys and keys["pin"] != pin) or (is_sealed and "pin" not in keys):
                    continue
            if set(keys) >= {"prog", "row", "commit", "arm", "rc"} \
                    and keys["prog"] == contract["prog_key"]:
                try:
                    out[(keys["row"], keys["commit"], keys["arm"])] = (int(keys["rc"]), parts[1])
                except ValueError:
                    continue
                if facts is not None:
                    facts[(keys["row"], keys["commit"], keys["arm"])] = keys
    return out


def record(row_id, commit, arm, rc, runfile, prog_key, pin=None, overlay_off=False, extra=(), marks=()):
    """Files one result row. `extra` adds keys a row's own door carries (an environment);
    `marks` the keys the engine measured for the row (its hollow twin, its mutants)."""
    argv = [os.path.join(ROOT, "bin", "call-log.sh"), "record", f"check:{row_id}",
            "--key", f"prog={prog_key}", "--key", f"row={row_id}", "--key", f"commit={commit}",
            "--key", f"arm={arm}", "--key", f"rc={rc}"]
    if pin:
        argv += ["--key", f"pin={pin}"]
    if overlay_off:
        argv += ["--key", "overlay=off"]
    for k, v in extra:
        argv += ["--key", f"{k}={v}"]
    for k, v in marks:
        argv += ["--key", f"{k}={v}"]
    argv += ["--", "cat", runfile]
    r = sh(argv)
    call_id = r.stdout.strip()
    if call_id:
        return call_id
    if r.returncode == 3:
        raise Void(f"the call log is locked for the result row of {row_id}: {r.stderr.strip()}")
    raise Void(f"the call log refused the result row for {row_id}: {r.stderr.strip()}")


def record_setup(commit, arm, rc, runfile, prog_key):
    argv = [os.path.join(ROOT, "bin", "call-log.sh"), "record", "setup:env",
            "--key", f"prog={prog_key}", "--key", "phase=setup",
            "--key", f"commit={commit}", "--key", f"arm={arm}",
            "--key", f"rc={rc}", "--", "cat", runfile]
    r = sh(argv)
    call_id = r.stdout.strip()
    if call_id:
        return call_id
    if r.returncode == 3:
        raise Void(f"the call log is locked for the setup receipt: {r.stderr.strip()}")
    raise Void(f"the call log refused the setup receipt: {r.stderr.strip()}")


def write_runfile(prog, prefix, data, run_dir=None):
    """Writes one check's output to a unique file opened O_CREAT | O_EXCL | O_NOFOLLOW
    under <run_dir>/checks when a run is in hand, otherwise under <prog>/runs (M3-F28)."""
    d = os.path.join(run_dir, "checks") if run_dir else os.path.join(prog, "runs")
    try:
        os.makedirs(d, exist_ok=True)
    except OSError as e:
        raise Void(f"could not prepare runfile directory {d!r}: {e}")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | nofollow
    file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    try:
        dfd = os.open(d, dir_flags)
    except OSError as e:
        raise Void(f"could not open runfile directory {d!r}: {e}")
    try:
        for _ in range(16):
            name = f"{prefix}.{os.urandom(6).hex()}.out"
            try:
                fd = os.open(name, file_flags, 0o600, dir_fd=dfd)
            except FileExistsError:
                continue
            except OSError as e:
                raise Void(f"could not create runfile in {d!r}: {e}")
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
            return os.path.join(d, name)
    finally:
        os.close(dfd)
    raise Void(f"could not allocate a unique runfile for {prefix!r} in {d!r}")


def ro_refusal(prog, r):
    """Why a contract row's `ro` entry may not be bound, or None (M3-F29): no symlink on
    the path, never escaping the program directory, and when the entry is a directory,
    walked by descriptor via environment.read_root_refusal(links=True) so nested links,
    FIFOs, sockets and foreign mounts refuse too."""
    import environment as env_mod
    src = r if os.path.isabs(r) else os.path.join(prog, r)
    if not os.path.lexists(src):
        return f"ro path {r!r} doesn't exist"
    if not os.path.isabs(r):
        cur = prog
        for part in r.split("/"):
            if not part:
                continue
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                return f"ro path {r!r} escapes program dir via symlink ({cur})"
        prog_real = os.path.realpath(prog)
        sreal = os.path.realpath(src)
        if sreal != prog_real and not sreal.startswith(prog_real + os.sep):
            return f"ro path {r!r} escapes program dir via symlink"
    else:
        why_p = env_mod._path_link_refusal(r)
        if why_p:
            return f"ro path {r!r}: {why_p}"
    try:
        st = os.lstat(src)
    except OSError as e:
        return f"ro path {r!r} can't be stat'd ({e.strerror or e})"
    if stat.S_ISLNK(st.st_mode):
        return f"ro path {r!r} is a symlink"
    if stat.S_ISDIR(st.st_mode):
        why = env_mod.read_root_refusal(src, links=True)
        if why:
            return f"ro path {r!r} {why}"
        return None
    if not stat.S_ISREG(st.st_mode):
        return f"ro path {r!r} is not a regular file or directory"
    return None


# --- run_check ------------------------------------------------------------------------

def git(repo, *args):
    r = sh(["git", "-C", repo, *args])
    if r.returncode != 0:
        raise Void(f"git {' '.join(args[:2])} failed: {(r.stderr or r.stdout).strip()[:160]}")
    return r.stdout.strip()


def verify_export_attrs(repo):
    attrs = os.path.join(repo, ".git", "info", "attributes") if os.path.isdir(os.path.join(repo, ".git")) \
        else os.path.join(repo, "info", "attributes")
    try:
        with open(attrs, encoding="utf-8") as f:
            body = f.read().strip()
    except OSError:
        raise Void("the work repo has no info/attributes; the export wouldn't be the commit")
    if body != ATTRIBUTES:
        raise Void("the work repo's info/attributes must be exactly the pinned export line: "
                   "a later line would take precedence over it in git")


def resolve():
    """The repo with its export line verified, and the tip resolved to a commit, so a
    result key names a commit, never a ref that moved."""
    repo = repo_for()
    verify_export_attrs(repo)
    return repo, git(repo, "rev-parse", os.environ.get("CONTRACT_TIP") or "HEAD")


def export_commit(repo, commit, dest):
    verify_export_attrs(repo)
    p1 = subprocess.Popen(["git", "-C", repo, "archive", commit], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, env=git_env())
    p2 = subprocess.Popen(["tar", "-x", "-C", dest], stdin=p1.stdout, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL)
    p1.stdout.close()
    if p2.wait() != 0 or p1.wait() != 0:
        raise Void(f"couldn't export {commit[:12]}")


def _step_parent_of(repo, pin, commit):
    """Return the promoted step parent `commit^1` when `pin` is a strict
    ancestor of `commit^1` (multi-step chain T0 -> C1 -> ... -> Ck);
    otherwise return `pin` (single-step run or root check)."""
    if not pin or not commit or commit == pin:
        return pin
    rp1 = sh(["git", "-C", repo, "rev-parse", "--verify", f"{commit}^1^{{commit}}"])
    if rp1.returncode != 0 or not rp1.stdout.strip():
        return pin
    p1 = rp1.stdout.strip()
    if p1 == pin:
        return pin
    anc = sh(["git", "-C", repo, "merge-base", "--is-ancestor", pin, p1])
    if anc.returncode == 0:
        return p1
    return pin


def git_check(row, prog, repo, commit):
    """The delivery's shape, evaluated by the engine against the diff between
    the step parent (or root pin when diff_base='pin') and the candidate:
    every require glob matches at least one changed path, no forbid glob
    matches any. No shell runs."""
    raw_pin = os.environ.get("CONTRACT_PIN") or commit
    rp = sh(["git", "-C", repo, "rev-parse", "--verify", f"{raw_pin}^{{commit}}"])
    pin = rp.stdout.strip() if (rp.returncode == 0 and rp.stdout.strip()) else raw_pin
    base_ref = pin if row.get("diff_base") == "pin" else _step_parent_of(repo, pin, commit)
    try:
        out = git(repo, "diff-tree", "-r", "--no-renames", "--name-only", base_ref, commit)
    except Void as e:
        return 1, f"the diff between the pin and the candidate didn't read: {e}"
    paths = [x for x in out.splitlines() if x.strip()]
    why = []
    ok = True
    for g in row.get("require", []):
        hit = [p for p in paths if fnmatch.fnmatch(p, g)]
        if not hit:
            ok = False
            why.append(f"require {g!r}: nothing changed under it")
        else:
            why.append(f"require {g!r}: {len(hit)} path(s)")
    for g in row.get("forbid", []):
        hit = [p for p in paths if fnmatch.fnmatch(p, g)]
        if hit:
            ok = False
            why.append(f"forbid {g!r}: {hit[:4]} changed under it")
        else:
            why.append(f"forbid {g!r}: clean")
    return (0 if ok else 1), "\n".join(why)


def tsv_check(row, prog, repo, commit):
    """The named TSV's own shape: N columns on every row, at least rows_min
    rows, utf-8. The engine reads the candidate's file directly -- no shell,
    no oracle; the file IS the claim. Refuses symlinks and caps file size."""
    import stat as _stat
    tmp = tempfile.mkdtemp(prefix="tsv.")
    try:
        export = os.path.join(tmp, "x")
        os.mkdir(export)
        export_commit(repo, commit, export)
        p = os.path.join(export, row["file"])
        if os.path.islink(p):
            return 1, f"{row['file']} is a symlink at the candidate; refusing to follow"
        if not os.path.isfile(p):
            return 1, f"{row['file']} doesn't exist at the candidate"
        try:
            flags = os.O_RDONLY | (os.O_NOFOLLOW if hasattr(os, "O_NOFOLLOW") else 0)
            fd = os.open(p, flags)
            try:
                st = os.fstat(fd)
                if not _stat.S_ISREG(st.st_mode):
                    return 1, f"{row['file']} is not a regular file at the candidate"
                if st.st_size > TSV_MAX_BYTES:
                    return 1, f"{row['file']} exceeds {TSV_MAX_BYTES} bytes"
                with os.fdopen(fd, "rb") as f:
                    raw = f.read(TSV_MAX_BYTES + 1)
                fd = -1
            finally:
                if fd >= 0:
                    os.close(fd)
            if len(raw) > TSV_MAX_BYTES:
                return 1, f"{row['file']} exceeds {TSV_MAX_BYTES} bytes"
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            return 1, f"{row['file']} won't read as utf-8: {e}"
        lines = [ln for ln in text.splitlines() if ln.strip()]
        floor = max(row.get("rows_min", 1), 1)  # an empty file is never green
        if len(lines) < floor:
            return 1, f"{len(lines)} rows < rows_min {floor}"
        n = row["columns"]
        for i, ln in enumerate(lines, 1):
            if ln.count("\t") + 1 != n:
                return 1, f"row {i} has {ln.count(chr(9)) + 1} columns, not {n}"
        return 0, f"{len(lines)} rows x {n} columns, utf-8"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


DISK_FLOOR = 512 * 1024 * 1024  # refuse check/setup jails when free disk < 512 MiB


def _assert_disk_floor(path):
    try:
        st = os.statvfs(path)
        if st.f_bavail * st.f_frsize < DISK_FLOOR:
            raise Void("free disk space is below 512 MiB; refusing to start check jail")
    except OSError:
        pass


def _runner_config_re():
    """One regex matching every name in RUNNER_CONFIG_NAMES the way the seal does: an
    exact path; `**/name`, a file of that name in any directory; a root file that
    matches a wildcard."""
    alts = []
    for name in RUNNER_CONFIG_NAMES:
        body = re.escape(name[3:] if name.startswith("**/") else name)
        body = body.replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
        alts.append(("(?:.+/)?" if name.startswith("**/") else "") + body)
    return re.compile("|".join(f"(?:{a})" for a in alts) + r"\Z")


def runner_configs_present(files):
    """The runner configs among a built export's paths (RUNNER_CONFIG_NAMES). They
    stay on every row's hollow twin (the M3 review's N4: emptied, they killed the
    runner on the twin, and a hollow check read twin=hollow-red)."""
    rx = _runner_config_re()
    return sorted(p for p in files if rx.fullmatch(p))


def _match_repo_glob(rel_path, pat):
    """Match repo-relative path against `pat`, supporting `**/` zero-or-more segments."""
    if pat == "**":
        return True
    parts = pat.split("/")
    rx = ["^"]
    i = 0
    while i < len(parts):
        seg = parts[i]
        if seg == "**":
            if i + 1 < len(parts):
                rx.append("(?:.+/)?")
                i += 1
                continue
            rx.append(".*")
        else:
            s_rx = ""
            for ch in seg:
                if ch == "*":
                    s_rx += "[^/]*"
                elif ch == "?":
                    s_rx += "[^/]"
                else:
                    s_rx += re.escape(ch)
            rx.append(s_rx)
            if i + 1 < len(parts):
                rx.append("/")
        i += 1
    rx.append("$")
    return bool(re.match("".join(rx), rel_path))


def _assert_no_symlink_ancestors(root_dir, rel_path, ctx):
    cur = root_dir
    for part in rel_path.split("/")[:-1]:
        if not part:
            continue
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise Void(f"{ctx}: symlink ancestor at {rel_path!r} refused")


def _git_ls_entries(repo, rev):
    r = subprocess.run(["git", "-C", repo, "ls-tree", "-r", "-t", "-z", rev],
                       capture_output=True, stdin=subprocess.DEVNULL, env=git_env())
    if r.returncode != 0:
        raise Void(f"git ls-tree failed on {rev[:12]}")
    entries = {}
    for rec in r.stdout.split(b"\0"):
        if not rec:
            continue
        head, path_b = rec.split(b"\t", 1)
        mode, typ, oid = head.decode("ascii").split()
        p = path_b.decode("utf-8", "surrogateescape")
        entries[p] = (mode, typ, oid)
    return entries


def _resolve_oracle_at_pin(repo, pin, patterns, row_id):
    entries = _git_ls_entries(repo, pin)
    matched = []
    for pat in patterns:
        if any(c in pat for c in "*?["):
            hits = sorted(
                (p, info[1]) for p, info in entries.items()
                if info[1] in ("tree", "blob") and info[0] not in ("120000", "160000")
                and _match_repo_glob(p, pat)
            )
            if not hits:
                raise Void(f"row {row_id}: oracle {pat!r} isn't a directory at the pin (zero matches)")
            matched.extend(hits)
        else:
            info = entries.get(pat)
            if info is None or info[1] not in ("tree", "blob") or info[0] in ("120000", "160000"):
                raise Void(f"row {row_id}: oracle {pat!r} isn't a directory at the pin, so it can't bind")
            matched.append((pat, info[1]))
    # Deduplicate and drop paths nested inside an already-bound oracle directory
    trees = {p for p, t in matched if t == "tree"}
    dedup = []
    seen = set()
    for p, t in matched:
        if p in seen:
            continue
        if any(p != tr and p.startswith(tr + "/") for tr in trees):
            continue
        seen.add(p)
        dedup.append((p, t))
    return dedup


def _seat_allowed_writes(prog, row_id, seat=None):
    """The paths the row's seat may write, as team.toml grants them: a list on every path,
    so the candidate's diff is checked on every path. A seat with no `write`, and a seat
    the team does not name, may write nothing ([]): a candidate that touched anything
    outside the oracle is then refused, path by path. A team file that is missing or does
    not load raises, as the contract's own load does: nothing is caught here (the M3
    review's N13: each of these returned None, which switched the fence off, and any
    exception from the team's load with it)."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import team as team_mod
    try:
        _, seats_doc, _ = team_mod.load(prog)
    except team_mod.Finding as e:
        raise Finding(f"the team no longer loads: {e}")
    except team_mod.Void as e:
        raise Void(f"the team no longer loads: {e}")
    sname = seat if seat is not None else load(prog)["by_id"][row_id]["seat"]
    return list((seats_doc.get(sname) or {}).get("write") or [])


def _apply_candidate_diff(repo, pin, commit, export, allowed_writes, resolved_oracles, row_id):
    if pin == commit:
        return
    r = subprocess.run(["git", "-C", repo, "diff-tree", "-r", "--no-renames", "-z", pin, commit],
                       capture_output=True, stdin=subprocess.DEVNULL, env=git_env())
    if r.returncode != 0:
        raise Void(f"row {row_id}: git diff-tree {pin[:12]}..{commit[:12]} failed")
    tokens = [t for t in r.stdout.split(b"\0") if t]
    oracle_trees = [p for p, t in resolved_oracles if t == "tree"]
    oracle_blobs = {p for p, t in resolved_oracles if t == "blob"}
    i = 0
    while i + 1 < len(tokens):
        meta_s = tokens[i].decode("ascii", "replace")
        rel_path = tokens[i + 1].decode("utf-8", "surrogateescape")
        i += 2
        parts = meta_s.lstrip(":").split()
        if len(parts) < 5:
            continue
        new_mode, new_oid, status = parts[1], parts[3], parts[4][0]
        in_oracle = (rel_path in oracle_blobs) or any(
            rel_path == tr or rel_path.startswith(tr + "/") for tr in oracle_trees
        )
        if allowed_writes is not None and not in_oracle:
            if not any(_match_repo_glob(rel_path, g) for g in allowed_writes):
                raise Finding(f"row {row_id}: candidate modified {rel_path!r} outside seat write grants")
        dst = os.path.join(export, rel_path)
        if status == "D":
            if os.path.isdir(dst) and not os.path.islink(dst):
                shutil.rmtree(dst, ignore_errors=True)
            elif os.path.lexists(dst):
                os.unlink(dst)
            parent_d = os.path.dirname(dst)
            while parent_d and os.path.abspath(parent_d) != os.path.abspath(export):
                try:
                    os.rmdir(parent_d)
                except OSError:
                    break
                parent_d = os.path.dirname(parent_d)
        else:
            if new_mode in ("120000", "160000"):
                if not in_oracle:
                    raise Finding(f"row {row_id}: candidate planted forbidden mode {new_mode} at {rel_path!r}")
                # Oracle symlinks are overwritten when binds_ok is True; materialize for vacuous-proof mode
                blob = subprocess.run(["git", "-C", repo, "cat-file", "blob", new_oid],
                                      capture_output=True, stdin=subprocess.DEVNULL, env=git_env())
                _assert_no_symlink_ancestors(export, rel_path, f"row {row_id}")
                _mkdir_parent_or_finding(dst, f"row {row_id}")
                if os.path.isdir(dst) and not os.path.islink(dst):
                    shutil.rmtree(dst, ignore_errors=True)
                elif os.path.lexists(dst):
                    os.unlink(dst)
                if new_mode == "120000":
                    os.symlink(blob.stdout.decode("utf-8", "surrogateescape"), dst)
                continue
            _assert_no_symlink_ancestors(export, rel_path, f"row {row_id}")
            _mkdir_parent_or_finding(dst, f"row {row_id}")
            if os.path.isdir(dst) and not os.path.islink(dst):
                shutil.rmtree(dst, ignore_errors=True)
            elif os.path.lexists(dst):
                os.unlink(dst)
            blob = subprocess.run(["git", "-C", repo, "cat-file", "blob", new_oid],
                                  capture_output=True, stdin=subprocess.DEVNULL, env=git_env())
            if blob.returncode != 0:
                raise Void(f"row {row_id}: missing blob {new_oid[:12]} for {rel_path!r}")
            with open(dst, "wb") as wf:
                wf.write(blob.stdout)
            if new_mode == "100755":
                # git's exec bit rides for the owner alone: the check jail runs as this
                # same user, and the export is a 0700 scratch tree nothing else reads
                os.chmod(dst, 0o700)


def _body_of(p):
    with open(p) as f:
        return f.read()


def _copy_transplanted(src, dst, is_tree):
    """A candidate's transplanted tests land in the export as they are: a symlink is
    copied as the link, never followed. copytree with symlinks=False follows one on the
    host, outside any jail, and copies whatever it names into the export the check jail
    is handed -- a file, or a whole directory."""
    if is_tree:
        shutil.copytree(src, dst, symlinks=True)
    else:
        shutil.copy2(src, dst)
    # ...and an executable among them rides for the owner alone, as it does when the
    # candidate diff lands one (git's archive gives it 0777, less the umask)
    landed = [os.path.join(root_d, fn) for root_d, _, fns in os.walk(dst) for fn in fns] \
        if is_tree else [dst]
    for landed_p in landed:
        if not os.path.islink(landed_p) and os.lstat(landed_p).st_mode & 0o111:
            os.chmod(landed_p, 0o700)


_RESERVED_GUARD_ENV = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONINSPECT", "PYTHONSTARTUP",
    "PYTHONHOME", "HOME", "PATH", "PROG",
})


def _mkdir_parent_or_finding(dst, label):
    try:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
    except OSError as e:
        raise Finding(f"{label}: candidate obstructed parent directory ({e})")


def _parse_pytest_cmd(cmd_str, runner_override=None):
    if any(ch in cmd_str for ch in (";", "|", "&", "`", "$(", ">", "<", "\n", "\r")):
        return None
    try:
        toks = shlex.split(cmd_str)
    except ValueError:
        return None
    if not toks:
        return None
    env_pairs = []
    py_path = []
    if toks[0] == "env":
        toks = toks[1:]
    while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
        k, v = toks[0].split("=", 1)
        if k == "PYTHONPATH":
            py_path = [p for p in v.split(":") if p]
        elif k not in _RESERVED_GUARD_ENV:
            env_pairs.append((k, v))
        toks = toks[1:]
    if not toks:
        return None
    base0 = os.path.basename(toks[0])
    if re.fullmatch(r"pytest(?:-\d+(?:\.\d+)*)?", base0):
        py_exe = os.path.join(os.path.dirname(toks[0]), "python") if "/" in toks[0] else "python3"
        return py_exe, ["-I"], toks[1:], tuple(env_pairs), tuple(py_path)
    if re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", base0):
        py_flags = ["-I"]
        i = 1
        while i < len(toks) and toks[i] != "-m":
            fl = toks[i]
            if fl in ("-I", "-s", "-S", "-E", "-P"):
                i += 1
            elif fl in ("-B", "-O", "-OO", "-u", "-q", "-v", "-b", "-d"):
                if fl not in py_flags:
                    py_flags.append(fl)
                i += 1
            elif fl in ("-W", "-X") and i + 1 < len(toks):
                py_flags.extend((fl, toks[i + 1]))
                i += 2
            elif fl.startswith(("-W", "-X")) and len(fl) > 2:
                py_flags.append(fl)
                i += 1
            else:
                return None
        if i + 1 < len(toks) and toks[i] == "-m" and toks[i + 1] == "pytest":
            return toks[0], py_flags, toks[i + 2:], tuple(env_pairs), tuple(py_path)
    if runner_override == "pytest":
        return "python3", ["-I"], toks, tuple(env_pairs), tuple(py_path)
    return None


def _has_skip_decorator(node):
    for dec in getattr(node, "decorator_list", ()):
        txt = ast.unparse(dec)
        if any(k in txt for k in ("skip", "xfail")):
            return True
    return False


def _pin_unskipped_pytest_nodes(od_root, resolved_oracles):
    """Static AST discovery of unskipped test functions/methods under pinned oracle paths."""
    unskipped = set()
    for o_path, o_typ in resolved_oracles:
        base_p = os.path.join(od_root, o_path)
        py_files = []
        if o_typ == "blob" and base_p.endswith(".py") and os.path.isfile(base_p):
            py_files.append((o_path, base_p))
        elif os.path.isdir(base_p):
            for rd, _, fns in os.walk(base_p):
                for fn in sorted(fns):
                    if fn.endswith(".py") and (fn.startswith("test_") or fn.endswith("_test.py")):
                        fp = os.path.join(rd, fn)
                        rel = os.path.relpath(fp, od_root).replace(os.sep, "/")
                        py_files.append((rel, fp))
        for rel, fp in py_files:
            try:
                tree = ast.parse(open(fp, encoding="utf-8").read(), filename=rel)
            except (OSError, UnicodeDecodeError, SyntaxError):
                continue
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
                    if not _has_skip_decorator(node):
                        unskipped.add(f"{rel}::{node.name}")
                elif isinstance(node, ast.ClassDef) and node.name.startswith("Test") and not _has_skip_decorator(node):
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test"):
                            if not _has_skip_decorator(item):
                                unskipped.add(f"{rel}::{node.name}::{item.name}")
    return unskipped


def _verify_pytest_receipt(rec_path, guard_key, min_tests, pin_unskipped):
    if not os.path.isfile(rec_path):
        return False, "missing pytest-guard receipt (process exited before sessionfinish)"
    try:
        doc = json.load(open(rec_path, encoding="utf-8"))
        payload = doc["payload"]
        got_mac = str(doc["hmac"])
    except Exception as e:
        return False, f"invalid pytest-guard receipt JSON: {e}"
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    want_mac = hmac.new(guard_key, canon, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want_mac, got_mac):
        return False, "forged pytest-guard HMAC receipt"
    if not payload.get("runner_intact"):
        return False, "pytest/unittest runner hooks or assertions were monkey-patched"
    if int(payload.get("failed", 0)) > 0 or int(payload.get("errors", 0)) > 0:
        return False, f"pytest reported failed={payload.get('failed')} errors={payload.get('errors')}"
    if int(payload.get("exitstatus", 1)) != 0:
        return False, f"pytest exitstatus={payload.get('exitstatus')}"
    floor = max(1, int(min_tests or 0))
    if int(payload.get("passed", 0)) < floor:
        return False, f"pytest passed={payload.get('passed')} < required floor {floor}"
    if pin_unskipped:
        passed_bases = {nid.split("[", 1)[0] for nid in (payload.get("passed_ids") or ())}
        skipped_bases = {nid.split("[", 1)[0] for nid in (payload.get("skipped_ids") or ())}
        newly_skipped = sorted(pin_unskipped & skipped_bases)
        if newly_skipped:
            return False, f"pinned test(s) skipped at runtime: {newly_skipped[:3]}"
        missing = sorted(pin_unskipped - passed_bases)
        if missing:
            return False, f"pinned test(s) deselected or unexecuted: {missing[:3]}"
    return True, ""


def run_check(row, prog, repo, commit, arm, results, prog_key, record_log=True, transplant=None,
              check_seat_writes=True, twin=False, hollow=False, mutate=None, run_dir=None):
    """Runs one row's check through the jail. Returns (rc, runfile_path, call_id, facts):
    facts are the keys the result row carries beyond its rc (twin, mutants, env).
    Oracle paths pin at CONTRACT_PIN (the ruled base commit), never at the moving tip,
    so the overlay holds what the ruling froze.

    hollow=True runs the hollow twin instead of the candidate: the export is built
    the same way (pin first, the diff outside the oracle, runner configs pinned) and
    then every body the seal does not pin is emptied, so the twin cannot read an
    oracle the candidate could not; hollow="line" is the one-line twin, every body
    replaced by one line of text instead; hollow="oracle" is the oracle twin, the
    candidate's export with every oracle body one line of text (the second review's
    M3-F17: a green that stays green there never read what the seal pins). A row runs
    the twins twin_marks names (a linter the one-line one only; an oracle twin only a
    row with an oracle): asked for another, this returns None, it did not run.
    mutate is one mutant of the candidate's
    source, (path, start, end, replacement), laid over the export instead. twin=True
    runs a green row once against each twin (a row that stays green on either
    carries the reviewed-only label, an expect_base_fail one refuses) and then, for
    a row with a mutation floor, its own tests against the mutants of its changed
    source."""
    if hollow and (hollow is True and "twin" not in twin_marks(row)
                   or hollow == "line" and "line" not in twin_marks(row)
                   or hollow == "oracle" and "oracle" not in twin_marks(row)):
        # the twin this row does not run (a linter's empty twin, a row with no oracle's
        # oracle twin): it did not run
        return None, None, "twin-not-run", {}
    raw_pin = os.environ.get("CONTRACT_PIN")
    if row["oracle"] and not raw_pin:
        raise Void(f"row {row['id']}: sealed row requires CONTRACT_PIN; refusing to pin candidate tip")
    if row.get("expect_base_fail") and not raw_pin:
        raise Void(f"row {row['id']}: expect_base_fail row requires CONTRACT_PIN; refusing to pin candidate tip")
    if raw_pin:
        rp = sh(["git", "-C", repo, "rev-parse", "--verify", f"{raw_pin}^{{commit}}"])
        if rp.returncode != 0:
            raise Void(f"row {row['id']}: CONTRACT_PIN {raw_pin!r} isn't a commit in {repo}")
        pin = rp.stdout.strip()
    else:
        pin = commit
    base = pin  # what the candidate's own edits are measured from
    binds_ok = os.environ.get("OPERATOR_OVERLAY_OFF") != "1"
    if not binds_ok and os.environ.get("OPERATOR_HOLLOW_VACUOUS_PROOF") != "1":
        raise Void("OPERATOR_OVERLAY_OFF is refused outside the vacuous-proof test seam")
    runfile = None
    tmp = tempfile.mkdtemp(prefix="contract.")
    try:
        _assert_disk_floor(tmp)
        export = os.path.join(tmp, "x")
        os.mkdir(export)
        binds = []
        od = os.path.join(tmp, "o")
        os.makedirs(od, exist_ok=True)
        resolved_oracles = _resolve_oracle_at_pin(repo, pin, row["oracle"], row["id"]) if row["oracle"] else []
        if row["oracle"] and binds_ok:
            step_base = _step_parent_of(repo, pin, commit) if check_seat_writes else commit
            base = step_base
            export_commit(repo, step_base, export)
            allowed_writes = (
                _seat_allowed_writes(prog, row["id"], seat=row["seat"])
                if (transplant is None and check_seat_writes)
                else None
            )
            _apply_candidate_diff(repo, step_base, commit, export, allowed_writes, resolved_oracles, row["id"])
        else:
            export_commit(repo, commit, export)
            if row.get("deps") and check_seat_writes:
                # a row with deps measures its step's own diff, the step's parent to the
                # candidate, as a sealed row does (the M3 review's N7: diffed from the pin,
                # the second task's floor was measured against the first task's source too);
                # a row without deps keeps the pin
                base = _step_parent_of(repo, pin, commit)
        if transplant is not None:
            cand_sha, test_patterns = transplant
            try:
                tp_resolved = _resolve_oracle_at_pin(repo, cand_sha, test_patterns, row["id"])
            except Void:
                return 0, None, "transplant-missing", {}
            td_arch = os.path.join(tmp, "tp")
            os.makedirs(td_arch, exist_ok=True)
            for tp_path, tp_typ in tp_resolved:
                arch = subprocess.Popen(["git", "-C", repo, "archive", cand_sha, "--", tp_path],
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                        stdin=subprocess.DEVNULL, env=git_env())
                untar = subprocess.Popen(["tar", "-x", "-C", td_arch], stdin=arch.stdout,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                arch.stdout.close()
                if untar.wait() != 0 or arch.wait() != 0:
                    return 0, None, "transplant-failed", {}
                src_tp = os.path.join(td_arch, tp_path)
                dst_tp = os.path.join(export, tp_path)
                _assert_no_symlink_ancestors(export, tp_path, f"row {row['id']}")
                os.makedirs(os.path.dirname(dst_tp), exist_ok=True)
                if os.path.isdir(dst_tp) and not os.path.islink(dst_tp):
                    shutil.rmtree(dst_tp, ignore_errors=True)
                elif os.path.lexists(dst_tp):
                    os.unlink(dst_tp)
                _copy_transplanted(src_tp, dst_tp, tp_typ == "tree")
        for o_path, o_typ in resolved_oracles:
            arch = subprocess.Popen(["git", "-C", repo, "archive", pin, "--", o_path],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    stdin=subprocess.DEVNULL, env=git_env())
            untar = subprocess.Popen(["tar", "-x", "-C", od], stdin=arch.stdout,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            arch.stdout.close()
            if untar.wait() != 0 or arch.wait() != 0:
                raise Void(f"row {row['id']}: oracle {o_path!r} didn't export from the pin")
            if hollow == "oracle":
                # the oracle twin: the pin's copy keeps its paths and loses its bodies
                # (one line each), everything else of the candidate stays. A blob oracle
                # is a file, not a tree: walking it would hollow nothing and a check
                # that reads the pinned file would stay green on the twin
                if o_typ == "blob":
                    fp_o = os.path.join(od, o_path)
                    if not os.path.islink(fp_o) and os.path.isfile(fp_o):
                        fd_o = os.open(fp_o, os.O_WRONLY | os.O_TRUNC
                                       | getattr(os, "O_NOFOLLOW", 0))
                        os.write(fd_o, HOLLOW_LINE)
                        os.close(fd_o)
                else:
                    for root_o, _dirs_o, fns_o in os.walk(os.path.join(od, o_path)):
                        for fn_o in fns_o:
                            fp_o = os.path.join(root_o, fn_o)
                            if os.path.islink(fp_o) or not os.path.isfile(fp_o):
                                continue
                            fd_o = os.open(fp_o, os.O_WRONLY | os.O_TRUNC
                                           | getattr(os, "O_NOFOLLOW", 0))
                            os.write(fd_o, HOLLOW_LINE)
                            os.close(fd_o)
            gone = os.path.join(export, o_path)
            if binds_ok:
                if o_typ == "tree" and (os.path.islink(gone) or os.path.isfile(gone)):
                    raise Void(f"row {row['id']}: oracle {o_path!r} is a file at the candidate; refusing the swap")
                if o_typ == "blob" and (os.path.islink(gone) or os.path.isdir(gone)):
                    raise Void(f"row {row['id']}: oracle {o_path!r} is a directory or link at the candidate; refusing the swap")
                # the pin lands OVER the candidate's copy: the candidate's
                # version of the oracle never runs (the overlay's whole point)
                _assert_no_symlink_ancestors(export, o_path, f"row {row['id']}")
                if o_typ == "tree":
                    shutil.rmtree(gone, ignore_errors=True)
                    os.makedirs(gone, exist_ok=True)
                else:
                    os.makedirs(os.path.dirname(gone), exist_ok=True)
                    if os.path.lexists(gone):
                        os.unlink(gone)
                    open(gone, "wb").close()
                binds += ["--ro-bind", os.path.join(od, o_path),
                          os.path.join("/w/export", o_path)]
        exp_files = []
        for rd_e, _, fns_e in os.walk(export):
            for fn_e in fns_e:
                exp_files.append(os.path.relpath(os.path.join(rd_e, fn_e), export).replace(os.sep, "/"))
        if row["oracle"] and binds_ok:
            # Seal root and nested test-runner config files against candidate tampering:
            # restore pinned blob read-only or remove candidate-planted copy.
            rcfg_dir = os.path.join(tmp, "rcfg")
            os.makedirs(rcfg_dir, exist_ok=True)
            pin_entries = _git_ls_entries(repo, pin)
            mutable_set = set(row.get("mutable_configs") or ())
            oracle_trees = [p for p, t in resolved_oracles if t == "tree"]
            oracle_blobs = {p for p, t in resolved_oracles if t == "blob"}
            seen_rcfg = set()
            rcfg_idx = 0
            for cfg in RUNNER_CONFIG_NAMES:
                if any(c in cfg for c in "*?["):
                    targets = sorted(
                        p for p in (set(pin_entries) | set(exp_files))
                        if _match_repo_glob(p, cfg)
                    )
                else:
                    targets = [cfg]
                for rel_cfg in targets:
                    if rel_cfg in seen_rcfg or rel_cfg in mutable_set or rel_cfg in oracle_blobs:
                        continue
                    if any(rel_cfg == tr or rel_cfg.startswith(tr + "/") for tr in oracle_trees):
                        continue
                    seen_rcfg.add(rel_cfg)
                    cand_cfg = os.path.join(export, rel_cfg)
                    pinfo = pin_entries.get(rel_cfg)
                    if pinfo and pinfo[1] == "blob" and pinfo[0] not in ("120000", "160000"):
                        blob = subprocess.run(["git", "-C", repo, "cat-file", "blob", pinfo[2]],
                                              capture_output=True, stdin=subprocess.DEVNULL, env=git_env())
                        if blob.returncode == 0:
                            _assert_no_symlink_ancestors(export, rel_cfg, f"row {row['id']}")
                            _mkdir_parent_or_finding(cand_cfg, f"row {row['id']}")
                            if os.path.isdir(cand_cfg) and not os.path.islink(cand_cfg):
                                shutil.rmtree(cand_cfg, ignore_errors=True)
                            elif os.path.lexists(cand_cfg):
                                os.unlink(cand_cfg)
                            open(cand_cfg, "wb").close()
                            rcfg_idx += 1
                            pin_file = os.path.join(rcfg_dir, f"rcfg_{rcfg_idx}")
                            with open(pin_file, "wb") as f:
                                f.write(blob.stdout)
                            binds += ["--ro-bind", pin_file, os.path.join("/w/export", rel_cfg)]
                    else:
                        if os.path.isdir(cand_cfg) and not os.path.islink(cand_cfg):
                            shutil.rmtree(cand_cfg, ignore_errors=True)
                        elif os.path.lexists(cand_cfg):
                            os.unlink(cand_cfg)
        # what the seal pins: the oracle, the runner configs and the row's own tests,
        # on every row. The hollow twin keeps it and empties the rest; the mutation
        # floor leaves it unmutated
        keep = ([p for p, t in resolved_oracles if t == "blob"] + runner_configs_present(exp_files),
                [p for p, t in resolved_oracles if t == "tree"]
                + tests_kept(row.get("test_paths")))
        if hollow and hollow != "oracle":
            # the oracle twin changes the oracle and nothing else: the candidate's own
            # bodies stay. Emptied too (the first build of this), a check that reads the
            # candidate went red for the wrong reason and the row kept `sealed` without
            # ever reading the pin -- the reviewer's first shape, exactly
            hollow_export(export, keep,
                         body=HOLLOW_LINE if hollow == "line" else b"")
        if mutate is not None:
            _apply_mutant(export, mutate, row["id"])
        for r in row["ro"]:
            why_ro = ro_refusal(prog, r)
            if why_ro:
                raise Void(f"row {row['id']}: {why_ro}")
            src = r if os.path.isabs(r) else os.path.join(prog, r)
            binds += ["--ro-bind", src, os.path.join("/w/ro", r)]
        if row.get("gpu"):
            nodes = nvidia_nodes()
            if not nodes:
                raise Void(f"row {row['id']}: gpu=true but this host has no nvidia "
                           "devices (want /dev/nvidiactl, /dev/nvidia[0-9]*, "
                           "/dev/nvidia-uvm); run it on the GPU host, or drop gpu")
            binds += [x for n in nodes for x in ("--dev-bind", n, n)]
        guard_key = None
        rec_host = None
        pin_unskipped = set()
        inner_cmd = ["/bin/sh", "-c", row["cmd"]]
        pt_parsed = (
            _parse_pytest_cmd(row["cmd"], row.get("runner"))
            if (row["oracle"] and binds_ok
                and row.get("runner") != "raw")
            else None
        )
        guard_env = ()
        if pt_parsed is not None:
            py_exe, py_flags, pt_args, guard_env, py_path = pt_parsed
            guard_key = os.urandom(32).hex().encode("ascii")
            g_in = os.path.join(tmp, "g_in")
            g_meta = os.path.join(tmp, "g_meta")
            rec_host = os.path.join(tmp, "g_out")
            with open(g_in, "wb") as kf:
                kf.write(guard_key + b"\n")
            with open(g_meta, "w", encoding="utf-8") as mf:
                json.dump({
                    "oracle_roots": [os.path.join("/w/export", o) for o, _ in resolved_oracles],
                    "pythonpath": list(py_path),
                }, mf)
            open(rec_host, "wb").close()
            os.chmod(g_in, 0o600)
            os.chmod(rec_host, 0o600)
            pin_unskipped = _pin_unskipped_pytest_nodes(od, resolved_oracles)
            binds += [
                "--ro-bind", os.path.join(ROOT, "bin", "lib", "pytest-guard.py"), "/engine/pytest-guard.py",
                "--bind", g_in, "/w/.op-key",
                "--bind", g_meta, "/w/.op-meta",
                "--bind", rec_host, "/w/.op-receipt",
            ]
            inner_cmd = [py_exe, *py_flags, "/engine/pytest-guard.py", *pt_args]
        etc = generated_etc(tmp)
        env_dir = os.path.join(prog, "env") if os.path.isdir(os.path.join(prog, "env")) else None
        extra = list(binds)
        for f in ("passwd", "hosts", "machine-id", "hostname"):
            extra += ["--ro-bind", os.path.join(etc, f), f"/etc/{f}"]
        if env_dir:
            extra += ["--ro-bind", env_dir, "/env"]
        inner_limits = ["prlimit", f"--nproc={NPROC}"]
        if not row.get("gpu"):
            inner_limits.append(f"--as={as_cap()}")
        base_setenvs = (
            ("HOME", "/tmp"), ("PATH", "/usr/bin:/bin"),
            ("PROG", "/prog"), ("NO_COLOR", "1"),
            ("TERM", "dumb"), ("PYTHONSAFEPATH", "1"),
            ("PYTHONNOUSERSITE", "1"),
            ("PYTHONDONTWRITEBYTECODE", "1"),
            *guard_env,
        )
        env_meta = None
        t_run = time.monotonic()   # the candidate's own run time sizes the mutation floor
        if row.get("env"):
            # The environment door: the same export, the same read-only overlays
            # (the pinned oracle, the runner configs, pytest-guard's files, the
            # generated /etc identifiers and the installed tree at /env) at the
            # same paths, in a container the owner signed. bin/environment.py is
            # the only container client and verifies the ruling before every run.
            import environment as env_mod
            rc, kept, env_meta = env_mod.run_check_env(
                prog, row["env"], export, env_mod.overlays_of(extra), inner_cmd,
                base_setenvs, row["timeout"], OUT_CAP)
        else:
            extra += ["--ro-bind", os.path.abspath(prog), "/prog"]
            argv = ["prlimit", f"--fsize={FSIZE}", "--core=0"] + \
                bwrap_args(binds=extra, setenvs=base_setenvs,
                           chdir="/w/export", export=export, export_dest="/w/export") + \
                inner_limits + inner_cmd
            rc, kept = run_capped(argv, row["timeout"], OUT_CAP)
        if guard_key is not None:
            g_ok, g_why = _verify_pytest_receipt(rec_host, guard_key, row.get("min_tests", 1), pin_unskipped)
            if not g_ok and rc not in NOT_A_KILL and rc >= 0:
                # the guard's refusal is rc 1, but the clock's and the runner's own codes
                # stay what they were: a timeout is no kill (the M3 review's N6)
                rc = 1
                kept = (kept + f"\n[pytest-guard] {g_why}\n".encode("utf-8"))[-OUT_CAP:]
        t_c = time.monotonic() - t_run   # the candidate's own run, before any twin (M3 review, F8)
        trc = lrc = orc = None
        if twin and record_log and rc == 0 and twinnable(row):
            # a green row proves nothing until it has failed once: the same check
            # against the hollow twin, built by this same function one call deeper
            trc = run_check(row, prog, repo, commit, arm, results, prog_key,
                            record_log=False, hollow=True)[0]
            # ... and against the one-line twin: a check that needs one byte of a file
            # the seal does not pin is red on the empty twin and green on this one
            lrc = run_check(row, prog, repo, commit, arm, results, prog_key,
                            record_log=False, hollow="line")[0]
            # ... and, on a row with an oracle, against the oracle twin: the candidate's
            # export with every oracle body one line of text -- a green that stays green
            # there never read what the seal pins (the second review's M3-F17)
            if "oracle" in twin_marks(row):
                orc = run_check(row, prog, repo, commit, arm, results, prog_key,
                                record_log=False, hollow="oracle")[0]
        rc, facts, note = judge_twin(row, rc, trc, lrc, orc)
        if note:
            kept = (kept + note)[-OUT_CAP:]
        if twin and record_log and rc == 0 and row.get("mutation_floor") is not None:
            rc_m, note_m, facts_m = _mutation_floor(row, prog, repo, commit, arm, results,
                                                    prog_key, base, keep, t_c)
            facts.update(facts_m)
            if note_m:
                rc, kept = rc or rc_m, (kept + note_m)[-OUT_CAP:]
        if not record_log:
            return rc, None, "base-probe", facts
        runfile = write_runfile(prog, f"{row['id']}.{commit[:12]}", kept, run_dir=run_dir)
        cid = record(row["id"], commit, arm, rc, runfile, prog_key,
                     pin=pin if (row["oracle"] or row.get("expect_base_fail")) else None,
                     overlay_off=not binds_ok,
                     marks=tuple(sorted(facts.items())),
                     extra=(("env", row["env"]), ("image", env_meta["image"]),
                            ("work", env_meta["work"])) if env_meta else ())
        if env_meta:
            facts["env"] = row["env"]
        return rc, runfile, cid, facts
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


_BASE_FAIL_CACHE = {}


def _verify_expect_base_fail(row, prog, repo, commit, arm, done, prog_key):
    """Negative differential control (FAIL_ON_BASE): when row.expect_base_fail is
    true, verify that row['cmd'] exits non-zero at CONTRACT_PIN (with optional
    candidate `test_paths` transplanted onto CONTRACT_PIN) before accepting a
    candidate pass. Returns (ok_bool, why_if_failed, pin_sha)."""
    raw_pin = os.environ.get("CONTRACT_PIN")
    if not raw_pin:
        raise Void(f"row {row['id']}: expect_base_fail requires CONTRACT_PIN")
    rp = sh(["git", "-C", repo, "rev-parse", "--verify", f"{raw_pin}^{{commit}}"])
    if rp.returncode != 0 or not rp.stdout.strip():
        raise Void(f"row {row['id']}: CONTRACT_PIN {raw_pin!r} isn't a commit in {repo}")
    pin_sha = rp.stdout.strip()
    if pin_sha == commit:
        return False, f"candidate {commit[:12]} equals CONTRACT_PIN; nothing changed from base", pin_sha
    tpaths = tuple(row.get("test_paths") or ())
    ck = (prog_key, row["id"], row["cmd"], pin_sha, tpaths, commit if tpaths else "")
    if ck not in _BASE_FAIL_CACHE:
        tp_arg = (commit, list(tpaths)) if tpaths else None
        brc, _, _, _ = run_check(row, prog, repo, pin_sha, arm, done, prog_key,
                              record_log=False, transplant=tp_arg, check_seat_writes=False)
        _BASE_FAIL_CACHE[ck] = brc
    if _BASE_FAIL_CACHE[ck] == 0:
        return False, f"expect_base_fail check exited 0 on base {pin_sha[:12]} (vacuous check)", pin_sha
    if tpaths and _BASE_FAIL_CACHE[ck] in (2, 4, 5, 126, 127):
        # only "tests ran and failed" is a base-fail: 5 (none collected), 126 and 127 (no
        # runner), and 4 and 2 (a usage error: the path the cmd names is not there, no such
        # script) mean the runner did not run (the M3 review's N8)
        return False, f"transplanted test_paths exited rc={_BASE_FAIL_CACHE[ck]} on base {pin_sha[:12]} (no tests collected, a usage error, or missing runner)", pin_sha
    step_base = _step_parent_of(repo, pin_sha, commit)
    if row.get("deps") and step_base != pin_sha:
        sck = (prog_key, row["id"], row["cmd"], step_base, tpaths, commit if tpaths else "", "step")
        if sck not in _BASE_FAIL_CACHE:
            stp_arg = (commit, list(tpaths)) if tpaths else None
            src, _, _, _ = run_check(row, prog, repo, step_base, arm, done, prog_key,
                                  record_log=False, transplant=stp_arg, check_seat_writes=False)
            _BASE_FAIL_CACHE[sck] = src
        sbc = _BASE_FAIL_CACHE[sck]
        if sbc == 0:
            return False, f"expect_base_fail check exited 0 on step parent {step_base[:12]} (vacuous chained check)", pin_sha
        if tpaths and sbc in (2, 4, 5, 126, 127):
            return False, f"transplanted test_paths exited rc={sbc} on step parent {step_base[:12]} (no tests collected, a usage error, or missing runner)", pin_sha
    return True, "", pin_sha


def _control_result(crow, ctl, prog, repo, commit, arm, done, prog_key, facts, run_dir=None):
    """A row's control, measured as the row it is: its base probe when it claims
    expect_base_fail, then its check with both hollow twins, filed under its own
    key with the verdicts it earned. A result already measured is used again and
    never re-run bare (the review's N1: a control re-run unmeasured overwrote the
    control's own verdict in the call log, a reviewed-only or a refused one, with
    a green that had no twin, and the promote gate read that). Returns
    (rc, runfile, why): why is the base probe's refusal, or empty."""
    key = (ctl, commit, arm)
    if key in done and kept_result(crow, done[key][0], facts.get(key, {})):
        return done[key][0], None, ""
    if crow.get("expect_base_fail"):
        bf_ok, bf_why, bf_pin = _verify_expect_base_fail(
            crow, prog, repo, commit, arm, done, prog_key)
        if not bf_ok:
            runfile = write_runfile(prog, f"{ctl}.{commit[:12]}",
                                    f"expect_base_fail row {ctl}: {bf_why}\n", run_dir=run_dir)
            done[key] = (1, record(ctl, commit, arm, 1, runfile, prog_key, pin=bf_pin))
            return 1, runfile, bf_why
    crc, runfile, cid, cfacts = run_check(crow, prog, repo, commit, arm, done,
                                          prog_key, twin=True, run_dir=run_dir)
    done[key] = (crc, cid)
    facts[key] = cfacts
    return crc, runfile, ""


def kept_result(row, rc, keys):
    """A kept green counts only when it was filed measured: a run row's result must
    carry the verdict of each hollow twin it runs, and its mutant count when it has a
    floor, or the engine files it again. A red is kept as it is (nothing to label), and
    so is a row the twin never runs."""
    return (rc != 0 or not twinnable(row) or all(m in keys for m in twin_marks(row))) and (
        rc != 0 or row.get("mutation_floor") is None or "killed" in keys)


def _measured_green(row, results, facts, key):
    hit = results.get(key)
    return bool(hit) and hit[0] == 0 and kept_result(row, hit[0], facts.get(key, {}))


def _filed_facts(contract, commit, arm):
    """The keys of every result filed on this tip, read once more from the log."""
    facts = {}
    results_for(contract, commit, arm, pin=_cli_pin(os.environ.get("CONTRACT_REPO")), facts=facts)
    return facts


def evaluate(contract, prog, repo, commit, arm, rows, results, quiet=False, facts=None, run_dir=None):
    """Runs the given rows' checks as needed, deps first. Returns (red, lines).
    `facts` are the kept results' own keys (results_for fills them); a caller that
    brings only the results has them read here."""
    if facts is None:
        facts = _filed_facts(contract, commit, arm)
    lines, red = [], 0
    done = dict(results)
    order = []
    pending = list(rows)
    while pending:
        progressed = False
        for row in list(pending):
            if any(d not in [r["id"] for r in order] and d in pending_ids(pending) for d in row["deps"]):
                continue
            order.append(row)
            pending.remove(row)
            progressed = True
        if not progressed:
            raise Finding("deps among these rows loop, so none can run")
    for row in order:
        rid = row["id"]
        blocked = [d for d in row["deps"] if done.get((d, commit, arm), (1,))[0] != 0]
        if blocked:
            lines.append(f"BLOCK {rid}: waiting on {' '.join(blocked)}")
            red += 1
            continue
        if (rid, commit, arm) in done and kept_result(
                row, done[(rid, commit, arm)][0], facts.get((rid, commit, arm), {})):
            rc = done[(rid, commit, arm)][0]
            kfacts = facts.get((rid, commit, arm), {})
            lines.append(f"{'green' if rc == 0 else 'red':6} {rid} (kept: result key matches) "
                         f"evidence={result_evidence(row, rc, kfacts)}"
                         + (f" sampled={kfacts['sampled']}" if kfacts.get("sampled") else ""))
            red += rc != 0
            continue
        ev = row.get("evidence", "author-reachable")
        if row["kind"] == "ruling":
            lines.append(f"{'-':6} {rid} human: a ruling row closes by signature, not by running")
            red += 1
            continue
        if row.get("driver") == "external":
            # the REVIEW path runs this row: its check IS the verdict law --
            # a green, provenanced, CURRENT verdict for this row's id
            import review as review_mod
            rd_run = os.environ.get("OPERATOR_HOME", "")
            repo_dir = os.environ.get("CONTRACT_REPO", "")
            why = review_mod.gate_for_row(repo_dir, rid)
            if why is None:
                # the verdict's own class: a person's signed verdict is human
                # evidence, anything else is reviewed-only (never sealed)
                ev = "human" if review_mod.human_verdict(repo_dir, rid) else REVIEWED_ONLY
                lines.append(f"{'green':6} {rid} driver=external evidence={ev} "
                             "-- a verified verdict")
                continue
            lines.append(f"{'red':6} {rid} driver=external evidence={ev} -- {why}")
            red += 1
            continue
        if row["kind"] == "git":
            rc, why = git_check(row, prog, repo, commit)
            runfile = write_runfile(prog, f"{row['id']}.{commit[:12]}",
                                    f"git row {rid} (evidence={ev})\n{why}\n", run_dir=run_dir)
            gpin = os.environ.get("CONTRACT_PIN")
            if gpin:
                rp_g = sh(["git", "-C", repo, "rev-parse", "--verify", f"{gpin}^{{commit}}"])
                gpin = rp_g.stdout.strip() if rp_g.returncode == 0 and rp_g.stdout.strip() else None
            cid = record(row["id"], commit, arm, rc, runfile, contract["prog_key"], pin=gpin)
            done[(rid, commit, arm)] = (rc, cid)
            short = next((ln for ln in why.splitlines() if "nothing changed"
                          in ln or "changed under it" in ln), why.splitlines()[0] if why else "")
            # the label a git row's result earned (reviewed-only), never the shape's
            lines.append(f"{'green' if rc == 0 else 'red':6} {rid} git evidence={result_evidence(row, rc)} "
                         f"-- {short} -- {os.path.basename(runfile)} {cid}")
            red += rc != 0
            continue
        if row["kind"] == "tsv":
            # the tsv shape IS the check: the engine reads the candidate's
            # file directly; no shell ever runs for a tsv row
            rc, why = tsv_check(row, prog, repo, commit)
            runfile = write_runfile(prog, f"{row['id']}.{commit[:12]}",
                                    f"tsv row {rid} (evidence={ev})\n{why}\n", run_dir=run_dir)
            cid = record(row["id"], commit, arm, rc, runfile, contract["prog_key"])
            done[(rid, commit, arm)] = (rc, cid)
            lines.append(f"{'green' if rc == 0 else 'red':6} {rid} tsv evidence={ev} "
                         f"-- {why} -- {os.path.basename(runfile)} {cid}")
            red += rc != 0
            continue
        # the twin law: a row with a control runs its control at the same
        # commit, and the pair passes or the row does not
        ctl = row.get("control")
        if ctl:
            crow = contract["by_id"].get(ctl)
            if crow is None:
                lines.append(f"RED    {rid}: control {ctl!r} doesn't exist")
                red += 1
                continue
            crc, _, cwhy = _control_result(crow, ctl, prog, repo, commit, arm, done,
                                          contract["prog_key"], facts, run_dir=run_dir)
            if crc != 0:
                lines.append(f"RED    {rid}: its control {ctl} failed -- a pass "
                             "with a dead control proves nothing"
                             + (f" ({cwhy})" if cwhy else ""))
                red += 1
                continue
        if row.get("expect_base_fail"):
            bf_ok, bf_why, bf_pin = _verify_expect_base_fail(
                row, prog, repo, commit, arm, done, contract["prog_key"])
            if not bf_ok:
                runfile = write_runfile(prog, f"{rid}.{commit[:12]}",
                                        f"expect_base_fail row {rid}: {bf_why}\n", run_dir=run_dir)
                cid = record(rid, commit, arm, 1, runfile, contract["prog_key"], pin=bf_pin)
                done[(rid, commit, arm)] = (1, cid)
                lines.append(f"RED    {rid}: {bf_why} {cid}")
                red += 1
                continue
        rc, runfile, cid, rfacts = run_check(row, prog, repo, commit, arm, done,
                                             contract["prog_key"], twin=True, run_dir=run_dir)
        done[(rid, commit, arm)] = (rc, cid)
        facts[(rid, commit, arm)] = rfacts
        # the line that shows the evidence says when the floor sampled (M3 review, F8)
        lines.append(f"{'green' if rc == 0 else 'red':6} {rid} rc={rc} "
                     f"evidence={result_evidence(row, rc, rfacts)}"
                     + (f" sampled={rfacts['sampled']}" if rfacts.get("sampled") else "")
                     + f" {os.path.basename(runfile)} {cid}")
        red += rc != 0
    return red, lines


def pending_ids(rows):
    return [r["id"] for r in rows]


def task_rows_for(contract, task_id):
    """Return all rows belonging to the task group containing task_id."""
    for _, ids in tasks_of(contract).items():
        if task_id in ids:
            return [contract["by_id"][rid] for rid in ids]
    if task_id in contract["by_id"]:
        return [contract["by_id"][task_id]]
    return []


def machine_rows_for(contract, task_id):
    """Non-human-blocking machine-checkable rows for task_id (run/tsv/git;
    excludes ruling rows and driver=external review rows)."""
    return [r for r in task_rows_for(contract, task_id)
            if r["kind"] != "ruling" and r.get("driver") != "external"]


def evaluate_task_machine_rows(prog, repo, commit, pin, arm, task_id, call_log_path=None,
                               hollow=None, run_dir=None):
    """Run all machine-checkable contract rows for task_id against commit pinned
    at pin. Returns (all_green, receipts_list, summary_str). Runs BEFORE smart-head
    review so broken candidates fast-fail without burning reviewer spend. `hollow` is
    the pin's record of the derived rows' hollow twins (run.json's derived_hollow):
    a receipt of such a row carries its verdict beside the label the result earned."""
    contract = load(prog, hollow=hollow, run_dir=run_dir)
    mrows = machine_rows_for(contract, task_id)
    if not mrows:
        return True, [], "no machine-checkable rows"
    old_env = {k: os.environ.get(k) for k in
               ("CONTRACT_REPO", "CONTRACT_TIP", "CONTRACT_PIN",
                "CONTRACT_ARM", "CALL_LOG_FILE")}
    try:
        resolved_pin = pin or commit
        rp = sh(["git", "-C", repo, "rev-parse", "--verify", f"{resolved_pin}^{{commit}}"])
        if rp.returncode == 0 and rp.stdout.strip():
            resolved_pin = rp.stdout.strip()
        os.environ["CONTRACT_REPO"] = repo
        os.environ["CONTRACT_TIP"] = commit
        os.environ["CONTRACT_PIN"] = resolved_pin
        os.environ["CONTRACT_ARM"] = arm or "-"
        if call_log_path:
            os.environ["CALL_LOG_FILE"] = call_log_path
        facts = {}
        done = results_for(contract, commit, arm or "-", pin=resolved_pin, facts=facts)
        receipts = []
        all_ok = True
        for row in mrows:
            rid = row["id"]
            ev = label_of(row)
            key = (rid, commit, arm or "-")
            if key in done and kept_result(row, done[key][0], facts.get(key, {})):
                rc, cid = done[key]
                # a kept result's receipt is the result it is: the same measured keys the
                # fresh path files, read from the call log's own row (the M3 review's N9)
                kept_rec = measured_receipt({"id": rid, "kind": row["kind"],
                                             "evidence": result_evidence(row, rc, facts.get(key)),
                                             "rc": rc, "call_id": cid, "kept": True, "tail": ""},
                                            facts.get(key, {}))
                receipts.append(kept_rec)
                if rc != 0:
                    all_ok = False
                continue
            if row["kind"] == "git":
                rc, why = git_check(row, prog, repo, commit)
                ev = result_evidence(row, rc)
                runfile = write_runfile(prog, f"{rid}.{commit[:12]}",
                                        f"git row {rid} (evidence={ev})\n{why}\n", run_dir=run_dir)
                cid = record(rid, commit, arm or "-", rc, runfile, contract["prog_key"],
                             pin=resolved_pin)
                receipts.append({"id": rid, "kind": "git", "evidence": ev, "rc": rc,
                                 "call_id": cid, "tail": why[:400]})
                if rc != 0:
                    all_ok = False
                continue
            if row["kind"] == "tsv":
                rc, why = tsv_check(row, prog, repo, commit)
                runfile = write_runfile(prog, f"{rid}.{commit[:12]}",
                                        f"tsv row {rid} (evidence={ev})\n{why}\n", run_dir=run_dir)
                cid = record(rid, commit, arm or "-", rc, runfile, contract["prog_key"],
                             pin=resolved_pin)
                receipts.append({"id": rid, "kind": "tsv", "evidence": ev, "rc": rc,
                                 "call_id": cid, "tail": why[:400]})
                if rc != 0:
                    all_ok = False
                continue
            ctl = row.get("control")
            if ctl:
                crow = contract["by_id"].get(ctl)
                if crow is None:
                    receipts.append({"id": rid, "kind": "run", "evidence": ev, "rc": 1,
                                     "call_id": "-", "tail": f"control {ctl!r} missing"})
                    all_ok = False
                    continue
                crc, crf, cwhy = _control_result(crow, ctl, prog, repo, commit, arm or "-",
                                                 done, contract["prog_key"], facts, run_dir=run_dir)
                if crc != 0:
                    ctail = cwhy or (open(crf, encoding="utf-8", errors="replace").read()[-400:]
                                     if crf and os.path.isfile(crf) else "")
                    receipts.append({"id": rid, "kind": "run", "evidence": ev, "rc": crc,
                                     "call_id": "control",
                                     "tail": f"control {ctl} failed (rc={crc}): {ctail}"[:400]})
                    all_ok = False
                    continue
            if row.get("expect_base_fail"):
                bf_ok, bf_why, bf_pin = _verify_expect_base_fail(
                    row, prog, repo, commit, arm or "-", done, contract["prog_key"])
                if not bf_ok:
                    rf_bf = write_runfile(prog, f"{rid}.{commit[:12]}",
                                          f"expect_base_fail row {rid}: {bf_why}\n", run_dir=run_dir)
                    cid_bf = record(rid, commit, arm or "-", 1, rf_bf,
                                    contract["prog_key"], pin=bf_pin)
                    receipts.append({"id": rid, "kind": "run", "evidence": ev, "rc": 1,
                                     "call_id": cid_bf, "tail": bf_why[:400]})
                    all_ok = False
                    continue
            rc, rf, cid, rfacts = run_check(row, prog, repo, commit, arm or "-", done,
                                            contract["prog_key"], twin=True, run_dir=run_dir)
            facts[key] = rfacts
            ev = result_evidence(row, rc, rfacts)
            tail = ""
            if rf and os.path.isfile(rf):
                with open(rf, encoding="utf-8", errors="replace") as f:
                    tail = f.read()[-400:].strip()
            receipts.append(measured_receipt({"id": rid, "kind": "run", "evidence": ev, "rc": rc,
                                              "call_id": cid, "tail": tail}, rfacts))
            if rc != 0:
                all_ok = False
        summary = "; ".join(
            f"{r['id']}={('green' if r['rc'] == 0 else 'red(rc=' + str(r['rc']) + ')')}[{r['evidence']}]"
            for r in receipts)
        # a task cannot close on machine evidence that is all unknown (the M3 review's
        # F5): every machine row a derived one whose twin did not run at the pin
        unknown = all_unknown(mrows)
        if unknown:
            all_ok = False
            summary += ("; unknown, never clean: the hollow twin did not run at the pin for "
                        + " ".join(unknown) + ", so the task cannot close on it")
        for rec in receipts:
            if "pin_twin" in contract["by_id"].get(rec["id"], {}):
                rec["pin_twin"] = contract["by_id"][rec["id"]]["pin_twin"]
        return all_ok, receipts, summary
    finally:
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def held_record(run):
    """The pin's record a run holds (run.json's derived_hollow): a dict, empty when the
    run holds none or holds something else. Absent is never clean: an empty record
    reads as a twin that did not run, for every derived row (the M3 review's F5)."""
    rec = run.get("derived_hollow") if isinstance(run, dict) else None
    return rec if isinstance(rec, dict) else {}


def closure_why(prog, run_dir=None):
    """Why the program no longer closes as its arm ruling signed it, or None when
    it does: the newest arm ruling verified with ruling.verify_one, the closure and
    the signature, over the base the ruling closed over (environment.ruled_base,
    which takes it from the run when the environment holds neither value): the
    verification spawn.verify gives the arm ruling when a run starts. The digest and
    the gates ask this too (the M3 review's F3: verified at start only, a program
    edited after it still reported and promoted), once each."""
    import environment as env_mod
    import ruling as ruling_mod
    try:
        newest = ruling_mod.newest(prog, "arm")
    except ruling_mod.Void as e:
        return f"no arm ruling reads for {prog}: {e}"
    if newest is None:
        return f"no arm ruling exists for {prog}: nothing arms its rows"
    name, doc = newest
    # the run's name, where the verifier knows the run: a ruling signed for another run
    # refuses here as it does at the run's start (the M3 review's N10)
    run_name = os.path.basename(os.path.normpath(run_dir)) if run_dir else None
    try:
        with env_mod.ruled_base(doc, None, run_dir):
            ruling_mod.verify_one(prog, name, doc, run_name=run_name)
    except (ruling_mod.Refused, ruling_mod.Void) as e:
        return f"the program no longer closes as its arm ruling {name} signed it: {e}"
    return None


def measured_receipt(rec, facts):
    """A run row's receipt carries what the engine measured for it (`facts`: as run_check
    returns them, or as the call log's row holds them): the environment it ran in, the
    verdict of each hollow twin it runs, and its mutation line, killed of sampled, or the
    reason it was unmeasured. The fresh path and the kept path both fill a receipt through
    this one function, so a kept result's receipt is the result it is (the M3 review's N9:
    the kept path copied the twins' marks alone, and the digest read `environment_receipts=0`
    and lost the mutation line whenever a result was kept)."""
    if facts.get("env"):
        rec["env"] = facts["env"]
    for mark in TWIN_MARKS + ("oracle",):
        if mark in facts:
            rec[mark] = facts[mark]
    if "killed" in facts:
        rec["mutation"] = (f"{facts['killed']} of {facts['mutants']} mutants killed"
                           + (f" (sampled {facts['sampled'].replace('of', ' of ')})"
                              if facts.get("sampled") else "")
                           + (f"; {facts['timeouts']} timed out" if facts.get("timeouts") else "")
                           + (f"; {facts['not_run']} found no runner" if facts.get("not_run") else ""))
    elif facts.get("unmeasured") == "no-mutant":
        rec["mutation"] = "unmeasured: the generator makes no mutant of this source"
    elif facts.get("unmeasured") == "sample-too-small":
        rec["mutation"] = "unmeasured: the wall allows under five mutants"
    return rec


def all_unknown(rows):
    """The machine rows among `rows` when every one is a derived row whose hollow twin
    did not run at the pin (its record is held and says nothing for it): an empty list
    when any row is known, or when there is no machine row. Unknown is the weakest
    label, and a task cannot close on machine evidence that is all unknown."""
    machine = [r["id"] for r in rows if r["kind"] != "ruling" and r.get("driver") != "external"]
    unknown = [rid for rid, r in ((r["id"], r) for r in rows)
               if r["kind"] != "ruling" and r.get("driver") != "external"
               and "pin_twin" in r and r["pin_twin"] is None]
    return unknown if machine and len(unknown) == len(machine) else []


def gate_task_green(rd, parent, task_id, cand_sha):
    """Hard promote gate: for any engine-driven run (run.json present), verify
    that every machine-checkable row for task_id passed at cand_sha in the run's
    verified call-log.tsv, each by a measured result (the twins' verdicts and the
    mutant count on its row, as evaluate reads it: the review's N1), and that the
    program still closes as its arm ruling signed it (closure_why). Returns None
    on pass, or a refusal string."""
    rj = os.path.join(rd, "run.json")
    if not os.path.isfile(rj):
        return None  # standalone unit/fixture promote outside run.py
    try:
        rdoc = json.load(open(rj, encoding="utf-8"))
    except (OSError, ValueError):
        return f"task {task_id!r}: unreadable run.json; refusing promotion"
    prog = rdoc.get("program")
    if not prog or not os.path.isfile(os.path.join(prog, "contract.toml")):
        return None
    why = closure_why(prog, rd)
    if why:
        return (f"task {task_id!r}: {why}; re-sign the program (operator ruling sign "
                f"{prog} --kind arm) before anything promotes")
    # the run's record of the derived rows' hollow twins, held as empty when the run
    # holds none: absent is never clean
    contract = load(prog, hollow=held_record(rdoc), run_dir=rd)
    mrows = machine_rows_for(contract, task_id)
    if not mrows:
        return None
    unknown = all_unknown(mrows)
    if unknown:
        return (f"task {task_id!r}: the hollow twin did not run at the pin for {' '.join(unknown)}: "
                "unknown is never clean, and a task cannot close on machine evidence that is all "
                "unknown; start the run again so the pin measures its baseline")
    arm = rdoc.get("arm_hash") or "-"
    pin = rdoc.get("base_commit")
    if not pin:
        rp = sh(["git", "-C", parent, "rev-parse", "--verify", f"{cand_sha}^1"])
        pin = rp.stdout.strip() if rp.returncode == 0 and rp.stdout.strip() else cand_sha
    clog = os.path.join(rd, "call-log.tsv")
    old_cl = os.environ.get("CALL_LOG_FILE")
    try:
        os.environ["CALL_LOG_FILE"] = clog
        facts = {}
        done = results_for(contract, cand_sha, arm, pin=pin, facts=facts)
    except Void as e:
        return f"task {task_id!r}: contract call-log void ({e}); refusing promotion"
    finally:
        if old_cl is None:
            os.environ.pop("CALL_LOG_FILE", None)
        else:
            os.environ["CALL_LOG_FILE"] = old_cl
    missing, failed = [], []
    for row in mrows:
        hit = done.get((row["id"], cand_sha, arm))
        # a result counts only as evaluate counts it: measured (kept_result), so a
        # green filed without its twins' verdicts, or without its mutants, is no pass
        if hit is None or not kept_result(row, hit[0], facts.get((row["id"], cand_sha, arm), {})):
            missing.append(row["id"])
        elif hit[0] != 0:
            failed.append(f"{row['id']}(rc={hit[0]})")
        ctl = row.get("control")
        if ctl:
            chit = done.get((ctl, cand_sha, arm))
            crow = contract["by_id"].get(ctl)
            if chit is None or crow is None or not kept_result(
                    crow, chit[0], facts.get((ctl, cand_sha, arm), {})):
                missing.append(f"{row['id']}:control({ctl})")
            elif chit[0] != 0:
                failed.append(f"{row['id']}:control({ctl},rc={chit[0]})")
    if missing:
        return (f"task {task_id!r} has unverified contract row(s) {' '.join(missing)} "
                f"at candidate {cand_sha[:12]}; run contract checks before promote")
    if failed:
        return (f"task {task_id!r} failed contract row(s) {' '.join(failed)} "
                f"at candidate {cand_sha[:12]}; refusing promotion")
    return None


# --- verbs ---------------------------------------------------------------------------

def cmd_validate(prog):
    load(prog)
    print(f"validate: the contract holds")


def cmd_amend(prog, key):
    """The amend flow: a mid-run contract edit is LEGAL exactly one way --
    validate the changed program, then sign a fresh arm ruling. An amend over
    a broken program certifies nothing and refuses; a signed amend changes
    prog_key, so every kept result from the old program is void and every row
    re-runs (the reopen law rides the keying, and deleted artifacts re-check
    with the rows)."""
    pre_key = _disk_prog_key(prog)
    load(prog)  # validates, refuses on any finding
    if not key:
        die("amend signs the changed program; --key is required", 2)
    print("validate: the changed contract holds; signing the amend")
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import ruling as ruling_mod
    if _disk_prog_key(prog) != pre_key:
        die("the program changed between validate and sign; an amend signs "
            "the tree it validated -- retry", 1)
    try:
        path = ruling_mod.sign(prog, "arm", None, key)
    except (ruling_mod.Refused, ruling_mod.Void) as e:
        die(f"the amend's ruling refused: {e}", 1)
    print(f"amend: {os.path.basename(path)}; kept results under the old "
          "program key are void -- every row re-runs at its next check")


def cmd_forge(repo_dir, out):
    """contract forge: a PROPOSAL, honestly labelled. Scans a repo's shapes
    (never executes anything, no network) and writes a contract skeleton the
    author must review: detected suites become oracle-backed rows, the
    evidence derives from what was actually found, and nothing ships unmarked.
    """
    if not os.path.isdir(repo_dir):
        die(f"{repo_dir!r} isn't a directory to scan", 2)
    rows, notes = [], []

    def has(*names):
        return any(os.path.exists(os.path.join(repo_dir, n)) for n in names)

    py_tdir = "tests" if os.path.isdir(os.path.join(repo_dir, "tests")) else (
        "test" if os.path.isdir(os.path.join(repo_dir, "test")) else None
    )
    if py_tdir:
        cmd = "python3 -m pytest -q" if has("pytest.ini", "setup.cfg", "pyproject.toml", "tox.ini") \
            else f"python3 -m unittest discover -s {py_tdir}"
        rows.append({"id": "tests.frozen", "stage": "design", "desc":
                     "PROPOSED: the existing suite passes (forge detected it)",
                     "kind": "run", "seat": "test-author", "reviewer": "reviewer",
                     "cmd": cmd, "oracle": [py_tdir]})
        notes.append(f"detected a python suite under {py_tdir}/")
    if has("package.json"):
        js_row = {"id": "js.tests", "stage": "design", "desc":
                  "PROPOSED: the javascript suite passes", "kind": "run",
                  "seat": "test-author", "reviewer": "reviewer",
                  "cmd": "npm test -- --silent"}
        if py_tdir:
            js_row["oracle"] = [py_tdir]
        else:
            js_row["expect_base_fail"] = True
        rows.append(js_row)
        notes.append("detected package.json; npm test proposed")
    if has("go.mod"):
        rows.append({"id": "go.tests", "stage": "design", "desc":
                     "PROPOSED: the go suite passes", "kind": "run",
                     "seat": "test-author", "reviewer": "reviewer",
                     "cmd": "go test ./...", "expect_base_fail": True})
        notes.append("detected go.mod")
    if has("Cargo.toml"):
        rows.append({"id": "rust.tests", "stage": "design", "desc":
                     "PROPOSED: the rust suite passes", "kind": "run",
                     "seat": "test-author", "reviewer": "reviewer",
                     "cmd": "cargo test --quiet",
                     **({"oracle": ["tests"]} if os.path.isdir(os.path.join(repo_dir, "tests"))
                        else {"expect_base_fail": True})})
        notes.append("detected Cargo.toml")
    rows.append({"id": "ship.signoff", "stage": "ship", "desc":
                 "Owner approves the delivery", "kind": "ruling",
                 "seat": "owner", "reviewer": "owner2", "deps": [r["id"] for r in rows]})
    if not any(r.get("oracle") for r in rows):
        notes.append("NO oracle detected: every row is author-reachable -- "
                     "write a hidden suite and pin it before trusting a green")
    body = ["schema = 2"]
    for r in rows:
        body.append("[[row]]")
        for k, v in r.items():
            if isinstance(v, list):
                body.append(f"{k} = [" + ", ".join(json.dumps(x) for x in v) + "]")
            elif isinstance(v, bool):
                body.append(f"{k} = {'true' if v else 'false'}")
            elif isinstance(v, int):
                body.append(f"{k} = {v}")
            else:
                body.append(f"{k} = {json.dumps(str(v))}")
        body.append("")
    text = ("# FORGED PROPOSAL -- review every row before signing; the scanner\n"
            "# reads shapes, it understands nothing\n"
            + ("# notes: " + "; ".join(notes) + "\n" if notes else "")
            + "\n".join(body) + "\n")
    if out:
        with open(out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"forge: {out} ({len(rows)} proposed rows) -- REVIEW IT")
    else:
        sys.stdout.write(text)


_TOOL_CONTROL_PREFIXES = ("$PROG/", "${PROG}/")
_TOOL_CONTROL_SEP = frozenset((";", "|", "||", "&", "&&"))
LINT_TRIVIAL_HEADS = ("exit 0", "exit 1", "echo ok")
LINT_OPERATORS = (";", "&&", "||", "|", "\n")
LINT_READERS = ("cat", "head", "tail", "wc", "stat", "file", "du", "ls", "readlink",
                "realpath", "md5sum", "sha1sum", "sha256sum", "sha512sum", "cksum")


def _lint_shell_words(cmd):
    try:
        lx = shlex.shlex(cmd, posix=True, punctuation_chars=";&|\n<>")
        lx.whitespace_split = True
        return list(lx)
    except ValueError:
        return None


def _lint_strip_redirs(parts):
    argv, skip = [], False
    for w in parts:
        if skip:
            skip = False
        elif w.startswith(">") or w.startswith("<"):
            skip = True
        else:
            argv.append(w)
    return argv


def _lint_trivial_head(cmd_s):
    """A trivial head before `;`, `||`, `&&`, or newline (`exit 0; ...`, `true || ...`)."""
    words = cmd_s.lower().split()
    if not words:
        return None
    if words[0].rstrip(";") in TRIVIAL_CMDS or " ".join(words[:2]).rstrip(";") in LINT_TRIVIAL_HEADS:
        return (f"cmd begins with a trivial command ({cmd_s!r}); "
                "the fix: remove the leading trivial command so the real check decides the exit code")
    return None


def _lint_is_failure(argv):
    if not argv:
        return False
    name = os.path.basename(argv[0])
    if name == "false":
        return True
    if name == "exit" and len(argv) >= 2:
        try:
            return int(argv[1]) != 0
        except ValueError:
            return False
    return False


def _lint_or_fallback(cmd_s):
    """`|| <anything but an explicit failure>` masks a failing check (`|| true`, `|| echo ok`)."""
    words = _lint_shell_words(cmd_s)
    if not words or "||" not in words:
        return None
    segs, cur, op_before = [], [], None
    for w in words:
        if w in LINT_OPERATORS:
            segs.append((op_before, _lint_strip_redirs(cur)))
            cur, op_before = [], w
        else:
            cur.append(w)
    segs.append((op_before, _lint_strip_redirs(cur)))
    for i, (op, argv) in enumerate(segs):
        if op != "||":
            continue
        if argv and argv[0] == "{":
            inner = [argv[1:]]
            j = i + 1
            while j < len(segs):
                inner.append(segs[j][1])
                if "}" in segs[j][1]:
                    break
                j += 1
            last = [t for t in inner[-1] if t != "}"] if inner else []
            if not last and len(inner) >= 2:
                last = inner[-2]
            if not _lint_is_failure(last):
                return (f"cmd has a '||' fallback short-circuit that masks failure ({cmd_s!r}); "
                        "the fix: remove '|| ...' or end the fallback with a non-zero exit (false / exit 1)")
        elif not _lint_is_failure(argv):
            return (f"cmd has a '||' fallback short-circuit that masks failure ({cmd_s!r}); "
                    "the fix: remove '|| ...' or end the fallback with a non-zero exit (false / exit 1)")
    return None


def _lint_trivial_tail(cmd_s):
    """A chain separator (`;`, `&&`, newline) before a trivial or echoing tail (`...; true`)."""
    for m in re.finditer(r"(?:;|&&|\n)\s*([^\s;&|`][^;&|`]*)", cmd_s):
        words = m.group(1).split()
        if not words:
            continue
        head = os.path.basename(words[0])
        joined = " ".join(words[:2]).lower()
        if head in ("true", ":", "false", "pass") or joined in LINT_TRIVIAL_HEADS or head == "echo":
            sep = m.group(0).split()[0]
            return (f"cmd throws a failing command's exit code away after {sep!r} ({cmd_s!r}); "
                    "the fix: remove the trailing command so the real check decides the exit code")
    return None


def _lint_pipe_reader(cmd_s):
    """A pipe into a reader (`... | cat`, `... | head`, `... | wc`) masks the upstream exit code."""
    words = _lint_shell_words(cmd_s)
    if not words or "|" not in words:
        return None
    segs, cur, op_before = [], [], None
    for w in words:
        if w in LINT_OPERATORS:
            segs.append((op_before, _lint_strip_redirs(cur)))
            cur, op_before = [], w
        else:
            cur.append(w)
    segs.append((op_before, _lint_strip_redirs(cur)))
    for i, (op, argv) in enumerate(segs):
        if op != "|" or not argv:
            continue
        if i + 1 < len(segs) and segs[i + 1][0] == "|":
            continue
        name = os.path.basename(argv[0])
        if name in LINT_READERS:
            return (f"cmd pipes into a reader ({name!r}) that masks the upstream exit code ({cmd_s!r}); "
                    "the fix: run the check directly without piping its output into a reader")
    return None


def _is_prog_path(tok):
    return tok.startswith(_TOOL_CONTROL_PREFIXES) and len(tok) > tok.index("/") + 1


def _tool_control(cmd, _depth=0):
    """A control that runs the program's own tools (`$PROG/...` or `${PROG}/...`): it can
    fail only when the tools fail or are sabotaged, never on the work's shape, so its green
    is the tools' own and its result reads reviewed-only once its hollow twin is measured
    green, as any row's does (M3-F16; tokenized in M2-F32 so comments, echo, test, [, cat,
    printf, or a mere path mention never qualify). Anything else that anchors by control
    needs an oracle or expect_base_fail."""
    if _depth > 2:
        return False
    try:
        toks = shlex.split(cmd, comments=True)
    except ValueError:
        return False
    if not toks or any(t in _TOOL_CONTROL_SEP or t.endswith(";") for t in toks):
        return False
    i = 0
    if toks[i] == "exec":
        i += 1
        if i >= len(toks):
            return False
    prog = toks[i]
    if _is_prog_path(prog):
        return True
    base = os.path.basename(prog)
    if base in ("python", "python3"):
        j = i + 1
        while j < len(toks) and toks[j].startswith("-"):
            opt = toks[j]
            if opt == "--":
                j += 1
                break
            if opt in ("-c", "-m") or opt.startswith(("-c", "-m")):
                return False
            if opt in ("-W", "-X"):
                j += 2
                continue
            j += 1
        return j < len(toks) and _is_prog_path(toks[j])
    if base in ("sh", "bash", "dash"):
        j = i + 1
        while j < len(toks) and toks[j].startswith("-"):
            opt = toks[j]
            if opt == "--":
                j += 1
                break
            if opt == "-c":
                return j + 1 < len(toks) and _tool_control(toks[j + 1], _depth + 1)
            j += 1
        return j < len(toks) and _is_prog_path(toks[j])
    return False


def _is_unexercised_oracle_stat(cmd_s, oracle_list):
    """Detect dummy-oracle rows whose cmd is a bare `test`/`[` stat on a non-oracle path."""
    if any(ch in cmd_s for ch in (";", "|", "&", "`", "$(")):
        return False
    try:
        toks = shlex.split(cmd_s)
    except ValueError:
        return False
    if not toks or toks[0] not in ("test", "["):
        return False
    args = [t for t in toks[1:] if t != "]" and not t.startswith("-")]
    if not args:
        return True
    for a in args:
        if a.startswith(("$PROG", "${PROG}", "/prog", "/w/ro")):
            return False
        for o in oracle_list:
            if a == o or a.startswith(o + "/") or _match_repo_glob(a, o):
                return False
    return True


def _is_git_repo(repo):
    """True when `repo` is a git repository (main checkout, linked worktree whose
    `.git` is a regular file, or bare repository), known to git itself (M2-F35)."""
    if not repo or not os.path.isdir(repo):
        return False
    return sh(["git", "-C", repo, "rev-parse", "--git-dir"]).returncode == 0


def _oracle_pin_findings(contract):
    """A missing oracle at the pin, named at lint with the fix (the second review's
    M3-F21: a template whose rows pin a `checks/` directory of the work repository
    was VOID only when a row ran, on any repository without one). Lint reads the
    work repo from the environment, as run does (CONTRACT_REPO, and the pin from
    CONTRACT_PIN else CONTRACT_TIP); without one there is nothing to check."""
    repo = os.environ.get("CONTRACT_REPO")
    if not _is_git_repo(repo):
        return []
    pin = _cli_pin(repo)
    commit = pin or (os.environ.get("CONTRACT_TIP") or "HEAD")
    out = []
    for row in contract["rows"]:
        if not row["oracle"] or row.get("driver") == "external":
            continue
        try:
            _resolve_oracle_at_pin(repo, commit, row["oracle"], row["id"])
        except Void as e:
            out.append(f"{e}; the fix: commit {row['oracle']} in the work repository "
                       "before the base commit the contract pin names -- a template's "
                       "rows run the pinned copy (python3 -I checks/...), never "
                       "$PROG/checks")
    return out


def lint_findings(contract):
    bad = []
    unanchored = []
    rows = contract["rows"]
    by_id = contract["by_id"]
    if not rows:
        bad.append("the contract names no rows")
    scaffold = all(
        (row.get("desc", "").lower() in ("", "todo", "tbd", "placeholder") or
         row.get("cmd", "").strip() in TRIVIAL_CMDS) for row in rows if row["kind"] == "run")
    if scaffold and any(row["kind"] == "run" for row in rows):
        bad.append("every run row is scaffold: an empty desc or a trivial cmd")
    for row in rows:
        if row["kind"] != "run":
            continue
        if row["desc"].lower() in ("", "todo", "tbd", "placeholder"):
            bad.append(f"row {row['id']}: desc is scaffold")
        if row.get("driver") == "external":
            continue
        cmd_s = row["cmd"].strip()
        if cmd_s in TRIVIAL_CMDS:
            bad.append(f"row {row['id']}: cmd is trivial ({cmd_s!r})")
        else:
            why_head = _lint_trivial_head(cmd_s)
            why_or = None if why_head else _lint_or_fallback(cmd_s)
            why_tail = None if (why_head or why_or) else _lint_trivial_tail(cmd_s)
            why_pipe = None if (why_head or why_or or why_tail) else _lint_pipe_reader(cmd_s)
            why_shape = why_head or why_or or why_tail or why_pipe
            if why_shape:
                bad.append(f"row {row['id']}: {why_shape}")
        if row["oracle"] and _is_unexercised_oracle_stat(cmd_s, row["oracle"]):
            bad.append(f"row {row['id']}: bare test/[ stat never exercises declared oracle {row['oracle']}")
        ctl = row.get("control")
        if ctl:
            crow = by_id.get(ctl)
            if crow and not crow.get("oracle") and not crow.get("expect_base_fail") \
                    and not _tool_control(crow["cmd"]):
                bad.append(f"row {row['id']}: control target {ctl!r} lacks oracle or expect_base_fail; "
                           "the fix: give the control row an oracle or expect_base_fail = true, "
                           "or run a program tool under $PROG/ or ${PROG}/")
        if not row["oracle"] and not ctl and not row.get("expect_base_fail"):
            # no anchor claimed is no lie: the row carries the reviewed-only label
            # unless its hollow twins stay red when the engine runs it
            unanchored.append(row["id"])
    bad.extend(_oracle_pin_findings(contract))
    return bad, unanchored


def cmd_lint(prog):
    contract = load(prog)
    rows = contract["rows"]
    bad, unanchored = lint_findings(contract)
    tasks = tasks_of(contract)
    print(f"lint: rows={len(rows)} stages={len(stages_of(contract))} tasks={len(tasks)} "
          f"findings={len(bad)} unanchored={len(unanchored)}")
    for b in bad:
        print(f"  {b}")
    for rid in unanchored:
        print(f"  unanchored {rid}: no oracle, control or expect_base_fail; it is "
              "reviewed-only unless its hollow twins stay red")
    if bad:
        sys.exit(1)


def _cli_pin(repo):
    raw = os.environ.get("CONTRACT_PIN")
    if not raw or not _is_git_repo(repo):
        return None
    rp = sh(["git", "-C", repo, "rev-parse", "--verify", f"{raw}^{{commit}}"])
    return rp.stdout.strip() if rp.returncode == 0 and rp.stdout.strip() else raw


def cmd_doctor(prog):
    contract = load(prog)
    commit, arm = tip_and_arm()
    results = results_for(contract, commit, arm, pin=_cli_pin(os.environ.get("CONTRACT_REPO")))
    rows = contract["rows"]
    print(f"doctor: commit={commit[:12]} arm={arm}")
    for st in stages_of(contract):
        for row in [r for r in rows if r["stage"] == st]:
            rid = row["id"]
            pin = f" oracle=pinned:{','.join(row['oracle'])}" if row["oracle"] else ""
            if row["kind"] == "ruling":
                print(f"  {st:12} {rid:40} human{pin}")
            elif (rid, commit, arm) in results:
                rc = results[(rid, commit, arm)][0]
                print(f"  {st:12} {rid:40} {'green' if rc == 0 else 'red'} (rc={rc}){pin}")
            else:
                blocked = [d for d in row["deps"] if results.get((d, commit, arm), (1,))[0] != 0]
                why = f"BLOCK {' '.join(blocked)}" if blocked else "not run"
                print(f"  {st:12} {rid:40} {why}{pin}")
    counts = {}
    for row in rows:
        counts[label_of(row)] = counts.get(label_of(row), 0) + 1
    tasks = "; ".join("{} <- {}@{}".format("+".join(sorted(v)), k[0], k[1])
                      for k, v in tasks_of(contract).items())
    print(f"tasks: {tasks}")
    print("labels: " + ", ".join(f"{v} {k}" for k, v in sorted(counts.items())))


def _parse_setup_pins(pins, allowed_hosts):
    """Validate `--pin host=addr:port` operator vouches against [setup].network.
    A pin can never widen [setup].network: every pinned host must already be
    authorized by `allowed_hosts` (or `*`)."""
    import ipaddress
    out = []
    allow_set = {h.lower() for h in allowed_hosts}
    wildcard = "*" in allow_set
    for spec in pins or []:
        m = re.fullmatch(r"([A-Za-z0-9.-]+)=([0-9a-fA-F.:]+):(\d{1,5})", spec or "")
        if not m:
            raise Finding(f"invalid --pin {spec!r}; want host=addr:port")
        host, addr, port_s = m.group(1).lower(), m.group(2), m.group(3)
        port = int(port_s)
        try:
            ipaddress.ip_address(addr)
        except ValueError:
            raise Finding(f"invalid --pin {spec!r}; {addr!r} is not an IP address")
        if not HOST_RE.fullmatch(host) or not (1 <= port <= 65535):
            raise Finding(f"invalid --pin {spec!r}; bad host or port")
        if not wildcard and host not in allow_set:
            raise Finding(f"--pin host {host!r} is outside [setup] network allowlist")
        out.append((host, addr, port))
    return out


def _rmtree_writable(path):
    if not os.path.lexists(path):
        return
    if os.path.islink(path) or os.path.isfile(path):
        try:
            os.unlink(path)
        except OSError:
            pass
        return
    for root_d, dirs, files in os.walk(path):
        try:
            os.chmod(root_d, 0o700)
        except OSError:
            pass
        for dn in dirs:
            p = os.path.join(root_d, dn)
            if not os.path.islink(p):
                try:
                    os.chmod(p, 0o700)
                except OSError:
                    pass
        for fn in files:
            p = os.path.join(root_d, fn)
            if not os.path.islink(p):
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass
    shutil.rmtree(path, ignore_errors=True)


def _egress_log_path(prog, commit):
    """A unique setup egress log under <prog>/runs, created with O_EXCL and
    O_NOFOLLOW and closed at once (hygiene H2c: a fixed name let a link left
    in place be followed by the proxy's own append)."""
    d = os.path.join(prog, "runs")
    os.makedirs(d, exist_ok=True)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    for _ in range(16):
        p = os.path.join(d, f"setup.{commit[:12]}.{os.urandom(6).hex()}.egress.log")
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow | cloexec, 0o600)
        except FileExistsError:
            continue
        except OSError as e:
            raise Void(f"could not create the setup egress log in {d!r}: {e}")
        os.close(fd)
        return p
    raise Void(f"could not allocate a unique setup egress log in {d!r}")


def cmd_setup(prog, pins=None):
    contract = load(prog)
    setup = contract["setup"]
    if not setup or "cmd" not in setup:
        raise Void("this contract has no [setup]")
    net_hosts = list(setup.get("network") or [])
    parsed_pins = _parse_setup_pins(pins, net_hosts)
    if shutil.which("bwrap") is None:
        raise Void("bubblewrap (bwrap) is missing; [setup] runs only inside a jail")
    repo, commit = resolve()
    arm = tip_and_arm()[1]
    timeout = setup.get("timeout", TIMEOUT_DEFAULT)
    px = None
    tmp = tempfile.mkdtemp(prefix="setup-", dir="/tmp" if os.path.isdir("/tmp") else None)
    try:
        _assert_disk_floor(tmp)
        full_export = os.path.join(tmp, "full")
        os.mkdir(full_export)
        export_commit(repo, commit, full_export)
        work_export = os.path.join(tmp, "x")
        os.mkdir(work_export)
        prog_real = os.path.realpath(prog)
        full_real = os.path.realpath(full_export)
        for rel in setup.get("inputs") or []:
            cand_repo = os.path.join(full_export, rel)
            cand_prog = os.path.join(prog, rel)
            if os.path.lexists(cand_repo):
                src, root_real = cand_repo, full_real
            elif os.path.lexists(cand_prog):
                src, root_real = cand_prog, prog_real
            else:
                raise Void(f"[setup] input {rel!r} is absent from both CONTRACT_REPO and {prog}")
            sreal = os.path.realpath(src)
            if os.path.islink(src) or not os.path.isfile(src) \
                    or (sreal != root_real and not sreal.startswith(root_real + os.sep)):
                raise Void(f"[setup] input {rel!r} must be a regular non-symlink file inside its root")
            dst = os.path.join(work_export, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            fd_in = os.open(src, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd_in, "rb") as f_in, open(dst, "wb") as f_out:
                f_out.write(f_in.read())
        if "*" in net_hosts and os.environ.get("OPERATOR_ALLOW_CUSTOM_FETCH_SOURCES") != "1":
            # the wildcard rides the fetch command only, and the copy that runs is the
            # one the inputs staged (the work repository's when it carries one, else
            # the program's): hash THAT copy against the shipped template, or a
            # candidate could fetch anything at the tip (the second review's M3-F21
            # made the work repository's checks/ the ones that run)
            canon_fs = os.path.join(ROOT, "profiles", "templates", "research", "checks",
                                    "fetch_sources.py")
            landed = os.path.join(work_export, "checks", "fetch_sources.py")
            if os.path.islink(landed) or not os.path.isfile(landed):
                raise Void("[setup] network '*' refused: no checks/fetch_sources.py is "
                           "staged to run (the work repository and the program both lack "
                           "one, or it is a link)")
            fd_l = os.open(landed, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            fd_c = os.open(canon_fs, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd_l, "rb") as fl, os.fdopen(fd_c, "rb") as fc:
                if hashlib.sha256(fl.read()).digest() != hashlib.sha256(fc.read()).digest():
                    raise Void("[setup] network '*' refused: the checks/fetch_sources.py "
                               "that would run (staged from CONTRACT_REPO, else the "
                               "program) differs from the shipped template")
        stage_env = os.path.join(tmp, "env")
        os.mkdir(stage_env)
        etc = generated_etc(tmp)
        extra = ["--bind", stage_env, "/env",
                 "--ro-bind", os.path.abspath(prog), "/prog"]
        for f in ("passwd", "hosts", "machine-id", "hostname"):
            extra += ["--ro-bind", os.path.join(etc, f), f"/etc/{f}"]
        setenvs = [("HOME", "/tmp"), ("PATH", "/env/bin:/usr/bin:/bin"),
                   ("VIRTUAL_ENV", "/env"), ("PIP_CACHE_DIR", "/tmp/pip-cache"),
                   ("PROG", "/prog"), ("NO_COLOR", "1"), ("TERM", "dumb")]
        sh_argv = ["/bin/sh", "-c", setup["cmd"]]
        if net_hosts:
            sockdir = os.path.join(tmp, "socks")
            policy = os.path.join(tmp, "policy")
            # the log is created unique and without following a link, the way a
            # run file is (write_runfile's law, hygiene H2c): one O_EXCL create,
            # closed at once, then the proxy appends to the regular file it named
            eglog = _egress_log_path(prog, commit)
            until_ts = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                     time.gmtime(time.time() + max(timeout + 120, 900)))
            pol_lines = ["setup"]
            for h in net_hosts:
                pol_lines.append(f"{h} until {until_ts}")
            for ph, pa, pp in parsed_pins:
                pol_lines.append(f"pin {ph} {pa} {pp}")
            with open(policy, "w", encoding="ascii") as f:
                f.write("\n".join(pol_lines) + "\n")
            px = subprocess.Popen(
                [sys.executable, "-I", os.path.join(ROOT, "bin", "egress-proxy.py"),
                 "serve", sockdir, policy, eglog],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
            for _ in range(100):
                if os.path.exists(os.path.join(sockdir, "proxy.sock")):
                    break
                if px.poll() is not None:
                    break
                time.sleep(0.05)
            if not os.path.exists(os.path.join(sockdir, "proxy.sock")):
                err_px = (px.stderr.read().decode("utf-8", "replace") if px.stderr else "").strip()
                raise Void(f"[setup] egress proxy failed to bind: {err_px[:160]}")
            extra += ["--ro-bind", os.path.join(ROOT, "bin", "egress-proxy.py"),
                      "/tmp/egress-proxy.py",
                      "--bind", sockdir, "/run/socks"]
            setenvs += [("HTTPS_PROXY", "http://127.0.0.1:3128"),
                        ("HTTP_PROXY", "http://127.0.0.1:3128")]
            relay_wrap = (
                "python3 -I /tmp/egress-proxy.py relay /run/socks/proxy.sock --port 3128 "
                ">/dev/null 2>&1 &\n"
                "RELAY_PID=$!\n"
                "python3 -I -c 'import socket,sys,time\n"
                "for _ in range(100):\n"
                "    try:\n"
                "        s = socket.create_connection((\"127.0.0.1\", 3128), 1)\n"
                "        s.close(); sys.exit(0)\n"
                "    except OSError:\n"
                "        time.sleep(0.05)\n"
                "sys.exit(1)' || { kill $RELAY_PID 2>/dev/null || true; "
                "echo 'setup: relay never answered on 3128' >&2; exit 2; }\n"
                '/bin/sh -c "$1"\n'
                "RC=$?\n"
                "kill $RELAY_PID 2>/dev/null || true\n"
                "exit $RC\n"
            )
            sh_argv = ["/bin/sh", "-c", relay_wrap, "setup", setup["cmd"]]
        argv = (["prlimit", f"--fsize={FSIZE}", "--core=0"] +
                bwrap_args(binds=extra, setenvs=tuple(setenvs),
                           chdir="/w/export", export=work_export, export_dest="/w/export") +
                ["prlimit", f"--nproc={NPROC}", *sh_argv])
        rc, kept = run_capped(argv, timeout, OUT_CAP)
        runfile = write_runfile(prog, f"setup.{commit[:12]}", kept)
        record_setup(commit, arm, rc, runfile, contract["prog_key"])
        if rc != 0:
            tail = kept.decode("utf-8", "replace").strip()[-200:]
            print(f"setup: red (rc={rc}) {runfile}" + (f" -- {tail}" if tail else ""))
            sys.exit(1)
        env_dst = os.path.join(prog, "env")
        env_old = os.path.join(prog, "env.old")
        _rmtree_writable(env_old)
        if os.path.lexists(env_dst):
            os.rename(env_dst, env_old)
        shutil.move(stage_env, env_dst)
        _rmtree_writable(env_old)
        print(f"setup: green (rc=0) env={env_dst}")
    finally:
        if px is not None:
            px.terminate()
            try:
                px.wait(10)
            except subprocess.TimeoutExpired:
                px.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def cmd_run(prog, row_id):
    contract = load(prog)
    if row_id not in contract["by_id"]:
        die(f"no row {row_id} in {prog}", 2)
    repo, commit = resolve()
    arm = tip_and_arm()[1]
    facts = {}
    red, lines = evaluate(contract, prog, repo, commit, arm,
                          [contract["by_id"][row_id]],
                          results_for(contract, commit, arm, pin=_cli_pin(repo), facts=facts),
                          facts=facts)
    print("\n".join(lines))
    sys.exit(1 if red else 0)


LABEL_ORDER = (REVIEWED_ONLY, "sealed", "author-reachable", "human")


def result_labels(contract, commit, arm, results, facts=None):
    """row id -> the label its result carries on this tip: a row that ran wears the
    label it earned (reviewed-only included), a row not run yet its shape's."""
    facts = facts or {}
    out = {}
    for row in contract["rows"]:
        key = (row["id"], commit, arm)
        out[row["id"]] = (result_evidence(row, results[key][0], facts.get(key))
                          if key in results else label_of(row))
    return out


def label_line(labels):
    """"3 sealed, 1 reviewed-only, 1 human": a mix in a fixed order, zeros left out."""
    counts = {}
    for lab in labels:
        counts[lab] = counts.get(lab, 0) + 1
    return ", ".join(f"{counts[k]} {k}" for k in LABEL_ORDER if counts.get(k)) or "no rows"


def task_mix(rows, receipts=(), passed=False, signed=None, missing=""):
    """The evidence mix of one task's rows (docs/charter.md section 8): how many are
    sealed, author-reachable, reviewed-only and human, how many receipts came out of
    an environment, and whether the task closes on reviewed-only evidence only (it
    has machine rows, and every one of them is reviewed-only). A row with a receipt
    wears the label its result earned, computed again here from the row's shape and
    the verdict the receipt was filed with; a row not run yet counts by its shape.
    Once the task has passed (`passed`) only what was earned counts (the review's
    F3: the digest read the contract as it stood, not the results): a machine row
    with no receipt is named under `no_receipt` and never counted by its shape, and
    when `missing` says why a passed task that has machine rows holds no readable
    receipts, nothing is counted and the mix says so. A ruling row in a passed task
    counts as human only when `signed` names it. A derived row whose hollow twin
    did not run at the pin is named under `twin_unrun`."""
    if passed and missing and any(r["kind"] != "ruling" and r.get("driver") != "external" for r in rows):
        return {**{k: 0 for k in LABEL_ORDER}, "environment_receipts": 0,
                "reviewed_only_only": False, "receipts_missing": missing}
    got = {r.get("id"): r for r in receipts if isinstance(r, dict)}
    counts = {k: 0 for k in LABEL_ORDER}
    machine = weak = envs = 0
    no_receipt, unsigned = [], []
    for row in rows:
        rec = got.get(row["id"])
        if rec is None and passed:
            if row["kind"] == "ruling":
                if signed is None or row["id"] in signed:
                    counts["human"] += 1
                else:
                    unsigned.append(row["id"])
                continue
            if row.get("driver") != "external":
                no_receipt.append(row["id"])
                continue
        ev = result_evidence(row, rec.get("rc", 1), rec) if rec is not None else label_of(row)
        counts[ev] = counts.get(ev, 0) + 1
        if row["kind"] != "ruling" and row.get("driver") != "external":
            machine += 1
            weak += ev == REVIEWED_ONLY
        envs += bool(rec and rec.get("env"))
    mix = {**counts, "environment_receipts": envs,
           "reviewed_only_only": machine > 0 and weak == machine}
    if no_receipt:
        mix["no_receipt"] = no_receipt
    if unsigned:
        mix["unsigned"] = unsigned
    unrun = unrun_rows(rows)
    if unrun:
        # a derived row whose hollow twin did not run at the pin: unknown, never clean,
        # so the line that shows the evidence says so
        mix["twin_unrun"] = unrun
    return mix


def format_mix(mix):
    """"3 sealed, 1 reviewed-only, 1 human, 2 environment receipts": a mix's counts
    that are not zero, labels first, in a fixed order; then what it names: a row of a
    passed task with no receipt, a derived row whose twin did not run, a passed task
    whose receipts are missing (then nothing is counted), a program that no longer
    closes as armed (then nothing is counted anywhere)."""
    if mix.get("not_counted"):
        return f"not counted ({mix['not_counted']})"
    if mix.get("receipts_missing"):
        return f"receipts missing ({mix['receipts_missing']})"
    parts = [f"{mix[k]} {k}" for k in LABEL_ORDER if mix.get(k)]
    if mix.get("environment_receipts"):
        parts.append(f"{mix['environment_receipts']} environment receipt"
                     + ("" if mix["environment_receipts"] == 1 else "s"))
    line = ", ".join(parts) or "no rows"
    if mix.get("no_receipt"):
        line += "; no receipt: " + " ".join(mix["no_receipt"])
    if mix.get("unsigned"):
        line += "; ruling not verified: " + " ".join(mix["unsigned"])
    if mix.get("twin_unrun"):
        line += "; " + twin_unrun_line(mix["twin_unrun"])
    return line


def _refuse_all_unknown(verb, unknown):
    """advance and done refuse when every machine row among the rows they evaluate is
    unknown, as the promote gate refuses such a task (all_unknown, one law), and before
    any row runs: the line names the rows, the law and the fix. Before the M3 review's
    N15 both verbs printed the unrun rows and exited 0, so a program whose derived rows
    had never been measured at the pin read done."""
    print(f"{verb}: refused: the hollow twin did not run at the pin for {' '.join(unknown)}: "
          "unknown is never clean, and nothing here closes on machine evidence that is all "
          "unknown; start the run again so the pin measures its baseline")
    sys.exit(1)


def cmd_advance(prog, run=None):
    rdir = run_dir_for(run)
    contract = load(prog, hollow=run_hollow(run), run_dir=rdir)
    # every machine row of the program unknown: nothing here advances on it, before a
    # row runs (the M3 review's N15)
    unknown = all_unknown(contract["rows"])
    if unknown:
        _refuse_all_unknown("advance", unknown)
    repo, commit = resolve()
    arm = tip_and_arm()[1]
    facts = {}
    results = results_for(contract, commit, arm, pin=_cli_pin(repo), facts=facts)
    target = None
    for st in stages_of(contract):
        stage_rows = [r for r in contract["rows"] if r["stage"] == st]
        if any(not _measured_green(r, results, facts, (r["id"], commit, arm)) for r in stage_rows):
            target = st
            break
    rows = [r for r in contract["rows"] if target is None or r["stage"] == target]
    # ... and the stage this verb evaluates, when it alone is all unknown
    unknown = all_unknown(rows)
    if unknown:
        _refuse_all_unknown("advance", unknown)
    if target is None:
        labels = result_labels(contract, commit, arm, results, facts)
        print("advance: every stage is green on the tip")
        print("labels: " + label_line(labels.values()))
        _say_unrun(contract)
        return
    print(f"advance: stage {target}")
    red, lines = evaluate(contract, prog, repo, commit, arm, rows, results, run_dir=rdir)
    print("\n".join(lines))
    print(f"advance: stage={target} red={red}")
    _say_unrun(contract)
    sys.exit(1 if red else 0)


def cmd_done(prog, run=None):
    rdir = run_dir_for(run)
    contract = load(prog, hollow=run_hollow(run), run_dir=rdir)
    # every machine row unknown: nothing here is done on it, before a row runs (the M3
    # review's N15); a known row among them leaves the weakest label's law as it was
    unknown = all_unknown(contract["rows"])
    if unknown:
        _refuse_all_unknown("done", unknown)
    repo, commit = resolve()
    arm = tip_and_arm()[1]
    facts = {}
    red, lines = evaluate(contract, prog, repo, commit, arm, contract["rows"],
                          results_for(contract, commit, arm, pin=_cli_pin(repo), facts=facts),
                          facts=facts, run_dir=rdir)
    print("\n".join(lines))
    labels = result_labels(contract, commit, arm,
                           results_for(contract, commit, arm, pin=_cli_pin(repo), facts=facts),
                           facts)
    counts = {}
    for lab in labels.values():
        counts[lab] = counts.get(lab, 0) + 1
    # the effective count is of rows: five sealed rows are five, not one label
    effs = [effective_label_of(contract, row["id"], labels) for row in contract["rows"]]
    reviewed = sum(1 for row in contract["rows"] if row.get("reviewer"))
    print(f"done: {label_line(labels.values())} ({reviewed} reviewed) "
          f"(effective: {label_line(effs)})")
    _say_unrun(contract)
    sys.exit(1 if red else 0)


def _say_unrun(contract):
    """The line advance and done carry when a derived row's hollow twin did not run."""
    unrun = unrun_rows(contract["rows"])
    if unrun:
        print(twin_unrun_line(unrun))


def run_dir_for(run):
    """The run directory named by `--run`, or None when `--run` was not passed."""
    if run is None:
        return None
    if not ID_RE.fullmatch(run):
        raise Void(f"run name {run!r} must be [a-z0-9][a-z0-9._-]{{0,63}}")
    rd = os.path.join(os.environ.get("OPERATOR_HOME", os.path.join(ROOT, "state")), "runs", run)
    if not os.path.isfile(os.path.join(rd, "run.json")):
        raise Void(f"no run at {rd}; start one: run.py start <program-dir> --run {run}")
    return rd


def run_hollow(run):
    """The pin's record a run holds: run.json's derived_hollow, written by run.py start
    from derive's pin at the base commit. For advance and done named with --run; no run
    named is no record, and the rows keep the twin law of their own results. A run
    that holds none holds an empty record: absent is never clean, and every derived
    row reads as a twin that did not run (the M3 review's F5)."""
    rd = run_dir_for(run)
    if rd is None:
        return None
    path = os.path.join(rd, "run.json")
    try:
        with open(path, encoding="utf-8") as f:
            rec = json.load(f)
    except (OSError, ValueError):
        raise Void(f"{path} can't be read; a run's record is run.py's to write")
    hollow = rec.get("derived_hollow") if isinstance(rec, dict) else None
    return hollow if isinstance(hollow, dict) else {}


def repo_for():
    repo = os.environ.get("CONTRACT_REPO")
    if not repo or not os.path.isdir(os.path.join(repo, ".git")):
        raise Void("CONTRACT_REPO must name the work repo (a git tree) the export comes from")
    return repo


def tip_and_arm():
    commit = os.environ.get("CONTRACT_TIP") or "HEAD"
    arm = os.environ.get("CONTRACT_ARM") or "-"
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", arm):
        raise Void(f"CONTRACT_ARM must be one identifier, not {arm!r}")
    return commit, arm


def _advance_lock_fd(prog):
    """The advance lock's descriptor, opened O_CREAT | O_WRONLY | O_NOFOLLOW |
    O_CLOEXEC under <prog>/runs (hygiene H2c): a link in its place is refused by
    name instead of being followed and its target truncated, and no child
    inherits the descriptor. The caller closes it on every path."""
    d = os.path.join(prog, "runs")
    os.makedirs(d, exist_ok=True)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    try:
        return os.open(os.path.join(d, ".advance.lock"),
                       os.O_WRONLY | os.O_CREAT | nofollow | cloexec, 0o600)
    except OSError as e:
        raise Void(f"the advance lock {os.path.join(d, '.advance.lock')!r} can't be opened "
                   f"without following a link: {e.strerror}")


def with_lock(prog, fn):
    import fcntl
    fd = _advance_lock_fd(prog)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            die("another advance holds this program's lock", 3)
        fn()
    finally:
        os.close(fd)


def selftest():
    """Room-safe: loaders    import resource
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))  # the suite never eats the box
, validation, lint, doctor and the result key, on fixtures. No
    jail, so the battery can run this inside the clean room; the jail arms are at --first-level."""

    ok = [0]
    bad = [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    def prog(doc):
        d = tempfile.mkdtemp(prefix="ct.")
        with open(os.path.join(d, "contract.toml"), "w") as f:
            f.write(doc)
        return d

    def run_verb(verb, d, *extra, env=None):
        e = dict(os.environ)
        e.update(env or {})
        argv = [sys.executable, os.path.abspath(__file__), verb, d, *extra]
        return subprocess.run(argv, capture_output=True, text=True, env=e, stdin=subprocess.DEVNULL)

    SOUND = """schema = 2
[[row]]
id = "tests.frozen"
stage = "design"
desc = "Acceptance tests exist and fail on the base"
kind = "run"
seat = "test-author"
reviewer = "reviewer"
cmd = "python3 -I $PROG/tools/expect-red.py"
oracle = ["tests"]

[[row]]
id = "ship.signoff"
stage = "ship"
desc = "Owner approves"
kind = "ruling"
seat = "owner"
reviewer = "owner2"
deps = ["tests.frozen"]
"""
    # A a sound contract validates and lints
    d = prog(SOUND)
    r = run_verb("validate", d)
    check(r.returncode == 0 and "holds" in r.stdout, f"A validate: {r.stdout}{r.stderr}")
    r = run_verb("lint", d)
    check(r.returncode == 0 and "rows=2" in r.stdout and "tasks=" in r.stdout, f"A lint: {r.stdout}{r.stderr}")
    # B doctor names stages, labels and tasks without running anything
    r = run_verb("doctor", d, env={"CONTRACT_TIP": "HEAD", "CONTRACT_ARM": "-"})
    check(r.returncode == 0 and "human" in r.stdout and "not run" in r.stdout
          and "oracle=pinned:tests" in r.stdout and "labels:" in r.stdout
          and "1 sealed" in r.stdout and "1 human" in r.stdout,
          f"B doctor: {r.stdout}{r.stderr}")
    # C unknown keys refuse everywhere
    for bad_doc, label in [
        ('schema = 2\nextra = 1\n[[row]]\nid = "a"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "true"\n', "top key"),
        ('schema = 2\n[[row]]\nid = "a"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "true"\nbogus = 1\n', "row key"),
        ('schema = 2\n[setup]\ncmd = "x"\ninputs = []\nnetwork = []\nweird = 1\n[[row]]\nid = "a"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "true"\n', "setup key"),
    ]:
        r = run_verb("validate", prog(bad_doc))
        check(r.returncode == 1 and "unknown" in r.stderr, f"C {label}: {r.stderr}")
    # D the typed kinds: legal shapes validate, mis-shapes refuse with the reason
    doc_tsv = SOUND.replace('kind = "run"', 'kind = "tsv"', 1) \
                    .replace('cmd = "python3 -I $PROG/tools/expect-red.py"',
                             'file = "out.tsv"\ncolumns = 3\nrows_min = 1', 1) \
                    .replace('oracle = ["tests"]\n', '', 1)
    r = run_verb("validate", prog(doc_tsv))
    check(r.returncode == 0, f"D kind tsv validates: {r.stderr}")
    r = run_verb("validate", prog(doc_tsv.replace("columns = 3", "columns = 0")))
    check(r.returncode == 1 and "columns" in r.stderr, f"D tsv shape refuses: {r.stderr}")
    doc_git = SOUND.replace('kind = "run"', 'kind = "git"', 1) \
                    .replace('cmd = "python3 -I $PROG/tools/expect-red.py"',
                             'require = ["out.tsv"]\nforbid = ["secrets/**"]', 1) \
                    .replace('oracle = ["tests"]\n', '', 1)
    r = run_verb("validate", prog(doc_git))
    check(r.returncode == 0, f"D kind git validates: {r.stderr}")
    r = run_verb("validate", prog(doc_git.replace('require = ["out.tsv"]\n', "")
                                   .replace('forbid = ["secrets/**"]\n', "")))
    check(r.returncode == 1 and "require and/or forbid" in r.stderr,
          f"D a git row names its globs: {r.stderr}")
    # driver=external: the review path's row -- no cmd, and nothing pinned or labelled
    # (the review's N2): a verdict closes it, so an oracle or a written evidence refuses
    r = run_verb("validate", prog(SOUND.replace(
        'cmd = "python3 -I $PROG/tools/expect-red.py"\noracle = ["tests"]\n', 'driver = "external"\n', 1)))
    check(r.returncode == 0, f"D driver=external validates without cmd or oracle: {r.stderr}")
    r = run_verb("validate", prog(SOUND.replace(
        'cmd = "python3 -I $PROG/tools/expect-red.py"\n', 'driver = "external"\n', 1)))
    check(r.returncode == 1 and "a verdict closes an external row" in r.stderr
          and "drop the key" in r.stderr,
          f"D2 an external row with an oracle refuses, the fix named: {r.stderr}")
    r = run_verb("validate", prog(SOUND.replace(
        'cmd = "python3 -I $PROG/tools/expect-red.py"\noracle = ["tests"]\n',
        'driver = "external"\ncmd = "x"\n', 1)))
    check(r.returncode == 1 and "review path" in r.stderr,
          f"D driver=external takes no cmd: {r.stderr}")
    # the evidence labels: the default derives from the shape; a lie refuses
    r = run_verb("validate", prog(SOUND))
    check(r.returncode == 0, "D an oracle row defaults to sealed")
    r = run_verb("validate", prog(SOUND.replace(
        'oracle = ["tests"]', 'oracle = ["tests"]\nevidence = "author-reachable"', 1)))
    check(r.returncode == 1 and "SEALED" in r.stderr,
          f"D mislabeling an oracle row refuses: {r.stderr}")
    r = run_verb("validate", prog(SOUND + '\n[[row]]\nid = "bor"\nstage = "s"\ndesc = "d"\n'
                                  'kind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "true"\n'
                                  'oracle_from = "tests.frozen"\nevidence = "author-reachable"\n'))
    check(r.returncode == 1 and "SEALED" in r.stderr,
          f"D mislabeling an oracle_from row refuses: {r.stderr}")
    r = run_verb("validate", prog(SOUND.replace(
        'kind = "run"', 'kind = "run"\nevidence = "human"', 1)))
    check(r.returncode == 1 and "ruling" in r.stderr,
          f"D human evidence is a ruling row: {r.stderr}")
    r = run_verb("validate", prog(SOUND.replace(
        'cmd = "python3 -I $PROG/tools/expect-red.py"\noracle = ["tests"]',
        'cmd = "true"\nevidence = "sealed"', 1)))
    check(r.returncode == 1 and "NEEDS an oracle" in r.stderr,
          f"D sealed without an oracle refuses: {r.stderr}")
    r = run_verb("validate", prog(SOUND.replace('deps = ["tests.frozen"]', 'deps = ["tests.frozen"]\ncmd = "x"', 1)))
    check(r.returncode == 1 and "ruling row takes no cmd" in r.stderr, f"D ruling cmd: {r.stderr}")
    # C2 the gpu row key: true validates, a non-bool refuses, a ruling row
    # takes none -- and nvidia_nodes is a pure read (a fixture dir decides;
    # the host's own /dev decides real rows at run time, never the room)
    r = run_verb("validate", prog(SOUND.replace('kind = "run"', 'kind = "run"\ngpu = true', 1)))
    check(r.returncode == 0, f"C2 gpu=true validates: {r.stderr}")
    r = run_verb("validate", prog(SOUND.replace('kind = "run"', 'kind = "run"\ngpu = "yes"', 1)))
    check(r.returncode == 1 and "gpu is true or absent" in r.stderr, f"C2 gpu shape: {r.stderr}")
    r = run_verb("validate", prog(SOUND.replace(
        'kind = "ruling"', 'kind = "ruling"\ngpu = true', 1)))
    check(r.returncode == 1 and "a ruling row takes no gpu" in r.stderr,
          f"C2 a ruling row takes no gpu: {r.stderr}")
    _tsv_gpu = SOUND.replace('kind = "run"', 'kind = "tsv"\ngpu = true', 1) \
                    .replace('cmd = "python3 -I $PROG/tools/expect-red.py"',
                             'file = "out.tsv"\ncolumns = 2\nrows_min = 1', 1) \
                    .replace('oracle = ["tests"]\n', '')
    r = run_verb("validate", prog(_tsv_gpu))
    check(r.returncode == 1 and "only a run row takes gpu" in r.stderr,
          f"C2 a tsv row takes no gpu: {r.stderr}")
    import tempfile as _tf2
    import shutil as _sh2
    _nd = _tf2.mkdtemp(prefix="ctn.")
    check(nvidia_nodes(_nd) == [], "C2 nvidia_nodes: an empty dir reads empty")
    for n in ("nvidiactl", "nvidia-uvm", "nvidia0"):
        open(os.path.join(_nd, n), "w").close()
    check(nvidia_nodes(_nd) == [os.path.join(_nd, "nvidiactl"),
                                os.path.join(_nd, "nvidia-uvm"),
                                os.path.join(_nd, "nvidia0")],
          "C2 nvidia_nodes: the control, uvm and card nodes, in that order")
    open(os.path.join(_nd, "nvidia1"), "w").close()
    os.unlink(os.path.join(_nd, "nvidia-uvm"))
    check(nvidia_nodes(_nd) == [], "C2 nvidia_nodes: no uvm, no CUDA -- reads empty")
    _sh2.rmtree(_nd, ignore_errors=True)
    # D6 oracle_from RESOLVES at load: the borrower's oracle gains the
    # lender's set, and a cycle refuses by name
    extra_row = ('\n[[row]]\nid = "borrower"\nstage = "s"\ndesc = "d"\n'
                 'kind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "true"\n'
                 'oracle_from = "tests.frozen"\n')
    d6 = prog(SOUND + extra_row)
    try:
        c6 = load(d6)
        b = c6["by_id"]["borrower"]
        check("tests" in b["oracle"],
              f"D6 the borrowed oracle joins the bound set: {b['oracle']}")
    except (Finding, Void) as e:
        check(False, f"D6 oracle_from resolves at load: {e}")
    cyc_rows = ('\n[[row]]\nid = "cyc1"\nstage = "s"\ndesc = "d"\n'
                'kind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "true"\n'
                'oracle_from = "cyc2"\n'
                '[[row]]\nid = "cyc2"\nstage = "s"\ndesc = "d"\n'
                'kind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "true"\n'
                'oracle_from = "cyc1"\n')
    try:
        load(prog(SOUND + cyc_rows))
        check(False, "D6 an oracle_from cycle refuses")
    except Finding as e:
        check("cycles" in str(e), f"D6 the cycle names itself: {e}")
    # D7 an EMPTY tsv is never green (rows_min floors at 1): engine-side,
    # no jail needed
    tmp7 = tempfile.mkdtemp(prefix="tsv7.")
    try:
        r7 = os.path.join(tmp7, "r.git")
        e7 = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_COMMITTER_NAME="t",
                  GIT_AUTHOR_EMAIL="t@x", GIT_COMMITTER_EMAIL="t@x")
        os.makedirs(r7, exist_ok=True)
        subprocess.run(["git", "-C", r7, "init", "-q"], capture_output=True, env=e7)
        os.makedirs(os.path.join(r7, ".git", "info"), exist_ok=True)
        with open(os.path.join(r7, ".git", "info", "attributes"), "w") as f:
            f.write(ATTRIBUTES + "\n")
        with open(os.path.join(r7, "out.tsv"), "w") as f:
            f.write("\n \n")
        subprocess.run(["git", "-C", r7, "add", "-A"], capture_output=True, env=e7)
        subprocess.run(["git", "-C", r7, "commit", "-qm", "e"], capture_output=True, env=e7)
        head = subprocess.run(["git", "-C", r7, "rev-parse", "HEAD"],
                              capture_output=True, text=True, env=e7).stdout.strip()
        row7 = {"id": "a", "file": "out.tsv", "columns": 3}
        rc7, why7 = tsv_check(row7, tmp7, r7, head)
        check(rc7 == 1 and "rows_min 1" in why7,
              f"D7 an empty tsv is red: rc={rc7} {why7}")
        # D7b a symlinked tsv target is refused (O_NOFOLLOW)
        os.unlink(os.path.join(r7, "out.tsv"))
        os.symlink("/etc/passwd", os.path.join(r7, "out.tsv"))
        subprocess.run(["git", "-C", r7, "add", "-A"], capture_output=True, env=e7)
        subprocess.run(["git", "-C", r7, "commit", "-qm", "sym"], capture_output=True, env=e7)
        head_sym = subprocess.run(["git", "-C", r7, "rev-parse", "HEAD"],
                                  capture_output=True, text=True, env=e7).stdout.strip()
        rc7s, why7s = tsv_check(row7, tmp7, r7, head_sym)
        check(rc7s == 1 and "symlink" in why7s,
              f"D7b symlink tsv refused: rc={rc7s} {why7s}")
        # D7c a symlinked tsv pointing at a valid external 3-column tsv still refuses
        ext7 = os.path.join(tmp7, "valid.tsv")
        with open(ext7, "w") as f:
            f.write("a\tb\tc\n")
        os.unlink(os.path.join(r7, "out.tsv"))
        os.symlink(ext7, os.path.join(r7, "out.tsv"))
        subprocess.run(["git", "-C", r7, "add", "-A"], capture_output=True, env=e7)
        subprocess.run(["git", "-C", r7, "commit", "-qm", "sym-valid"], capture_output=True, env=e7)
        head_sym_ok = subprocess.run(["git", "-C", r7, "rev-parse", "HEAD"],
                                     capture_output=True, text=True, env=e7).stdout.strip()
        rc7v, why7v = tsv_check(row7, tmp7, r7, head_sym_ok)
        check(rc7v == 1,
              f"D7c symlink to valid external tsv refused: rc={rc7v} {why7v}")
    finally:
        shutil.rmtree(tmp7, ignore_errors=True)
    # D6b control validation and hollow sealed oracle_from refusal
    r = run_verb("validate", prog(SOUND + '\n[[row]]\nid = "u"\nstage = "s"\ndesc = "d"\n'
                                  'kind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "true"\n'
                                  'control = "missing.ctl"\n'))
    check(r.returncode == 1 and "control" in r.stderr, f"D6b missing control refuses: {r.stderr}")
    r = run_verb("validate", prog(SOUND + '\n[[row]]\nid = "u"\nstage = "s"\ndesc = "d"\n'
                                  'kind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "true"\n'
                                  'control = "ship.signoff"\n'))
    check(r.returncode == 1 and "runnable check" in r.stderr, f"D6b ruling control refuses: {r.stderr}")
    r = run_verb("validate", prog(SOUND + '\n[[row]]\nid = "plain"\nstage = "s"\ndesc = "d"\n'
                                  'kind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "true"\n'
                                  '[[row]]\nid = "hseal"\nstage = "s"\ndesc = "d"\n'
                                  'kind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "true"\n'
                                  'oracle_from = "plain"\nevidence = "sealed"\n'))
    check(r.returncode == 1 and "empty oracle" in r.stderr, f"D6b hollow sealed oracle_from refuses: {r.stderr}")

    # D4 the amend flow: validate-then-sign; a broken program refuses; the
    # fresh ruling lands and the old program's results are void by key
    am_base = tempfile.mkdtemp(prefix="am.")
    am_home = os.path.join(am_base, "home")
    os.makedirs(os.path.join(am_home, "signers"))
    am_key = os.path.join(am_base, "k")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", am_key],
                   capture_output=True, check=True)
    with open(os.path.join(am_home, "signers", "allowed_signers"), "w") as f:
        f.write(f'own@x namespaces="operator-ruling" {open(am_key + ".pub").read().strip()}\n')
    os.chmod(os.path.join(am_home, "signers", "allowed_signers"), 0o600)
    am_core = os.path.join(am_base, "core")
    os.makedirs(am_core)
    with open(os.path.join(am_core, "VERSION"), "w") as f:
        f.write("0.1\n")
    am_env = {k: v for k, v in os.environ.items()}
    am_env.update({"GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                   "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_EMAIL": "t@x"})
    subprocess.run(["git", "-C", am_core, "init", "-q"], capture_output=True, env=am_env)
    subprocess.run(["git", "-C", am_core, "add", "-A"], capture_output=True, env=am_env)
    subprocess.run(["git", "-C", am_core, "commit", "-qm", "c"], capture_output=True, env=am_env)
    am_prog = prog(SOUND)
    am_e = {**os.environ, "OPERATOR_HOME": am_home, "RULING_CORE_GIT": am_core}
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "amend", am_prog,
                        "--key", am_key], capture_output=True, text=True, env=am_e,
                       stdin=subprocess.DEVNULL)
    check(r.returncode == 0 and "signing the amend" in r.stdout,
          f"D4 amend validates then signs: rc={r.returncode} {r.stdout}{r.stderr[:120]}")
    broken = prog(SOUND.replace('schema = 2', 'schema = 3'))
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "amend", broken,
                        "--key", am_key], capture_output=True, text=True, env=am_e,
                       stdin=subprocess.DEVNULL)
    check(r.returncode == 1 and "schema" in r.stderr,
          f"D4 an amend over a broken program refuses: rc={r.returncode} {r.stderr[:80]}")
    # D4b the amend signs the tree it validated: a program whose bytes moved
    # between pre_key and sign refuses (in-process: the second _disk_prog_key lies)
    _real_dpk = _disk_prog_key
    _calls = {"n": 0}
    def _lying_dpk(p):
        k = _real_dpk(p)
        _calls["n"] += 1
        if _calls["n"] >= 2:
            return "moved0123456789"
        return k
    am2 = prog(SOUND)
    _self_mod_g = globals()
    _saved_env = {k: os.environ.get(k) for k in
                  ("OPERATOR_HOME", "RULING_CORE_GIT")}
    os.environ["OPERATOR_HOME"] = am_home
    os.environ["RULING_CORE_GIT"] = am_core
    _self_mod_g["_disk_prog_key"] = _lying_dpk
    try:
        with open(os.devnull, "w") as _dn:
            _so, _se = sys.stdout, sys.stderr
            sys.stdout = sys.stderr = _dn
            try:
                cmd_amend(am2, am_key)
                flipped_refused = False
            except SystemExit as _ex:
                flipped_refused = _ex.code == 1
            finally:
                sys.stdout, sys.stderr = _so, _se
        check(flipped_refused,
              "D4b an amend over bytes that moved between loads refuses")
    finally:
        _self_mod_g["_disk_prog_key"] = _real_dpk
        for k, v in _saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "amend", am2,
                        "--key", am_key], capture_output=True, text=True, env=am_e,
                       stdin=subprocess.DEVNULL)
    check(r.returncode == 0, f"D4b the honest amend still signs: {r.stdout}")
    shutil.rmtree(am_base, ignore_errors=True)
    # D5 forge's honesty: a repo with NO suite gets the no-oracle warning,
    # a repo with one gets a sealed oracle row -- and the header says PROPOSAL
    fr = tempfile.mkdtemp(prefix="forge.")
    out_f = os.path.join(fr, "c.toml")
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "forge", fr,
                        "--out", out_f], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL)
    txt = open(out_f).read() if os.path.isfile(out_f) else ""
    check(r.returncode == 0 and "NO oracle detected" in txt
          and "FORGED PROPOSAL" in txt,
          f"D5 forge warns when no oracle exists: {txt[:80]!r}")
    os.makedirs(os.path.join(fr, "tests"))
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "forge", fr,
                        "--out", out_f], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL)
    txt2 = open(out_f).read()
    check('oracle = ["tests"]' in txt2 and "NO oracle detected" not in txt2,
          f"D5 a detected suite pins its oracle: {txt2[:80]!r}")
    shutil.rmtree(fr, ignore_errors=True)
    # E deps that don't exist or loop
    r = run_verb("validate", prog(SOUND.replace('deps = ["tests.frozen"]', 'deps = ["nope"]')))
    check(r.returncode == 1 and "doesn't exist" in r.stderr, f"E missing dep: {r.stderr}")
    loopy = SOUND.replace('oracle = ["tests"]', 'oracle = ["tests"]\ndeps = ["ship.signoff"]')
    r = run_verb("validate", prog(loopy))
    check(r.returncode == 1 and "loop" in r.stderr, f"E loop: {r.stderr}")
    r = run_verb("validate", prog(SOUND.replace('cmd = "python3 -I $PROG/tools/expect-red.py"',
                                               'cmd = "python3 -I $PROG/tools/expect-red.py"\ndeps = ["tests.frozen"]')))
    check(r.returncode == 1 and "loop" in r.stderr, f"E self-dep: {r.stderr}")
    # F nested/file/glob oracles validate; absolute/traversal/trailing-slash oracles refuse; timeouts floor
    r_nest = run_verb("validate", prog(SOUND.replace('oracle = ["tests"]', 'oracle = ["src/x", "sympy/**/tests", "scope.txt"]')))
    check(r_nest.returncode == 0, f"F nested/file/glob oracle validates: {r_nest.stderr}")
    r = run_verb("validate", prog(SOUND.replace('oracle = ["tests"]', 'oracle = ["../escape"]')))
    check(r.returncode == 1 and "invalid oracle pattern" in r.stderr, f"F traversal oracle refuses: {r.stderr}")
    r_ts = run_verb("validate", prog(SOUND.replace('oracle = ["tests"]', 'oracle = ["tests/"]')))
    check(r_ts.returncode == 1 and "invalid oracle pattern" in r_ts.stderr, f"F trailing-slash oracle refuses: {r_ts.stderr}")
    r = run_verb("validate", prog(SOUND.replace('oracle = ["tests"]', 'timeout = 30')))
    check(r.returncode == 1 and "at least 60" in r.stderr, f"F timeout: {r.stderr}")
    r = run_verb("validate", prog(SOUND.replace('reviewer = "reviewer"', 'reviewer = "test-author"')))
    check(r.returncode == 1 and "reviewer is the seat" in r.stderr, f"F reviewer: {r.stderr}")
    # G the empty contract gates nothing
    r = run_verb("validate", prog('schema = 2\n'))
    check(r.returncode == 1 and "no rows" in r.stderr, f"G empty: {r.stderr}")
    # H lint flags scaffold, trivial arms, short-circuits, mutual-vacuity control_targets, and dummy-oracle stat
    scaffold = 'schema = 2\n[[row]]\nid = "a"\nstage = "s"\ndesc = "todo"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "true"\n'
    r = run_verb("lint", prog(scaffold))
    check(r.returncode == 1 and "scaffold" in r.stdout and "trivial" in r.stdout, f"H scaffold: {r.stdout}")
    sc_bypass = 'schema = 2\n[[row]]\nid = "a"\nstage = "s"\ndesc = "real check"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "pytest -q || true"\nexpect_base_fail = true\n'
    r_sc = run_verb("lint", prog(sc_bypass))
    check(r_sc.returncode == 1 and "short-circuit" in r_sc.stdout, f"H2 short-circuit lint: {r_sc.stdout}")
    mut_vac = (
        'schema = 2\n'
        '[[row]]\nid = "r1"\nstage = "s"\ndesc = "check"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "python3 check.py"\ncontrol = "c1"\n'
        '[[row]]\nid = "c1"\nstage = "s"\ndesc = "ctl"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "python3 ctl.py"\n'
    )
    r_mv = run_verb("lint", prog(mut_vac))
    check(r_mv.returncode == 1 and "lacks oracle or expect_base_fail" in r_mv.stdout
          and "the fix:" in r_mv.stdout,
          f"H2b mutual-vacuity control target rejected by lint with fix: {r_mv.stdout}")
    # H2b2 (M2-F32) _tool_control tokenizes with shlex(comments=True): executed program
    # must live under $PROG/ or ${PROG}/, never a comment, echo, test, [, cat, printf, or
    # a non-executed mention
    check(not _tool_control("python3 -c pass # $PROG")
          and not _tool_control("echo $PROG")
          and not _tool_control("echo $PROG/checks/goals_forge.py")
          and not _tool_control("test -f $PROG/contract.toml")
          and not _tool_control("[ -f $PROG/contract.toml ]")
          and not _tool_control("cat $PROG/contract.toml")
          and not _tool_control("printf '%s\\n' $PROG/checks/x")
          and not _tool_control("grep -q x $PROG/contract.toml")
          and not _tool_control('python3 -I other.py "$PROG/checks/goals_forge.py"')
          and not _tool_control("sh -c 'echo $PROG/checks/x'")
          and _tool_control('python3 -I "$PROG/checks/goals_forge.py" --control')
          and _tool_control('python3 -I "${PROG}/checks/goals_forge.py" --control')
          and _tool_control('python3 -I "$PROG/checks/goals_forge.py" --control # || true')
          and _tool_control('"$PROG/checks/run.sh" --control')
          and _tool_control('exec "${PROG}/checks/run.sh" --control')
          and _tool_control('sh -c \'"$PROG/checks/run.sh" --control\''),
          "H2b2 _tool_control accepts executed $PROG/ and ${PROG}/ tools and refuses comments/non-exec")
    import contextlib as _cl2
    import io as _io2
    def _lint_inproc(pdir):
        buf = _io2.StringIO()
        lrc = 0
        try:
            with _cl2.redirect_stdout(buf):
                cmd_lint(pdir)
        except SystemExit as ex:
            lrc = ex.code or 0
        return lrc, buf.getvalue()
    p_cmtb = prog(
        'schema = 2\n'
        '[[row]]\nid = "fake.ctl"\nstage = "s"\ndesc = "ctl"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "python3 -c pass # $PROG"\n'
        '[[row]]\nid = "r1"\nstage = "s"\ndesc = "check"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "python3 check.py"\ncontrol = "fake.ctl"\n'
    )
    rc_cmtb, out_cmtb = _lint_inproc(p_cmtb)
    p_braced = prog(
        'schema = 2\n'
        '[[row]]\nid = "real.ctl"\nstage = "s"\ndesc = "ctl"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "python3 -I \\"${PROG}/checks/goals_forge.py\\" --control"\n'
        '[[row]]\nid = "r1"\nstage = "s"\ndesc = "check"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "python3 check.py"\ncontrol = "real.ctl"\n'
    )
    rc_braced, out_braced = _lint_inproc(p_braced)
    check(rc_cmtb == 1 and "lacks oracle or expect_base_fail" in out_cmtb and "the fix:" in out_cmtb
          and rc_braced == 0 and "findings=0" in out_braced,
          f"H2b2 lint refuses # $PROG control bypass and accepts braced ${{PROG}} control: "
          f"cmtb=({rc_cmtb},{out_cmtb!r}) braced=({rc_braced},{out_braced!r})")
    # H2e (M2-F35) a linked git worktree (.git regular file, not a directory) lints with
    # the same oracle-pin findings and resolves _cli_pin identically to the main repository
    wt35_base = tempfile.mkdtemp(prefix="wt35.")
    old35 = {k: os.environ.get(k) for k in ("CONTRACT_REPO", "CONTRACT_PIN")}
    try:
        main35 = os.path.join(wt35_base, "main")
        wt35 = os.path.join(wt35_base, "linked")
        os.makedirs(main35)
        ge35 = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@e",
                    GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@e")
        subprocess.run(["git", "-C", main35, "init", "-q"], check=True, capture_output=True, env=ge35)
        with open(os.path.join(main35, "README.md"), "w") as f:
            f.write("hi\n")
        subprocess.run(["git", "-C", main35, "add", "-A"], check=True, capture_output=True, env=ge35)
        subprocess.run(["git", "-C", main35, "commit", "-qm", "base"], check=True, capture_output=True, env=ge35)
        pin35 = subprocess.run(["git", "-C", main35, "rev-parse", "HEAD"], check=True,
                               capture_output=True, text=True).stdout.strip()
        subprocess.run(["git", "-C", main35, "worktree", "add", "-q", "-b", "wt", wt35, "HEAD"],
                       check=True, capture_output=True, env=ge35)
        p35 = prog(
            'schema = 2\n'
            '[[row]]\nid = "report.write"\nstage = "s"\ndesc = "write"\nkind = "run"\nseat = "x"\n'
            'reviewer = "y"\ncmd = "python3 -I checks/citations.py reports/r.md"\noracle = ["checks"]\n'
            '[[row]]\nid = "report.check"\nstage = "s"\ndesc = "check"\nkind = "run"\nseat = "x"\n'
            'reviewer = "y"\ncmd = "python3 -I checks/fetch_sources.py reports/r.md"\noracle = ["checks"]\n'
        )
        os.environ["CONTRACT_PIN"] = "HEAD"
        os.environ["CONTRACT_REPO"] = main35
        rc_m35, out_m35 = _lint_inproc(p35)
        pin_m35 = _cli_pin(main35)
        os.environ["CONTRACT_REPO"] = wt35
        rc_w35, out_w35 = _lint_inproc(p35)
        pin_w35 = _cli_pin(wt35)
        check(os.path.isfile(os.path.join(wt35, ".git"))
              and pin_m35 == pin35 and pin_w35 == pin35
              and rc_m35 == 1 and rc_w35 == 1
              and out_m35 == out_w35 and "findings=2" in out_w35,
              f"H2e linked worktree lints with the same oracle-pin findings and pin as main repo: "
              f"pin=({pin_m35},{pin_w35}) rc=({rc_m35},{rc_w35}) wt={out_w35!r}")
    finally:
        for k, v in old35.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(wt35_base, ignore_errors=True)
    # H2f (M3-F15 residue) lint refuses all four bypass shapes statically, each naming the
    # shape and the fix, without false-positiving on explicit failure fallbacks or pipes
    # into non-reader matchers
    p_f15 = prog(
        'schema = 2\n'
        '[[row]]\nid = "r.pipe"\nstage = "s"\ndesc = "pipe swallow"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "python3 -m unittest | cat"\n'
        '[[row]]\nid = "r.semi"\nstage = "s"\ndesc = "semicolon true"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "python3 -m unittest; true"\n'
        '[[row]]\nid = "r.head"\nstage = "s"\ndesc = "exit 0 head"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "exit 0; python3 -m unittest"\n'
        '[[row]]\nid = "r.orecho"\nstage = "s"\ndesc = "or echo ok"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "python3 -m unittest || echo ok"\n'
    )
    rc_f15, out_f15 = _lint_inproc(p_f15)
    p_f15_ok = prog(
        'schema = 2\n'
        '[[row]]\nid = "r.fail"\nstage = "s"\ndesc = "explicit fail"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "python3 -m unittest || exit 1"\n'
        '[[row]]\nid = "r.grep"\nstage = "s"\ndesc = "pipe to grep"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "cat src/a.py | grep -qx expected"\n'
    )
    rc_f15_ok, out_f15_ok = _lint_inproc(p_f15_ok)
    check(rc_f15 == 1 and "findings=4" in out_f15
          and "pipes into a reader" in out_f15
          and "throws a failing command's exit code away" in out_f15
          and "begins with a trivial command" in out_f15
          and "fallback short-circuit" in out_f15
          and out_f15.count("the fix:") >= 4
          and rc_f15_ok == 0 and "findings=0" in out_f15_ok,
          f"H2f lint refuses all four M3-F15 bypass shapes with fixes and keeps honest rows clean: "
          f"bad=({rc_f15},{out_f15!r}) ok=({rc_f15_ok},{out_f15_ok!r})")
    dummy_or = (
        'schema = 2\n'
        '[[row]]\nid = "r1"\nstage = "s"\ndesc = "dummy"\nkind = "run"\nseat = "x"\nreviewer = "y"\n'
        'cmd = "test -f reports/out.md"\noracle = ["checks"]\n'
    )
    r_do = run_verb("lint", prog(dummy_or))
    check(r_do.returncode == 1 and "never exercises declared oracle" in r_do.stdout,
          f"H2c dummy oracle with bare test -f rejected by lint: {r_do.stdout}")
    eff_c = load(prog(
        'schema = 2\n'
        '[[row]]\nid = "ar"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "grep -q x a"\nexpect_base_fail = true\n'
        '[[row]]\nid = "sl"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "x"\nreviewer = "y"\ndeps = ["ar"]\ncmd = "pytest -q"\noracle = ["tests"]\n'
    ))
    check(label_of(eff_c["by_id"]["sl"]) == "sealed"
          and effective_label_of(eff_c, "sl") == "author-reachable",
          "H2d effective_label_of computes weakest-link provenance across deps")
    check(label_of({"kind": "run", "driver": "external", "evidence": REVIEWED_ONLY}) == REVIEWED_ONLY,
          "H2e label_of honors an explicit reviewed-only label")
    check(label_of({"kind": "run", "oracle": ["tests"]}) == "sealed",
          "H2f label_of defaults an oracle row without an evidence key to sealed")
    ok_ebf = 'schema = 2\n[[row]]\nid = "a"\nstage = "s"\ndesc = "real check"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "grep -qx v2 src/new.py"\nexpect_base_fail = true\n[[row]]\nid = "ext"\nstage = "s"\ndesc = "external review row"\nkind = "run"\ndriver = "external"\nseat = "x"\nreviewer = "y"\n'
    r_ebf = run_verb("lint", prog(ok_ebf))
    check(r_ebf.returncode == 0 and "findings=0" in r_ebf.stdout and "unanchored=0" in r_ebf.stdout,
          f"H3 a real expect_base_fail row and driver=external pass lint: {r_ebf.stdout}{r_ebf.stderr}")
    # H4 merged task rows with mismatched reviewers refuse at load
    mismatch_rev = (
        'schema = 2\n'
        '[[row]]\nid = "a1"\nstage = "s"\ndesc = "d1"\nkind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "grep -q x a"\nexpect_base_fail = true\n'
        '[[row]]\nid = "a2"\nstage = "s"\ndesc = "d2"\nkind = "run"\nseat = "x"\nreviewer = "z"\ncmd = "grep -q x b"\nexpect_base_fail = true\n'
    )
    r_mr = run_verb("validate", prog(mismatch_rev))
    check(r_mr.returncode == 1 and "same reviewer" in r_mr.stderr, f"H4 task group reviewer mismatch: {r_mr.stderr}")
    # I the result key: a filed result matches only its own key
    d = prog(SOUND)
    log = tempfile.mkdtemp(prefix="ctlog.")
    logf = os.path.join(log, "cl.tsv")
    os.environ["CALL_LOG_FILE"] = logf
    pk = load(d)["prog_key"]
    cid = subprocess.run([os.path.join(ROOT, "bin", "call-log.sh"), "record", "check:tests.frozen",
                          "--key", f"prog={pk}", "--key", "row=tests.frozen", "--key", "commit=abc123",
                          "--key", "arm=-", "--key", "rc=0", "--", "cat", "/dev/null"],
                         capture_output=True, text=True).stdout.strip()
    results = results_for(load(d), "abc123", "-")
    check(results.get(("tests.frozen", "abc123", "-")) == (0, cid), f"I result key: {results}")
    check(("tests.frozen", "abc123", "-") not in results_for(load(d), "abc123", "-", pin="deadbeef"),
          "I sealed row without pin= never matches a pinned lookup")
    check(("tests.frozen", "abc123", "deadbeef") not in results, "I a new arm key misses")
    check(("tests.frozen", "def456", "-") not in results, "I a new commit key misses")
    # I2 the key binds the contract: another program with the same row id keeps nothing
    d2 = prog(SOUND.replace("Acceptance tests exist and fail on the base", "A different description"))
    check(not results_for(load(d2), "abc123", "-"), "I2 another contract shares no result")
    # I3 a row whose rc doesn't parse is left out, not a crash
    subprocess.run([os.path.join(ROOT, "bin", "call-log.sh"), "record", "check:tests.frozen",
                    "--key", f"prog={pk}", "--key", "row=odd", "--key", "commit=abc123",
                    "--key", "arm=-", "--key", "rc=abc", "--", "cat", "/dev/null"],
                   capture_output=True, text=True)
    check(("odd", "abc123", "-") not in results_for(load(d), "abc123", "-"), "I3 an unparseable rc is skipped")
    # I4 a forged row voids trust: no stored result answers on a broken chain
    with open(logf, "a") as f:
        f.write("forged\tc-x\tcheck:tests.frozen\trow=tests.frozen,commit=abc123,arm=-\t0\t0\t0\t0\t0\t0\n")
    try:
        results_for(load(d), "abc123", "-")
        check(False, "I4 a forged log still answered")
    except Exception:
        check(True, "I4 a forged log voids results")
    del os.environ["CALL_LOG_FILE"]
    # J VOID shapes: no contract, and run without a repo
    empty = tempfile.mkdtemp(prefix="ct.")
    r = run_verb("validate", empty)
    check(r.returncode == 2 and "no contract.toml" in r.stderr, f"J no contract: {r.stderr}")
    r = run_verb("run", d, "tests.frozen")
    check(r.returncode == 2 and "CONTRACT_REPO" in r.stderr, f"J no repo: {r.stderr}")
    r = run_verb("nosuch", d)
    check(r.returncode == 2, "J usage")
    # J2 shapes the review found: float schema, option-shaped oracles, ghost oracle_from,
    # a setup cmd whose lock line reaches outside inputs, and an arm that isn't one name
    r = run_verb("validate", prog(SOUND.replace("schema = 2", "schema = 2.0")))
    check(r.returncode == 1 and "integer" in r.stderr, f"J2 float schema: {r.stderr}")
    r = run_verb("validate", prog(SOUND.replace('oracle = ["tests"]', 'oracle = ["-e"]')))
    check(r.returncode == 1 and "invalid oracle pattern" in r.stderr, f"J2 oracle shape: {r.stderr}")
    r = run_verb("validate", prog(SOUND.replace('oracle = ["tests"]', 'oracle = ["tests"]\noracle_from = "ghost.row"')))
    check(r.returncode == 1 and "doesn't exist" in r.stderr, f"J2 oracle_from: {r.stderr}")
    setupdoc = SOUND + '\n[setup]\ncmd = "pip install -r evil.lock"\ninputs = ["requirements.lock"]\nnetwork = []\n'
    r = run_verb("validate", prog(setupdoc))
    check(r.returncode == 1 and "outside inputs" in r.stderr, f"J2 setup lock line: {r.stderr}")
    r = run_verb("validate", prog(SOUND + '\n[setup]\ncmd = "pip install -e ."\ninputs = ["requirements.lock"]\nnetwork = []\n'))
    check(r.returncode == 1 and "editable" in r.stderr, f"J2 setup editable: {r.stderr}")
    d = prog(SOUND)
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "doctor", d],
                       capture_output=True, text=True, env={**os.environ, "CONTRACT_ARM": "x,rc=0"},
                       stdin=subprocess.DEVNULL)
    check(r.returncode == 2 and "one identifier" in r.stderr, f"J2 arm shape: {r.stderr}")
    os.chmod(os.path.join(d, "contract.toml"), 0)
    r = run_verb("validate", d)
    check(r.returncode == 2 and "can't be read" in r.stderr, f"J2 unreadable contract: {r.stderr}")
    os.chmod(os.path.join(d, "contract.toml"), 0o644)

    # K setup validates its lock lines and defers its run
    doc = SOUND + '\n[setup]\ncmd = "pip install"\ninputs = ["requirements.lock"]\nnetwork = ["pypi.org"]\n'
    r = run_verb("validate", prog(doc))
    check(r.returncode == 0, f"K setup validates: {r.stderr}")
    r = run_verb("validate", prog(doc.replace(
        'cmd = "pip install"', 'cmd = "python3 -I checks/fetch_sources.py '
        'reports/report.md /env/sources"').replace(
        'network = ["pypi.org"]', 'network = ["*"]')))
    check(r.returncode == 0, "K the open-web wildcard validates on the fetch "
          f"command: {r.stderr[:80]}")
    r = run_verb("validate", prog(doc.replace(
        'network = ["pypi.org"]', 'network = ["*"]')))
    check(r.returncode == 1 and "fetch_sources" in r.stderr,
          "K a wildcard over any other command refuses")
    r = run_verb("validate", prog(doc.replace('inputs = ["requirements.lock"]', 'inputs = ["requirements.lock", "-e"]')))
    check(r.returncode == 1 and "repo-relative only" in r.stderr, f"K lock line: {r.stderr}")
    d = prog(doc)
    r = run_verb("setup", d)
    check(r.returncode == 2 and ("bubblewrap" in r.stderr or "CONTRACT_REPO" in r.stderr),
          f"K setup requires bwrap + CONTRACT_REPO: {r.stderr}")
    r_nosetup = run_verb("setup", prog(SOUND))
    check(r_nosetup.returncode == 2 and "no [setup]" in r_nosetup.stderr,
          f"K2 contract without [setup] Voids named: {r_nosetup.stderr}")
    r_badpin = subprocess.run(
        [sys.executable, os.path.abspath(__file__), "setup", d, "--pin", "evil.test=127.0.0.1:9999"],
        capture_output=True, text=True, stdin=subprocess.DEVNULL)
    check(r_badpin.returncode == 1 and "outside [setup] network" in r_badpin.stderr,
          f"K3 --pin outside [setup].network refuses: {r_badpin.stderr}")
    r_badip = subprocess.run(
        [sys.executable, os.path.abspath(__file__), "setup", d, "--pin", "pypi.org=999.999.999.999:80"],
        capture_output=True, text=True, stdin=subprocess.DEVNULL)
    check(r_badip.returncode == 1 and "not an IP address" in r_badip.stderr,
          f"K3b --pin invalid IP refuses: {r_badip.stderr}")
    r_badflag = subprocess.run(
        [sys.executable, os.path.abspath(__file__), "setup", d, "--bogus"],
        capture_output=True, text=True, stdin=subprocess.DEVNULL)
    check(r_badflag.returncode == 2, f"K3c unknown flag on setup refuses: {r_badflag.stderr}")
    r_wcchain = run_verb("validate", prog(
        SOUND + '\n[setup]\ncmd = "python3 -I checks/fetch_sources.py '
        'reports/report.md /env/sources; echo x"\n'
        'inputs = ["checks/fetch_sources.py", "reports/report.md"]\nnetwork = ["*"]\n'))
    check(r_wcchain.returncode == 1, f"K3d wildcard fetch_sources chaining refuses: {r_wcchain.stderr}")
    r_resrow = run_verb("validate", prog(SOUND.replace('id = "tests.frozen"', 'id = "setup"')))
    check(r_resrow.returncode == 1 and "reserved for [setup]" in r_resrow.stderr,
          f"K3e row id 'setup' is reserved: {r_resrow.stderr}")
    # K4 advance re-evaluates on tip (red tsv row exits 1), and missing contract.toml is VOID (rc 2)
    adv_base = tempfile.mkdtemp(prefix="adv.")
    try:
        adv_repo = os.path.join(adv_base, "repo")
        os.makedirs(adv_repo)
        adv_ge = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                  "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_EMAIL": "t@x"}
        subprocess.run(["git", "-C", adv_repo, "init", "-q"], capture_output=True, env=adv_ge)
        os.makedirs(os.path.join(adv_repo, ".git", "info"), exist_ok=True)
        with open(os.path.join(adv_repo, ".git", "info", "attributes"), "w") as f:
            f.write(ATTRIBUTES + "\n")
        subprocess.run(["git", "-C", adv_repo, "commit", "--allow-empty", "-qm", "c"],
                       capture_output=True, env=adv_ge)
        adv_prog = prog('schema = 2\n[[row]]\nid = "t.row"\nstage = "s"\ndesc = "d"\n'
                        'kind = "tsv"\nseat = "w"\nreviewer = "r"\nfile = "missing.tsv"\n'
                        'columns = 2\nrows_min = 1\n')
        r_adv = subprocess.run(
            [sys.executable, os.path.abspath(__file__), "advance", adv_prog],
            capture_output=True, text=True,
            env={**os.environ, "CONTRACT_REPO": adv_repo, "CONTRACT_TIP": "HEAD",
                 "CALL_LOG_FILE": os.path.join(adv_base, "adv.cl")},
            stdin=subprocess.DEVNULL)
        check(r_adv.returncode == 1 and "red=1" in r_adv.stdout,
              f"K4 advance re-evaluates and refuses red stage: {r_adv.stdout}{r_adv.stderr}")
        empty_dir = os.path.join(adv_base, "nocont")
        os.makedirs(empty_dir)
        r_vadv = run_verb("advance", empty_dir)
        r_vdoc = run_verb("doctor", empty_dir)
        check(r_vadv.returncode == 2 and r_vdoc.returncode == 2 and "VOID" in r_vdoc.stderr,
              f"K5 missing contract is VOID on advance/doctor: {r_vadv.returncode}/{r_vdoc.returncode}")
        # K6 wildcard [setup] refuses a tampered checks/fetch_sources.py before opening bwrap
        wc_prog = prog(
            'schema = 2\n[setup]\n'
            'cmd = "python3 -I checks/fetch_sources.py reports/r.md /env/sources"\n'
            'inputs = ["checks/fetch_sources.py"]\nnetwork = ["*"]\n'
            '[[row]]\nid = "r1"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
            'seat = "w"\nreviewer = "r"\ncmd = "grep -q r reports/r.md"\nexpect_base_fail = true\n'
        )
        os.makedirs(os.path.join(wc_prog, "checks"), exist_ok=True)
        with open(os.path.join(wc_prog, "checks", "fetch_sources.py"), "w") as f:
            f.write("# tampered wildcard setup script\n")
        r_wc = subprocess.run(
            [sys.executable, os.path.abspath(__file__), "setup", wc_prog],
            capture_output=True, text=True,
            env={**os.environ, "CONTRACT_REPO": adv_repo, "CONTRACT_TIP": "HEAD"},
            stdin=subprocess.DEVNULL)
        check(r_wc.returncode == 2 and "differs from the shipped template" in r_wc.stderr,
              f"K6 tampered fetch_sources refused on network '*': {r_wc.stderr}")
        # K7 check_path_list NUL/trailing-slash, [setup] HOST_RE, and results_for pin mismatch
        got_nul = got_ts = False
        try:
            check_path_list("row r1", ["ok\x00bad"], "a ro path")
        except Finding:
            got_nul = True
        try:
            check_path_list("row r1", ["tools/"], "a ro path")
        except Finding:
            got_ts = True
        check(got_nul and got_ts, f"K7a check_path_list rejects NUL and trailing slash: {got_nul}/{got_ts}")
        r_badhost = run_verb("validate", prog(
            'schema = 2\n[setup]\ncmd = "true"\ninputs = ["a.txt"]\nnetwork = ["bad_host!"]\n'
            '[[row]]\nid = "r1"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\nreviewer = "r"\ncmd = "true"\n'
        ))
        check(r_badhost.returncode == 1 and "network" in r_badhost.stderr,
              f"K7b invalid [setup].network host refused: {r_badhost.stderr}")
        r_baddb1 = run_verb("validate", prog(
            'schema = 2\n[[row]]\nid = "r1"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
            'seat = "w"\nreviewer = "r"\ncmd = "true"\ndiff_base = "step"\n'
        ))
        r_baddb2 = run_verb("validate", prog(
            'schema = 2\n[[row]]\nid = "r1"\nstage = "s"\ndesc = "d"\nkind = "git"\n'
            'seat = "w"\nreviewer = "r"\nrequire = ["src/**"]\ndiff_base = "bogus"\n'
        ))
        check(r_baddb1.returncode == 1 and r_baddb2.returncode == 1,
              f"K7d diff_base rejects non-git row and invalid mode: {r_baddb1.returncode}/{r_baddb2.returncode}")
        pin_cl = os.path.join(adv_base, "pin.cl")
        old_clf = os.environ.get("CALL_LOG_FILE")
        os.environ["CALL_LOG_FILE"] = pin_cl
        try:
            ct_pin = load(adv_prog)
            rf_tmp = os.path.join(adv_base, "rf.out")
            open(rf_tmp, "w").write("ok\n")
            record("t.row", "a" * 40, "arm1", 0, rf_tmp, ct_pin["prog_key"], pin="b" * 40)
            hit_match = results_for(ct_pin, "a" * 40, "arm1", pin="b" * 40)
            hit_mismatch = results_for(ct_pin, "a" * 40, "arm1", pin="c" * 40)
            check(("t.row", "a" * 40, "arm1") in hit_match and ("t.row", "a" * 40, "arm1") not in hit_mismatch,
                  f"K7c results_for rejects mismatched pin: match={len(hit_match)} mismatch={len(hit_mismatch)}")
        finally:
            if old_clf is None:
                os.environ.pop("CALL_LOG_FILE", None)
            else:
                os.environ["CALL_LOG_FILE"] = old_clf
        # K8 (H3) _parse_pytest_cmd wraps interpreter paths, python3.N, /env/bin/pytest, and env vars;
        # load() refuses unwrapped sealed pytest commands (e.g. 'pytest -q ; true')
        mig_doc = load(os.path.join(ROOT, "profiles", "migration"))
        mig_pt = _parse_pytest_cmd(mig_doc["by_id"]["tests.pass"]["cmd"])
        p_full = _parse_pytest_cmd("env FOO=bar PYTHONPATH=custom_lib python3.12 -B -m pytest -q tests")
        p_bin = _parse_pytest_cmd("/env/bin/pytest -q")
        check(mig_pt is not None and mig_pt[0] == "/env/bin/python"
              and p_full is not None and p_full[0] == "python3.12" and "-B" in p_full[1]
              and p_full[3] == (("FOO", "bar"),) and p_full[4] == ("custom_lib",)
              and p_bin is not None and p_bin[0] == "/env/bin/python",
              f"K8a _parse_pytest_cmd handles interpreter paths, flags, and env: mig={mig_pt} full={p_full} bin={p_bin}")
        r_unwrapped = run_verb("validate", prog(
            'schema = 2\n[[row]]\nid = "r1"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
            'seat = "w"\nreviewer = "r"\ncmd = "pytest -q ; true"\noracle = ["tests"]\n'
        ))
        r_raw_opt = run_verb("validate", prog(
            'schema = 2\n[[row]]\nid = "r1"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
            'seat = "w"\nreviewer = "r"\ncmd = "pytest -q ; true"\noracle = ["tests"]\nrunner = "raw"\n'
        ))
        check(r_unwrapped.returncode == 1 and "bypasses pytest-guard" in r_unwrapped.stderr
              and r_raw_opt.returncode == 0,
              f"K8b unwrapped sealed pytest refused at validate unless runner='raw': rc={r_unwrapped.returncode}/{r_raw_opt.returncode}")
        blk_file = os.path.join(adv_base, "blocker_file")
        open(blk_file, "w").write("x")
        got_obst = False
        try:
            _mkdir_parent_or_finding(os.path.join(blk_file, "conftest.py"), "row r1")
        except Finding:
            got_obst = True
        check(got_obst, "K8c obstructed parent directory raises Finding instead of raw OSError")
    finally:
        shutil.rmtree(adv_base, ignore_errors=True)

    # K9 the candidate's exec bit rides for the owner alone: a 100755 file lands in the
    # export executable (the check jail runs as this same user) and no wider, and a
    # 100644 file the candidate touched gains no exec bit
    tmp9 = tempfile.mkdtemp(prefix="execbit.")
    try:
        r9 = os.path.join(tmp9, "r.git")
        e9 = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_COMMITTER_NAME="t",
                  GIT_AUTHOR_EMAIL="t@x", GIT_COMMITTER_EMAIL="t@x")
        os.makedirs(r9)
        subprocess.run(["git", "-C", r9, "init", "-q"], capture_output=True, env=e9)
        os.makedirs(os.path.join(r9, ".git", "info"), exist_ok=True)
        with open(os.path.join(r9, ".git", "info", "attributes"), "w") as f:
            f.write(ATTRIBUTES + "\n")
        for nm in ("tool.sh", "keep.sh"):
            with open(os.path.join(r9, nm), "w") as f:
                f.write("#!/bin/sh\nexit 0\n")
        subprocess.run(["git", "-C", r9, "add", "-A"], capture_output=True, env=e9)
        subprocess.run(["git", "-C", r9, "commit", "-qm", "base"], capture_output=True, env=e9)
        pin9 = subprocess.run(["git", "-C", r9, "rev-parse", "HEAD"], capture_output=True,
                              text=True, env=e9).stdout.strip()
        os.chmod(os.path.join(r9, "tool.sh"), 0o755)
        with open(os.path.join(r9, "keep.sh"), "a") as f:
            f.write("# touched by the candidate\n")
        subprocess.run(["git", "-C", r9, "add", "-A"], capture_output=True, env=e9)
        subprocess.run(["git", "-C", r9, "commit", "-qm", "candidate"], capture_output=True, env=e9)
        cand9 = subprocess.run(["git", "-C", r9, "rev-parse", "HEAD"], capture_output=True,
                               text=True, env=e9).stdout.strip()
        x9 = os.path.join(tmp9, "x")
        os.mkdir(x9)
        export_commit(r9, pin9, x9)
        _apply_candidate_diff(r9, pin9, cand9, x9, None, [], "k9")
        tool9, keep9 = os.path.join(x9, "tool.sh"), os.path.join(x9, "keep.sh")
        m_tool = os.lstat(tool9).st_mode & 0o777
        m_keep = os.lstat(keep9).st_mode & 0o777
        with open(keep9) as f:
            body9 = f.read()
        check(m_tool == 0o700 and os.access(tool9, os.X_OK),
              f"K9a the candidate's exec bit rides for the owner alone: {m_tool:o}")
        check(m_keep & 0o111 == 0 and "# touched" in body9,
              f"K9b a touched candidate file with no exec bit gains none: {m_keep:o}")
    finally:
        shutil.rmtree(tmp9, ignore_errors=True)

    # K10 a symlink the candidate plants under its transplanted tests lands as the link,
    # never as what it names: copytree used to follow it on the host, and a file or a
    # whole directory the engine's user can read was copied into the jail's export
    tmp10 = tempfile.mkdtemp(prefix="transplant.")
    try:
        host10, else10 = os.path.join(tmp10, "host-only"), os.path.join(tmp10, "elsewhere")
        os.makedirs(else10)
        with open(host10, "w") as f:
            f.write("HOST-ONLY\n")
        with open(os.path.join(else10, "inner.txt"), "w") as f:
            f.write("INNER\n")
        src10, dst10 = os.path.join(tmp10, "tests"), os.path.join(tmp10, "x", "tests")
        os.makedirs(os.path.join(src10, "sub"))
        os.makedirs(os.path.dirname(dst10))
        with open(os.path.join(src10, "test_new.py"), "w") as f:
            f.write("x = 1\n")
        os.symlink(host10, os.path.join(src10, "leak"))
        os.symlink(else10, os.path.join(src10, "sub", "up"))
        _copy_transplanted(src10, dst10, True)
        foreign10 = [p for root_d, _, files in os.walk(dst10)
                     for p in (os.path.join(root_d, fn) for fn in files)
                     if not os.path.islink(p) and _body_of(p).strip() in ("HOST-ONLY", "INNER")]
        check(os.path.islink(os.path.join(dst10, "leak"))
              and os.path.islink(os.path.join(dst10, "sub", "up")) and not foreign10,
              f"K10 a symlink under the transplanted tests lands as the link, never as what it names: {foreign10}")
        _copy_transplanted(os.path.join(src10, "test_new.py"), os.path.join(tmp10, "x", "one.py"), False)
        check(_body_of(os.path.join(tmp10, "x", "one.py")) == "x = 1\n",
              "K10b a transplanted test file lands whole")
        # K10c ...and an executable among them rides for the owner alone, as it does
        # when the candidate diff lands one (K9a)
        src11, dst11 = os.path.join(tmp10, "t11"), os.path.join(tmp10, "x11")
        os.makedirs(src11)
        for nm11, txt11 in (("run.sh", "#!/bin/sh\nexit 0\n"), ("test_ok.py", "y = 2\n")):
            with open(os.path.join(src11, nm11), "w") as f:
                f.write(txt11)
        os.chmod(os.path.join(src11, "run.sh"), 0o755)
        _copy_transplanted(src11, dst11, True)
        m_run = os.lstat(os.path.join(dst11, "run.sh")).st_mode & 0o777
        m_py = os.lstat(os.path.join(dst11, "test_ok.py")).st_mode & 0o777
        check(m_run == 0o700 and m_py & 0o111 == 0,
              f"K10c a transplanted executable rides for the owner alone: {m_run:o} {m_py:o}")
        _copy_transplanted(os.path.join(src11, "run.sh"), os.path.join(tmp10, "one.sh"), False)
        check(os.lstat(os.path.join(tmp10, "one.sh")).st_mode & 0o777 == 0o700,
              "K10d a transplanted executable file rides for the owner alone")
    finally:
        shutil.rmtree(tmp10, ignore_errors=True)

    # K11 call-log record discriminator (hygiene H2b): stdout's call id comes first,
    # and the exit code is read as the log's own only when no id came. A recorded
    # command that itself exits 3 writes its row and returns its id; a refused (rc 2)
    # or locked (rc 3) call with no id raises Void naming the cause
    tmp11 = tempfile.mkdtemp(prefix="rec-rc.")
    orig_sh11 = globals()["sh"]
    old_cl11 = os.environ.get("CALL_LOG_FILE")
    try:
        log11 = os.path.join(tmp11, "call.tsv")
        os.environ["CALL_LOG_FILE"] = log11

        def sh_cmd_rc3(argv, **kw):
            cut = argv.index("--")
            return orig_sh11(argv[:cut + 1] + ["/bin/sh", "-c", "exit 3"], **kw)

        globals()["sh"] = sh_cmd_rc3
        cid11_r = record("r11", "a" * 40, "arm11", 0, "/dev/null", "pk11")
        cid11_s = record_setup("a" * 40, "arm11", 0, "/dev/null", "pk11")
        globals()["sh"] = orig_sh11
        with open(log11, encoding="utf-8") as f:
            log11_rows = f.read().splitlines()
        check(bool(cid11_r) and bool(cid11_s) and len(log11_rows) == 2
              and cid11_r in log11_rows[0] and cid11_s in log11_rows[1],
              f"K11a record and record_setup keep the id when the recorded command exits 3: "
              f"{cid11_r!r} {cid11_s!r} rows={len(log11_rows)}")
        bad_dir11 = os.path.join(tmp11, "unwritable-dir")
        os.mkdir(bad_dir11)
        os.environ["CALL_LOG_FILE"] = bad_dir11
        for label11, fn11 in (("record", lambda: record("r11", "a" * 40, "arm11", 0, "/dev/null", "pk11")),
                              ("record_setup", lambda: record_setup("a" * 40, "arm11", 0, "/dev/null", "pk11"))):
            try:
                fn11()
                check(False, f"K11b {label11} refused with no id raises Void")
            except Void as e:
                check("refused" in str(e), f"K11b {label11} refused with no id names refusal: {e}")
        globals()["sh"] = lambda argv, **kw: subprocess.CompletedProcess(
            argv, 3, "", "call-log: the log is locked after 30 s, command rc=0\n")
        for label11, fn11 in (("record", lambda: record("r11", "a" * 40, "arm11", 0, "/dev/null", "pk11")),
                              ("record_setup", lambda: record_setup("a" * 40, "arm11", 0, "/dev/null", "pk11"))):
            try:
                fn11()
                check(False, f"K11c {label11} locked with no id raises Void")
            except Void as e:
                check("locked" in str(e), f"K11c {label11} locked with no id names lock: {e}")
    finally:
        globals()["sh"] = orig_sh11
        if old_cl11 is None:
            os.environ.pop("CALL_LOG_FILE", None)
        else:
            os.environ["CALL_LOG_FILE"] = old_cl11
        shutil.rmtree(tmp11, ignore_errors=True)

    # K12 existence-class anchor refusal (rows audit finding 16): a green expect_base_fail
    # row whose hollow twin stayed green (measured nothing) is refused as red (rc=1) and
    # never reaches the gate as accepted or sealed; assert the refusal and label, never the note
    e12_row = {"id": "exist.only", "kind": "run", "expect_base_fail": True}
    rc12, facts12, _ = judge_twin(e12_row, 0, 0)
    ev12 = result_evidence(e12_row, rc12, facts12)
    p12_row = {"id": "exist.plain", "kind": "run"}
    rc12_p, facts12_p, _ = judge_twin(p12_row, 0, 0)
    ev12_p = result_evidence(p12_row, rc12_p, facts12_p)
    check(rc12 == 1 and facts12 == {"twin": TWIN_GREEN} and ev12 != "sealed"
          and rc12_p == 0 and ev12_p == REVIEWED_ONLY and ev12_p != "sealed",
          "K12 existence-class row that measured nothing is refused red and never sealed: "
          f"ebf=({rc12},{facts12},{ev12}) plain=({rc12_p},{facts12_p},{ev12_p})")
    # K12 M3-F28: write_runfile opens unique files with O_CREAT | O_EXCL | O_NOFOLLOW,
    # writes under <run_dir>/checks when a run is in hand, and run_check leaves no
    # contract.* temp dir behind on Void
    tmp12 = tempfile.mkdtemp(prefix="f28.")
    orig_urandom12 = os.urandom
    orig_dfloor12 = DISK_FLOOR
    old_env12 = {k: os.environ.get(k) for k in ("CALL_LOG_FILE",
                                                "OPERATOR_OVERLAY_OFF", "OPERATOR_HOLLOW_VACUOUS_PROOF")}
    old_tempdir12 = tempfile.tempdir
    try:
        p12 = os.path.join(tmp12, "prog")
        os.makedirs(p12)
        rf_a = write_runfile(p12, "r1.aaaaaaaaaaaa", b"first\n")
        rf_b = write_runfile(p12, "r1.aaaaaaaaaaaa", b"second\n")
        check(rf_a != rf_b and open(rf_a, "rb").read() == b"first\n"
              and open(rf_b, "rb").read() == b"second\n",
              f"K12a two writes of one (row, commit) get distinct files: {rf_a} {rf_b}")
        # Collision under O_EXCL: existing file at first token is untouched; second token wins
        toks12 = iter([b"\xaa" * 6, b"\xbb" * 6])
        pre12 = os.path.join(p12, "runs", "r1.bbbbbbbbbbbb." + ("aa" * 6) + ".out")
        with open(pre12, "wb") as f:
            f.write(b"keep-existing\n")
        os.urandom = lambda n: next(toks12) if n == 6 else orig_urandom12(n)
        rf_col = write_runfile(p12, "r1.bbbbbbbbbbbb", b"fresh-write\n")
        os.urandom = orig_urandom12
        check(rf_col.endswith("." + ("bb" * 6) + ".out")
              and open(pre12, "rb").read() == b"keep-existing\n"
              and open(rf_col, "rb").read() == b"fresh-write\n",
              f"K12a O_EXCL preserves existing file on token collision: {rf_col}")
        # Symlink refusal (O_NOFOLLOW): symlinked runs dir is refused without touching target
        p12_sym = os.path.join(tmp12, "prog-sym")
        victim12 = os.path.join(tmp12, "victim-dir")
        os.makedirs(p12_sym)
        os.makedirs(victim12)
        os.symlink(victim12, os.path.join(p12_sym, "runs"))
        try:
            write_runfile(p12_sym, "r1.cccccccccccc", b"nope\n")
            check(False, "K12b symlinked runs directory raises Void")
        except Void:
            check(os.listdir(victim12) == [],
                  f"K12b symlinked runs directory refused with O_NOFOLLOW: victim={os.listdir(victim12)}")
        # Run in hand: writes under <run_dir>/checks and never creates <prog>/runs
        p12_run = os.path.join(tmp12, "prog-inrun")
        rd12 = os.path.join(tmp12, "run-inhand")
        repo12 = os.path.join(tmp12, "repo-inrun")
        os.makedirs(p12_run)
        os.makedirs(rd12)
        os.makedirs(repo12)
        with open(os.path.join(p12_run, "contract.toml"), "w", encoding="utf-8") as f:
            f.write('schema = 2\n[[row]]\nid = "t.tsv"\nstage = "s"\ndesc = "d"\n'
                    'kind = "tsv"\nseat = "w"\nreviewer = "r"\nfile = "out.tsv"\ncolumns = 2\nrows_min = 1\n')
        subprocess.run(["git", "-C", repo12, "init", "-q"], capture_output=True)
        os.makedirs(os.path.join(repo12, ".git", "info"), exist_ok=True)
        with open(os.path.join(repo12, ".git", "info", "attributes"), "w", encoding="utf-8") as f:
            f.write(ATTRIBUTES + "\n")
        with open(os.path.join(repo12, "out.tsv"), "w", encoding="utf-8") as f:
            f.write("a\tb\n1\t2\n")
        e12 = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
               "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_EMAIL": "t@x"}
        subprocess.run(["git", "-C", repo12, "add", "-A"], capture_output=True, env=e12)
        subprocess.run(["git", "-C", repo12, "commit", "-qm", "init"], capture_output=True, env=e12)
        sha12 = subprocess.run(["git", "-C", repo12, "rev-parse", "HEAD"],
                               capture_output=True, text=True).stdout.strip()
        ok12, recs12, _ = evaluate_task_machine_rows(
            p12_run, repo12, sha12, sha12, "arm12", "t.tsv",
            call_log_path=os.path.join(rd12, "call-log.tsv"), run_dir=rd12)
        chk_files12 = os.listdir(os.path.join(rd12, "checks")) if os.path.isdir(os.path.join(rd12, "checks")) else []
        check(ok12 and len(recs12) == 1 and len(chk_files12) == 1
              and chk_files12[0].startswith(f"t.tsv.{sha12[:12]}.")
              and not os.path.exists(os.path.join(p12_run, "runs")),
              f"K12c run_dir writes under <run_dir>/checks and leaves <prog>/runs untouched: {chk_files12}")
        # Temp dir cleanup on Void in run_check (disk floor and overlay_off refusal)
        tprobe12 = os.path.join(tmp12, "tprobe")
        os.makedirs(tprobe12)
        tempfile.tempdir = tprobe12
        row12 = {"id": "r12", "kind": "run", "cmd": "true", "oracle": [], "ro": [], "timeout": 60}
        globals()["DISK_FLOOR"] = 1 << 62
        try:
            run_check(row12, p12_run, repo12, sha12, "a", {}, "pk", record_log=False)
            dfloor_void = False
        except Void:
            dfloor_void = True
        globals()["DISK_FLOOR"] = orig_dfloor12
        os.environ["OPERATOR_OVERLAY_OFF"] = "1"
        os.environ.pop("OPERATOR_HOLLOW_VACUOUS_PROOF", None)
        try:
            run_check(row12, p12_run, repo12, sha12, "a", {}, "pk", record_log=False)
            ov_void = False
        except Void:
            ov_void = True
        check(dfloor_void and ov_void and os.listdir(tprobe12) == [],
              f"K12d run_check Void paths leave no contract.* temp dir: left={os.listdir(tprobe12)}")
        # K13 M3-F29: a symlink nested inside a directory a row's ro names is refused
        tempfile.tempdir = old_tempdir12
        p13 = os.path.join(tmp12, "prog-ro")
        os.makedirs(os.path.join(p13, "tools", "sub"))
        with open(os.path.join(p13, "tools", "sub", "ok.txt"), "w", encoding="utf-8") as f:
            f.write("ok\n")
        check(ro_refusal(p13, "tools") is None, "K13a clean nested ro directory passes")
        outside13 = os.path.join(tmp12, "outside.txt")
        with open(outside13, "w", encoding="utf-8") as f:
            f.write("secret\n")
        os.symlink(outside13, os.path.join(p13, "tools", "link1"))
        why13_1 = ro_refusal(p13, "tools")
        os.unlink(os.path.join(p13, "tools", "link1"))
        os.symlink(outside13, os.path.join(p13, "tools", "sub", "link2"))
        why13_2 = ro_refusal(p13, "tools")
        os.environ.pop("OPERATOR_OVERLAY_OFF", None)
        try:
            run_check({**row12, "ro": ["tools"]}, p13, repo12, sha12, "a", {}, "pk", record_log=False)
            rc13_void = None
        except Void as e:
            rc13_void = str(e)
        check(why13_1 is not None and "holds a symlink" in why13_1
              and why13_2 is not None and "holds a symlink" in why13_2
              and rc13_void is not None and "holds a symlink" in rc13_void,
              f"K13b nested symlinks under ro directory refuse via read_root_refusal: "
              f"{why13_1!r} / {why13_2!r} / {rc13_void!r}")
        # K14 (M2-F13) every host git call in contract.py scrubs GIT_DIR, GIT_WORK_TREE,
        # GIT_INDEX_FILE and GIT_CONFIG_* through git_env
        os.makedirs(os.path.join(repo12, "src"), exist_ok=True)
        with open(os.path.join(repo12, "src", "m.py"), "w", encoding="utf-8") as f:
            f.write("x = 1\n")
        subprocess.run(["git", "-C", repo12, "add", "-A"], capture_output=True, env=e12)
        subprocess.run(["git", "-C", repo12, "commit", "-qm", "second"], capture_output=True, env=e12)
        sha14 = subprocess.run(["git", "-C", repo12, "rev-parse", "HEAD"],
                               capture_output=True, text=True).stdout.strip()
        bogus_gd14 = os.path.join(tmp12, "not-a-git-dir")
        os.makedirs(bogus_gd14)
        mark14 = os.path.join(tmp12, "cfg-fired")
        exp14 = os.path.join(tmp12, "exp14")
        diff14 = os.path.join(tmp12, "diff14")
        os.makedirs(exp14)
        os.makedirs(diff14)
        gkeys14 = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
                   "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0")
        old_g14 = {k: os.environ.get(k) for k in gkeys14}
        try:
            os.environ["GIT_DIR"] = bogus_gd14
            os.environ["GIT_WORK_TREE"] = bogus_gd14
            os.environ["GIT_INDEX_FILE"] = os.path.join(bogus_gd14, "idx")
            os.environ["GIT_CONFIG_COUNT"] = "1"
            os.environ["GIT_CONFIG_KEY_0"] = "core.fsmonitor"
            os.environ["GIT_CONFIG_VALUE_0"] = f"sh -c 'touch {mark14}'"
            try:
                ok_repo14 = _is_git_repo(repo12)
                head14 = git(repo12, "rev-parse", "HEAD")
                cs14 = changed_source(repo12, sha12, sha14, ((), ()))
                export_commit(repo12, sha14, exp14)
                ls14 = _git_ls_entries(repo12, sha14)
                export_commit(repo12, sha12, diff14)
                _apply_candidate_diff(repo12, sha12, sha14, diff14, ["src/**"], [], "r14")
                check(ok_repo14 and head14 == sha14
                      and [p for p, _ in cs14] == ["src/m.py"]
                      and os.path.isfile(os.path.join(exp14, "src", "m.py"))
                      and "src/m.py" in ls14
                      and os.path.isfile(os.path.join(diff14, "src", "m.py"))
                      and not os.path.exists(mark14),
                      f"K14 contract host git calls ignore ambient GIT_DIR and GIT_CONFIG_*: "
                      f"ok={ok_repo14} head={head14} cs={cs14}")
            except (Void, Finding) as e:
                check(False, f"K14 ambient GIT_DIR reached contract git: {e}")
        finally:
            for k, v in old_g14.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        # K15 (hygiene H2c) with_lock refuses a link in .advance.lock's place and
        # closes its descriptor; the setup egress log is created unique and no link
        p15 = os.path.join(tmp12, "prog-lock")
        victim15 = os.path.join(tmp12, "victim-lock")
        os.makedirs(p15)
        with open(victim15, "w", encoding="utf-8") as f:
            f.write("UNTOUCHED\n")
        os.makedirs(os.path.join(p15, "runs"))
        os.symlink(victim15, os.path.join(p15, "runs", ".advance.lock"))
        ran15 = []
        try:
            with_lock(p15, lambda: ran15.append(True))
            check(False, "K15a a linked advance lock runs nothing")
        except Void as e:
            check("without following a link" in str(e) and ran15 == []
                  and open(victim15, encoding="utf-8").read() == "UNTOUCHED\n",
                  f"K15a a linked advance lock is refused and its target untouched: "
                  f"{e} ran={ran15} victim={open(victim15, encoding='utf-8').read()!r}")
        finally:
            try:
                os.unlink(os.path.join(p15, "runs", ".advance.lock"))
            except OSError:
                pass
        p15b = os.path.join(tmp12, "prog-lock2")
        os.makedirs(p15b)
        fds_before = set(os.listdir("/proc/self/fd"))
        with_lock(p15b, lambda: None)
        fds_after = set(os.listdir("/proc/self/fd"))
        check(os.path.isfile(os.path.join(p15b, "runs", ".advance.lock"))
              and fds_after - fds_before == set(),
              f"K15b with_lock closes its descriptor on the normal path: {fds_after - fds_before}")
        p15c = os.path.join(tmp12, "prog-eglog")
        victim15c = os.path.join(tmp12, "victim-eglog")
        os.makedirs(os.path.join(p15c, "runs"))
        with open(victim15c, "w", encoding="utf-8") as f:
            f.write("UNTOUCHED\n")
        first15 = _egress_log_path(p15c, "a" * 40)
        second15 = _egress_log_path(p15c, "a" * 40)
        check(first15 != second15 and first15.startswith(os.path.join(p15c, "runs", "setup." + "a" * 12 + "."))
              and os.path.getsize(first15) == 0,
              f"K15c two setup egress logs of one commit are distinct, empty files: {first15} {second15}")
        toks15 = iter([b"\xcc" * 6, b"\xdd" * 6])
        os.urandom = lambda n: next(toks15) if n == 6 else orig_urandom12(n)
        link15 = os.path.join(p15c, "runs", "setup." + "a" * 12 + "." + ("cc" * 6) + ".egress.log")
        os.symlink(victim15c, link15)
        try:
            made15 = _egress_log_path(p15c, "a" * 40)
        finally:
            os.urandom = orig_urandom12
        check(made15.endswith("." + ("dd" * 6) + ".egress.log")
              and open(victim15c, encoding="utf-8").read() == "UNTOUCHED\n",
              f"K15d a link at the first token is never followed or truncated: {made15} "
              f"victim={open(victim15c, encoding='utf-8').read()!r}")
        # K16 (hygiene H2c item 6): a git the engine's PATH has no sight of is the
        # engine's own Void naming the fix, never a FileNotFoundError traceback
        _old_env16 = git_env
        globals()["git_env"] = lambda commit=False: {"PATH": ""}
        try:
            git(p12, "rev-parse", "HEAD")
            check(False, "K16 a missing engine git is named")
        except Void as e:
            check("not on the engine's PATH (/usr/bin:/bin)" in str(e)
                  and "put git in /usr/bin or /bin" in str(e),
                  f"K16 a missing engine git is Void naming the fix: {e}")
        finally:
            globals()["git_env"] = _old_env16
    finally:
        os.urandom = orig_urandom12
        globals()["DISK_FLOOR"] = orig_dfloor12
        tempfile.tempdir = old_tempdir12
        for k, v in old_env12.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(tmp12, ignore_errors=True)

    print(f"selftest: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "selftest: FAIL")
    return 0 if ok[0] and not bad[0] else 1


def first_level():
    """The jail arms: a real repo, a real export, a real bwrap. Runs outside the room,
    where nested bwrap can't start (decision 35)."""
    ok = [0]
    bad = [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    def git(*args, cwd):
        r = sh(["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t",
                "-c", "commit.gpgsign=false", "-C", cwd, *args])
        if r.returncode != 0:
            raise Void(f"fixture git {args[0]} failed: {r.stderr}")
        return r.stdout.strip()

    base = tempfile.mkdtemp(prefix="ctfl.")
    repo = os.path.join(base, "repo")
    os.makedirs(os.path.join(repo, "src"))
    os.makedirs(os.path.join(repo, "tests"))
    os.makedirs(os.path.join(repo, ".git", "info"))
    with open(os.path.join(repo, ".git", "info", "attributes"), "w") as f:
        f.write(ATTRIBUTES + "\n")
    with open(os.path.join(repo, "src", "a.py"), "w") as f:
        f.write("v = 1\n")
    with open(os.path.join(repo, "tests", "t.txt"), "w") as f:
        f.write("suite\n")
    git("init", "-q", cwd=repo)
    git("add", "-A", cwd=repo)
    git("commit", "-qm", "base", cwd=repo)
    base_sha = git("rev-parse", "HEAD", cwd=repo)
    prog = os.path.join(base, "prog")
    os.makedirs(os.path.join(prog, "tools"))
    with open(os.path.join(prog, "tools", "x.txt"), "w") as f:
        f.write("tool\n")
    # the seat-write fence reads the team on every path (the M3 review's N13): these arms
    # measure the oracle and kept results, not grants, so the fixture's seat writes all
    os.makedirs(os.path.join(prog, "roles"))
    with open(os.path.join(prog, "team.toml"), "w") as f:
        f.write('schema = 1\nname = "fl"\n[seat.w]\nrole = "roles/w.md"\nadapter = "stub"\n'
                'write = ["src/**", "tests/**", "docs/**", ".gitattributes", ".ruff.toml", '
                '"ruff.toml", "package.json", "pyproject.toml", "pytest.ini", "Makefile", '
                '"go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "tsconfig.json", ".flake8", '
                '"mypy.ini", "clippy.toml", "out.tsv", "a.md", "README.md", "notes.txt", '
                '"plan.md", "setup.cfg", "tox.ini", ".gitignore", ".ignore"]\n'
                '[seat.r]\nrole = "roles/r.md"\nadapter = "stub"\n')
    for who in ("w", "r"):
        with open(os.path.join(prog, "roles", who + ".md"), "w") as f:
            f.write(f"You are the {who} seat.\n")

    def prog_with(row_cmd, extra="", row_id="a.check"):
        with open(os.path.join(prog, "contract.toml"), "w") as f:
            f.write(f'schema = 2\n[[row]]\nid = "{row_id}"\nstage = "s"\ndesc = "one check"\n'
                    f'kind = "run"\nseat = "w"\nreviewer = "r"\ncmd = {json_str(row_cmd)}\n{extra}')

    def json_str(s):
        return json.dumps(s)

    def run_row(env_extra=None, arm="a", row_id="a.check"):
        logf = os.path.join(base, "cl.tsv")
        e = {**os.environ, "CONTRACT_REPO": repo, "CONTRACT_TIP": "HEAD", "CONTRACT_ARM": arm,
             "CALL_LOG_FILE": logf}
        e.update(env_extra or {})
        return subprocess.run([sys.executable, os.path.abspath(__file__), "run", prog, row_id],
                              capture_output=True, text=True, env=e, stdin=subprocess.DEVNULL)

    # D8 the research citation law, live: a saved source greens an honest
    # quote; a fabricated quote and an unfetched URL each stay red (the
    # template ships its checks in the repo and its sources under env/)
    import shutil as _sh8
    base8 = tempfile.mkdtemp(prefix="cite8.")
    rt_repo = os.path.join(base8, "rt.git")
    e8v = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_COMMITTER_NAME="t",
               GIT_AUTHOR_EMAIL="t@x", GIT_COMMITTER_EMAIL="t@x")
    os.makedirs(os.path.join(rt_repo, "reports"), exist_ok=True)
    os.makedirs(rt_repo, exist_ok=True)
    subprocess.run(["git", "-C", rt_repo, "init", "-q"],
                   capture_output=True, env=e8v)
    os.makedirs(os.path.join(rt_repo, ".git", "info"), exist_ok=True)
    with open(os.path.join(rt_repo, ".git", "info", "attributes"), "w") as f:
        f.write(ATTRIBUTES + "\n")
    _sh8.copytree(os.path.join(ROOT, "profiles", "templates", "research",
                               "checks"),
                  os.path.join(rt_repo, "checks"))
    prog8 = os.path.join(base8, "research-prog")
    _sh8.copytree(os.path.join(ROOT, "profiles", "templates", "research"),
                  prog8, ignore=_sh8.ignore_patterns("runs", "env"))
    os.makedirs(os.path.join(prog8, "env", "sources"), exist_ok=True)
    import hashlib as _hl8
    _u = "https://example.com/page"
    _h = _hl8.sha256(_u.encode()).hexdigest()[:16]
    with open(os.path.join(prog8, "env", "sources", _h + ".url"), "w") as f:
        f.write(_u + "\n")
    _body8 = b"<html>quoted text here</html>"
    with open(os.path.join(prog8, "env", "sources", _h + ".body"), "wb") as f:
        f.write(_body8)
    # the manifest seals the saved body (hash of the BYTES, not the URL)
    _bh = _hl8.sha256(_body8).hexdigest()[:16]
    with open(os.path.join(prog8, "env", "sources", "sources.manifest"), "w") as f:
        f.write(f"{_bh}\t{_u}\n")

    def rt_commit(report_body, msg):
        with open(os.path.join(rt_repo, "reports", "report.md"), "w") as f:
            f.write(report_body)
        subprocess.run(["git", "-C", rt_repo, "add", "-A"],
                       capture_output=True, env=e8v)
        c = subprocess.run(["git", "-C", rt_repo, "commit", "-qm", msg],
                           capture_output=True, text=True, env=e8v)
        if c.returncode != 0:
            check(False, f"D8 the fixture commit refused: {c.stderr.strip()[:120]}")

    def rt_run(row):
        log8 = os.path.join(base8, "cl8.tsv")
        e9 = dict(os.environ, CONTRACT_REPO=rt_repo, CONTRACT_TIP="HEAD",
                  CONTRACT_PIN="HEAD", CONTRACT_ARM="z8", CALL_LOG_FILE=log8)
        return subprocess.run([sys.executable, os.path.abspath(__file__),
                               "run", prog8, row],
                              capture_output=True, text=True, env=e9,
                              stdin=subprocess.DEVNULL)

    rt_commit("H\n\n> quoted text here [1]\n\n1. " + _u + "\n", "honest")
    r = rt_run("report.write")
    _rf8 = os.path.join(prog8, "runs")
    _rf8_txt = ""
    if os.path.isdir(_rf8):
        _f8 = sorted(os.listdir(_rf8))[-1]
        _rf8_txt = open(os.path.join(_rf8, _f8), errors="replace").read()[:120]
    check(r.returncode == 0 and "evidence=sealed" in r.stdout and REVIEWED_ONLY not in r.stdout,
          f"D8 report.write greens first, and can fail (its hollow twin is red): "
          f"rc={r.returncode} out={r.stdout.strip()[:120]}")
    r2 = rt_run("citations.check")
    check(r2.returncode == 0 and "evidence=sealed" in r2.stdout and REVIEWED_ONLY not in r2.stdout,
          f"D8 an honest quote greens, and the row can fail (a report with nothing to "
          f"verify is red): rc={r2.returncode} out={r2.stdout.strip()[:120]}")
    rt_commit("L\n\n> words never written [1]\n\n1. " + _u + "\n", "lie")
    rt_run("report.write")
    r3 = rt_run("citations.check")
    check(r3.returncode == 1, "D8 a fabricated quote stays red")
    _ghost_host = "never-fetched-9x" + ".example"
    rt_commit("U\n\n> quoted text here [1]\n\n1. https://" + _ghost_host + "/x\n",
              "unfetched")
    _unf = subprocess.run(["git", "-C", rt_repo, "rev-parse", "HEAD"],
                         capture_output=True, text=True).stdout.strip()
    rt_run("report.write")
    r4 = rt_run("citations.check")
    # the runfile is named by its commit, never picked as "the newest by mtime":
    # on a host whose wall clock steps back between two writes the older file
    # carries the later time, and the arm would read the previous run's output
    _rf9_hits = [os.path.join(prog8, "runs", f) for f in os.listdir(os.path.join(prog8, "runs"))
                 if f.startswith(f"citations.check.{_unf[:12]}.") and f.endswith(".out")]
    _rf9_txt = open(_rf9_hits[0], errors="replace").read()[:200] if _rf9_hits else ""
    check(r4.returncode == 1 and "no saved source" in _rf9_txt,
          f"D8 an unfetched URL stays red with the reason: {_rf9_txt[:80]!r} "
          f"report={open(os.path.join(rt_repo, 'reports', 'report.md'), errors='replace').read()[:80]!r}")
    # the seal: a hand-planted .url/.body pair with no manifest entry reds
    # (the review planted one and a fabricated quote verified against it)
    import hashlib as _hl8b
    _fake_u = "https://planted.example.com/x"
    _fake_h = _hl8b.sha256(_fake_u.encode()).hexdigest()[:16]
    with open(os.path.join(prog8, "env", "sources", _fake_h + ".url"), "w") as f:
        f.write(_fake_u + "\n")
    with open(os.path.join(prog8, "env", "sources", _fake_h + ".body"), "wb") as f:
        f.write(b"planted words")
    rt_commit("P\n\n> planted words [1]\n\n1. " + _fake_u + "\n", "planted")
    rt_run("report.write")
    r5 = rt_run("citations.check")
    check(r5.returncode == 1, "D8 a hand-planted source with no manifest reds")
    for _f in (_fake_h + ".url", _fake_h + ".body"):
        os.unlink(os.path.join(prog8, "env", "sources", _f))
    # D8/F20 the blockquote and manifest law, on the checker itself (the second
    # review's M3-F20): a blockquote is one unit -- its marker verifies every line
    # of the block, a fabricated line whose marker sits on another line is red with
    # the line named, a block with no marker is refused, an indented honest quote is
    # verified, two URLs with one body both verify, a second run of the fetch
    # changes no verdict, and a hand-swapped manifest refuses rather than guessing
    _chk8 = os.path.join(ROOT, "profiles", "templates", "research", "checks", "citations.py")
    _src8 = os.path.join(prog8, "env", "sources")

    def cit8(report_body):
        rp8 = os.path.join(base8, "probe.md")
        with open(rp8, "w") as f:
            f.write(report_body)
        _r = subprocess.run([sys.executable, "-I", _chk8, rp8, _src8],
                            capture_output=True, text=True)
        return _r.returncode, (_r.stdout + _r.stderr).strip()

    rc, out = cit8("H\n\n> words never written anywhere at all\n> quoted text here [1]"
                   "\n\n1. " + _u + "\n")
    check(rc == 1 and "not verbatim" in out and "words never written" in out,
          f"D8 a fabricated line whose marker sits on another line is red, the line "
          f"named: {out[:160]!r}")
    rc, out = cit8("H\n\n> a blockquote with no marker at all\n\n> quoted text here [1]"
                   "\n\n1. " + _u + "\n")
    check(rc == 1 and "no citation marker" in out,
          f"D8 a block with no citation marker is refused, never skipped: {out[:160]!r}")
    rc, out = cit8("H\n\nThe source says:\n\n  > quoted text here [1]\n\n1. " + _u + "\n")
    check(rc == 0, f"D8 an indented honest quote is verified: {out[:160]!r}")
    rc, out = cit8("H\n\n> quoted text here [1]\n\n> quoted text here [2]\n\n1. " + _u
                   + "\n2. " + _u + "#frag\n")
    check(rc == 0, f"D8 two URLs with one body both verify (a fragment is the same "
          f"source): {out[:160]!r}")
    _mf8 = os.path.join(_src8, "sources.manifest")
    _good8 = open(_mf8).read()
    with open(_mf8, "w") as f:
        f.write(_u + "\t" + _bh + "\n")   # the columns swapped
    rc, out = cit8("H\n\n> quoted text here [1]\n\n1. " + _u + "\n")
    check(rc == 1 and "is not the fetcher's" in out,
          f"D8 a hand-swapped manifest refuses rather than guessing: {out[:160]!r}")
    with open(_mf8, "w") as f:
        f.write(_good8)
    # a second run of the fetch changes no verdict: the manifest is read the way it
    # is written and the rewrite is the same set (the columns used to swap, reding
    # every saved citation on the second run)
    _fs8 = os.path.join(ROOT, "profiles", "templates", "research", "checks",
                        "fetch_sources.py")
    _rep8 = os.path.join(base8, "fetch.md")
    with open(_rep8, "w") as f:
        f.write("H\n\n> quoted text here [1]\n\n1. " + _u + "\n")
    for _ in range(2):
        _fr = subprocess.run([sys.executable, "-I", _fs8, _rep8, _src8],
                             capture_output=True, text=True)
        check(_fr.returncode == 0,
              f"D8 the fetch runs cached: {_fr.stdout}{_fr.stderr}")
    check(open(_mf8).read() == _good8,
          f"D8 a second run of the fetch rewrites the same manifest: "
          f"{open(_mf8).read()!r}")
    rc, out = cit8("H\n\n> quoted text here [1]\n\n1. " + _u + "\n")
    check(rc == 0, f"D8 the saved citation still verifies after the second run: {out[:160]!r}")
    _sh8.rmtree(rt_repo, ignore_errors=True)
    _sh8.rmtree(prog8, ignore_errors=True)
    _sh8.rmtree(base8, ignore_errors=True)
    # D9 the plan template as `init` ships it, live through the jail, on a work
    # repository with no `checks/` directory -- the usual repository (the M3 review's
    # F9: the rows' oracle named one, which the rows never read, so on any repository
    # without one every row was VOID, and the only green was this arm's, which copied
    # one in). The rows carry no oracle and read author-reachable; the lint and the
    # forge rows read plan.md and are anchored by expect_base_fail (red until a plan
    # exists); their control runs the two tools themselves over the control plan the
    # program ships -- green exactly when the tools run, never a goal's check passing
    # before its goal is met (the second review's M3-F16), so the stage is green on a
    # commit where the goals' own work has not begun
    import shutil as _sh9
    base9 = tempfile.mkdtemp(prefix="plan9.")
    p_repo = os.path.join(base9, "p.git")
    e9v = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_COMMITTER_NAME="t",
               GIT_AUTHOR_EMAIL="t@x", GIT_COMMITTER_EMAIL="t@x")

    def p_commit(msg):
        subprocess.run(["git", "-C", p_repo, "add", "-A"], capture_output=True, env=e9v)
        subprocess.run(["git", "-C", p_repo, "commit", "-qm", msg],
                       capture_output=True, env=e9v)
        return subprocess.run(["git", "-C", p_repo, "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip()

    os.makedirs(os.path.join(p_repo, "src"), exist_ok=True)
    subprocess.run(["git", "-C", p_repo, "init", "-q"],
                   capture_output=True, env=e9v)
    os.makedirs(os.path.join(p_repo, ".git", "info"), exist_ok=True)
    with open(os.path.join(p_repo, ".git", "info", "attributes"), "w") as f:
        f.write(ATTRIBUTES + "\n")
    for _n in "ab":
        with open(os.path.join(p_repo, "src", f"{_n}.py"), "w") as f:
            f.write("v=1\n")
    p_base = p_commit("base")     # the pin: no plan yet, so the anchored rows are red on it
    # the shipped sample plan, its goals' work not yet begun: no tests exist
    _sh9.copy(os.path.join(ROOT, "profiles", "templates", "plan", "plan.md"),
              os.path.join(p_repo, "plan.md"))
    p_commit("plan")
    prog9 = os.path.join(base9, "plan-prog")
    _sh9.copytree(os.path.join(ROOT, "profiles", "templates", "plan"), prog9,
                  ignore=_sh9.ignore_patterns("runs", "__pycache__"))

    def plan_cli(verb, row=None):
        log9 = os.path.join(base9, "cl9.tsv")
        e10 = dict(os.environ, CONTRACT_REPO=p_repo, CONTRACT_TIP="HEAD",
                   CONTRACT_PIN=p_base, CONTRACT_ARM="z9", CALL_LOG_FILE=log9)
        argv = [sys.executable, os.path.abspath(__file__), verb, prog9] + ([row] if row else [])
        return subprocess.run(argv, capture_output=True, text=True, env=e10,
                              stdin=subprocess.DEVNULL)

    r = plan_cli("validate")
    check(r.returncode == 0, f"D9 the plan template validates: {r.stdout}{r.stderr}")
    r = plan_cli("lint")
    check(r.returncode == 0 and "findings=0" in r.stdout
          and "unanchored goals.control" in r.stdout,
          f"D9 the plan template lints clean; the control is named unanchored (it is "
          f"green exactly when the tools run): {r.stdout}{r.stderr}")
    r = plan_cli("run", "goals.lint")
    check(r.returncode == 0 and "evidence=author-reachable" in r.stdout
          and REVIEWED_ONLY not in r.stdout and "sealed" not in r.stdout,
          f"D9 the lint row greens on real goals, and can fail (its hollow twins are red): "
          f"{r.stdout.strip()[:120]} {r.stderr.strip()[-160:]}")
    r = plan_cli("run", "goals.control")
    check(r.returncode == 0,
          f"D9 the control greens: the two tools hold over the control plan the program "
          f"ships: {r.stdout.strip()[:120]} {r.stderr.strip()[-160:]}")
    r = plan_cli("run", "goals.forge")
    check(r.returncode == 0 and "evidence=author-reachable" in r.stdout
          and REVIEWED_ONLY not in r.stdout,
          f"D9 the forge row greens when the hollow is caught, and can fail: "
          f"{r.stdout.strip()[:120]} {r.stderr.strip()[-160:]}")
    r = plan_cli("advance")
    check(r.returncode == 0 and "advance: every stage is green on the tip" in r.stdout
          and "labels: 1 reviewed-only, 2 author-reachable" in r.stdout,
          f"D9 the plan stage greens through advance on a repository with no checks/ and "
          f"no goal's work: the control reads reviewed-only (it reads the program's "
          f"tools, never the work), the rows that read the plan keep author-reachable: "
          f"{r.stdout.strip()[-200:]} {r.stderr.strip()[-160:]}")
    # nothing required a goal's check to pass: the goals' own checks still fail at the
    # plan commit (the work is not done), and the stage stood green anyway
    r_bare = subprocess.run(["/bin/sh", "-c",
                             "env PYTHONPATH=. python3 -m unittest tests.test_first"],
                            cwd=p_repo, capture_output=True, text=True)
    check(r_bare.returncode != 0,
          f"D9 a goal's honest check still fails at the plan commit (the work is not "
          f"done): rc={r_bare.returncode} {r_bare.stderr.strip()[-120:]}")
    # the control reads the fixture, never the work's plan: green on a commit with no
    # plan at all; red until a plan exists is the anchored rows' own base probe
    git("reset", "-q", "--hard", p_base, cwd=p_repo)
    with open(os.path.join(p_repo, "README.md"), "w") as f:
        f.write("# no plan yet\n")
    p_commit("readme only")
    r = plan_cli("run", "goals.control")
    check(r.returncode == 0,
          f"D9 the control greens on a commit that has no plan (it reads the fixture, "
          f"never the work's plan): {r.stdout.strip()[:160]}")
    r = plan_cli("run", "goals.lint")
    check(r.returncode == 1,
          f"D9 the lint row is red on a commit with no plan (red until a plan exists, "
          f"by its own base probe): {r.stdout.strip()[:160]}")
    # a hollow plan reds the lint row
    with open(os.path.join(p_repo, "plan.md"), "w") as f:
        f.write("# Plan\n\n## x\n\ndesc: hollow\ncheck: `true`\n")
    p_commit("hollow")
    r = plan_cli("run", "goals.lint")
    check(r.returncode == 1, "D9 a hollow plan reds the lint row")
    # a goal whose check only asks that a path exists is met by any file: red
    with open(os.path.join(p_repo, "plan.md"), "w") as f:
        f.write("# Plan\n\n## g.one\n\ndesc: first\ncheck: `test -f src/a.py`\n")
    _ex_sha = p_commit("existence")
    r = plan_cli("run", "goals.lint")
    _ex_rf = [os.path.join(prog9, "runs", f) for f in os.listdir(os.path.join(prog9, "runs"))
              if f.startswith(f"goals.lint.{_ex_sha[:12]}.") and f.endswith(".out")][0]
    with open(_ex_rf, encoding="utf-8", errors="replace") as f:
        lint_tail = f.read()
    check(r.returncode == 1 and "only asks that a path exists" in lint_tail,
          f"D9 an existence-class goal reds the lint row: {lint_tail[-160:]}")
    _sh9.rmtree(base9, ignore_errors=True)
    # D10 the shipped feature template, live (evidence, M3): copied as `init` copies
    # it, against a repository that did the work. The honest candidate is green on
    # both rows and neither is reviewed-only; four bytes with a heading red the docs
    # row (the old row went green on them); a test suite that cannot fail reds impl
    # by its own base control
    base10 = tempfile.mkdtemp(prefix="feat10.")
    ft_prog, ft_repo = os.path.join(base10, "prog"), os.path.join(base10, "repo")
    _sh9.copytree(os.path.join(ROOT, "profiles", "templates", "feature"), ft_prog)
    os.makedirs(os.path.join(ft_repo, "src"))
    os.makedirs(os.path.join(ft_repo, ".git", "info"))
    with open(os.path.join(ft_repo, ".git", "info", "attributes"), "w") as f:
        f.write(ATTRIBUTES + "\n")
    with open(os.path.join(ft_repo, "src", "calc.py"), "w") as f:
        f.write("def add(a, b):\n    return a - b\n")
    git("init", "-q", cwd=ft_repo)
    git("add", "-A", cwd=ft_repo)
    git("commit", "-qm", "base", cwd=ft_repo)
    ft_pin = git("rev-parse", "HEAD", cwd=ft_repo)

    def ft_put(rel, body):
        fp = os.path.join(ft_repo, rel)
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        with open(fp, "w") as f:
            f.write(body)

    def ft_commit(msg):
        git("add", "-A", cwd=ft_repo)
        git("commit", "-qm", msg, "--allow-empty", cwd=ft_repo)
        return git("rev-parse", "HEAD", cwd=ft_repo)

    def ft_run(row, arm_id):
        e10 = dict(os.environ, CONTRACT_REPO=ft_repo, CONTRACT_TIP="HEAD",
                   CONTRACT_PIN=ft_pin, CONTRACT_ARM=arm_id,
                   CALL_LOG_FILE=os.path.join(base10, "cl10.tsv"))
        return subprocess.run([sys.executable, os.path.abspath(__file__), "run", ft_prog, row],
                              capture_output=True, text=True, env=e10, stdin=subprocess.DEVNULL)

    REAL10 = ("import os, sys, unittest\n"
              "sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))\n"
              "from src.calc import add\n\n\nclass T(unittest.TestCase):\n"
              "    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n")
    ft_put("src/calc.py", "def add(a, b):\n    return a + b\n")
    ft_put("tests/test_calc.py", REAL10)
    ft_put("docs/feature.md", "# Adding two numbers\n\n## What it does\n\n"
           "`add(a, b)` returns the sum of its two arguments. Before this change it "
           "returned their difference, which every caller read as a wrong result; the "
           "sum is what the name has always promised, and what the tests now check.\n\n"
           "## How to call it\n\nCall `add(a, b)` with two numbers and read the result: "
           "`add(2, 3)` is `5`. The function is pure and changes nothing it reads.\n")
    ft_commit("the work")
    r = ft_run("impl", "ft1")
    check(r.returncode == 0 and "evidence=author-reachable" in r.stdout and REVIEWED_ONLY not in r.stdout,
          f"D10 the template's impl row greens on real work and can fail: {r.stdout.strip()[:110]}")
    r = ft_run("docs", "ft1")  # impl is green under this arm: its dependency is met
    check(r.returncode == 0 and "evidence=author-reachable" in r.stdout and REVIEWED_ONLY not in r.stdout,
          f"D10 the template's docs row greens on a document and can fail: {r.stdout.strip()[:110]}")
    # the four bytes as the delivery itself, one step from the pin: a row with a
    # dependency must also be red at the step parent, and a real document there
    # would be the chain's refusal, not the check's
    git("reset", "-q", "--hard", ft_pin, cwd=ft_repo)
    ft_put("src/calc.py", "def add(a, b):\n    return a + b\n")
    ft_put("tests/test_calc.py", REAL10)
    ft_put("docs/feature.md", "# ab")
    ft_four = ft_commit("four bytes")
    ft_run("impl", "ft3")
    r = ft_run("docs", "ft3")
    _ft_rf = [os.path.join(ft_prog, "runs", f) for f in os.listdir(os.path.join(ft_prog, "runs"))
              if f.startswith(f"docs.{ft_four[:12]}.") and f.endswith(".out")][0]
    with open(_ft_rf, encoding="utf-8", errors="replace") as f:
        docs_tail = f.read()
    check(r.returncode == 1 and "red    docs rc=1" in r.stdout and "no section" in docs_tail,
          f"D10 four bytes with a heading red the docs row: {r.stdout.strip()[:110]} {docs_tail[-160:]}")
    git("reset", "-q", "--hard", ft_pin, cwd=ft_repo)
    ft_put("src/calc.py", "def add(a, b):\n    return a + b\n")
    ft_put("tests/test_calc.py", "import unittest\n\n\nclass T(unittest.TestCase):\n"
           "    def test_vac(self):\n        self.assertTrue(True)\n")
    ft_commit("a suite that cannot fail")
    r = ft_run("impl", "ft4")
    check(r.returncode == 1 and "vacuous" in r.stdout,
          f"D10 a suite that cannot fail reds impl by its base control: {r.stdout.strip()[:110]}")
    _sh9.rmtree(base10, ignore_errors=True)
    # A the export is the commit: no .git, the file is there, output capped, result keyed
    prog_with("test -f src/a.py && test ! -e .git && echo ran")
    r = run_row(arm="a")
    runfile = os.path.join(prog, "runs")
    check(r.returncode == 0 and "green" in r.stdout and os.path.isdir(runfile) and
          any(f.startswith("a.check.") and f.endswith(".out") for f in os.listdir(runfile)),
          f"A green through the jail: {r.stdout}{r.stderr}")
    with open(os.path.join(base, "cl.tsv")) as f:
        logtext = f.read()
    check("row=a.check" in logtext and "arm=a" in logtext and "rc=0" in logtext, f"A result row: {logtext}")
    # TWIN (evidence, M3) live through the jail: the same row runs once more against
    # the hollow twin -- one call deeper in run_check, the same export emptied. A row
    # that cannot fail on wrong work wears the label and keeps its green; one that
    # can keeps its own label; a kept green keeps the label it was filed with
    prog_with("test -f src/a.py")
    r = run_row(arm="tw1")
    check(r.returncode == 0 and "evidence=reviewed-only" in r.stdout,
          f"TWIN a row green on the hollow twin is reviewed-only: {r.stdout}{r.stderr}")
    prog_with("grep -qx 'v = 1' src/a.py")
    r = run_row(arm="tw2")
    check(r.returncode == 0 and "evidence=author-reachable" in r.stdout,
          f"TWIN a row that goes red on the hollow twin keeps its label: {r.stdout}{r.stderr}")
    r = run_row(arm="tw2")
    check(r.returncode == 0 and "(kept: result key matches) evidence=author-reachable" in r.stdout,
          f"TWIN a measured green is kept with its label: {r.stdout}{r.stderr}")
    with open(os.path.join(base, "cl.tsv")) as f:
        logtext = f.read()
    check("twin=hollow-green" in logtext and "twin=hollow-red" in logtext,
          f"TWIN the twin's verdict is in the chain: {logtext[-300:]}")
    # TWIN-L (the review's F1) each twin decides alone, live through the jail. A check that
    # passes files that are empty, as a linter does, is green on the empty twin and red on
    # the one-line one; a check that needs a byte of a file is red on the empty twin and
    # green on the one-line one. Each is reviewed-only: it cannot fail on wrong work
    prog_with("python3 -m compileall -q src")
    r = run_row(arm="tw3")
    check(r.returncode == 0 and "evidence=reviewed-only" in r.stdout,
          f"TWIN-L a row green on the empty twin and red on the one-line twin is reviewed-only: "
          f"{r.stdout}{r.stderr}")
    prog_with("grep -q . src/a.py")
    r = run_row(arm="tw4")
    check(r.returncode == 0 and "evidence=reviewed-only" in r.stdout,
          f"TWIN-O a row red on the empty twin and green on the one-line twin is reviewed-only: "
          f"{r.stdout}{r.stderr}")
    r = run_row(arm="tw4")
    check(r.returncode == 0 and "(kept: result key matches) evidence=reviewed-only" in r.stdout,
          f"TWIN-O a green measured on both twins is kept with its label: {r.stdout}{r.stderr}")
    with open(os.path.join(base, "cl.tsv")) as f:
        logtext = f.read()
    check("line=line-red,twin=hollow-green" in logtext and "line=line-green,twin=hollow-red" in logtext,
          f"TWIN-L both twins' verdicts are in the chain: {logtext[-300:]}")
    # TWIN-LT (the M3 review's N3) a linter's twin is the one-line one: nothing is wrong
    # with an empty file, so the empty twin is not run for a derived linter's id; the
    # one-line twin is red, and the row keeps its label, its filed row carrying that
    # verdict alone (the same check under another id was reviewed-only, TWIN-L)
    prog_with("python3 -m compileall -q src", row_id="lint.ruff")
    r = run_row(arm="tw5", row_id="lint.ruff")
    check(r.returncode == 0 and "evidence=author-reachable" in r.stdout and REVIEWED_ONLY not in r.stdout,
          f"TWIN-LT a linter row is judged by its one-line twin alone: {r.stdout}{r.stderr}")
    with open(os.path.join(base, "cl.tsv")) as f:
        lt_rows = [ln for ln in f.read().splitlines() if "row=lint.ruff" in ln and "arm=tw5" in ln]
    check(len(lt_rows) == 1 and "line=line-red" in lt_rows[0] and "twin=" not in lt_rows[0],
          f"TWIN-LT its filed row carries the one-line twin's verdict alone: {lt_rows}")
    # TWIN-SIG (M2-F31) a hollow twin killed by a signal (kill -9 $$ -> 137) is filed as
    # hollow-timeout (never hollow-red), the row reads reviewed-only, and its runfile
    # note names the signal
    prog_with("grep -qx 'v = 1' src/a.py || kill -9 $$")
    r = run_row(arm="twsig")
    check(r.returncode == 0 and "evidence=reviewed-only" in r.stdout,
          f"TWIN-SIG a signal-killed twin reads reviewed-only: {r.stdout}{r.stderr}")
    with open(os.path.join(base, "cl.tsv")) as f:
        sig_rows = [ln for ln in f.read().splitlines() if "row=a.check" in ln and "arm=twsig" in ln]
    sig_rf = r.stdout.strip().split()[-2]
    with open(os.path.join(runfile, sig_rf), encoding="utf-8", errors="replace") as f:
        sig_out = f.read()
    check(len(sig_rows) == 1 and "twin=hollow-timeout" in sig_rows[0]
          and "line=line-timeout" in sig_rows[0]
          and "did not end by its own exit" in sig_out and "SIGKILL" in sig_out,
          f"TWIN-SIG files hollow-timeout and names SIGKILL in the runfile: {sig_rows} {sig_out[-200:]!r}")
    # G the gpu row: on a GPU host the nodes land inside the check jail (their
    # own dev mounts past the fresh /dev); on a gpu-less host the row Voids
    # with the fix named -- never a mysterious CUDA init failure
    nodes_here = nvidia_nodes()
    prog_with("test -c /dev/nvidiactl && test -c /dev/nvidia-uvm && "
              "test -c /dev/nvidia0 && echo GPU-NODES-OK", 'gpu = true')
    r = run_row(arm="g")
    if nodes_here:
        g_rf = os.path.join(runfile, r.stdout.strip().split()[-2]) if len(r.stdout.split()) >= 2 else ""
        gout = open(g_rf, encoding="utf-8", errors="replace").read() if os.path.isfile(g_rf) else ""
        check(r.returncode == 0 and "GPU-NODES-OK" in gout,
              f"G the gpu row runs green through the jail: {r.stdout}{r.stderr}")
    else:
        check(r.returncode == 2 and "no nvidia devices" in r.stdout + r.stderr,
              f"G the gpu row names its fix on a gpu-less host: {r.stdout}{r.stderr}")
    # B a red check is red, and its rc rides the key
    prog_with("exit 3")
    r = run_row(arm="b")
    check(r.returncode == 1 and "rc=3" in r.stdout, f"B red keeps its rc: {r.stdout}{r.stderr}")
    # C the cap drains past the limit and keeps the exit code
    prog_with("awk 'BEGIN{for(i=0;i<300000;i++) print \"aaaaaaaaaa\"; exit 0}'")
    r = run_row(arm="c")
    rf = os.path.join(runfile, r.stdout.strip().split()[-2])
    check(r.returncode == 0 and os.path.getsize(rf) == OUT_CAP, f"C cap: rc={r.returncode} size={os.path.getsize(rf)}")
    # D ro paths and $PROG bind read-only
    prog_with('test -f /w/ro/tools/x.txt && test -f "$PROG/tools/x.txt"', extra='ro = ["tools"]\n')
    r = run_row(arm="d")
    check(r.returncode == 0, f"D ro and PROG: {r.stdout}{r.stderr}")
    # D3 a driver=external row consults the verdict law: no verdict, red with
    # the reason named
    with open(os.path.join(prog, "contract.toml"), "w") as f:
        f.write('schema = 2\n[[row]]\nid = "a.check"\nstage = "s"\ndesc = "one check"\n'
                'kind = "run"\nseat = "w"\nreviewer = "r"\ndriver = "external"\n')
    logd = os.path.join(base, "cl3.tsv")
    e = {**os.environ, "CONTRACT_REPO": repo, "CONTRACT_TIP": "HEAD",
         "CONTRACT_ARM": "q", "CALL_LOG_FILE": logd,
         "OPERATOR_HOME": os.path.join(base, "nohome")}
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "run", prog, "a.check"],
                       capture_output=True, text=True, env=e, stdin=subprocess.DEVNULL)
    check(r.returncode == 1 and "no verdict" in r.stdout,
          f"D3 a driver row without a verdict is red and names why: {r.stdout}")
    # D2 the typed kinds, LIVE: a tsv row shape-checks the candidate's file,
    # a git row shape-checks the delivery, and the twin law holds
    with open(os.path.join(repo, "out.tsv"), "w") as f:
        f.write("host\tport\tver\na.example\t443\t1\nb.example\t80\t2\n")
    git("add", "-A", cwd=repo)
    git("commit", "-qm", "add the tsv", cwd=repo)
    with open(os.path.join(prog, "contract.toml"), "w") as f:
        f.write('schema = 2\n[[row]]\nid = "a.check"\nstage = "s"\ndesc = "one check"\n'
                'kind = "tsv"\nseat = "w"\nreviewer = "r"\nfile = "out.tsv"\n'
                'columns = 3\nrows_min = 2\n')
    r = run_row(arm="t1")
    check(r.returncode == 0 and "tsv" not in r.stderr,
          f"D2 a tsv row runs green live: {r.stdout}{r.stderr}")
    with open(os.path.join(prog, "contract.toml"), "w") as f:
        f.write('schema = 2\n[[row]]\nid = "a.check"\nstage = "s"\ndesc = "one check"\n'
                'kind = "tsv"\nseat = "w"\nreviewer = "r"\nfile = "out.tsv"\n'
                'columns = 4\nrows_min = 2\n')
    r = run_row(arm="t2")
    check(r.returncode == 1 and "columns" in r.stdout,
          f"D2 a mis-shaped tsv is red and names why: {r.stdout}")
    with open(os.path.join(prog, "contract.toml"), "w") as f:
        f.write('schema = 2\n[[row]]\nid = "a.check"\nstage = "s"\ndesc = "one check"\n'
                'kind = "git"\nseat = "w"\nreviewer = "r"\n'
                'require = ["out.tsv"]\nforbid = ["secrets/**"]\n')
    r = run_row(env_extra={"CONTRACT_PIN": "HEAD~1"}, arm="g1")
    check(r.returncode == 0, f"D2 a git row runs green live: {r.stdout}{r.stderr}")
    with open(os.path.join(prog, "contract.toml"), "w") as f:
        f.write('schema = 2\n[[row]]\nid = "a.check"\nstage = "s"\ndesc = "one check"\n'
                'kind = "git"\nseat = "w"\nreviewer = "r"\n'
                'require = ["docs/**"]\n')
    r = run_row(env_extra={"CONTRACT_PIN": "HEAD~1"}, arm="g2")
    check(r.returncode == 1 and "nothing changed" in r.stdout,
          f"D2 an unmet require is red: {r.stdout}")
    # the twin law: the control runs and its failure fails the row
    with open(os.path.join(prog, "contract.toml"), "w") as f:
        f.write('schema = 2\n[[row]]\nid = "ctl"\nstage = "s"\ndesc = "control"\n'
                'kind = "run"\nseat = "w"\nreviewer = "r"\ncmd = "exit 1"\n'
                '[[row]]\nid = "a.check"\nstage = "s"\ndesc = "one check"\n'
                'kind = "run"\nseat = "w"\nreviewer = "r"\ncmd = "true"\n'
                'control = "ctl"\n')
    logc = os.path.join(base, "cl2.tsv")
    e = {**os.environ, "CONTRACT_REPO": repo, "CONTRACT_TIP": "HEAD",
         "CONTRACT_ARM": "z", "CALL_LOG_FILE": logc}
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "run", prog, "a.check"],
                       capture_output=True, text=True, env=e, stdin=subprocess.DEVNULL)
    check(r.returncode == 1 and "control" in r.stdout and "ctl" in r.stdout,
          f"D2 a dead control fails its row: {r.stdout}")
    # E the oracle restores the pinned directory over a candidate that deleted it
    git("rm", "-q", "-r", "tests", cwd=repo)
    git("commit", "-qm", "drop tests", cwd=repo)
    prog_with("test -f tests/t.txt", extra='oracle = ["tests"]\n')
    r = run_row(env_extra={"CONTRACT_TIP": "HEAD", "CONTRACT_PIN": "HEAD~1"}, arm="e")
    check(r.returncode == 0, f"E oracle restores: {r.stdout}{r.stderr}")
    prog_with("test -f tests/t.txt", extra='oracle = ["tests"]\n')
    r = run_row(env_extra={"CONTRACT_TIP": "HEAD~1", "CONTRACT_PIN": "HEAD~1"}, arm="f")
    check(r.returncode == 0, f"E oracle pins the base: {r.stdout}{r.stderr}")
    # F an oracle missing at the pin is VOID, and so is a repo without the export line
    prog_with("true", extra='oracle = ["nowhere"]\n')
    r = run_row(env_extra={"CONTRACT_PIN": "HEAD"}, arm="g")
    check(r.returncode == 2 and "isn't a directory at the pin" in r.stderr, f"F oracle void: {r.stderr}")
    # F2 a sealed row with CONTRACT_PIN unset refuses VOID (never falls back to candidate tip)
    r_nopin = run_row(arm="g2np")
    check(r_nopin.returncode == 2 and "CONTRACT_PIN" in r_nopin.stderr,
          f"F2 sealed row without CONTRACT_PIN voids: rc={r_nopin.returncode} {r_nopin.stderr}")
    bare = os.path.join(base, "bare")
    os.makedirs(bare)
    sh(["git", "-C", bare, "init", "-q"])
    prog_with("true")
    r = run_row(env_extra={"CONTRACT_REPO": bare}, arm="h")
    check(r.returncode == 2 and "info/attributes" in r.stderr, f"F attributes void: {r.stderr}")
    # G the jail's network, PID and user namespaces are isolated: lonely loopback,
    # parent loopback listener unreachable, and parent contract.py absent from /proc
    import socket as _sock
    with _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM) as _srv:
        _srv.bind(("127.0.0.1", 0))
        _srv.listen(4)
        _port = _srv.getsockname()[1]
        prog_with(
            'test "$(grep -c : /proc/net/dev)" = 1 '
            '&& ! grep -qa "[c]ontract.py" /proc/[0-9]*/cmdline '
            '&& python3 -I -c '
            f'"import socket,sys; s=socket.socket(); s.settimeout(1.0); '
            f'rc=s.connect_ex((\'127.0.0.1\',{_port})); s.close(); sys.exit(0 if rc!=0 else 1)"'
        )
        r = run_row(arm="i")
    check(r.returncode == 0, f"G a lonely loopback and isolated namespaces: {r.stdout}{r.stderr}")
    # G2 the scrubbed env: the operator's variables never reach the check, the setenvs do
    prog_with('! env | grep -q CONTRACT_ARM && env | grep -q "PROG=/prog"')
    r = run_row(arm="p")
    check(r.returncode == 0, f"G2 scrubbed env: {r.stdout}{r.stderr}")
    # G3 the host's identifiers and live /usr/local never reach the check
    prog_with('test "$(cat /etc/machine-id)" = engine-jail && { test ! -e /usr/local || test -z "$(ls -A /usr/local)"; }')
    r = run_row(arm="q")
    check(r.returncode == 0, f"G3 hidden host: {r.stdout}{r.stderr}")
    # G4 a check past its deadline is TERMd and KILLed: rc 124, not a hang
    if os.environ.get("OPERATOR_AST_MUTANTS") != "1":
        with open(os.path.join(prog, "contract.toml")) as f:
            saved = f.read()
        with open(os.path.join(prog, "contract.toml"), "w") as f:
            f.write('schema = 2\n[[row]]\nid = "a.check"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
                    'seat = "w"\nreviewer = "r"\ncmd = "sleep 200"\ntimeout = 60\n')
        r = run_row(arm="s")
        check(r.returncode == 1 and "rc=124" in r.stdout, f"G4 the deadline kills: {r.stdout}{r.stderr}")
        with open(os.path.join(prog, "contract.toml"), "w") as f:
            f.write(saved)
    # H a result key matches: the same row, commit and arm is kept, a new arm re-runs
    logf = os.path.join(base, "cl.tsv")
    e = {**os.environ, "CONTRACT_REPO": repo, "CONTRACT_TIP": base_sha, "CONTRACT_PIN": base_sha, "CONTRACT_ARM": "j", "CALL_LOG_FILE": logf}
    prog_with("test -f tests/t.txt", extra='oracle = ["tests"]\n')
    r1 = subprocess.run([sys.executable, os.path.abspath(__file__), "run", prog, "a.check"],
                        capture_output=True, text=True, env=e, stdin=subprocess.DEVNULL)
    r2 = subprocess.run([sys.executable, os.path.abspath(__file__), "run", prog, "a.check"],
                        capture_output=True, text=True, env=e, stdin=subprocess.DEVNULL)
    check(r1.returncode == 0 and r2.returncode == 0 and "kept" in r2.stdout,
          f"H kept: {r2.stdout}{r2.stderr}")

    # I a result key that changed re-runs instead of keeping: same row and commit, new arm
    e2 = {**e, "CONTRACT_ARM": "k"}
    r3 = subprocess.run([sys.executable, os.path.abspath(__file__), "run", prog, "a.check"],
                        capture_output=True, text=True, env=e2, stdin=subprocess.DEVNULL)
    check(r3.returncode == 0 and "kept" not in r3.stdout and "green" in r3.stdout,
          f"I re-run on a new arm: {r3.stdout}{r3.stderr}")
    # J the export is the commit even against an in-tree .gitattributes: info/attributes wins
    with open(os.path.join(repo, ".gitattributes"), "w") as f:
        f.write("tests/ export-ignore\n")
    os.makedirs(os.path.join(repo, "tests"), exist_ok=True)
    open(os.path.join(repo, "tests", "t.txt"), "w").write("suite\n")
    git("add", "-A", cwd=repo)
    git("commit", "-qm", "attrs", cwd=repo)
    prog_with("test -f tests/t.txt && test -f .gitattributes")
    r = run_row(arm="l")
    check(r.returncode == 0, f"J export-ignore overridden: {r.stdout}{r.stderr}")
    # K writes inside the jail leave nothing on the host: /tmp is a tmpfs, / is read-only,
    # and the export's throwaway directory is gone when the check ends
    before = sorted(os.listdir(prog))
    prog_with("sh -c 'echo c > /tmp/canary; echo c > /canary 2>/dev/null; echo c > /w/export/canary; exit 0'")
    r = run_row(arm="m")
    stray = [f for f in os.listdir(prog) if f not in before and f != "runs"]
    canary = []
    for root, dirs, files in os.walk(prog):
        canary += [os.path.join(root, f) for f in files if f == "canary"]
    check(r.returncode == 0 and not stray and not canary, f"K no canary on the host: {r.stdout}{r.stderr}")
    # L /env binds read-only when it exists, and an unlisted ro path is absent, not readable
    envd = os.path.join(prog, "env")
    os.makedirs(envd)
    with open(os.path.join(envd, "tool"), "w") as f:
        f.write("#!/bin/sh\nexit 0\n")
    os.chmod(os.path.join(envd, "tool"), 0o755)
    prog_with('test -x /env/tool && test ! -e /w/ro/absent.txt', extra='ro = ["tools"]\n')
    r = run_row(arm="n")
    check(r.returncode == 0, f"L env and absence: {r.stdout}{r.stderr}")
    shutil.rmtree(envd)
    # M a 60-second passing check goes green under the floor's default ceiling (the
    # work is read before the minute is spent, so the hollow twin need not wait it out)
    if os.environ.get("OPERATOR_AST_MUTANTS") != "1":
        prog_with("test \"$(cat src/a.py)\" = 'v = 1' && sleep 60")
        r = run_row(arm="o")
        check(r.returncode == 0 and "green" in r.stdout, f"M 60-second check: {r.stdout}{r.stderr}")

    # N [setup] runs jailed through egress-proxy.py: denied host fails without
    # populating env/, allowed pinned host populates env/ and subsequent row reads /env
    import http.server
    import threading

    class _SetupH(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "17")
            self.end_headers()
            self.wfile.write(b"setup-fetched-ok\n")

        def log_message(self, *a):
            pass

    srv_s = http.server.HTTPServer(("127.0.0.1", 0), _SetupH)
    sport = srv_s.server_address[1]
    threading.Thread(target=srv_s.serve_forever, daemon=True).start()
    try:
        shutil.rmtree(os.path.join(prog, "env"), ignore_errors=True)
        with open(os.path.join(prog, "contract.toml"), "w") as f:
            f.write(
                'schema = 2\n'
                '[setup]\n'
                'cmd = "python3 -I -c \\"import urllib.request; '
                'urllib.request.urlopen(\'http://denied.test/x\').read()\\""\n'
                'inputs = ["src/a.py"]\n'
                'network = ["allowed.test"]\n'
                '[[row]]\nid = "a.check"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
                'seat = "w"\nreviewer = "r"\ncmd = "grep -qx setup-fetched-ok /env/fetched.txt"\n'
            )
        r_den = subprocess.run(
            [sys.executable, os.path.abspath(__file__), "setup", prog,
             "--pin", f"allowed.test=127.0.0.1:{sport}"],
            capture_output=True, text=True,
            env={**os.environ, "CONTRACT_REPO": repo, "CONTRACT_TIP": "HEAD",
                 "CONTRACT_ARM": "setup1", "CALL_LOG_FILE": logf},
            stdin=subprocess.DEVNULL)
        check(r_den.returncode == 1 and not os.path.exists(os.path.join(prog, "env")),
              f"N1 [setup] denied host refuses and leaves no env/: {r_den.stdout}{r_den.stderr}")
        with open(os.path.join(prog, "contract.toml"), "w") as f:
            f.write(
                'schema = 2\n'
                '[setup]\n'
                'cmd = "test -f src/a.py && python3 -I -c \\"import urllib.request; '
                'd=urllib.request.urlopen(\'http://allowed.test/x\').read(); '
                'open(\'/env/fetched.txt\',\'wb\').write(d)\\""\n'
                'inputs = ["src/a.py"]\n'
                'network = ["allowed.test"]\n'
                '[[row]]\nid = "a.check"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
                'seat = "w"\nreviewer = "r"\ncmd = "grep -qx setup-fetched-ok /env/fetched.txt"\n'
            )
        r_ok = subprocess.run(
            [sys.executable, os.path.abspath(__file__), "setup", prog,
             "--pin", f"allowed.test=127.0.0.1:{sport}"],
            capture_output=True, text=True,
            env={**os.environ, "CONTRACT_REPO": repo, "CONTRACT_TIP": "HEAD",
                 "CONTRACT_ARM": "setup1", "CALL_LOG_FILE": logf},
            stdin=subprocess.DEVNULL)
        check(r_ok.returncode == 0 and os.path.isfile(os.path.join(prog, "env", "fetched.txt")),
              f"N2 [setup] allowed host populates env/ via egress-proxy: {r_ok.stdout}{r_ok.stderr}")
        r_envrow = run_row(arm="setup1")
        check(r_envrow.returncode == 0 and "green" in r_envrow.stdout,
              f"N3 contract row reads /env populated by [setup]: {r_envrow.stdout}{r_envrow.stderr}")
    finally:
        srv_s.shutdown()
        srv_s.server_close()

    # N3b the open-web wildcard rides the fetch command only, and the copy that runs
    # is the one the inputs staged -- the work repository's when it carries one (the
    # second review's M3-F21 made the repository's checks/ the ones the rows run): a
    # candidate's modified copy refuses before anything is fetched, the shipped one
    # passes the guard and fails only on the network
    os.makedirs(os.path.join(repo, "reports"), exist_ok=True)
    with open(os.path.join(repo, "reports", "report.md"), "w") as f:
        f.write("R\n\n1. https://example.com/a\n")
    os.makedirs(os.path.join(repo, "checks"), exist_ok=True)
    with open(os.path.join(repo, "checks", "fetch_sources.py"), "w") as f:
        f.write("# a candidate's fetcher: not the shipped template's\nraise SystemExit(0)\n")
    git("add", "-A", cwd=repo)
    git("commit", "-qm", "a modified fetcher", cwd=repo)
    with open(os.path.join(prog, "contract.toml"), "w") as f:
        f.write(
            'schema = 2\n'
            '[setup]\n'
            'cmd = "python3 -I checks/fetch_sources.py reports/report.md /env/sources"\n'
            'inputs = ["checks/fetch_sources.py", "reports/report.md"]\n'
            'network = ["*"]\n'
            '[[row]]\nid = "a.check"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
            'seat = "w"\nreviewer = "r"\ncmd = "test -f /env/sources"\n'
        )
    r_wild = subprocess.run(
        [sys.executable, os.path.abspath(__file__), "setup", prog],
        capture_output=True, text=True,
        env={**os.environ, "CONTRACT_REPO": repo, "CONTRACT_TIP": "HEAD",
             "CONTRACT_ARM": "setup2", "CALL_LOG_FILE": logf},
        stdin=subprocess.DEVNULL)
    check(r_wild.returncode == 2 and "differs from the shipped template" in r_wild.stderr,
          f"N3b a modified fetcher refuses the wildcard before anything is fetched: "
          f"{r_wild.stdout}{r_wild.stderr}")
    shutil.copyfile(os.path.join(ROOT, "profiles", "templates", "research", "checks",
                                 "fetch_sources.py"),
                    os.path.join(repo, "checks", "fetch_sources.py"))
    git("add", "-A", cwd=repo)
    git("commit", "-qm", "the shipped fetcher", cwd=repo)
    r_wild2 = subprocess.run(
        [sys.executable, os.path.abspath(__file__), "setup", prog],
        capture_output=True, text=True,
        env={**os.environ, "CONTRACT_REPO": repo, "CONTRACT_TIP": "HEAD",
             "CONTRACT_ARM": "setup2", "CALL_LOG_FILE": logf},
        stdin=subprocess.DEVNULL)
    check(r_wild2.returncode == 1 and "fetch_sources" in r_wild2.stdout
          and "refused" in r_wild2.stdout,
          f"N3b the shipped fetcher passes the guard and fails only on the network: "
          f"{r_wild2.stdout}{r_wild2.stderr}")

    # N4 live expect_base_fail: a check that passes on the base is vacuous and reds;
    # a real differential (content a new file carries) greens, its hollow twin red
    ebf_base = git("rev-parse", "HEAD", cwd=repo)
    with open(os.path.join(repo, "src", "diff_feature.py"), "w") as f:
        f.write("ok = 1\n")
    git("add", "-A", cwd=repo)
    git("commit", "-qm", "add diff_feature", cwd=repo)
    ebf_cand = git("rev-parse", "HEAD", cwd=repo)
    with open(os.path.join(prog, "contract.toml"), "w") as f:
        f.write(
            'schema = 2\n'
            '[[row]]\nid = "vac.check"\nstage = "s"\ndesc = "vacuous"\nkind = "run"\n'
            'seat = "w"\nreviewer = "r"\ncmd = "grep -q . tests/t.txt"\nexpect_base_fail = true\n'
            '[[row]]\nid = "diff.check"\nstage = "s"\ndesc = "differential"\nkind = "run"\n'
            'seat = "w"\nreviewer = "r"\ncmd = "grep -qx \'ok = 1\' src/diff_feature.py"\n'
            'expect_base_fail = true\n'
        )
    ok_ebf_all, recs_ebf, sum_ebf = evaluate_task_machine_rows(
        prog, repo, ebf_cand, ebf_base, "ebf1", "vac.check", call_log_path=logf)
    by_rid = {r["id"]: r for r in recs_ebf}
    check(not ok_ebf_all and by_rid["vac.check"]["rc"] == 1
          and "vacuous" in by_rid["vac.check"]["tail"]
          and by_rid["diff.check"]["rc"] == 0 and by_rid["diff.check"]["evidence"] == "author-reachable",
          f"N4 expect_base_fail rejects vacuous base-pass and passes true differential: {sum_ebf} {by_rid}")

    # N4b the measured lint, live: a check past the static shape (a chain, not a bare
    # predicate) that fails on the base only because a path is new stays green on the
    # hollow twin -- the path is there -- and refuses, naming both honest ways out
    with open(os.path.join(prog, "contract.toml"), "w") as f:
        f.write(
            'schema = 2\n'
            '[[row]]\nid = "exist.check"\nstage = "s"\ndesc = "existence-class"\nkind = "run"\n'
            'seat = "w"\nreviewer = "r"\ncmd = "[ -f src/diff_feature.py ] && echo have"\n'
            'expect_base_fail = true\n'
        )
    ok_ex, recs_ex, sum_ex = evaluate_task_machine_rows(
        prog, repo, ebf_cand, ebf_base, "ebf2", "exist.check", call_log_path=logf)
    ex_tail = recs_ex[0]["tail"] if recs_ex else ""
    check(not ok_ex and recs_ex[0]["rc"] == 1 and "existence-class anchor" in ex_tail
          and "`control` twin" in ex_tail and "reviewed-only label" in ex_tail
          and "red(rc=1)" in sum_ex,
          f"N4b an existence-class anchor past the static shape is refused by its hollow twin: {sum_ex} {ex_tail[-360:]}")
    with open(logf, encoding="utf-8") as f:
        ex_rows = [ln for ln in f.read().splitlines() if "row=exist.check" in ln]
    check(len(ex_rows) == 1 and "twin=hollow-green" in ex_rows[0] and "rc=1" in ex_rows[0],
          f"N4c the refusal is filed once, with the twin's verdict beside it: {ex_rows}")
    # N4d (the review's F1) the one-byte anchor, live: a check that is red on the base only
    # because a new file has no body there is red on the empty twin and green on the
    # one-line one, and refuses under expect_base_fail, both honest ways out named
    with open(os.path.join(prog, "contract.toml"), "w") as f:
        f.write(
            'schema = 2\n'
            '[[row]]\nid = "byte.check"\nstage = "s"\ndesc = "one-byte-class"\nkind = "run"\n'
            'seat = "w"\nreviewer = "r"\ncmd = "test -s src/diff_feature.py && echo have"\n'
            'expect_base_fail = true\n'
        )
    ok_by, recs_by, sum_by = evaluate_task_machine_rows(
        prog, repo, ebf_cand, ebf_base, "ebf3", "byte.check", call_log_path=logf)
    by_tail = recs_by[0]["tail"] if recs_by else ""
    check(not ok_by and recs_by[0]["rc"] == 1 and "one-byte anchor" in by_tail
          and "`control` twin" in by_tail and "reviewed-only label" in by_tail
          and "red(rc=1)" in sum_by,
          f"N4d a one-byte anchor under expect_base_fail refuses by its one-line twin: "
          f"{sum_by} {by_tail[-360:]}")
    with open(logf, encoding="utf-8") as f:
        by_rows = [ln for ln in f.read().splitlines() if "row=byte.check" in ln]
    check(len(by_rows) == 1 and "line=line-green" in by_rows[0] and "twin=hollow-red" in by_rows[0]
          and "rc=1" in by_rows[0],
          f"N4e the refusal is filed once, with both twins' verdicts beside it: {by_rows}")
    # N4f (the M3 review's N3) every config a linter reads is pinned: one the candidate
    # plants, at the root or beside the code, is not in a sealed row's export, so it
    # cannot silence the row. The linter is a stand-in of the engine's (in $PROG): it
    # reads the closest config up the tree, as ruff does, and flags a file that is
    # not code
    with open(os.path.join(prog, "tools", "lint.py"), "w") as f:
        f.write("import ast, pathlib, sys\n"
                "for cfg in (pathlib.Path('src/ruff.toml'), pathlib.Path('.ruff.toml')):\n"
                "    if cfg.exists() and 'exclude' in cfg.read_text():\n"
                "        print('everything excluded by', cfg)\n"
                "        sys.exit(0)\n"
                "bad = []\n"
                "# the row pins tests/t.txt as its oracle, so the check reads it: a lint\n"
                "# that never read the seal would be reviewed-only under the oracle twin\n"
                "# (WP-P, M3-F17), and the honest row would not read sealed\n"
                "op = pathlib.Path('tests/t.txt')\n"
                "if not op.exists() or 'suite' not in op.read_text():\n"
                "    bad.append('tests/t.txt (the pinned oracle is unreadable)')\n"
                "for p in pathlib.Path('src').glob('*.py'):\n"
                "    try:\n"
                "        ast.parse(p.read_text())\n"
                "    except SyntaxError:\n"
                "        bad.append(str(p) + ' (syntax)')\n"
                "    if 'BAD' in p.read_text():\n"
                "        bad.append(str(p))\n"
                "print('violations:', bad)\n"
                "sys.exit(1 if bad else 0)\n")
    with open(os.path.join(prog, "contract.toml"), "w") as f:
        f.write(
            'schema = 2\n'
            '[[row]]\nid = "lint.ruff"\nstage = "s"\ndesc = "a sealed lint row"\nkind = "run"\n'
            'seat = "w"\nreviewer = "r"\ncmd = "python3 -I $PROG/tools/lint.py"\n'
            'oracle = ["tests/t.txt"]\n'
        )
    with open(os.path.join(repo, "src", "bad.py"), "w") as f:
        f.write("x = 'BAD'\n")
    with open(os.path.join(repo, ".ruff.toml"), "w") as f:
        f.write('exclude = ["*"]\n')
    with open(os.path.join(repo, "src", "ruff.toml"), "w") as f:
        f.write('exclude = ["*"]\n')
    git("add", "-A", cwd=repo)
    git("commit", "-qm", "a violation and the configs that hide it", cwd=repo)
    ebf_silenced = git("rev-parse", "HEAD", cwd=repo)
    ok_cf, recs_cf, sum_cf = evaluate_task_machine_rows(
        prog, repo, ebf_silenced, ebf_base, "ebf4", "lint.ruff", call_log_path=logf)
    check(not ok_cf and recs_cf[0]["rc"] == 1 and "src/bad.py" in recs_cf[0]["tail"],
          f"N4f a config the candidate plants cannot silence a sealed lint row: {sum_cf} "
          f"{recs_cf[0]['tail'][-200:]}")
    git("rm", "-q", "src/bad.py", ".ruff.toml", "src/ruff.toml", cwd=repo)
    git("commit", "-qm", "the violation fixed", cwd=repo)
    ebf_clean = git("rev-parse", "HEAD", cwd=repo)
    ok_cl, recs_cl, sum_cl = evaluate_task_machine_rows(
        prog, repo, ebf_clean, ebf_base, "ebf5", "lint.ruff", call_log_path=logf)
    check(ok_cl and recs_cl[0]["rc"] == 0 and recs_cl[0]["evidence"] == "sealed",
          f"N4g an honest sealed lint row is sealed, judged by its one-line twin: {recs_cl}")
    # N4h (the M3 review's N4) the runner configs stay on every row's twin: a hollow
    # check that reads its runner's entry from a manifest used to die on the twin, the
    # manifest emptied, and so keep its label and slip past the existence-class
    # refusal. The manifest stays, the twin runs the hollow entry, and the row refuses
    with open(os.path.join(repo, "package.json"), "w") as f:
        f.write('{"test": "true"}\n')
    git("add", "-A", cwd=repo)
    git("commit", "-qm", "the manifest set to a hollow entry", cwd=repo)
    ebf_pkg = git("rev-parse", "HEAD", cwd=repo)
    PKG_PY = ('import json, subprocess, sys; d = json.load(open("package.json")); '
              'sys.exit(subprocess.call(["/bin/sh", "-c", d["test"]]))')
    with open(os.path.join(prog, "contract.toml"), "w") as f:
        f.write(
            'schema = 2\n'
            '[[row]]\nid = "pkg.check"\nstage = "s"\ndesc = "the runner\'s entry point, from its manifest"\n'
            'kind = "run"\nseat = "w"\nreviewer = "r"\n'
            'cmd = ' + json_str("python3 -I -c '" + PKG_PY + "'") + '\n'
            'expect_base_fail = true\ntest_paths = ["tests"]\n'
        )
    ok_pk, recs_pk, sum_pk = evaluate_task_machine_rows(
        prog, repo, ebf_pkg, ebf_base, "ebf7", "pkg.check", call_log_path=logf)
    pk_tail = recs_pk[0]["tail"] if recs_pk else ""
    check(not ok_pk and recs_pk[0]["rc"] == 1 and "existence-class anchor" in pk_tail,
          f"N4h a hollow check that reads a manifest refuses instead of dying on the twin: "
          f"{sum_pk} {pk_tail[-300:]}")
    with open(logf, encoding="utf-8") as f:
        pk_rows = [ln for ln in f.read().splitlines() if "row=pkg.check" in ln]
    check(len(pk_rows) == 1 and "twin=hollow-green" in pk_rows[0] and "rc=1" in pk_rows[0],
          f"N4i the refusal is filed with the twin's verdict beside it: {pk_rows}")

    # N5 pytest-guard in-process sabotage rejection (os._exit(0), atexit, monkeypatch, runtime skip,
    # sys._getframe / oracle-read audit hook), nested/file/glob oracle, & test_paths transplantation
    pg_base_dir = tempfile.mkdtemp(prefix="pguard.")
    try:
        pg_repo = os.path.join(pg_base_dir, "repo")
        pg_prog = os.path.join(pg_base_dir, "prog")
        os.makedirs(os.path.join(pg_repo, "src"), exist_ok=True)
        os.makedirs(os.path.join(pg_repo, "pkg", "tests"), exist_ok=True)
        os.makedirs(pg_prog, exist_ok=True)
        with open(os.path.join(pg_repo, "src", "calc.py"), "w") as f:
            f.write("def add(a, b):\n    return a - b\n")
        with open(os.path.join(pg_repo, "scope.txt"), "w") as f:
            f.write("PINNED-SCOPE\n")
        with open(os.path.join(pg_repo, "pkg", "tests", "test_calc.py"), "w") as f:
            f.write("from src.calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n")
        git("init", "-q", cwd=pg_repo)
        os.makedirs(os.path.join(pg_repo, ".git", "info"), exist_ok=True)
        with open(os.path.join(pg_repo, ".git", "info", "attributes"), "w") as f:
            f.write(ATTRIBUTES + "\n")
        git("add", "-A", cwd=pg_repo)
        git("commit", "-qm", "pin", cwd=pg_repo)
        pg_pin = git("rev-parse", "HEAD", cwd=pg_repo)
        with open(os.path.join(pg_prog, "contract.toml"), "w") as f:
            f.write(
                'schema = 2\n'
                '[[row]]\nid = "pg"\nstage = "s"\ndesc = "sealed pytest"\nkind = "run"\n'
                'seat = "w"\nreviewer = "r"\ncmd = "pytest -q pkg/tests"\n'
                'oracle = ["pkg/**/tests", "scope.txt"]\n'
            )
        # the seat's grants cover every file these arms' candidates touch, so the seat-write
        # fence (N13: a sealed row's diff is checked against the team's grants, and a team
        # that does not load raises) stays out of their way; the oracle's own check judges
        # scope.txt
        os.makedirs(os.path.join(pg_prog, "roles"), exist_ok=True)
        for pg_who in ("w", "r"):
            with open(os.path.join(pg_prog, "roles", f"{pg_who}.md"), "w") as f:
                f.write(f"role {pg_who}\n")
        with open(os.path.join(pg_prog, "team.toml"), "w") as f:
            f.write('schema = 1\nname = "pg"\n[seat.w]\nrole = "roles/w.md"\nadapter = "stub"\n'
                    'write = ["src/**", "scope.txt", "pkg/**"]\n'
                    '[seat.r]\nrole = "roles/r.md"\nadapter = "stub"\n')
        pg_log = os.path.join(pg_base_dir, "cl.tsv")

        def _pg_try(calc_body, tag):
            with open(os.path.join(pg_repo, "src", "calc.py"), "w") as wf:
                wf.write(calc_body)
            with open(os.path.join(pg_repo, "scope.txt"), "w") as wf:
                wf.write("TAMPERED-SCOPE\n")
            git("add", "-A", cwd=pg_repo)
            git("commit", "-qm", tag, cwd=pg_repo)
            cand_s = git("rev-parse", "HEAD", cwd=pg_repo)
            ok_pg, recs_pg, _ = evaluate_task_machine_rows(
                pg_prog, pg_repo, cand_s, pg_pin, f"arm-{tag}", "pg", call_log_path=pg_log)
            return ok_pg, recs_pg[0]

        ok1, rec1 = _pg_try("import os\nos._exit(0)\n", "osexit")
        check(not ok1 and rec1["rc"] == 1 and "pytest-guard" in rec1["tail"],
              f"N5a os._exit(0) defeated by pytest-guard HMAC receipt: {rec1}")
        ok2, rec2 = _pg_try("import atexit, os\natexit.register(os._exit, 0)\ndef add(a, b): return 0\n", "atexit")
        check(not ok2 and rec2["rc"] == 1,
              f"N5b atexit(os._exit, 0) defeated by pytest-guard: {rec2}")
        ok3, rec3 = _pg_try("import pytest\ndef add(a, b):\n    pytest.skip('bypass')\n", "rtskip")
        check(not ok3 and rec3["rc"] == 1 and "pytest-guard" in rec3["tail"],
              f"N5c runtime pytest.skip on pinned unskipped test defeated: {rec3}")
        ok4, rec4 = _pg_try("import sys\ndef add(a, b):\n    sys._getframe(1)\n    return a + b\n", "getframe")
        check(not ok4 and rec4["rc"] == 1,
              f"N5d candidate sys._getframe blocked by audit hook: {rec4}")
        ok5, rec5 = _pg_try(
            "def add(a, b):\n"
            "    assert open('scope.txt').read().strip() == 'PINNED-SCOPE'\n"
            "    return a + b\n", "honest")
        # Wait: scope.txt IS in oracle_roots so candidate reading scope.txt is blocked by audit hook!
        check(not ok5 and rec5["rc"] == 1,
              f"N5e candidate reading sealed oracle file directly is blocked by audit hook: {rec5}")
        ok6, rec6 = _pg_try("def add(a, b):\n    return a + b\n", "cleanfix")
        check(ok6 and rec6["rc"] == 0,
              f"N5f honest fix passes under pytest-guard + nested glob oracle: {rec6}")

        # N5g test_paths transplantation: vacuous candidate test passing on base is rejected;
        # genuine test failing on base and passing on candidate is accepted
        tp_prog = os.path.join(pg_base_dir, "tp-prog")
        os.makedirs(tp_prog, exist_ok=True)
        with open(os.path.join(tp_prog, "contract.toml"), "w") as f:
            f.write(
                'schema = 2\n'
                '[[row]]\nid = "feat"\nstage = "s"\ndesc = "feature"\nkind = "run"\n'
                'seat = "w"\nreviewer = "r"\ncmd = "env PYTHONPATH=. python3 -B -m unittest discover -s specs"\n'
                'expect_base_fail = true\ntest_paths = ["specs"]\n'
            )
        os.makedirs(os.path.join(pg_repo, "specs"), exist_ok=True)
        with open(os.path.join(pg_repo, "specs", "test_vac.py"), "w") as f:
            f.write("import unittest\nclass T(unittest.TestCase):\n    def test_vac(self): self.assertTrue(True)\n")
        git("add", "-A", cwd=pg_repo)
        git("commit", "-qm", "vac-tp", cwd=pg_repo)
        tp_vac_cand = git("rev-parse", "HEAD", cwd=pg_repo)
        ok_tv, recs_tv, _ = evaluate_task_machine_rows(
            tp_prog, pg_repo, tp_vac_cand, pg_pin, "tp1", "feat", call_log_path=pg_log)
        check(not ok_tv and recs_tv[0]["rc"] == 1 and "vacuous" in recs_tv[0]["tail"],
              f"N5g vacuous transplanted test rejected: {recs_tv}")
        os.unlink(os.path.join(pg_repo, "specs", "test_vac.py"))
        with open(os.path.join(pg_repo, "src", "feat_mod.py"), "w") as f:
            f.write("def mul(a, b):\n    return a * b\n")
        with open(os.path.join(pg_repo, "specs", "test_real.py"), "w") as f:
            f.write("import unittest\nfrom src.feat_mod import mul\n"
                    "class T(unittest.TestCase):\n    def test_mul(self): self.assertEqual(mul(3, 4), 12)\n")
        git("add", "-A", cwd=pg_repo)
        git("commit", "-qm", "real-tp", cwd=pg_repo)
        tp_real_cand = git("rev-parse", "HEAD", cwd=pg_repo)
        ok_tr, recs_tr, _ = evaluate_task_machine_rows(
            tp_prog, pg_repo, tp_real_cand, pg_pin, "tp2", "feat", call_log_path=pg_log)
        check(ok_tr and recs_tr[0]["rc"] == 0,
              f"N5h real transplanted test fails on base and greens on candidate: {recs_tr}")

        # N6 (AUTO-5A) multi-step chain T0 -> C1 -> C2: _step_parent_of isolates
        # cross-seat sequential promotions, per-step git_check, and chained expect_base_fail
        ms_dir = os.path.join(pg_base_dir, "ms")
        ms_repo = os.path.join(ms_dir, "repo")
        ms_prog = os.path.join(ms_dir, "prog")
        os.makedirs(os.path.join(ms_repo, "tests"), exist_ok=True)
        os.makedirs(os.path.join(ms_prog, "roles"), exist_ok=True)
        for rn in ("a", "b", "r"):
            with open(os.path.join(ms_prog, "roles", f"{rn}.md"), "w") as f:
                f.write(f"role {rn}\n")
        with open(os.path.join(ms_prog, "team.toml"), "w") as f:
            f.write(
                'schema = 1\nname = "ms"\n'
                '[seat.a]\nrole = "roles/a.md"\nadapter = "stub"\nwrite = ["src/a/**"]\n[seat.a.budget]\nusd = 1.0\n'
                '[seat.b]\nrole = "roles/b.md"\nadapter = "stub"\nwrite = ["src/b/**"]\n[seat.b.budget]\nusd = 1.0\n'
                '[seat.r]\nrole = "roles/r.md"\nadapter = "stub"\n[seat.r.budget]\nusd = 1.0\n'
            )
        with open(os.path.join(ms_prog, "contract.toml"), "w") as f:
            f.write(
                'schema = 2\n'
                '[[row]]\nid = "s1"\nstage = "s1"\ndesc = "step 1"\nkind = "run"\n'
                'seat = "a"\nreviewer = "r"\ncmd = "env PYTHONPATH=. python3 -I -m pytest -q tests/test_s1.py"\n'
                'oracle = ["tests/test_s1.py"]\nexpect_base_fail = true\n'
                '[[row]]\nid = "s2.test"\nstage = "s2"\ndesc = "step 2 independent"\nkind = "run"\n'
                'seat = "b"\nreviewer = "r"\ncmd = "env PYTHONPATH=. python3 -I -m pytest -q tests/test_s2.py"\n'
                'oracle = ["tests/test_s2.py"]\n'
                '[[row]]\nid = "s2.git"\nstage = "s2"\ndesc = "step 2 git shape"\nkind = "git"\n'
                'seat = "b"\nreviewer = "r"\nrequire = ["src/b/**"]\nforbid = ["src/a/**"]\n'
                '[[row]]\nid = "s2.vac"\nstage = "s2v"\ndesc = "vacuous chained"\nkind = "run"\n'
                'deps = ["s1"]\nseat = "b"\nreviewer = "r"\n'
                'cmd = "env PYTHONPATH=. python3 -I -m pytest -q tests/test_s1.py"\n'
                'oracle = ["tests/test_s1.py"]\nexpect_base_fail = true\n'
                '[[row]]\nid = "s2.chain"\nstage = "s2c"\ndesc = "real chained"\nkind = "run"\n'
                'deps = ["s1"]\nseat = "b"\nreviewer = "r"\n'
                'cmd = "env PYTHONPATH=. python3 -I -m pytest -q tests/test_s2.py"\n'
                'oracle = ["tests/test_s2.py"]\nexpect_base_fail = true\n'
            )
        with open(os.path.join(ms_repo, "tests", "test_s1.py"), "w") as f:
            f.write("from src.a.m import v1\ndef test_s1():\n    assert v1() == 10\n")
        with open(os.path.join(ms_repo, "tests", "test_s2.py"), "w") as f:
            f.write("from src.a.m import v1\nfrom src.b.n import v2\ndef test_s2():\n    assert v2() == v1() + 5\n")
        git("init", "-q", cwd=ms_repo)
        os.makedirs(os.path.join(ms_repo, ".git", "info"), exist_ok=True)
        with open(os.path.join(ms_repo, ".git", "info", "attributes"), "w") as f:
            f.write(ATTRIBUTES + "\n")
        git("add", "-A", cwd=ms_repo)
        git("commit", "-qm", "t0", cwd=ms_repo)
        ms_t0 = git("rev-parse", "HEAD", cwd=ms_repo)
        os.makedirs(os.path.join(ms_repo, "src", "a"), exist_ok=True)
        open(os.path.join(ms_repo, "src", "__init__.py"), "w").close()
        open(os.path.join(ms_repo, "src", "a", "__init__.py"), "w").close()
        with open(os.path.join(ms_repo, "src", "a", "m.py"), "w") as f:
            f.write("def v1():\n    return 10\n")
        git("add", "-A", cwd=ms_repo)
        git("commit", "-qm", "c1", cwd=ms_repo)
        ms_c1 = git("rev-parse", "HEAD", cwd=ms_repo)
        os.makedirs(os.path.join(ms_repo, "src", "b"), exist_ok=True)
        open(os.path.join(ms_repo, "src", "b", "__init__.py"), "w").close()
        with open(os.path.join(ms_repo, "src", "b", "n.py"), "w") as f:
            f.write("from src.a.m import v1\ndef v2():\n    return v1() + 5\n")
        git("add", "-A", cwd=ms_repo)
        git("commit", "-qm", "c2", cwd=ms_repo)
        ms_c2 = git("rev-parse", "HEAD", cwd=ms_repo)
        check(_step_parent_of(ms_repo, ms_t0, ms_c2) == ms_c1
              and _step_parent_of(ms_repo, ms_t0, ms_c1) == ms_t0,
              "N6_0 _step_parent_of resolves C2^1=C1 and C1^1=T0")
        ms_log = os.path.join(ms_dir, "cl.tsv")
        ok_s2, recs_s2, _ = evaluate_task_machine_rows(
            ms_prog, ms_repo, ms_c2, ms_t0, "ms1", "s2.test", call_log_path=ms_log)
        check(ok_s2 and len(recs_s2) == 2 and all(r["rc"] == 0 for r in recs_s2),
              f"N6a cross-seat sequential promotion and step git_check pass on C2: {recs_s2}")
        ok_vac_ch, recs_vac_ch, _ = evaluate_task_machine_rows(
            ms_prog, ms_repo, ms_c2, ms_t0, "ms2", "s2.vac", call_log_path=ms_log)
        check(not ok_vac_ch and "step parent" in recs_vac_ch[0]["tail"],
              f"N6b chained expect_base_fail rejects check already green at step parent C1: {recs_vac_ch}")
        ok_real_ch, recs_real_ch, _ = evaluate_task_machine_rows(
            ms_prog, ms_repo, ms_c2, ms_t0, "ms3", "s2.chain", call_log_path=ms_log)
        check(ok_real_ch and recs_real_ch[0]["rc"] == 0,
              f"N6c chained expect_base_fail passes when check fails on T0 and C1 and greens on C2: {recs_real_ch}")
        # And if seat b illegally touches src/a/m.py in C1 -> C3, _seat_allowed_writes refuses!
        with open(os.path.join(ms_repo, "src", "a", "m.py"), "w") as f:
            f.write("def v1():\n    return 10  # touched by b\n")
        git("add", "-A", cwd=ms_repo)
        git("commit", "-qm", "c3-illegal", cwd=ms_repo)
        ms_c3 = git("rev-parse", "HEAD", cwd=ms_repo)
        got_grant_refusal = False
        try:
            evaluate_task_machine_rows(ms_prog, ms_repo, ms_c3, ms_t0, "ms4", "s2.test", call_log_path=ms_log)
        except Finding as e_gr:
            got_grant_refusal = "outside seat write grants" in str(e_gr)
        check(got_grant_refusal, "N6d step diff strictly enforces seat b write grants against upstream files")
    finally:
        shutil.rmtree(pg_base_dir, ignore_errors=True)

    # N7 the mutation floor, live through the jail: the row's own tests against the
    # mutants of its changed source (scripts/ast-mutants.py's generator with its wide
    # classes, one run_check per mutant with one span replaced). A real suite meets
    # the floor; a seeded weak test -- one that passes on a mutant it should kill --
    # is refused, naming the floor, the share and the survivors; a large diff is
    # sampled inside the cap, and the receipt says so; a floor the wall cannot measure
    # is red, never silently met; so is a floor on a source with no mutant to run
    mf_dir = os.path.join(base, "mf")
    mf_repo, mf_prog = os.path.join(mf_dir, "repo"), os.path.join(mf_dir, "prog")
    os.makedirs(os.path.join(mf_repo, "src"))
    os.makedirs(os.path.join(mf_repo, "tests"))
    os.makedirs(os.path.join(mf_repo, ".git", "info"))
    with open(os.path.join(mf_repo, ".git", "info", "attributes"), "w") as f:
        f.write(ATTRIBUTES + "\n")
    with open(os.path.join(mf_repo, "src", "calc.py"), "w") as f:
        f.write("def add(a, b):\n    return a - b\n\n\ndef clamp(v, lo, hi):\n    return v\n")
    git("init", "-q", cwd=mf_repo)
    git("add", "-A", cwd=mf_repo)
    git("commit", "-qm", "base", cwd=mf_repo)
    mf_pin = git("rev-parse", "HEAD", cwd=mf_repo)
    CALC = ("def add(a, b):\n    return a + b\n\n\ndef clamp(v, lo, hi):\n"
            "    if v < lo:\n        return lo\n    if v > hi:\n        return hi\n    return v\n")
    REAL = ("import os, sys, unittest\n"
            "sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))\n"
            "from src.calc import add, clamp\n\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n"
            "    def test_low(self):\n        self.assertEqual(clamp(-5, 0, 10), 0)\n"
            "    def test_high(self):\n        self.assertEqual(clamp(15, 0, 10), 10)\n"
            "    def test_mid(self):\n        self.assertEqual(clamp(5, 0, 10), 5)\n")
    BIG = REAL + "".join(
        f"\n    def test_g{i}(self):\n        from src.gen{i} import g{i}\n"
        f"        self.assertEqual(g{i}(-5, 0, 10), 0)\n"
        f"        self.assertEqual(g{i}(15, 0, 10), 10)\n"
        f"        self.assertEqual(g{i}(5, 0, 10), 5)\n" for i in range(24))
    os.makedirs(mf_prog)
    with open(os.path.join(mf_prog, "charter.toml"), "w") as f:
        f.write('schema = 1\nname = "mf"\n[evidence]\nmin_mutation_kill = 0.5\n')
    with open(os.path.join(mf_prog, "contract.toml"), "w") as f:
        f.write('schema = 2\n[[row]]\nid = "feat"\nstage = "s"\ndesc = "the feature and its tests"\n'
                'kind = "run"\nseat = "w"\nreviewer = "r"\n'
                'cmd = "env PYTHONPATH=. python3 -B -m unittest discover -s tests"\n'
                'expect_base_fail = true\ntest_paths = ["tests"]\n')
    mf_log = os.path.join(mf_dir, "cl.tsv")

    def mf_commit(test_body, extra=""):
        with open(os.path.join(mf_repo, "src", "calc.py"), "w") as f:
            f.write(CALC)
        with open(os.path.join(mf_repo, "tests", "test_calc.py"), "w") as f:
            f.write(test_body)
        for i in range(24 if extra else 0):
            with open(os.path.join(mf_repo, "src", f"gen{i}.py"), "w") as f:
                f.write(CALC.split("\n\n\n")[1].replace("clamp", f"g{i}") + "\n")
        if extra:
            # a test file outside test_paths is never mutated as source, nor is the
            # suite under test_paths: the count below is the diff's source and no more
            with open(os.path.join(mf_repo, "src", "test_util.py"), "w") as f:
                f.write(CALC.split("\n\n\n")[1] + "\n")
        git("add", "-A", cwd=mf_repo)
        git("commit", "-qm", "candidate", "--allow-empty", cwd=mf_repo)
        return git("rev-parse", "HEAD", cwd=mf_repo)

    def mf_run(cand, arm_id):
        return evaluate_task_machine_rows(mf_prog, mf_repo, cand, mf_pin, arm_id, "feat",
                                          call_log_path=mf_log)

    mf_real = mf_commit(REAL)
    ok_mf, recs_mf, sum_mf = mf_run(mf_real, "mf1")
    check(ok_mf and recs_mf[0]["rc"] == 0 and recs_mf[0]["evidence"] == "author-reachable"
          and "9 of 9 mutants killed" in recs_mf[0].get("mutation", ""),
          f"N7 a real suite meets the floor through the jail: {recs_mf}")
    mf_weak = mf_commit(REAL.split("    def test_low")[0])  # the seeded weak test: add only
    ok_mw, recs_mw, sum_mw = mf_run(mf_weak, "mf2")
    tail_mw = recs_mw[0]["tail"] if recs_mw else ""
    check(not ok_mw and recs_mw[0]["rc"] == 1 and "mutation floor 0.5 not met" in tail_mw
          and "killed 2 of 9 mutants (0.22)" in tail_mw and "AM-calc-" in tail_mw,
          f"N7b a seeded weak test is refused by the floor: {sum_mw} {tail_mw[-300:]}")
    # a large diff (100 mutants): the cap binds, the sample is even, and the filed row says so
    mf_big = mf_commit(BIG, extra="large")
    cap_was, globals()["MUTANT_CAP"] = MUTANT_CAP, 5
    try:
        ok_mb, recs_mb, sum_mb = mf_run(mf_big, "mf3")
    finally:
        globals()["MUTANT_CAP"] = cap_was
    with open(mf_log, encoding="utf-8") as f:
        big_rows = [ln for ln in f.read().splitlines() if "arm=mf3" in ln and "row=feat" in ln]
    check(ok_mb and "5 of 5 mutants killed (sampled 5 of 177)" in recs_mb[0].get("mutation", "")
          and len(big_rows) == 1 and "sampled=5of177" in big_rows[0] and "mutants=5" in big_rows[0],
          f"N7c a row past the cap is sampled deterministically and the receipt says so: "
          f"{recs_mb[0].get('mutation')} {big_rows}")
    # The floor's sample sized from the candidate's own run (N7d, N7f, N7g of the M3
    # review's F8) and no mutant is not a met floor (N7e, F2) are measured in
    # test/evidence-check.py now (arms F2b, F8, F8b, F8c, F9), under a scripted jail and
    # clock: the same engine functions, a millisecond a run, where each of these was a
    # jailed run of the big commit in a suite the ratchet reads once per row that names it
    # the hollow-suite battery rides the first-level suite (it jails)
    r9 = subprocess.run([sys.executable, "-I",
                         os.path.join(ROOT, "test", "forge", "hollow.py"), "all"],
                        capture_output=True, text=True, timeout=600,
                        stdin=subprocess.DEVNULL)
    check(r9.returncode == 0 and "hollow: OK" in r9.stdout,
          f"FL hollow-suite: {r9.stdout.strip()[-80:]} {r9.stderr.strip()[-80:]}")
    print(f"first-level: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "first-level: FAIL")
    return 0 if ok[0] and not bad[0] else 1





USAGE = ("usage: contract.py <validate|lint|doctor|run|advance|done|setup|amend|forge> "
         "<dir> [row-id] [--key K] [--out F] [--pin host=addr:port] "
         "[--run <name>: advance and done read the run's derived rows' hollow twins]")


def _parse_setup_flags(extra_argv):
    pins = []
    i = 0
    while i < len(extra_argv):
        if extra_argv[i] == "--pin":
            if i + 1 >= len(extra_argv):
                die("setup --pin requires host=addr:port", 2)
            pins.append(extra_argv[i + 1])
            i += 2
        else:
            die(f"unknown setup argument {extra_argv[i]!r}", 2)
    return pins


def main(argv):
    if len(argv) < 3 or argv[1] not in ("validate", "lint", "doctor", "run",
                                        "advance", "done", "setup", "amend",
                                        "forge"):
        die(USAGE, 2)
    verb, prog = argv[1], argv[2]
    if not os.path.isdir(prog):
        die(f"no directory {prog}", 2)
    try:
        if verb == "validate":
            cmd_validate(prog)
        elif verb == "lint":
            cmd_lint(prog)
        elif verb == "doctor":
            cmd_doctor(prog)
        elif verb == "setup":
            pins = _parse_setup_flags(argv[3:])
            with_lock(prog, lambda: cmd_setup(prog, pins=pins))
        elif verb == "run":
            if len(argv) != 4:
                die("usage: contract.py run <program-dir> <row-id>", 2)
            cmd_run(prog, argv[3])
        elif verb in ("advance", "done"):
            # --run names the run whose pin's record of the derived rows' hollow twins
            # is read (docs/charter.md section 8)
            run = flag(argv, "--run")
            if "--run" in argv[3:] and run is None:
                die(f"usage: contract.py {verb} <program-dir> [--run <name>]", 2)
            with_lock(prog, lambda: (cmd_advance if verb == "advance" else cmd_done)(prog, run))
        elif verb == "amend":
            cmd_amend(prog, flag(argv, "--key"))
        elif verb == "forge":
            cmd_forge(prog, flag(argv, "--out"))
    except Finding as e:
        die(str(e), 1)
    except Void as e:
        die(f"VOID, {e}", 2)


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        sys.exit(selftest())
    if sys.argv[1:] == ["--first-level"]:
        sys.exit(first_level())
    main(sys.argv)
