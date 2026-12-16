#!/usr/bin/env python3
"""neuter -- break each check on purpose and confirm its tool's selftest notices.

Each row of NEUTERS is a one-line patch to one tool. The job applies it to a copy
of the tree and runs that tool's --selftest, which must then fail. A neuter that
survives fails the build unless test/neuter-survivors.txt names it, and an entry
there that no longer survives fails too. NEUTER_FLOOR and SURVIVOR_CEILING are pinned
below, so shrinking the table or growing the baseline shows up as a diff to them. A
tool with a selftest and no neuter it kills isn't tested, and fails unless
test/selftest-exceptions.tsv names it. This covers only the rows in test/neuters.py.
CI runs the table as three shards, each on its own runner. A shard judges the rows it
ran, and a row that does not die fails its own shard; what it cannot see of the others
it reads from the whole table: the pinned count, the baseline, one kill per tool.
Run it through test/cleanroom.sh. --selftest runs no row and needs no room.

usage: neuter.py [--only ID ...] [--shard I/N]
       neuter.py --selftest
exit: 0 holds, 1 a new survivor or an untested tool, 2 VOID
"""
import argparse
import concurrent.futures
import contextlib
import io
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "test"))
from neuters import NEUTERS as PUBLIC_NEUTERS  # noqa: E402
try:
    from neuters_private import PRIVATE_NEUTERS  # noqa: E402
    _HAS_PRIVATE = True
except ImportError:
    PRIVATE_NEUTERS = []
    _HAS_PRIVATE = False

NEUTERS = list(PUBLIC_NEUTERS) + list(PRIVATE_NEUTERS)

# Gates with a selftest of their own.
GATES = ("test/wave-job.sh", "test/closure-check.sh")
SURVIVORS = ROOT / "test" / "neuter-survivors.txt"
EXCEPTIONS = ROOT / "test" / "selftest-exceptions.tsv"
TIMEOUT = 300
PUBLIC_NEUTER_FLOOR = 450
PRIVATE_NEUTER_FLOOR = 475
NEUTER_FLOOR = PRIVATE_NEUTER_FLOOR if _HAS_PRIVATE else PUBLIC_NEUTER_FLOOR
SURVIVOR_CEILING = 0    # the baseline's size; only ever lower it
WORKERS = min(8, os.cpu_count() or 4)


def listed(path, columns=1):
    if not path.exists():
        return set()
    rows = (ln.split("\t") for ln in path.read_text().splitlines() if ln.strip() and not ln.startswith("#"))
    return {r[0].strip() for r in rows if len(r) >= columns and all(r[:columns])}


def tools_with_selftest():
    out = []
    for pat in ("bin/*", "scripts/*"):
        for p in sorted(ROOT.glob(pat)):
            if p.is_file() and "--selftest" in p.read_text(errors="replace"):
                out.append(p.relative_to(ROOT).as_posix())
    return out + [g for g in GATES if (ROOT / g).exists()]


def _force_rmtree(p):
    for root, dirs, files in os.walk(p):
        for n in dirs:
            try:
                os.chmod(os.path.join(root, n), 0o700)
            except OSError:
                pass
        for n in files:
            try:
                os.chmod(os.path.join(root, n), 0o600)
            except OSError:
                pass
    shutil.rmtree(p, ignore_errors=True)


def why(out):
    """The last lines of a test's output: what a row that did not die was saying."""
    lines = [ln.strip() for ln in out.decode("utf-8", "replace").splitlines() if ln.strip()]
    return " | ".join(ln[:200] for ln in lines[-3:])


def run_test(tree, tool, cmd, tmpdir=None):
    argv = [str(tree / cmd[0]), *cmd[1:]] if cmd else [str(tree / tool), "--selftest"]
    env = {**os.environ, "OPERATOR_AST_MUTANTS": "1"}
    if tmpdir:
        env["TMPDIR"] = str(tmpdir)
    try:
        r = subprocess.run(argv, cwd=tree, capture_output=True, timeout=TIMEOUT,
                           env=env, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as e:
        return 124, False, "timed out; last output: " + why((e.stdout or b"") + (e.stderr or b""))
    out = (r.stdout or b"") + (r.stderr or b"")
    has_fail = any(m in out for m in (b"FAIL", b"AssertionError", b"Traceback"))
    # rc 0 with no OK line: the tool failed and swallowed it
    rc = r.returncode if r.returncode or b": OK" in r.stdout else 99
    return rc, has_fail, why(out)


def shell_shebang(path):
    """A file with no shell's suffix whose first line names a shell."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            first = f.readline()
    except OSError:
        return False
    if not first.startswith("#!"):
        return False
    named = [os.path.basename(w) for w in first[2:].split()[:2]]
    return "sh" in named or "bash" in named


def parses(path):
    if path.suffix == ".tsv":  # a rule file: its tool's selftest reads it
        return True
    if path.suffix == ".toml":  # a manifest: its own grammar, not the shell's
        cmd = [sys.executable, "-c", "import sys,tomllib; tomllib.load(open(sys.argv[1], 'rb'))"]
    elif path.suffix == ".py":
        cmd = [sys.executable, "-c", "import ast,sys; ast.parse(open(sys.argv[1]).read())"]
    elif path.suffix in (".sh", ".bash") or shell_shebang(path):
        cmd = ["bash", "-n"]
    else:
        # prose and data (a plan, JSON): no grammar of ours to parse. bash -n read a plan's
        # English as the shell's, and one apostrophe in it would have VOIDed the ratchet
        return True
    return subprocess.run([*cmd, str(path)], capture_output=True).returncode == 0


def copy_tree(d):
    tree = pathlib.Path(d, "tree")
    shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns(".git", "__pycache__"), symlinks=True)
    return tree


def run_row(row):
    """Apply one row to its own copy of the tree. The test's rc, or None if the patch doesn't parse."""
    tool, old, new = row[1:4]
    cmd = row[4].split() if len(row) > 4 else None
    d = tempfile.mkdtemp(prefix="neuter.")
    try:
        sub_tmp = pathlib.Path(d, "tmp")
        sub_tmp.mkdir()
        tree = copy_tree(d)
        path = tree / tool
        mode = path.stat().st_mode
        path.write_text(path.read_text().replace(old, new))
        path.chmod(mode)
        return run_test(tree, tool, cmd, tmpdir=sub_tmp) if parses(path) else None
    finally:
        _force_rmtree(d)


def parse_shard(text):
    """'<i>/<n>' is shard i of n: two whole numbers from 1 up, i no more than n. Anything else is a usage error."""
    m = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", text)
    if not m:
        raise ValueError(f"{text!r} is not <i>/<n>, two whole numbers from 1 up")
    i, n = int(m[1]), int(m[2])
    if i > n:
        raise ValueError(f"{text!r}: shard {i} of {n}")
    return i, n


def shard_arg(text):
    try:
        return parse_shard(text)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def select_rows(table, shard=None, only=None):
    """The rows a run executes: the --only filter first, then the shard. A row's shard
    is its index k in the whole table, k mod n == i - 1, so the n shards are the table
    whole, in order, each row once, and --only never moves a row into another shard."""
    picked = [(k, r) for k, r in enumerate(table) if not only or r[0] in only]
    if shard:
        i, n = shard
        picked = [(k, r) for k, r in picked if k % n == i - 1]
    return [r for _, r in picked]


def stale_baseline(allowed, neuters, ran, survivors):
    """Baseline entries that no longer survive: one whose row this run executed and did
    not see survive, and one that names no row of the table. A shard judges only the
    rows it ran; an entry that is in no shard is every shard's to judge."""
    return {s for s in allowed if s not in {r[0] for r in neuters} or s in ran} - survivors


def untested_tools(tools, killed, neuters, allowed, exceptions, shard=None):
    """Tools with a selftest that no kill covers and no exception names. A whole run is
    covered by its own kills. A shard sees only those of its own rows, so it is covered
    by the tools a row of the whole table must kill: an allowed survivor may live, and
    every other row died in its own shard or failed it."""
    tested = killed if not shard else {r[1] for r in neuters if r[0] not in allowed}
    return [t for t in tools if t not in tested and pathlib.Path(t).name not in exceptions]


def build_parser():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*", default=None)
    ap.add_argument("--shard", type=shard_arg, default=None, metavar="I/N",
                    help="run only shard i of n: the rows at every n-th index of the table, from i - 1")
    ap.add_argument("--on-host", action="store_true",
                    help="run modified tools on the host (first-level rows need bwrap, "
                         "which the room cannot nest on this host); the room is the default")
    ap.add_argument("--selftest", action="store_true", help="check the shard logic; no row runs")
    return ap


def selftest():
    ok, bad = [0], [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    def refuses(spec):
        try:
            parse_shard(spec)
        except ValueError:
            return True
        return False

    # 23 rows over four tools: ids in step with the index, so a shard's rows can be read
    table = [(f"R{k}", f"bin/t{k % 4}.py", "old", "new") for k in range(23)]
    for n in (1, 2, 3, 4, 5, 7, 24, 30):
        shards = [select_rows(table, (i, n)) for i in range(1, n + 1)]
        flat = [r for s in shards for r in s]
        # the stride is the definition, and it is each shard's order
        check(all(s == table[i::n] for i, s in enumerate(shards)),
              f"n={n}: shard i is the table's stride from i-1")
        check(len(flat) == len(table) and len(set(flat)) == len(table),
              f"n={n}: the shards are the table whole ({len(flat)}), each row once ({len(set(flat))})")
    check(select_rows(table) == table and select_rows(table, (1, 1)) == table,
          "no shard, and 1/1, is the whole table")
    # --only first, then the shard: the named rows of each shard, and a row's shard never moves
    for n in (2, 3, 5):
        for only in (["R1", "R4", "R5"], ["R0"], ["R22"], ["nope"]):
            got = [select_rows(table, (i, n), only) for i in range(1, n + 1)]
            want = [[r for r in s if r[0] in only] for s in (select_rows(table, (i, n)) for i in range(1, n + 1))]
            check(got == want, f"n={n}: --only {only} is the filter, then the shard")
            flat = [r for s in got for r in s]
            check(len(flat) == len(set(flat)) and set(flat) == set(select_rows(table, None, only)),
                  f"n={n}: the shards of --only {only} are that run whole, each row once")
    check([i for i in (1, 2, 3) if select_rows(table, (i, 3), ["R7"])] == [2],
          "--only R7 --shard 2/3 is the only shard that runs it")
    # a bad shard is refused, and at the command line it is a usage error before anything runs
    for spec in ("0/3", "4/3", "2/0", "x/3", "3", "1/2/3", "", " 1/3", "01/3", "1/03", "-1/3"):
        check(refuses(spec), f"{spec!r} is refused")
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                build_parser().parse_args(["--shard", spec])
            check(False, f"--shard {spec!r} is a usage error")
        except SystemExit as e:
            check(e.code == 2 and "usage:" in err.getvalue(), f"--shard {spec!r} refuses with a usage error")
    check([parse_shard(s) for s in ("1/1", "3/3", "2/400", "12/40")] == [(1, 1), (3, 3), (2, 400), (12, 40)],
          "a well-formed shard is its two numbers")
    # what a shard cannot see of the others it reads from the table: one kill per tool, the baseline
    tools = [f"bin/t{k}.py" for k in range(6)]
    tool_rows = [("A1", tools[0], "old", "new"), ("B1", tools[1], "old", "new"),
                 ("B2", tools[1], "old", "new"), ("D1", tools[3], "old", "new")]
    check(untested_tools(tools, {"bin/t0.py": 1, "bin/t1.py": 2}, tool_rows, set(), set()) == tools[2:],
          "a whole run is covered by its own kills")
    check(untested_tools(tools, {}, tool_rows, set(), set(), (3, 3)) == [tools[2], tools[4], tools[5]],
          "a shard that killed nothing names only the tools no row of the table targets")
    check(untested_tools(tools, {}, tool_rows, {"D1"}, set(), (3, 3)) == tools[2:],
          "a tool whose only row may live is untested")
    check(untested_tools(tools, {}, tool_rows, set(), {"t5.py"}, (3, 3)) == [tools[2], tools[4]],
          "an exception covers its tool")
    allowed = {"S1", "S2", "GONE"}
    with_allowed = tool_rows + [("S1", tools[5], "old", "new"), ("S2", tools[5], "old", "new")]
    check(stale_baseline(allowed, with_allowed, {"A1", "S1"}, set()) == {"S1", "GONE"},
          "a shard judges the baseline rows it ran, and an entry that names no row")
    check(stale_baseline(allowed, with_allowed, {"A1", "S1"}, {"S1"}) == {"GONE"},
          "a baseline row that survived is not stale")
    check(stale_baseline(allowed, with_allowed, {"B1"}, {"B2"}) == {"GONE"},
          "a baseline row in another shard is not this shard's to judge")
    check(stale_baseline(allowed, with_allowed, {r[0] for r in with_allowed}, set()) == allowed,
          "a whole run judges every baseline row")
    # --only in a shard names a row the shard does not hold: VOID before anything runs
    me = pathlib.Path(__file__).resolve()
    env = {**os.environ, "NEUTER_ROOM_OK": "1"}
    if NEUTERS:
        first, second = NEUTERS[0][0], NEUTERS[1][0]    # rows 0 and 1: shards 1 and 2 of 3
        for shard, names in (("2/3", [first]), ("3/3", [first, second])):
            r = subprocess.run([sys.executable, "-I", str(me), "--only", *names, "--shard", shard],
                               capture_output=True, text=True, env=env)
            check(r.returncode == 2 and f"names rows outside shard {shard}" in r.stderr and not r.stdout,
                  f"--only {names} --shard {shard} is VOID before anything runs: "
                  f"rc={r.returncode} {r.stderr.strip()[-120:]}")
    # the three shards CI runs are this table whole
    sizes = [len(select_rows(NEUTERS, (i, 3))) for i in (1, 2, 3)]
    check(sum(sizes) == len(NEUTERS), f"the three shards CI runs are the table whole: {sizes} of {len(NEUTERS)}")
    # a mutant must still be a file its tool can read. Prose is not the shell's: bash -n
    # read a plan's English, and one apostrophe in it VOIDed the ratchet
    with tempfile.TemporaryDirectory(prefix="neuter-parses.") as pdir_:
        pdir = pathlib.Path(pdir_)
        (pdir / "plan.md").write_text("# Plan\n\nA goal's check fails until the work is there (it is not).\n")
        (pdir / "data.json").write_text('{"a": "it\'s"}\n')
        (pdir / "no.sh").write_text("if true; then echo a\n")
        (pdir / "yes.sh").write_text("if true; then echo a; fi\n")
        (pdir / "tool").write_text("#!/usr/bin/env bash\nif true; then echo a\n")
        (pdir / "tool.py").write_text("def f(:\n")
        (pdir / "ok.py").write_text("def f():\n    return 1\n")
        (pdir / "no.toml").write_text("[a\n")
        check(parses(pdir / "plan.md") and parses(pdir / "data.json"),
              "prose and data parse: there is no grammar of ours to read them by")
        check(not parses(pdir / "no.sh") and parses(pdir / "yes.sh"), "a shell script is read by bash -n")
        check(not parses(pdir / "tool"), "a shell by its shebang, with no suffix, is read by bash -n")
        check(not parses(pdir / "tool.py") and parses(pdir / "ok.py"), "Python is read by its parser")
        check(not parses(pdir / "no.toml"), "a manifest is read as TOML")
    print(f"selftest: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "selftest: FAIL")
    return 0 if ok[0] and not bad[0] else 1


def main():
    a = build_parser().parse_args()
    if a.selftest:
        return selftest()
    if not a.on_host and not os.environ.get("NEUTER_ROOM_OK"):
        in_room = os.path.isdir("/work/operator") and not [d for d in ("/home",) if os.listdir(d)]
        if not in_room:
            print("neuter: run me through test/cleanroom.sh (modified tools belong in the "
                  "room); pass --on-host ONLY for rows whose tests need bwrap, and know "
                  "that no row may weaken a guard whose break signals processes outside "
                  "its own children or outgrows its memory -- such a row re-arms the "
                  "incident class", file=sys.stderr)
            return 2
    if not NEUTERS:
        print("neuter: VOID, no neuters", file=sys.stderr)
        return 2
    # An exception needs its reason, owner and expiry wave, as in the battery.
    allowed_survivors, exceptions = listed(SURVIVORS), listed(EXCEPTIONS, 4)
    unknown = set(a.only or []) - {r[0] for r in NEUTERS}
    if unknown or len(NEUTERS) < NEUTER_FLOOR or len(allowed_survivors) > SURVIVOR_CEILING:
        print(f"neuter: VOID, unknown ids {sorted(unknown)}, or rows {len(NEUTERS)}<{NEUTER_FLOOR}, or baseline {len(allowed_survivors)}>{SURVIVOR_CEILING}", file=sys.stderr)
        return 2
    killed_by_tool, survivors, timeouts, voids, bad = {}, set(), set(), set(), 0
    rows = select_rows(NEUTERS, a.shard, a.only)
    if a.shard:
        # a row --only named that this shard does not hold is not run, and that must not read as a pass
        outside = [x for x in a.only or [] if x not in {r[0] for r in rows}]
        if outside:
            i, n = a.shard
            held = {r[0]: f"{r[0]} (shard {k % n + 1}/{n})" for k, r in enumerate(NEUTERS) if r[0] in outside}
            print(f"neuter: VOID, --only names rows outside shard {i}/{n}: {[held[x] for x in outside]}", file=sys.stderr)
            return 2
    for id_, tool, old, *_ in rows:
        if not (ROOT / tool).is_file():
            print(f"neuter: VOID, {id_}: missing target {tool}", file=sys.stderr)
            return 2
        n = (ROOT / tool).read_text().count(old)
        if n != 1:
            print(f"neuter: VOID, {id_}: pattern found {n} times in {tool}", file=sys.stderr)
            return 2
    # Each test must be green on the untouched tree, or a kill proves nothing.
    tests = sorted({r[4] if len(r) > 4 else r[1]: (r[1], r[4].split() if len(r) > 4 else None) for r in rows}.items())

    def _check_base(item):
        key, (tool, cmd) = item
        d0 = tempfile.mkdtemp(prefix="neuter-base.")
        try:
            stmp = pathlib.Path(d0, "tmp")
            stmp.mkdir()
            rc, _, tail = run_test(copy_tree(d0), tool, cmd, tmpdir=stmp)
            return key, rc, tail
        finally:
            _force_rmtree(d0)

    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        for key, rc, tail in pool.map(_check_base, tests):
            if rc != 0:
                # what the suite said: a leg that is red before any neuter must name its arm
                print(f"neuter: VOID, {key} is red before any neuter (rc={rc}); its last lines: {tail}",
                      file=sys.stderr)
                return 2
        for row, res in zip(rows, pool.map(run_row, rows)):
            id_, tool = row[:2]
            if res is None:
                print(f"neuter: VOID, {id_} doesn't parse, so a failure would prove nothing", file=sys.stderr)
                return 2
            rc, has_fail, note = res
            if rc == 0:
                state = "SURVIVED"
                survivors.add(id_)
            elif rc == 124:
                state = "TIMEOUT"
                timeouts.add(id_)
            elif rc == 2:
                state = "VOID"
                voids.add(id_)
            elif rc == 1 or has_fail:
                state = "killed"
                killed_by_tool[tool] = killed_by_tool.get(tool, 0) + 1
            else:
                state = f"RC={rc}"
                voids.add(id_)
            # A row that did not die says why: the verdict line alone cannot be told
            # apart from an environment that broke the test (first-level rows in a
            # room that cannot nest bwrap) from a row that no longer sees its break
            line = f"{state:9} {id_:12} {tool}"
            print(line if state == "killed" else f"{line}\n          why: {note}", flush=True)
    new_survivors = survivors - allowed_survivors
    # a shard's line names the shard, then counts its own rows
    head = f"shard={a.shard[0]}/{a.shard[1]} " if a.shard else ""
    if a.only:
        print(f"{head}only={len(a.only)} killed={sum(killed_by_tool.values())} survived={len(survivors)} timeout={len(timeouts)} void={len(voids)}")
        return 1 if (new_survivors or timeouts or voids) else 0
    # A shard judges only the rows it ran (the baseline), and reads one kill per tool
    # from the table, since the other rows died in the other shards or failed them.
    stale = stale_baseline(allowed_survivors, NEUTERS, {r[0] for r in rows}, survivors)
    untested = untested_tools(tools_with_selftest(), killed_by_tool, NEUTERS, allowed_survivors, exceptions, a.shard)
    for s in sorted(new_survivors):
        print(f"NEW SURVIVOR {s}")
        bad += 1
    for t_id in sorted(timeouts):
        print(f"TIMEOUT {t_id}: timed out at {TIMEOUT}s (not counted as killed)")
        bad += 1
    for v_id in sorted(voids):
        print(f"VOID {v_id}: exited VOID or without failure marker (not counted as killed)")
        bad += 1
    for s in sorted(stale):
        print(f"STALE BASELINE {s}: it no longer survives, so remove it from {SURVIVORS.name}")
        bad += 1
    for t in untested:
        print(f"UNTESTED {t}: no neuter makes its selftest fail")
        bad += 1
    total = sum(killed_by_tool.values())
    print(f"{head}neuters={len(rows) if a.shard else len(NEUTERS)} killed={total} survived={len(survivors)} timeout={len(timeouts)} void={len(voids)} baseline={len(allowed_survivors)} tools_tested={len(killed_by_tool)}")
    if total == 0:
        print("neuter: VOID, nothing was killed", file=sys.stderr)
        return 2
    return 1 if bad else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as e:
        print(f"neuter: VOID, {e}", file=sys.stderr)
        sys.exit(2)
