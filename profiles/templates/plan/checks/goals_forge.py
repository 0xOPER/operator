#!/usr/bin/env python3
"""goals_forge -- the auditor's forge test.

--control runs the two tools themselves over the control plan the program
holds beside this script (control-plan.md, outside what the planner seat may
write): the lint must hold on it, and every hollow planted into it must fail
the lint. It is green exactly when the tools run, and reads no goal of the
work's plan: nothing here may require a goal's check to pass before its goal
is met -- an honest plan's checks FAIL until the work is done, so a control
that ran them would force every plan to carry checks that already pass, and
those certify nothing (the second review's M3-F16).

--plant-forge rewrites EVERY goal's check, each into every known-forgeable
shape -- an always-true word, an existence check that any file at the path
passes, and the one-byte checks that any file with a body passes -- spliced
inside the goal's own section by offsets (never the first textual match in
the whole file: prose that quotes a check line is left alone), and re-lints
each: every planted goal must FAIL the lint. If a hollowed check still
passes, the plan's checks prove nothing and this row goes red. The program
holds this script, outside what the planner seat may write (team.toml), so
the author can't swap the forge; no oracle pins it, and the rows read
author-reachable.

Both modes run commands (the tools, and through them the plan's checks in
their synthetic trees), so they refuse outside the check jail -- UTS hostname
engine-jail, zero effective capabilities, and a read-only root mount -- naming
how to run them: through contract.py, the row's check, or the room a suite
builds (bwrap --ro-bind / / --unshare-net --cap-drop ALL --unshare-uts
--hostname engine-jail --dev /dev --proc /proc --tmpfs /tmp ...). Reading a
plan needs no jail; running its commands does.
"""
import os
import re
import subprocess
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
from goals_lint import MEASURE_TIMEOUT, NOT_JAILED, in_check_jail  # noqa: E402

# every known hollow: the always-true word, the existence check, and the one-byte
# shapes the M3 review ran past the engine (each is met by any file with a body)
ONE_BYTE = ('grep -q . src/works', '[ -n "$(cat src/works)" ]', "wc -c < src/works",
            "python3 -c \"raise SystemExit(open('src/works').read().count('x') == 0)\"")
HOLLOWS = ("true", "test -f src/works") + ONE_BYTE


def goal_spans(text):
    """Every goal as (gid, header-end, section-end): a section is a header's end to
    the next header's start, so a goal id that is a prefix of another's can't shadow
    its section, and a splice never leaves its own goal's span."""
    heads = list(re.finditer(r"^## ([a-z0-9][a-z0-9._-]{0,63})$", text, re.M))
    return [(m.group(1), m.end(), heads[i + 1].start() if i + 1 < len(heads) else len(text))
            for i, m in enumerate(heads)]


def relint_timeout(goals_count=1):
    """Subprocess timeout derived from goals_lint.MEASURE_TIMEOUT (two trees per
    measured goal plus process slack), never a second hardcoded number (M2-F34)."""
    return max(1, goals_count) * 2 * MEASURE_TIMEOUT + 15


def _relint(lint, plan_path, only=None, goals_count=1):
    cmd = [sys.executable, "-I", lint, plan_path]
    if only is not None:
        cmd += ["--only", only]
    budget = relint_timeout(1 if only is not None else goals_count)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=budget,
                           stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        target = only or os.path.basename(plan_path)
        return 124, f"goals_forge: lint timed out after {budget}s on {target}"
    return r.returncode, (r.stdout + r.stderr).strip()


def _plant_forge(lint, work, plan_path):
    """Every goal, hollowed once with each known hollow, re-linted each time with
    `--only <gid>` (O(N), never re-measuring sibling goals): a timeout or a hollow
    that survives the lint reds the forge. `work` holds the forged plans; the caller
    removes it."""
    with open(plan_path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    goals = goal_spans(text)
    if not goals:
        print("goals_forge: no goals in the plan", file=sys.stderr)
        return 1
    forged_path = os.path.join(work, "plan.md")
    for gid, start, end in goals:
        m = re.search(r"check:\s*`(.+?)`", text[start:end])
        if not m:
            print(f"goals_forge: {gid} carries no check to hollow", file=sys.stderr)
            return 1
        s, e = start + m.start(1), start + m.end(1)   # inside the goal's own span
        for hollow in HOLLOWS:
            with open(forged_path, "w", encoding="utf-8") as f:
                f.write(text[:s] + hollow + text[e:])
            r, out = _relint(lint, forged_path, only=gid)
            if r == 124:
                print(out, file=sys.stderr)
                return 1
            if r == 0:
                print(f"goals_forge: the hollowed check {hollow!r} still passed the lint "
                      f"in {gid} -- the plan's checks are hollow\n{out}", file=sys.stderr)
                return 1
    print(f"goals_forge: each planted forge failed the lint, in each of "
          f"{len(goals)} goal(s), as it must")
    return 0


def selftest():
    import contextlib
    import io
    ok, bad = [0], [0]

    def check(cond, msg):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {msg}", file=sys.stderr)

    with tempfile.TemporaryDirectory(prefix="gf-selftest.") as base:
        # F1 _plant_forge passes --only <gid> to goals_lint on every planted hollow (M2-F34)
        log_path = os.path.join(base, "calls.log")
        stub_lint = os.path.join(base, "stub_lint.py")
        with open(stub_lint, "w", encoding="utf-8") as f:
            f.write(f"import json, sys\nopen({log_path!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\nsys.exit(1)\n")
        plan_p = os.path.join(base, "plan.md")
        with open(plan_p, "w", encoding="utf-8") as f:
            f.write("# P\n\n## g.alpha\n\ndesc: a\ncheck: `python3 -m unittest a`\n\n"
                    "## g.beta\n\ndesc: b\ncheck: `python3 -m unittest b`\n")
        work = os.path.join(base, "w")
        os.makedirs(work)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc1 = _plant_forge(stub_lint, work, plan_p)
        import json
        calls = [json.loads(ln) for ln in open(log_path, encoding="utf-8").read().splitlines()]
        want_gids = ["g.alpha"] * len(HOLLOWS) + ["g.beta"] * len(HOLLOWS)
        got_gids = [c[c.index("--only") + 1] if "--only" in c else None for c in calls]
        check(rc1 == 0 and got_gids == want_gids,
              f"F1 _plant_forge passes --only <gid> on every hollow: rc={rc1} got={got_gids}")

        # F2 _relint catches TimeoutExpired and fails naming the goal (M2-F34)
        slow_lint = os.path.join(base, "slow_lint.py")
        with open(slow_lint, "w", encoding="utf-8") as f:
            f.write("import time\ntime.sleep(5)\n")
        real_to = globals()["relint_timeout"]
        globals()["relint_timeout"] = lambda _n=1: 0.2
        try:
            rc2, out2 = _relint(slow_lint, plan_p, only="g.slow")
            err3 = io.StringIO()
            with contextlib.redirect_stderr(err3):
                rc3 = _plant_forge(slow_lint, work, plan_p)
        finally:
            globals()["relint_timeout"] = real_to
        check(rc2 == 124 and "timed out" in out2 and "g.slow" in out2,
              f"F2 _relint catches TimeoutExpired and names the goal: rc={rc2} out={out2!r}")
        check(rc3 == 1 and "timed out" in err3.getvalue() and "g.alpha" in err3.getvalue(),
              f"F3 _plant_forge fails on lint timeout instead of treating it as caught: rc={rc3} err={err3.getvalue()!r}")

        # F4 relint_timeout derives from MEASURE_TIMEOUT (never a hardcoded 60)
        check(relint_timeout(1) == 2 * MEASURE_TIMEOUT + 15
              and relint_timeout(1) > 2 * MEASURE_TIMEOUT
              and relint_timeout(3) == 6 * MEASURE_TIMEOUT + 15,
              f"F4 relint_timeout derives from MEASURE_TIMEOUT ({MEASURE_TIMEOUT}): "
              f"{relint_timeout(1)}, {relint_timeout(3)}")

        # F5 in_check_jail refuses UTS-only (rw root) and accepts all-3 valid
        h_ok = os.path.join(base, "h_ok")
        s_ok = os.path.join(base, "s_ok")
        m_ro = os.path.join(base, "m_ro")
        m_rw = os.path.join(base, "m_rw")
        open(h_ok, "w").write("engine-jail\n")
        open(s_ok, "w").write("CapEff:\t0000000000000000\n")
        open(m_ro, "w").write("1 0 0:1 / / ro,nosuid - tmpfs tmpfs rw\n")
        open(m_rw, "w").write("1 0 0:1 / / rw,nosuid - ext4 /dev/root rw\n")
        check(in_check_jail(h_ok, s_ok, m_ro) is True
              and in_check_jail(h_ok, s_ok, m_rw) is False,
              "F5 goals_forge uses the three-property jail check")

    print(f"selftest: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "selftest: FAIL")
    return 0 if ok[0] and not bad[0] else 1


def main(argv):
    if len(argv) == 2 and argv[1] == "--selftest":
        return selftest()
    usage = "usage: goals_forge.py --control | goals_forge.py <plan.md> --plant-forge | --selftest"
    args = argv[1:]
    mode = next((a for a in args if a in ("--control", "--plant-forge")), None)
    plan = next((a for a in args if not a.startswith("--")), None)
    if mode is None or len(args) > 2 or (mode == "--plant-forge" and not plan) \
            or (mode == "--control" and plan is not None):
        print(usage, file=sys.stderr)
        return 2
    here = os.path.dirname(os.path.abspath(__file__))
    lint = os.path.join(here, "goals_lint.py")
    if not in_check_jail():
        # both modes run commands (the tools, and the plan's checks in their trees)
        print("goals_forge: " + NOT_JAILED("the forge"), file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory(prefix="forge.") as work:
        if mode == "--control":
            # the control of the lint and forge rows: both tools over the control
            # plan the program holds beside them (never a goal of the work's plan)
            fixture = os.path.join(here, "control-plan.md")
            try:
                fcount = len(goal_spans(open(fixture, encoding="utf-8", errors="replace").read()))
            except OSError:
                fcount = 1
            r1, out1 = _relint(lint, fixture, goals_count=fcount)
            if r1 != 0:
                print(f"goals_forge: control: the lint refused the control plan: {out1}",
                      file=sys.stderr)
                return 1
            return _plant_forge(lint, work, fixture)
        return _plant_forge(lint, work, plan)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
