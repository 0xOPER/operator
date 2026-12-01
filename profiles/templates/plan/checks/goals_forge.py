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
their synthetic trees), so they refuse outside the check jail -- a UTS
namespace named engine-jail -- naming how to run them: through contract.py,
the row's check, or the room a suite builds (bwrap --unshare-uts --hostname
engine-jail ...). Reading a plan needs no jail; running its commands does.
"""
import os
import re
import subprocess
import sys
import tempfile

# every known hollow: the always-true word, the existence check, and the one-byte
# shapes the M3 review ran past the engine (each is met by any file with a body)
ONE_BYTE = ('grep -q . src/works', '[ -n "$(cat src/works)" ]', "wc -c < src/works",
            "python3 -c \"raise SystemExit(open('src/works').read().count('x') == 0)\"")
HOLLOWS = ("true", "test -f src/works") + ONE_BYTE


def in_check_jail():
    """True inside a check jail: a UTS namespace named engine-jail (bin/lib/jail.py,
    bwrap_args). No environment variable can say it; the jail itself does."""
    try:
        with open("/proc/sys/kernel/hostname", encoding="utf-8") as f:
            return f.read().strip() == "engine-jail"
    except OSError:
        return False


def goal_spans(text):
    """Every goal as (gid, header-end, section-end): a section is a header's end to
    the next header's start, so a goal id that is a prefix of another's can't shadow
    its section, and a splice never leaves its own goal's span."""
    heads = list(re.finditer(r"^## ([a-z0-9][a-z0-9._-]{0,63})$", text, re.M))
    return [(m.group(1), m.end(), heads[i + 1].start() if i + 1 < len(heads) else len(text))
            for i, m in enumerate(heads)]


def _relint(lint, plan_path):
    r = subprocess.run([sys.executable, "-I", lint, plan_path],
                       capture_output=True, text=True, timeout=60)
    return r.returncode, (r.stdout + r.stderr).strip()


def _plant_forge(lint, work, plan_path):
    """Every goal, hollowed once with each known hollow, re-linted each time: the
    first hollow that survives the lint reds the forge. `work` holds the forged
    plans; the caller removes it."""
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
            r, out = _relint(lint, forged_path)
            if r == 0:
                print(f"goals_forge: the hollowed check {hollow!r} still passed the lint "
                      f"in {gid} -- the plan's checks are hollow\n{out}", file=sys.stderr)
                return 1
    print(f"goals_forge: each planted forge failed the lint, in each of "
          f"{len(goals)} goal(s), as it must")
    return 0


def main(argv):
    usage = "usage: goals_forge.py --control | goals_forge.py <plan.md> --plant-forge"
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
        print("goals_forge: a plan's commands run only inside the check jail: run the "
              "forge through contract.py -- the row's check -- or in the room a suite "
              "builds: bwrap --unshare-uts --hostname engine-jail ...", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory(prefix="forge.") as work:
        if mode == "--control":
            # the control of the lint and forge rows: both tools over the control
            # plan the program holds beside them (never a goal of the work's plan)
            fixture = os.path.join(here, "control-plan.md")
            r1, out1 = _relint(lint, fixture)
            if r1 != 0:
                print(f"goals_forge: control: the lint refused the control plan: {out1}",
                      file=sys.stderr)
                return 1
            return _plant_forge(lint, work, fixture)
        return _plant_forge(lint, work, plan)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
