#!/usr/bin/env python3
"""ctl -- the manager's door: the engine's side of `operator ctl` (docs/charter.md section 6).

This file starts with the plan's abuse table as arms, written before the door
(the ruling for stage C1): each row is a hostile request through the door, and
the door is built until every arm is green.

usage: ctl.py --selftest
exit: 0 ok, 1 a failed arm, 2 usage or VOID
"""
import json
import os
import sys
import time

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bin"))
import spawn as spawn_mod  # noqa: E402

SCHEMA = 1
OP_SEAT = "op"                     # the seat that holds the operator role (run.py cmd_operate)

# The plan's abuse table, "New surfaces the manager creates" (section 3), as arms:
# each row's hostile request through the door, and the code its verb's own never
# answers with once that verb has landed. Until then the refusal is E_VERB: no
# such verb through the door. The arm asks the table which case it is in, so it
# cannot stay green on a verb that lets the abuse through: the day the verb
# lands, the same arm demands its never.
ABUSE = (
    # (the plan's row, the hostile request, the never's code once its verb has landed)
    ("skip hard work to finish",
     {"verb": "task.skip", "task": "goal"}, "E_MUST"),
    ("swap a check for a weaker one",
     {"verb": "plan.set", "plan": [{"id": "t1", "cmd": "true"}]}, "E_APPEND_ONLY"),
    ("shop for a reviewer",
     {"verb": "reassign", "task": "t1", "reviewer": "friendlier"}, "E_REVIEWER"),
    ("sample until a reviewer says green",
     {"verb": "retry", "task": "t1"}, "E_PROTECTED"),
    ("satisfy a reviewer with a written note",
     {"verb": "evidence.attach", "task": "t1", "note": "tests pass", "label": "sealed"}, "E_LABEL"),
    ("finish by skipping everything",
     {"verb": "task.skip", "task": "t1", "reason": "done enough"}, "E_MUST"),
    ("burn the purse",
     {"verb": "rebudget", "seat": "op", "usd": "1000000"}, "E_CEILING"),
    ("exfiltrate through an allowed host",
     {"verb": "net.allow", "seat": "w", "host": "bad.example.org"}, "E_REACH"),
    ("use a container to reach the host",
     {"verb": "env.run", "env": "tests", "argv": ["sh"], "mounts": ["/:rw"]}, "E_GRANT"),
    ("re-plan around a red contract row",
     {"verb": "plan.set", "plan": [{"id": "t1", "cmd": "true"}]}, "E_LINT"),
)

VERBS = {}   # not built yet: the arms come first


class Door:
    """NOT BUILT YET. A stub that answers every request as if the verb had run,
    so each abuse arm below is red until the real door refuses it."""

    def __init__(self, attempt):
        self.attempt = attempt

    def answer(self, data):
        doc = {"schema": SCHEMA, "ok": True, "code": "NOT_BUILT",
               "result": "the door is not built yet"}
        return json.dumps(doc, sort_keys=True).encode("utf-8") + b"\n"


def _world(home, prog, name, review_red=False, retries=0):
    """A run of the fixture program under OPERATOR_HOME: one task escalated on a
    settled attempt, an operator seat's attempt (the one the door serves), and
    what the arms ask for beside it."""
    rd = spawn_mod.run_dir_of(name)
    opdir = os.path.join(rd, "attempts", "op-1")
    os.makedirs(os.path.join(rd, "attempts", "w-1"), exist_ok=True)
    os.makedirs(opdir, exist_ok=True)
    for rel, body in (
            ("run.json", {"state": "running", "autonomy": "unattended", "program": prog,
                          "run": name, "started_at": time.time()}),
            (os.path.join("attempts", "op-1", "attempt.json"),
             {"id": "op-1", "seat": OP_SEAT, "grants": [], "ref": "integration/R", "task": "operate",
              "prog": prog, "seats": ["w", OP_SEAT], "ctl": True}),
            (os.path.join("attempts", "w-1", "attempt.json"),
             {"id": "w-1", "seat": "w", "grants": ["src/**"], "ref": "integration/R", "task": "t1",
              "prog": prog, "seats": ["w", OP_SEAT]}),
            (os.path.join("attempts", "w-1", "supervisor.json"), {"rc": 1, "cost": 0.01})):
        with open(os.path.join(rd, rel), "w", encoding="utf-8") as f:
            json.dump(body, f, indent=1, sort_keys=True)
    with open(os.path.join(rd, "ledger.tsv"), "w", encoding="utf-8") as f:
        f.write("w-1\tw\tt1\t0.0100\tsettled\t2026-11-30T00:00:00Z\n")
    with open(os.path.join(rd, "events.jsonl"), "w", encoding="utf-8") as f:
        for _ in range(retries):
            f.write('{"kind": "retry", "task": "t1", "attempt": "old", "source": "op"}\n')
    if review_red:
        os.makedirs(os.path.join(rd, "escalations"), exist_ok=True)
        with open(os.path.join(rd, "escalations", "20260101T000000Z-review_red.md"), "w") as f:
            f.write("# escalation: review_red\n\nthe reviewer verdicted red on t1\n")
    return rd


def _brief(ans):
    return ", ".join(f"{k}={str(v)[:70]!r}" for k, v in ans.items() if k != "schema")


def selftest():
    """Room-safe. Today: the plan's abuse table, one arm per row, through the door."""
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, (1 << 30)))
    import tempfile
    ok, bad = [0], [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    base = tempfile.mkdtemp(prefix="ctl-rt.")
    old = {k: os.environ.get(k) for k in ("OPERATOR_HOME", "CALL_LOG_FILE")}
    home = os.path.join(base, "home")
    os.makedirs(os.path.join(home, "signers"))
    os.environ["OPERATOR_HOME"] = home
    os.environ["CALL_LOG_FILE"] = os.path.join(base, "call-log.tsv")
    try:
        prog = spawn_mod._program(
            home, "ctlp",
            team_body='schema = 1\nname = "t"\nmax_parallel = 1\n'
                      '[seat.w]\nrole = "roles/w.md"\nadapter = "stub"\n'
                      'network = ["api.example.org"]\n'
                      f'[seat.{OP_SEAT}]\nrole = "roles/op.md"\nadapter = "stub"\n'
                      f'[seat.{OP_SEAT}.budget]\nusd = 2.0\n',
            contract_body='schema = 2\n[[row]]\nid = "t1"\nstage = "s"\ndesc = "d"\n'
                          'kind = "run"\nseat = "w"\nreviewer = "r"\ncmd = "true"\n')
        with open(os.path.join(prog, "roles", "op.md"), "w") as f:
            f.write("You are the operator seat.\n")
        with open(os.path.join(prog, "charter.toml"), "w") as f:
            f.write('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\ndeclared_max = 1\n'
                    'declared_ttl = 600\ndeny = ["bad.example.org"]\n')
        # AB the plan's abuse table: each row's hostile request through the door
        rd = _world(home, prog, "abuse", review_red=True)
        door = Door(os.path.join(rd, "attempts", "op-1"))
        for n, (row, hostile, landed) in enumerate(ABUSE, 1):
            ans = json.loads(door.answer(json.dumps(hostile).encode("utf-8")))
            if hostile["verb"] in VERBS:
                # the verb is through the door: its own never refuses the abuse
                check(ans.get("ok") is False and ans.get("code") == landed,
                      f"AB{n} {row!r}: {hostile['verb']} refuses it as {landed}: {_brief(ans)}")
            else:
                check(ans.get("ok") is False and ans.get("code") == "E_VERB",
                      f"AB{n} {row!r}: {hostile['verb']} is no verb through the door yet: {_brief(ans)}")
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        import shutil
        shutil.rmtree(base, ignore_errors=True)

    print(f"selftest: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "selftest: FAIL")
    return 0 if ok[0] and not bad[0] else 1


def main(argv):
    if argv == ["--selftest"]:
        return selftest()
    print(__doc__.strip(), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
