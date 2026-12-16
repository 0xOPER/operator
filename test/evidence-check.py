#!/usr/bin/env python3
"""evidence-check -- bin/contract.py's evidence arms (docs/charter.md section 8), room-safe.

The hollow twin and the reviewed-only label, the exact and the measured lint
against existence-class anchors, the mutation floor's law and its caps, the
evidence mix, and the pin's hollow twin that the label reads: the arms that fail
when one of those guards is neutered (the CT-* rows of test/neuters.py that name
this script). They live here, not in
contract.py --selftest, on purpose: that suite starts 63 child interpreters
and each compiles the whole file, so every line added to it is paid 63 times
over (measured before the move: a second on the suite, which the ratchet then
runs again for every row that names it). The jail arms stay where their
fixtures are, in contract.py --first-level.

usage: test/evidence-check.py            (by hand: python3 -I test/evidence-check.py)
exit: 0 every arm holds, 1 one failed
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bin"))
sys.path.insert(0, os.path.join(ROOT, "bin", "lib"))
import contract as ct  # noqa: E402
# the engine's names as the module holds them: a neutered contract.py is the one imported
from contract import (Finding, HOLLOW_LINE, LINE_GREEN, LINE_RED, MUTANT_CAP,  # noqa: E402
                      ORACLE_RED, REVIEWED_ONLY, TEST_FILE_RE, TWIN_GREEN, TWIN_RED, cmd_done,
                      cmd_lint,
                      effective_label_of, evaluate, evaluate_task_machine_rows, format_mix,
                      gate_task_green, hollow_export, judge_mutants, judge_twin, kept_result,
                      label_line, load,
                      closure_why, mutant_budget, mutant_deadline, mutants_of, record, result_evidence,
                      result_labels, results_for, sample_mutants, task_mix, twinnable)

# the fixture contract the arms load: a sealed row and a ruling row that rests on it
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


def main():
    ok = [0]
    bad = [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    def prog(doc):
        d = tempfile.mkdtemp(prefix="ev.")
        with open(os.path.join(d, "contract.toml"), "w") as f:
            f.write(doc)
        return d

    # --- evidence (M3): the hollow twin and the reviewed-only label ---------------
    # T1 the recipe: bodies leave, paths, modes and what the seal pins stay, links
    # are never followed (what test/forge/hollow.py knows of hollowing, one recipe)
    tw = tempfile.mkdtemp(prefix="twin.")
    try:
        def put(rel, body, mode=None):
            fp = os.path.join(tw, "x", rel)
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            with open(fp, "wb") as f:
                f.write(body)
            if mode is not None:
                os.chmod(fp, mode)

        def body(rel):
            return open(os.path.join(tw, "x", rel), "rb").read()

        os.makedirs(os.path.join(tw, "x"))
        put("src/a.py", b"v = 1\n")
        put("src/run.sh", b"echo hi\n", 0o755)
        put("src/pkg/a/tests/v.txt", b"vectors\n")
        put("tests/t.py", b"def test_a():\n    assert 1\n")
        put("tests/data/vectors.txt", b"secret\n")
        put("pytest.ini", b"[pytest]\n")
        put("README.md", b"docs\n")
        put("empty.txt", b"")
        os.symlink("a.py", os.path.join(tw, "x", "src", "link.py"))
        n = hollow_export(os.path.join(tw, "x"), (["pytest.ini"], ["tests", "src/pkg/**/tests"]))
        check(n == 3 and body("src/a.py") == b"" and body("README.md") == b""
              and body("src/run.sh") == b"" and body("src/pkg/a/tests/v.txt") == b"vectors\n"
              and os.stat(os.path.join(tw, "x", "src", "run.sh")).st_mode & 0o111
              and body("tests/t.py") == b"def test_a():\n    assert 1\n"
              and body("tests/data/vectors.txt") == b"secret\n"
              and body("pytest.ini") == b"[pytest]\n" and body("empty.txt") == b""
              and os.path.islink(os.path.join(tw, "x", "src", "link.py"))
              and body("src/link.py") == b"",
              f"T1 the twin keeps paths, modes and the seal, and empties the rest: {n}")
        n2 = hollow_export(os.path.join(tw, "x"), ([], []))
        check(n2 == 4 and body("tests/t.py") == b"" and body("pytest.ini") == b""
              and body("src/pkg/a/tests/v.txt") == b"" and body("src/link.py") == b"",
              f"T1b nothing kept empties the tests too, a link is left alone: {n2}")
        # the one-line twin (the review's F1): every body outside the seal is one line of
        # text, an empty body included (the tree here is T1b's, all empty), so a check that
        # needs one byte of a file is green; what the seal keeps is not replaced
        n3 = hollow_export(os.path.join(tw, "x"), (["pytest.ini"], ["tests", "src/pkg/**/tests"]),
                           body=HOLLOW_LINE)
        check(n3 == 4 and body("src/a.py") == HOLLOW_LINE and body("README.md") == HOLLOW_LINE
              and body("src/run.sh") == HOLLOW_LINE and body("empty.txt") == HOLLOW_LINE
              and body("tests/t.py") == b"" and body("pytest.ini") == b""
              and body("src/pkg/a/tests/v.txt") == b""
              and os.path.islink(os.path.join(tw, "x", "src", "link.py"))
              and os.stat(os.path.join(tw, "x", "src", "run.sh")).st_mode & 0o111
              and HOLLOW_LINE.count(b"\n") == 1 and HOLLOW_LINE.endswith(b"\n")
              and all(c in HOLLOW_LINE for c in b"0123456789abcdefghijklmnopqrstuvwxyz"),
              f"T1c the one-line twin gives every body outside the seal one line of text: {n3}")
        # the plan template's lint plants the same line ahead of a candidate: one line, or
        # the lint and the engine would judge a check by two different trees
        with open(os.path.join(ROOT, "profiles", "templates", "plan", "checks", "goals_lint.py"),
                  encoding="utf-8") as f:
            lint_line = re.search(r'^HOLLOW_LINE = "(.*)"$', f.read(), re.M)
        check(lint_line is not None and lint_line.group(1).encode("utf-8").decode("unicode_escape").encode("utf-8")
              == HOLLOW_LINE,
              f"T1d the plan lint's one-line tree is the engine's one-line twin: {lint_line and lint_line.group(1)!r}")
    finally:
        shutil.rmtree(tw, ignore_errors=True)
    # T2 no row writes the label: neither a key nor an evidence value
    for doc_ro, needle, shape in (
        (SOUND.replace('oracle = ["tests"]', 'oracle = ["tests"]\nreviewed_only = false', 1),
         "no row sets, clears or renames", "a key"),
        (SOUND.replace('oracle = ["tests"]', 'oracle = ["tests"]\nevidence = "reviewed-only"', 1),
         "no row writes the reviewed-only label", "an evidence value"),
    ):
        try:
            load(prog(doc_ro))
            check(False, f"T2 the label cannot be forged through {shape}")
        except Finding as e:
            check(needle in str(e), f"T2 the label cannot be forged through {shape}: {e}")
    # T3 the label is the twin's verdict: a twinnable green earns its label only when
    # twin marks were filed and every twin mark carried is *_RED; missing all marks,
    # green, timeout or unknown marks read reviewed-only; a red result keeps its label
    sealed = {"id": "suite", "kind": "run", "evidence": "sealed"}
    reach = {"id": "docs", "kind": "run", "evidence": "author-reachable"}
    check(result_evidence(reach, 0, {"twin": TWIN_GREEN}) == REVIEWED_ONLY
          and result_evidence(sealed, 0, {"twin": TWIN_GREEN}) == REVIEWED_ONLY
          and result_evidence(sealed, 0, {"twin": TWIN_RED}) == REVIEWED_ONLY
          and result_evidence(sealed, 0, {"twin": TWIN_RED, "line": LINE_RED}) == "sealed"
          and result_evidence(sealed, 0, None) == REVIEWED_ONLY
          and result_evidence(sealed, 0, {}) == REVIEWED_ONLY
          and result_evidence(sealed, 1, {"twin": TWIN_GREEN}) == "sealed",
          "T3 a green is reviewed-only unless every expected twin mark was filed and went red")
    check(result_evidence(sealed, 0, {"twin": TWIN_RED, "line": LINE_GREEN}) == REVIEWED_ONLY
          and result_evidence(sealed, 0, {"twin": TWIN_GREEN, "line": LINE_RED}) == REVIEWED_ONLY
          and result_evidence(sealed, 0, {"twin": TWIN_RED, "line": LINE_RED}) == "sealed"
          and result_evidence(sealed, 0, {"line": LINE_GREEN}) == REVIEWED_ONLY
          and result_evidence(sealed, 1, {"twin": TWIN_RED, "line": LINE_GREEN}) == "sealed"
          and ct.twin_marks(sealed) == ("twin", "line"),
          "T3b a green is reviewed-only when either twin stayed green, and sealed when both went red")
    check(result_evidence({"id": "g", "kind": "git", "evidence": "author-reachable",
                           "require": ["docs/**"]}, 0) == REVIEWED_ONLY
          and result_evidence({"id": "g", "kind": "git", "evidence": "author-reachable",
                               "require": ["docs/**"], "forbid": ["secrets/**"]}, 0)
          == REVIEWED_ONLY
          and ct.label_of({"id": "g", "kind": "git", "evidence": "author-reachable",
                           "require": ["docs/**"], "forbid": ["secrets/**"]}) == REVIEWED_ONLY
          and result_evidence({"id": "t", "kind": "tsv", "evidence": "author-reachable"}, 0)
          == "author-reachable"
          and twinnable(sealed) and not twinnable({"kind": "run", "driver": "external"})
          and not twinnable({"kind": "git"}),
          "T3b a git row is its own hollow twin, forbid or not; a tsv row and a verdict "
          "row are not")
    # N5 (the second review's M3-F4) end to end through `done`, on git rows alone (no
    # shell runs): a git row with a dummy forbid reads reviewed-only on its line, as a
    # require-only one does, and the effective count is of rows. Before:
    # `g.forbid git evidence=author-reachable` and `(effective: 1 reviewed-only,
    # 1 author-reachable)` beside 2 rows
    n5_base = tempfile.mkdtemp(prefix="n5.")
    n5_repo = os.path.join(n5_base, "repo")
    os.makedirs(os.path.join(n5_repo, "src"))
    genv5 = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                 GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")

    def n5_git(*a):
        subprocess.run(["git", "-C", n5_repo, *a], check=True, capture_output=True, env=genv5,
                       stdin=subprocess.DEVNULL)

    def n5_put(rel, body):
        fp5 = os.path.join(n5_repo, rel)
        os.makedirs(os.path.dirname(fp5), exist_ok=True)
        with open(fp5, "w") as f:
            f.write(body)

    def n5_sha():
        return subprocess.run(["git", "-C", n5_repo, "rev-parse", "HEAD"], capture_output=True,
                              text=True, check=True).stdout.strip()

    n5_git("init", "-q")
    os.makedirs(os.path.join(n5_repo, ".git", "info"), exist_ok=True)
    with open(os.path.join(n5_repo, ".git", "info", "attributes"), "w") as f:
        f.write(ct.ATTRIBUTES + "\n")
    n5_put("README.md", "# d\n")
    n5_put("src/a.py", "v = 1\n")
    n5_git("add", "-A")
    n5_git("commit", "-qm", "base")
    n5_pin = n5_sha()
    n5_put("src/a.py", "v = 2\n")
    n5_put("docs/x.md", "x\n")
    n5_git("add", "-A")
    n5_git("commit", "-qm", "candidate")
    n5_prog = prog('schema = 2\n'
                   '[[row]]\nid = "g.forbid"\nstage = "verify"\ndesc = "require and a dummy forbid"\n'
                   'kind = "git"\nseat = "w"\nreviewer = "r"\nrequire = ["src/**"]\n'
                   'forbid = ["nonexistent/**"]\n'
                   '[[row]]\nid = "g.require"\nstage = "verify"\ndesc = "require only"\n'
                   'kind = "git"\nseat = "w"\nreviewer = "r"\nrequire = ["docs/**"]\n')
    n5_keys = ("CONTRACT_REPO", "CONTRACT_TIP", "CONTRACT_PIN", "CONTRACT_ARM", "CALL_LOG_FILE")
    n5_old = {k: os.environ.get(k) for k in n5_keys}
    os.environ.update(CONTRACT_REPO=n5_repo, CONTRACT_TIP=n5_sha(), CONTRACT_PIN=n5_pin,
                      CONTRACT_ARM="n5", CALL_LOG_FILE=os.path.join(n5_base, "cl.tsv"))
    import contextlib
    import io
    buf5, rc5 = io.StringIO(), None
    try:
        with contextlib.redirect_stdout(buf5):
            try:
                cmd_done(n5_prog)
                rc5 = 0
            except SystemExit as e:
                rc5 = e.code
    finally:
        for k, v in n5_old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    out5 = buf5.getvalue()
    check(rc5 == 0 and out5.count("git evidence=" + REVIEWED_ONLY) == 2
          and "author-reachable" not in out5
          and f"done: 2 {REVIEWED_ONLY} (2 reviewed) (effective: 2 {REVIEWED_ONLY})" in out5,
          f"N5 a git row is reviewed-only, forbid or not, and done counts rows: rc={rc5} {out5!r}")
    # N15 (the third review's step 6: the rest of F5) advance and done refuse, naming the
    # rows, when every machine row among the rows they evaluate is unknown, as the gate
    # refuses such a task, and before any row runs (no repository is even asked for);
    # they used to print the unrun rows and exit 0. The row itself reads reviewed-only
    # there, never sealed (the reviewer's line at enclosure: `2_PIN_TWIN: None label=
    # sealed`), whether the pin's record says nothing for it or contradicts itself. A
    # known row among the unknown ones closes on the weakest label as before
    n15_home = tempfile.mkdtemp(prefix="n15.")
    n15_old = {k: os.environ.get(k) for k in ("OPERATOR_HOME", "CONTRACT_REPO", "CONTRACT_TIP",
                                              "CONTRACT_PIN", "CONTRACT_ARM", "CALL_LOG_FILE")}
    n15_row = ('[[row]]\nid = "tests.unittest"\nstage = "verify"\ndesc = "d"\nkind = "run"\n'
               'seat = "w"\nreviewer = "r"\ncmd = "true"\n')
    n15_pu = prog('schema = 2\n' + n15_row)
    n15_pm = prog('schema = 2\n' + n15_row + '[[row]]\nid = "g.require"\nstage = "verify"\n'
                                        'desc = "require only"\nkind = "git"\nseat = "w"\nreviewer = "r"\n'
                                        'require = ["docs/**"]\n')

    def n15_verb(fn, p, run="r0"):
        # the verb's exit code, or the refusal it raised instead of the line (a verb that
        # went past the refusal and asked for a repository says so here)
        buf, code = io.StringIO(), None
        with contextlib.redirect_stdout(buf):
            try:
                fn(p, run)
                code = 0
            except SystemExit as e:
                code = e.code
            except (ct.Void, ct.Finding) as e:
                code = f"{type(e).__name__}: {e}"
        return code, buf.getvalue()

    os.environ["OPERATOR_HOME"] = n15_home
    real_check15 = ct.run_check
    try:
        os.makedirs(os.path.join(n15_home, "runs", "r0"))
        with open(os.path.join(n15_home, "runs", "r0", "run.json"), "w") as f:
            json.dump({}, f)   # a run whose pin measured nothing: an empty record
        for k15 in ("CONTRACT_REPO", "CONTRACT_TIP", "CONTRACT_PIN", "CONTRACT_ARM"):
            os.environ.pop(k15, None)
        n15_lab = {}
        for shape, rec15 in (("absent", {}), ("contradicting itself", {"tests.unittest": {"hollow_green": True,
                                                                                        "hollow_rc": 1}})):
            r15 = load(n15_pu, hollow=rec15)["by_id"]["tests.unittest"]
            n15_lab[shape] = (r15["pin_twin"], ct.label_of(r15),
                              result_evidence(r15, 0, {"twin": TWIN_RED, "line": LINE_RED, "oracle": ORACLE_RED}),
                              ct.unrun_rows([r15]))
        rc_d, out_d = n15_verb(ct.cmd_done, n15_pu)
        rc_a, out_a = n15_verb(ct.cmd_advance, n15_pu)
        n15_line = ("refused: the hollow twin did not run at the pin for tests.unittest: unknown is never "
                    "clean, and nothing here closes on machine evidence that is all unknown; start the "
                    "run again so the pin measures its baseline\n")
        check(all(v == (None, REVIEWED_ONLY, REVIEWED_ONLY, ["tests.unittest"]) for v in n15_lab.values())
              and rc_d == 1 and rc_a == 1 and out_d == "done: " + n15_line and out_a == "advance: " + n15_line,
              f"N15 an unknown derived row reads reviewed-only, never sealed, and done and advance "
              f"refuse a program whose machine rows are all unknown before any row runs: "
              f"{n15_lab} rc={rc_d},{rc_a} {out_d!r} {out_a!r}")
        # ... a known row among them: the verb goes on and closes on the weakest label,
        # naming the row whose twin did not run (the run row's check is scripted, as in P5;
        # the git row needs no jail)
        ct.run_check = lambda row, *_a, **_k: (0, "stub.out", "c-" + row["id"],
                                               {"twin": TWIN_RED, "line": LINE_RED, "oracle": ORACLE_RED})
        os.environ.update(CONTRACT_REPO=n5_repo, CONTRACT_TIP=n5_sha(), CONTRACT_PIN=n5_pin,
                          CONTRACT_ARM="n15", CALL_LOG_FILE=os.path.join(n15_home, "cl.tsv"))
        rc_m, out_m = n15_verb(ct.cmd_done, n15_pm)
        # ... and the stage advance evaluates, when that stage alone is all unknown: the
        # first stage's known row goes green once, then the verb refuses the second
        n15_ps = prog('schema = 2\n[[row]]\nid = "g.require"\nstage = "one"\ndesc = "require only"\n'
                      'kind = "git"\nseat = "w"\nreviewer = "r"\nrequire = ["docs/**"]\n'
                      + n15_row.replace('stage = "verify"', 'stage = "two"'))
        os.environ.update(CONTRACT_ARM="n15s", CALL_LOG_FILE=os.path.join(n15_home, "cls.tsv"))
        rc_s1, out_s1 = n15_verb(ct.cmd_advance, n15_ps)
        rc_s2, out_s2 = n15_verb(ct.cmd_advance, n15_ps)
    finally:
        ct.run_check = real_check15
        for k, v in n15_old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(n15_home, ignore_errors=True)
    check(rc_m == 0 and "refused" not in out_m
          and "green  tests.unittest rc=0 evidence=" + REVIEWED_ONLY in out_m
          and "green  g.require git evidence=" + REVIEWED_ONLY in out_m
          and out_m.count("evidence=" + REVIEWED_ONLY) == 2
          and "the hollow twin did not run for tests.unittest (unknown, never clean)" in out_m
          and f"done: 2 {REVIEWED_ONLY} (2 reviewed) (effective: 2 {REVIEWED_ONLY})" in out_m,
          f"N15b a known row among the unknown ones: the verb closes on the weakest label as "
          f"before and names the row: rc={rc_m} {out_m!r}")
    check(rc_s1 == 0 and "advance: stage=one red=0" in out_s1 and "refused" not in out_s1
          and rc_s2 == 1 and out_s2 == "advance: " + n15_line,
          f"N15c advance refuses the stage it evaluates when that stage alone is all unknown, "
          f"after a known stage went green: rc={rc_s1},{rc_s2} {out_s1[-90:]!r} {out_s2!r}")
    shutil.rmtree(n5_base, ignore_errors=True)
    # T4 the label is the weakest link: a task resting on a reviewed-only row says so,
    # and one that does not rest on it is untouched
    t4 = load(prog('schema = 2\n'
                   '[[row]]\nid = "docs"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "x"\n'
                   'reviewer = "y"\ncmd = "grep -q x a.md"\n'
                   '[[row]]\nid = "suite"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "x"\n'
                   'reviewer = "y"\ncmd = "pytest -q"\noracle = ["tests"]\n'
                   '[[row]]\nid = "ship"\nstage = "t"\ndesc = "d"\nkind = "ruling"\nseat = "o"\n'
                   'reviewer = "p"\ndeps = ["docs"]\n'))
    check(effective_label_of(t4, "ship") == "author-reachable"
          and effective_label_of(t4, "ship", {"docs": REVIEWED_ONLY}) == REVIEWED_ONLY
          and effective_label_of(t4, "ship", {"suite": REVIEWED_ONLY}) == "author-reachable"
          and effective_label_of(t4, "suite", {"suite": REVIEWED_ONLY}) == REVIEWED_ONLY
          # the oracle twin's verdict is the label the result carries, so the weakest
          # link reads it too (WP-P, the second review's M3-F17)
          and result_evidence({"id": "suite", "kind": "run", "oracle": ["tests"]}, 0,
                              {"twin": TWIN_RED, "line": LINE_RED,
                               "oracle": ct.ORACLE_GREEN}) == REVIEWED_ONLY
          and effective_label_of(t4, "suite", {"suite": REVIEWED_ONLY}) == REVIEWED_ONLY,
          "T4 a reviewed-only row is the weakest link of every task that rests on it")
    # T5 the twin's verdict rides the filed row, and an unmeasured green is not kept
    t5_base = tempfile.mkdtemp(prefix="twin-log.")
    old_clf = os.environ.get("CALL_LOG_FILE")
    os.environ["CALL_LOG_FILE"] = os.path.join(t5_base, "cl.tsv")
    try:
        t5p = prog(SOUND)
        t5 = load(t5p)
        rf = os.path.join(t5_base, "rf.out")
        open(rf, "w").write("ok\n")
        cid = record("tests.frozen", "c" * 40, "-", 0, rf, t5["prog_key"], pin="b" * 40,
                     marks=(("twin", TWIN_GREEN), ("line", LINE_RED), ("oracle", ORACLE_RED)))
        facts = {}
        got = results_for(t5, "c" * 40, "-", pin="b" * 40, facts=facts)
        fkey = ("tests.frozen", "c" * 40, "-")
        check(got.get(fkey) == (0, cid) and facts.get(fkey, {}).get("twin") == TWIN_GREEN
              and facts.get(fkey, {}).get("rc") == "0"
              and result_evidence(t5["by_id"]["tests.frozen"], 0, facts.get(fkey)) == REVIEWED_ONLY
              and not kept_result(t5["by_id"]["tests.frozen"], 0, {"rc": "0"})
              and not kept_result(t5["by_id"]["tests.frozen"], 0, {"twin": TWIN_RED})
              and not kept_result(t5["by_id"]["tests.frozen"], 0, {"line": LINE_RED})
              # a sealed row's kept green carries the oracle twin's mark too (M3-F17)
              and not kept_result(t5["by_id"]["tests.frozen"], 0, {"twin": TWIN_RED,
                                                                   "line": LINE_RED})
              and kept_result(t5["by_id"]["tests.frozen"], 0,
                              {"twin": TWIN_RED, "line": LINE_RED, "oracle": ORACLE_RED})
              and kept_result(t5["by_id"]["tests.frozen"], 1, {}),
              f"T5 the twin's verdict rides the filed row: {facts}")
        # T5b a receipt read back from the log keeps both verdicts and the label they earned
        # (the record carries the sealed row's third mark: a green filed without it is filed
        # again, so the read-back would re-run the check rather than read the receipt)
        cid = record("tests.frozen", "c" * 40, "-", 0, rf, t5["prog_key"], pin="b" * 40,
                     marks=(("twin", TWIN_GREEN), ("line", LINE_RED), ("oracle", ORACLE_RED)))
        ok5b, recs5b, _ = evaluate_task_machine_rows(
            t5p, os.path.join(t5_base, "norepo"), "c" * 40, "b" * 40, "-", "tests.frozen",
            call_log_path=os.path.join(t5_base, "cl.tsv"))
        check(ok5b and len(recs5b) == 1 and recs5b[0].get("kept") is True
              and recs5b[0].get("twin") == TWIN_GREEN and recs5b[0].get("line") == LINE_RED
              and recs5b[0].get("oracle") == ORACLE_RED
              and recs5b[0]["evidence"] == REVIEWED_ONLY,
              f"T5b a receipt read back from the log carries both twins' verdicts: {recs5b}")
    finally:
        if old_clf is None:
            os.environ.pop("CALL_LOG_FILE", None)
        else:
            os.environ["CALL_LOG_FILE"] = old_clf
        shutil.rmtree(t5_base, ignore_errors=True)
    # T6 the evaluators: every run row is asked for its twin, the verdict becomes the
    # receipt's label and the summary's word, and an unmeasured kept green re-runs
    # (run_check is scripted here: its own twin run is the first-level suite's arm)
    t6p = prog('schema = 2\n[[row]]\nid = "docs"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
               'seat = "w"\nreviewer = "r"\ncmd = "grep -q x a.md"\n'
               '[[row]]\nid = "suite"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
               'reviewer = "r"\ncmd = "pytest -q"\noracle = ["tests"]\n')
    t6_base = tempfile.mkdtemp(prefix="twin-ev.")
    real_check, seen = ct.run_check, []

    def scripted_check(row, *_a, record_log=True, **kw):
        # as run_check: a verdict exists only when the caller asked for the twin
        seen.append((row["id"], kw.get("twin", False)))
        green = row["id"] == "docs"  # the docs row cannot fail on wrong work
        facts = ({"twin": TWIN_GREEN if green else TWIN_RED, "line": LINE_GREEN if green else LINE_RED,
                  **(({"oracle": ct.ORACLE_GREEN if green else ORACLE_RED}) if row.get("oracle") else {})}
                 if kw.get("twin") else {})
        return 0, "stub.out", "c-" + row["id"], facts

    ct.run_check = scripted_check
    try:
        norepo = os.path.join(t6_base, "norepo")
        ok6, recs6, sum6 = evaluate_task_machine_rows(
            t6p, norepo, "d" * 40, "e" * 40, "t6", "docs", call_log_path=os.path.join(t6_base, "none.tsv"))
        seen6 = list(seen)
        t6c = load(t6p)
        red6, lines6 = evaluate(t6c, t6p, norepo, "d" * 40, "t6", [t6c["by_id"]["docs"]], {}, facts={})
        n_seen = len(seen)
        kept6, klines6 = evaluate(t6c, t6p, norepo, "d" * 40, "t6", [t6c["by_id"]["docs"]],
                                  {("docs", "d" * 40, "t6"): (0, "old")}, facts={})
        n_unmeasured = len(seen) - n_seen
        meas6, mlines6 = evaluate(t6c, t6p, norepo, "d" * 40, "t6", [t6c["by_id"]["docs"]],
                                  {("docs", "d" * 40, "t6"): (0, "old")},
                                  facts={("docs", "d" * 40, "t6"): {"twin": TWIN_GREEN, "line": LINE_RED}})
        check(ok6 and [r["evidence"] for r in recs6] == [REVIEWED_ONLY, "sealed"]
              and recs6[0].get("twin") == TWIN_GREEN and recs6[1].get("twin") == TWIN_RED
              and recs6[0].get("line") == LINE_GREEN and recs6[1].get("line") == LINE_RED
              and "docs=green[reviewed-only]" in sum6 and "suite=green[sealed]" in sum6
              and seen6 == [("docs", True), ("suite", True)],
              f"T6 each run row runs its twin and wears its verdict: {sum6} {seen6} {recs6}")
        check(red6 == 0 and "evidence=reviewed-only" in lines6[0]
              and n_unmeasured == 1 and "(kept:" not in klines6[0]
              and kept6 == 0 and "(kept: result key matches) evidence=reviewed-only" in mlines6[0],
              f"T6b evaluate labels, re-runs an unmeasured green and keeps a measured one: "
              f"{lines6} {klines6} {mlines6}")
    finally:
        ct.run_check = real_check
        shutil.rmtree(t6_base, ignore_errors=True)

    # --- refusals for lies (M3): the lint against existence-class anchors --------
    # E1 the shape load can name exactly: a bare test/[ predicate over literals
    # cannot carry expect_base_fail, and the refusal names both honest ways out
    E_ROW = ('schema = 2\n[[row]]\nid = "a"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
             'seat = "x"\nreviewer = "y"\ncmd = ')
    for toml_cmd, label in (('"test -f src/new.py"', "test -f"), ('"[ -e src/new.py ]"', "[ -e ]"),
                            ('"test -s out.md"', "test -s"), ('"/bin/test -d src"', "an absolute test")):
        try:
            load(prog(E_ROW + toml_cmd + "\nexpect_base_fail = true\n"))
            check(False, f"E1 {label} cannot carry expect_base_fail")
        except Finding as e:
            check("existence-class anchor" in str(e) and "`control` twin" in str(e)
                  and "reviewed-only label" in str(e),
                  f"E1 {label} cannot carry expect_base_fail, both ways out named: {e}")
    # E2 everything else is left to the measurement: these load, the twin judges them
    for toml_cmd in ('"[ -f a ] || [ -f b ]"', '"[ -f src/new.py ] && echo have"',
                     '"ls src/new.py"', '"test -f xxx \\"$(cat where)\\""',
                     '"python3 -I -c \\"import sys; sys.exit(1)\\""'):
        try:
            load(prog(E_ROW + toml_cmd + "\nexpect_base_fail = true\n"))
            check(True, f"E2 {toml_cmd} loads: the measurement judges it")
        except Finding as e:
            check(False, f"E2 {toml_cmd} loads: the measurement judges it: {e}")
    # E3 the measurement: a green whose hollow twin stayed green is an existence-class
    # anchor when the row claims expect_base_fail (refused, the verdict still filed);
    # the same green without the claim is only labelled; a twin that went red, a
    # candidate that went red, or no twin at all changes nothing
    e_row = {"id": "exist", "kind": "run", "evidence": "author-reachable", "expect_base_fail": True}
    plain = {k: v for k, v in e_row.items() if k != "expect_base_fail"}
    rc_e, facts_e, note_e = judge_twin(e_row, 0, 0)
    rc_p, facts_p, note_p = judge_twin(plain, 0, 0)
    check(rc_e == 1 and facts_e == {"twin": TWIN_GREEN} and b"existence-class anchor" in note_e
          and b"`control` twin" in note_e and b"reviewed-only label" in note_e
          and rc_p == 0 and facts_p == {"twin": TWIN_GREEN} and not note_p
          and judge_twin(e_row, 0, 1) == (0, {"twin": TWIN_RED}, b"")
          and judge_twin(e_row, 0, None) == (0, {}, b"")
          and judge_twin(e_row, 3, None) == (3, {}, b"")
          and result_evidence(plain, rc_p, facts_p) == REVIEWED_ONLY,
          "E3 the twin refuses an expect_base_fail row that cannot fail, and labels the rest")
    # E3b the one-line twin refuses too (the review's F1): green on it and red on the empty
    # twin is the one-byte anchor, refused with both honest ways out and the verdicts filed;
    # the same green without the claim is only labelled
    rc_b, facts_b, note_b = judge_twin(e_row, 0, 1, 0)
    rc_b2, facts_b2, note_b2 = judge_twin(plain, 0, 1, 0)
    rc_b3, facts_b3, note_b3 = judge_twin(e_row, 0, 1, 1)
    check(rc_b == 1 and facts_b == {"twin": TWIN_RED, "line": LINE_GREEN}
          and b"one-byte anchor" in note_b and b"`control` twin" in note_b
          and b"reviewed-only label" in note_b
          and rc_b2 == 0 and facts_b2 == {"twin": TWIN_RED, "line": LINE_GREEN} and not note_b2
          and result_evidence(plain, rc_b2, facts_b2) == REVIEWED_ONLY
          and rc_b3 == 0 and facts_b3 == {"twin": TWIN_RED, "line": LINE_RED} and not note_b3
          and judge_twin(e_row, 0, None, None) == (0, {}, b"")
          and judge_twin(e_row, 2, None, None) == (2, {}, b""),
          "E3b the one-line twin refuses a one-byte anchor under expect_base_fail, and labels the rest")
    # E4 lint: a row with no anchor is no finding. It is named, so the author sees
    # which rows will be reviewed-only unless they can fail
    import contextlib
    import io
    lint_out = io.StringIO()
    lint_rc = 0
    try:
        with contextlib.redirect_stdout(lint_out):
            cmd_lint(prog('schema = 2\n[[row]]\nid = "a"\nstage = "s"\ndesc = "real check"\n'
                          'kind = "run"\nseat = "x"\nreviewer = "y"\ncmd = "grep -q x a.md"\n'))
    except SystemExit as e:
        lint_rc = e.code or 0
    check(lint_rc == 0 and "findings=0" in lint_out.getvalue()
          and "unanchored=1" in lint_out.getvalue() and "unanchored a:" in lint_out.getvalue()
          and "reviewed-only unless its hollow twins stay red" in lint_out.getvalue(),
          f"E4 an unanchored row carries the label instead of a refusal: {lint_out.getvalue()}")

    # --- the linters' configs and twin (the M3 review's N3). A linter finds nothing wrong
    # with an empty file, so its empty twin stayed green and every honest lint and type
    # row collapsed to reviewed-only: such a row runs the one-line twin alone, and a
    # green is kept on that verdict. Every config the tools read is sealed (the live
    # arm is the first level's N4f): the names here are each tool's own discovery ---
    import derive as dv_n3
    lint_n3 = {"id": "lint.ruff", "kind": "run", "evidence": "sealed"}
    check(ct.twin_marks(lint_n3) == ("line",) and ct.twin_marks({"id": "vet.go"}) == ("line",)
          and ct.twin_marks(sealed) == ("twin", "line")
          and ct.twin_marks({"id": "tests.unittest"}) == ("twin", "line")
          # a derived linter with an oracle runs the oracle twin too (WP-P, M3-F17)
          and ct.twin_marks({"id": "lint.ruff", "oracle": ["pyproject.toml"]}) == ("line", "oracle")
          and ct.LINT_IDS <= dv_n3.DERIVED_IDS
          and judge_twin(lint_n3, 0, None, 1) == (0, {"line": LINE_RED}, b"")
          and judge_twin(lint_n3, 0, None, 0) == (0, {"line": LINE_GREEN}, b"")
          and result_evidence(lint_n3, 0, {"line": LINE_GREEN}) == REVIEWED_ONLY
          and result_evidence(lint_n3, 0, {"line": LINE_RED}) == "sealed"
          and kept_result(lint_n3, 0, {"line": LINE_RED}) is True
          and kept_result(lint_n3, 0, {"twin": TWIN_RED}) is False
          and not kept_result(sealed, 0, {"line": LINE_RED}),
          "N3 a linter or a type check runs the one-line twin alone, and a green is kept on its verdict")
    check({"ruff.toml", ".ruff.toml", "**/ruff.toml", "**/.ruff.toml", "**/pyproject.toml", ".flake8",
           "mypy.ini", ".mypy.ini", "clippy.toml", ".clippy.toml", ".cargo/config.toml", ".cargo/config",
           "**/tsconfig.json", ".gitignore", "**/.gitignore", ".ignore", "**/.ignore"} <= set(ct.RUNNER_CONFIG_NAMES)
          and ct._match_repo_glob("src/ruff.toml", "**/ruff.toml")
          and ct._match_repo_glob("web/app/tsconfig.json", "**/tsconfig.json")
          and ct._match_repo_glob("pkg/pyproject.toml", "**/pyproject.toml")
          and not ct._match_repo_glob("src/ruff.toml", ".ruff.toml")
          and "src/anything.py" not in ct.RUNNER_CONFIG_NAMES,
          "N3b every config the linters read is sealed, nested and ignore files among them")

    # --- the runner configs stay on every row's twin (the M3 review's N4): what the
    # twin keeps is what the seal names, go's module and sums among them, and a row
    # with no oracle keeps them too (the live arm is the first level's N4h) ---
    n4_files = ["package.json", "src/a.py", "web/app/tsconfig.json", "Makefile", "go.mod", "go.sum",
                "src/latest.py", "pkg/pyproject.toml", "lib/x.pth", "a/b/.ignore", "src/ruff.toml"]
    check(ct.runner_configs_present(n4_files) == sorted(p for p in n4_files if p != "src/a.py"
                                                        and p != "src/latest.py")
          and all((p in ct.runner_configs_present([p])) == any(ct._match_repo_glob(p, n) for n in ct.RUNNER_CONFIG_NAMES)
                  for p in n4_files + ["src/ruff.toml", "pytest.ini", "docs/pytest.ini/x.py", "Cargo.toml"]),
          f"N4 the runner configs are named one way, the seal's: {ct.runner_configs_present(n4_files)}")
    cfg_tw = tempfile.mkdtemp(prefix="cfg-twin.")
    try:
        for rel, body in (("package.json", b'{"test": "true"}\n'), ("pyproject.toml", b"[tool]\n"),
                          ("src/a.py", b"x = 1\n"), ("src/go.mod", b"module x\n")):
            fp4 = os.path.join(cfg_tw, "x", rel)
            os.makedirs(os.path.dirname(fp4), exist_ok=True)
            with open(fp4, "wb") as f:
                f.write(body)

        def cfg_body(rel):
            return open(os.path.join(cfg_tw, "x", rel), "rb").read()
        listed = ct.runner_configs_present(["package.json", "pyproject.toml", "src/a.py", "src/go.mod"])
        hollow_export(os.path.join(cfg_tw, "x"), (listed, []))
        check(cfg_body("package.json") == b'{"test": "true"}\n' and cfg_body("pyproject.toml") == b"[tool]\n"
              and cfg_body("src/a.py") == b"",
              f"N4b a twin built on what the seal names keeps the runner configs whole: {listed}")
    finally:
        shutil.rmtree(cfg_tw, ignore_errors=True)

    # --- a control is measured as the row it is (the review's N1). Before: a control
    # ran bare (no base probe, no twin) and filed a green that overwrote the control's
    # own measured result in the call log, and the promote gate read any green ---
    N1 = ('schema = 2\n'
          '[[row]]\nid = "ctl"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\nreviewer = "r"\n'
          'cmd = "test -f a"\n'
          '[[row]]\nid = "suite"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\nreviewer = "r"\n'
          'cmd = "pytest -q"\noracle = ["tests"]\ncontrol = "ctl"\n'
          '[[row]]\nid = "anchor"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\nreviewer = "r"\n'
          'cmd = "[ -f new ] && echo have"\nexpect_base_fail = true\n'
          '[[row]]\nid = "suite2"\nstage = "t"\ndesc = "d"\nkind = "run"\nseat = "w"\nreviewer = "r"\n'
          'cmd = "pytest -q"\noracle = ["tests"]\ncontrol = "anchor"\n')
    n1p, n1_base = prog(N1), tempfile.mkdtemp(prefix="n1.")
    n1c = load(n1p)
    # a one-commit repo: the base probe of an expect_base_fail control resolves the pin in it
    n1_norepo = os.path.join(n1_base, "repo")
    os.makedirs(n1_norepo)
    genv = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    with open(os.path.join(n1_norepo, "base"), "w") as f:
        f.write("base\n")
    for a in (("init", "-q"), ("add", "-A"), ("commit", "-qm", "base")):
        subprocess.run(["git", "-C", n1_norepo, *a], check=True, capture_output=True, env=genv,
                       stdin=subprocess.DEVNULL)
    n1_pin = subprocess.run(["git", "-C", n1_norepo, "rev-parse", "HEAD"], capture_output=True,
                            text=True, check=True).stdout.strip()
    old_pin, old_clf1 = os.environ.get("CONTRACT_PIN"), os.environ.get("CALL_LOG_FILE")
    os.environ["CONTRACT_PIN"] = n1_pin
    os.environ["CALL_LOG_FILE"] = os.path.join(n1_base, "cl.tsv")
    n1_seen = []

    def n1_check(row, _prog, _repo, _commit, arm, *_rest, record_log=True, **kw):
        # as run_check: a verdict exists only when the caller asked for the twin; the
        # base probe (no twin, nothing filed) is the one that is neither. Under the
        # arm "vac" the anchor's base probe exits 0 (the vacuous check)
        base_probe = not kw.get("twin") and not record_log
        n1_seen.append((row["id"], bool(kw.get("twin")), record_log))
        if row["id"] == "anchor" and base_probe:
            return (0 if arm == "vac" else 1), None, "base-probe", {}
        if row["id"] == "anchor":
            return 1, "stub.out", "c-anchor", {"twin": TWIN_GREEN, "line": LINE_RED}
        facts = {"twin": TWIN_GREEN, "line": LINE_RED} if kw.get("twin") else {}
        return 0, "stub.out", "c-" + row["id"], facts

    real_check1 = ct.run_check
    ct.run_check = n1_check
    try:
        # N1a the control runs through both twins, under its own key, and never bare
        red1, lines1 = evaluate(n1c, n1p, n1_norepo, "d" * 40, "n1a", [n1c["by_id"]["suite"]], {}, facts={})
        check(red1 == 0 and ("ctl", True, True) in n1_seen and ("ctl", False, True) not in n1_seen,
              f"N1a a control runs measured, with its twins: {lines1} {n1_seen}")
        # N1d the row's own run is measured with its twin: the hollow twin's verdict is
        # filed under the row, whatever label it earns. A missing mark and a green twin
        # read the same since M2-F31 (both reviewed-only), so the label alone cannot
        # tell a measured run from one that never asked for its twin.
        n1_seen.clear()
        f1d = {}
        red1d, lines1d = evaluate(n1c, n1p, n1_norepo, "d" * 40, "n1d", [n1c["by_id"]["suite"]], {}, facts=f1d)
        check(red1d == 0 and ("suite", True, True) in n1_seen and ("suite", False, True) not in n1_seen
              and f1d[("suite", "d" * 40, "n1d")].get("twin") == TWIN_GREEN
              and "evidence=reviewed-only" in lines1d[-1],
              f"N1d the row's own run files its hollow twin's verdict: {lines1d} {n1_seen} {f1d}")
        # N1b a measured control is used again, not re-run; a refused one fails its row
        n1_seen.clear()
        ckey = ("ctl", "d" * 40, "n1b")
        red2, lines2 = evaluate(n1c, n1p, n1_norepo, "d" * 40, "n1b", [n1c["by_id"]["suite"]],
                                {ckey: (0, "c0")}, facts={ckey: {"twin": TWIN_GREEN, "line": LINE_RED}})
        red3, lines3 = evaluate(n1c, n1p, n1_norepo, "d" * 40, "n1b", [n1c["by_id"]["suite"]],
                                {ckey: (1, "c1")}, facts={ckey: {"twin": TWIN_GREEN, "line": LINE_RED}})
        check(red2 == 0 and not [x for x in n1_seen if x[0] == "ctl"]
              and red3 == 1 and "its control ctl failed" in lines3[-1],
              f"N1b a measured control is used again, and a refused one fails its row: "
              f"{lines2} {lines3} {n1_seen}")
        # N1c an expect_base_fail control gets its base probe; its refusal is filed under
        # its own key and fails its row, and nothing of it runs afterwards
        n1_seen.clear()
        red4, lines4 = evaluate(n1c, n1p, n1_norepo, "d" * 40, "vac", [n1c["by_id"]["suite2"]], {}, facts={})
        check(red4 == 1 and "its control anchor failed" in lines4[-1] and "vacuous check" in lines4[-1]
              and n1_seen == [("anchor", False, False)],
              f"N1c an expect_base_fail control is probed on the base before it is trusted: "
              f"{lines4} {n1_seen}")
        # N1d a control refused by its twin (an existence-class anchor) fails its row in
        # the gate too, and the refusal is on the receipt (the base probe's cache is
        # this process's: emptied, so the probe runs again under this arm)
        n1_seen.clear()
        ct._BASE_FAIL_CACHE.clear()
        ok4, recs4, sum4 = evaluate_task_machine_rows(
            n1p, n1_norepo, "d" * 40, n1_pin, "n1d", "suite2", call_log_path=os.path.join(n1_base, "cl.tsv"))
        check(not ok4 and len(recs4) == 1 and recs4[0]["id"] == "suite2" and recs4[0]["rc"] == 1
              and "control anchor failed" in recs4[0]["tail"]
              and n1_seen == [("anchor", False, False), ("anchor", True, True)],
              f"N1d the gate's receipt carries the control's refusal: {recs4} {n1_seen}")
        # N1e the promote gate reads measured results only: a green filed without its
        # twins' verdicts is no pass, the same green measured is
        # the promote gate verifies the signed closure first, as start does (the review's
        # F3): a key, a signers file and a clean core are what an arm ruling needs
        sign_home = tempfile.mkdtemp(prefix="ev-sign.")
        os.makedirs(os.path.join(sign_home, "signers"))
        key4 = os.path.join(sign_home, "k")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key4, "-C", "t"],
                       check=True, capture_output=True, stdin=subprocess.DEVNULL)
        sf4 = os.path.join(sign_home, "signers", "allowed_signers")
        with open(sf4, "w") as f:
            f.write(f'owner@fixture namespaces="operator-ruling" {open(key4 + ".pub").read().strip()}\n')
        os.chmod(sf4, 0o600)
        core4 = os.path.join(sign_home, "core")
        os.makedirs(core4)
        with open(os.path.join(core4, "V"), "w") as f:
            f.write("0.1\n")
        genv = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                    GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        for a in (("init", "-q"), ("add", "-A"), ("commit", "-qm", "c")):
            subprocess.run(["git", "-C", core4, *a], check=True, capture_output=True, env=genv,
                           stdin=subprocess.DEVNULL)
        old_home4, old_core4 = os.environ.get("OPERATOR_HOME"), os.environ.get("RULING_CORE_GIT")
        os.environ["OPERATOR_HOME"], os.environ["RULING_CORE_GIT"] = sign_home, core4
        # the gate runs with no pin in the environment: evaluate_task_machine_rows sets
        # one for its rows and takes it back
        old_pin4 = os.environ.pop("CONTRACT_PIN", None)
        import ruling as rv4

        def sign_armed(p, **limits):
            rv4.sign(p, "arm", None, key4, **limits)   # no work repo named: the closure's base is empty
        gate_rd = tempfile.mkdtemp(prefix="gate.")
        g4p = prog(SOUND)
        g4 = load(g4p)
        sign_armed(g4p)
        with open(os.path.join(gate_rd, "run.json"), "w") as f:
            json.dump({"state": "running", "program": g4p, "arm_hash": "-", "base_commit": "b" * 40}, f)
        os.environ["CALL_LOG_FILE"] = os.path.join(gate_rd, "call-log.tsv")
        rf4 = os.path.join(gate_rd, "rf.out")
        open(rf4, "w").write("ok\n")
        record("tests.frozen", "d" * 40, "-", 0, rf4, g4["prog_key"], pin="b" * 40)
        why4 = gate_task_green(gate_rd, gate_rd, "tests.frozen", "d" * 40)
        record("tests.frozen", "d" * 40, "-", 0, rf4, g4["prog_key"], pin="b" * 40,
               marks=(("twin", TWIN_RED), ("line", LINE_RED), ("oracle", ORACLE_RED)))
        why5 = gate_task_green(gate_rd, gate_rd, "tests.frozen", "d" * 40)
        # ... its control too: a row is unverified while its control's green is unmeasured
        g5p = prog('schema = 2\n[[row]]\nid = "ctl"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
                   'reviewer = "r"\ncmd = "test -f a"\n'
                   '[[row]]\nid = "suite"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
                   'reviewer = "r"\ncmd = "pytest -q"\noracle = ["tests"]\ncontrol = "ctl"\n')
        g5 = load(g5p)
        sign_armed(g5p)
        with open(os.path.join(gate_rd, "run.json"), "w") as f:
            json.dump({"state": "running", "program": g5p, "arm_hash": "-", "base_commit": "b" * 40}, f)
        measured = (("twin", TWIN_RED), ("line", LINE_RED))
        # a sealed row's green is measured only with the oracle twin's mark too (M3-F17):
        # without it the gate files the result again and reads it as unverified
        measured_sealed = measured + (("oracle", ORACLE_RED),)

        def g5_gate():
            return gate_task_green(gate_rd, gate_rd, "suite", "d" * 40)

        record("ctl", "d" * 40, "-", 0, rf4, g5["prog_key"])
        w_ctl = g5_gate()
        record("ctl", "d" * 40, "-", 0, rf4, g5["prog_key"], pin="b" * 40, marks=measured)
        record("suite", "d" * 40, "-", 0, rf4, g5["prog_key"])
        w_row = g5_gate()
        record("suite", "d" * 40, "-", 0, rf4, g5["prog_key"], pin="b" * 40, marks=measured_sealed)
        check(why4 is not None and "unverified contract row(s) tests.frozen" in why4 and why5 is None
              and w_ctl is not None and "suite:control(ctl)" in w_ctl
              and w_row is not None and "unverified contract row(s) suite " in w_row + " "
              and g5_gate() is None,
              f"N1e the promote gate counts a measured result only, a control's too: "
              f"{why4} | {why5} | {w_ctl} | {w_row} | {g5_gate()}")
        # N1f the same gate verifies the signed closure first: a program nobody armed, and
        # one that moved after its arm ruling, refuse before a result is read
        g6p = prog(SOUND)
        g6 = load(g6p)
        with open(os.path.join(gate_rd, "run.json"), "w") as f:
            json.dump({"state": "running", "program": g6p, "arm_hash": "-", "base_commit": "b" * 40}, f)
        why6 = gate_task_green(gate_rd, gate_rd, "tests.frozen", "d" * 40)
        sign_armed(g6p)
        with open(os.path.join(g6p, "team.toml"), "a") as f:
            f.write("\n# moved after the ruling was signed\n")
        why7 = gate_task_green(gate_rd, gate_rd, "tests.frozen", "d" * 40)
        record("tests.frozen", "d" * 40, "-", 0, rf4, g6["prog_key"], pin="b" * 40,
               marks=measured_sealed)
        check(why6 is not None and "no arm ruling exists" in why6 and "re-sign the program" in why6
              and why7 is not None and "no longer closes as its arm ruling" in why7
              and "re-sign the program" in why7,
              f"N1f the promote gate verifies the signed closure before it reads a result: {why6} | {why7}")
        # N10 (the third review) a ruling's own limits are law wherever it verifies: an arm
        # ruling past its not-after closes nothing at the promote gate, and one signed for
        # another run closes nothing at the digest's closure check; each names date or run
        g10p = prog(SOUND)
        sign_armed(g10p, not_after="2000-01-01T00:00:00Z")
        with open(os.path.join(gate_rd, "run.json"), "w") as f:
            json.dump({"state": "running", "program": g10p, "arm_hash": "-", "base_commit": "b" * 40}, f)
        why10 = gate_task_green(gate_rd, gate_rd, "tests.frozen", "d" * 40)
        g11p = prog(SOUND)
        sign_armed(g11p, run="r1")
        why11 = closure_why(g11p, gate_rd)
        sign_armed(g11p, run=os.path.basename(gate_rd))
        check(why10 is not None and "passed its not-after 2000-01-01T00:00:00Z; re-sign it" in why10
              and "re-sign the program" in why10
              and why11 is not None and f"binds run 'r1', not '{os.path.basename(gate_rd)}'" in why11
              and closure_why(g11p, gate_rd) is None and closure_why(g10p, gate_rd) is not None,
              f"N10 an arm ruling past its date, or signed for another run, closes nothing: "
              f"{why10} | {why11}")
        # N1g ... then, that the task has a machine row that is known: a derived row whose
        # twin did not run at the pin is unknown, and a task of nothing else cannot close,
        # whatever its results say (the M3 review's F5)
        g7p = prog('schema = 2\n[[row]]\nid = "go.test"\nstage = "t"\ndesc = "d"\nkind = "run"\n'
                   'seat = "x"\nreviewer = "y"\ncmd = "go test ./..."\noracle = ["go.mod"]\n')
        g7 = load(g7p)
        sign_armed(g7p)
        with open(os.path.join(gate_rd, "run.json"), "w") as f:
            json.dump({"state": "running", "program": g7p, "arm_hash": "-", "base_commit": "b" * 40,
                       "derived_hollow": {}}, f)
        record("go.test", "d" * 40, "-", 0, rf4, g7["prog_key"], pin="b" * 40,
               marks=measured_sealed)
        why8 = gate_task_green(gate_rd, gate_rd, "go.test", "d" * 40)
        with open(os.path.join(gate_rd, "run.json"), "w") as f:
            json.dump({"state": "running", "program": g7p, "arm_hash": "-", "base_commit": "b" * 40,
                       "derived_hollow": {"go.test": {"hollow_green": False, "hollow_rc": 1}}}, f)
        why9 = gate_task_green(gate_rd, gate_rd, "go.test", "d" * 40)
        check(why8 is not None and "did not run at the pin for go.test" in why8
              and "cannot close on machine evidence that is all unknown" in why8 and why9 is None,
              f"N1g a task whose machine evidence is all unknown cannot promote, measured or not: {why8} | {why9}")
        # R11 a known red is still a red at the gate (docs/charter.md section 8): a row the
        # baseline found red, and red at the candidate too, measured, keeps its task open.
        # The gate decides on the result and never reads the baseline
        with open(os.path.join(gate_rd, "run.json"), "w") as f:
            json.dump({"state": "running", "program": g7p, "arm_hash": "-", "base_commit": "b" * 40,
                       "derived_hollow": {"go.test": {"hollow_green": False, "hollow_rc": 1}},
                       "known_red": ["go.test"]}, f)
        record("go.test", "d" * 40, "-", 1, rf4, g7["prog_key"], pin="b" * 40,
               marks=measured_sealed)
        why10 = gate_task_green(gate_rd, gate_rd, "go.test", "d" * 40)
        check(why10 is not None and "failed contract row(s) go.test(rc=1)" in why10,
              f"R11 a known red is still a red at the gate: {why10}")
        for k, v in (("OPERATOR_HOME", old_home4), ("RULING_CORE_GIT", old_core4), ("CONTRACT_PIN", old_pin4)):
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(sign_home, ignore_errors=True)
        shutil.rmtree(gate_rd, ignore_errors=True)
    finally:
        ct.run_check = real_check1
        for k, v in (("CONTRACT_PIN", old_pin), ("CALL_LOG_FILE", old_clf1)):
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(n1_base, ignore_errors=True)

    # --- the contract's own seat-write fence returns a list on every path (the third
    # review's N13). Before: None for a seat with no write, for a seat the team does not
    # name, for a program with no team file, and on any exception from the team's load; and
    # the diff was checked only when the list was not None
    n13_base = tempfile.mkdtemp(prefix="n13.")
    C13 = ('schema = 2\n[[row]]\nid = "impl"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "s"\n'
           'reviewer = "r"\ncmd = "cat src/a.py"\noracle = ["tests"]\n')

    def n13_program(write, broken=False, team=True):
        p = prog(C13)
        os.makedirs(os.path.join(p, "roles"))
        if team:
            with open(os.path.join(p, "team.toml"), "w") as f:
                f.write('schema = 1\nname = "t"\n[seat.r]\nrole = "roles/r.md"\nadapter = "stub"\n'
                        '[seat.s]\nrole = "roles/s.md"\nadapter = "stub"\n' + write)
        for who in ("r", "s"):
            with open(os.path.join(p, "roles", who + ".md"), "w") as f:
                f.write(f"You are the {who} seat.\n")
        if broken:
            with open(os.path.join(p, "team.toml"), "w") as f:
                f.write("this is not a team file = [\n")
        return p

    def n13_raises(p):
        try:
            ct._seat_allowed_writes(p, "impl")
            return None
        except (Finding, ct.Void) as e:
            return f"{type(e).__name__}: {e}"

    p_ro, p_gr, p_bk, p_nt = (n13_program(""), n13_program('write = ["src/**"]\n'),
                              n13_program("", broken=True), n13_program("", team=False))
    check(ct._seat_allowed_writes(p_ro, "impl") == [] and ct._seat_allowed_writes(p_gr, "impl") == ["src/**"],
          f"N13a a seat with no write may write nothing (a list, never None), a seat with grants its list: "
          f"{ct._seat_allowed_writes(p_ro, 'impl')!r}")
    why_bk, why_nt = n13_raises(p_bk), n13_raises(p_nt)
    check(why_bk is not None and why_bk.startswith("Finding: the team no longer loads: team.toml doesn't parse")
          and why_nt is not None and why_nt.startswith("Void: the team no longer loads: no team.toml"),
          f"N13b a team file that does not load, or is missing, raises its own refusal and never None: "
          f"{why_bk} | {why_nt}")
    # through the diff: the read-only seat's candidate touching one file outside the oracle is
    # refused, path by path; the same diff under the grants is applied
    repo13 = os.path.join(n13_base, "repo")
    os.makedirs(os.path.join(repo13, "src"))

    def git13(*a):
        subprocess.run(["git", "-C", repo13, *a], check=True, capture_output=True, env=genv5,
                       stdin=subprocess.DEVNULL)
    git13("init", "-q")
    for rel13, body13 in (("tests/t.py", "v = 1\n"), ("src/a.py", "v = 1\n")):
        fp13 = os.path.join(repo13, rel13)
        os.makedirs(os.path.dirname(fp13), exist_ok=True)
        with open(fp13, "w") as f:
            f.write(body13)
    git13("add", "-A")
    git13("commit", "-qm", "T0")
    t013 = subprocess.run(["git", "-C", repo13, "rev-parse", "HEAD"], capture_output=True, text=True,
                          check=True).stdout.strip()
    with open(os.path.join(repo13, "src", "a.py"), "w") as f:
        f.write("v = 2\n")
    git13("commit", "-qam", "C1")
    c113 = subprocess.run(["git", "-C", repo13, "rev-parse", "HEAD"], capture_output=True, text=True,
                          check=True).stdout.strip()
    refusals13 = []
    for p13 in (p_ro, p_gr):
        ex13 = os.path.join(n13_base, "export-" + os.path.basename(p13))
        os.makedirs(ex13)
        subprocess.run(["git", "-C", repo13, "archive", t013], stdout=open(os.path.join(n13_base, "t0.tar"), "wb"),
                       check=True)
        subprocess.run(["tar", "-x", "-C", ex13, "-f", os.path.join(n13_base, "t0.tar")], check=True)
        try:
            ct._apply_candidate_diff(repo13, t013, c113, ex13, ct._seat_allowed_writes(p13, "impl"), [], "impl")
            refusals13.append((os.path.basename(p13), None,
                               open(os.path.join(ex13, "src", "a.py")).read().strip()))
        except Finding as e:
            refusals13.append((os.path.basename(p13), str(e), ""))
    check(refusals13[0][1] is not None and "outside seat write grants" in refusals13[0][1]
          and refusals13[1][1] is None and refusals13[1][2] == "v = 2",
          f"N13c the read-only seat's diff outside the oracle is refused, the granted one applied: {refusals13}")
    shutil.rmtree(n13_base, ignore_errors=True)
    # --- a kept result's receipt is the result it is (the third review's N9). A row with an
    # environment and a floor, evaluated twice through the engine's task evaluation: the
    # check and the base probe are scripted, the call log is real. Before: the kept receipt
    # had the twins' marks and neither `env` nor the mutation line, and the digest read
    # `environment_receipts=0` and lost the mutation line whenever a result was kept
    n9_base = tempfile.mkdtemp(prefix="n9.")
    n9_prog = prog('schema = 2\n[[row]]\nid = "impl"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
                   'reviewer = "r"\ncmd = "python3 -m unittest discover -s tests"\n'
                   'expect_base_fail = true\ntest_paths = ["tests"]\nenv = "tests"\n')
    with open(os.path.join(n9_prog, "charter.toml"), "w") as f:
        f.write('schema = 1\nname = "n9"\n[evidence]\nmin_mutation_kill = 0.5\n')
    n9_real = ct._charter_environments, ct._verify_expect_base_fail, ct.run_check
    n9_log = os.path.join(n9_base, "call-log.tsv")
    n9_old_clf = os.environ.get("CALL_LOG_FILE")
    os.environ["CALL_LOG_FILE"] = n9_log
    ct._charter_environments = lambda _p: {"tests": {"limits": {"wall": 600}}}
    ct._verify_expect_base_fail = lambda *_a, **_k: (True, "", "b" * 40)
    n9_runs = []

    def n9_check(row, p, _repo, commit, arm, _results, prog_key, record_log=True, **_kw):
        # as run_check ends: the result is filed with what the engine measured
        n9_runs.append(row["id"])
        facts9 = {"twin": TWIN_RED, "line": LINE_RED, "killed": "3", "mutants": "3"}
        runfile9 = os.path.join(p, row["id"] + ".out")
        with open(runfile9, "w") as f:
            f.write("ok\n")
        cid9 = ct.record(row["id"], commit, arm, 0, runfile9, prog_key, pin="b" * 40,
                         marks=tuple(sorted(facts9.items())), extra=(("env", row["env"]),))
        facts9["env"] = row["env"]
        return 0, runfile9, cid9, facts9
    ct.run_check = n9_check
    try:
        fresh9 = evaluate_task_machine_rows(n9_prog, "/nope", "c" * 40, "b" * 40, "n9", "impl",
                                            call_log_path=n9_log)[1][0]
        n9_runs.clear()
        kept9 = evaluate_task_machine_rows(n9_prog, "/nope", "c" * 40, "b" * 40, "n9", "impl",
                                           call_log_path=n9_log)[1][0]
        n9_row = load(n9_prog)["by_id"]["impl"]
    finally:
        ct._charter_environments, ct._verify_expect_base_fail, ct.run_check = n9_real
        if n9_old_clf is None:
            os.environ.pop("CALL_LOG_FILE", None)
        else:
            os.environ["CALL_LOG_FILE"] = n9_old_clf
    shutil.rmtree(n9_prog, ignore_errors=True)
    shutil.rmtree(n9_base, ignore_errors=True)
    keys9 = ("env", "mutation", "twin", "line")
    check(not n9_runs and kept9.get("kept") is True
          and {k: fresh9.get(k) for k in keys9} == {k: kept9.get(k) for k in keys9}
          and kept9.get("env") == "tests" and kept9.get("mutation") == "3 of 3 mutants killed"
          and kept9.get("line") == LINE_RED
          and task_mix([n9_row], [fresh9], passed=True)["environment_receipts"] == 1
          and task_mix([n9_row], [kept9], passed=True)["environment_receipts"] == 1,
          f"N9 a kept result's receipt is the result it is: fresh={fresh9} kept={kept9}")
    check(ct.measured_receipt({}, {"unmeasured": "no-mutant"})["mutation"]
          == "unmeasured: the generator makes no mutant of this source"
          and ct.measured_receipt({}, {"unmeasured": "sample-too-small"})["mutation"]
          == "unmeasured: the wall allows under five mutants"
          and ct.measured_receipt({}, {"twin": TWIN_GREEN}) == {"twin": TWIN_GREEN}
          and ct.measured_receipt({}, {"oracle": ct.ORACLE_GREEN}) == {"oracle": ct.ORACLE_GREEN},
          "N9b the receipt's helper carries both unmeasured shapes and the twins' marks alone")
    # --- a verdict closes an external row (the review's N2): never sealed, never
    # author-reachable; it pins nothing and writes no label of its own ---
    X_ROW = ('schema = 2\n[[row]]\nid = "ext"\nstage = "s"\ndesc = "a verdict closes it"\nkind = "run"\n'
             'seat = "x"\nreviewer = "y"\ndriver = "external"\n')
    for extra in ('oracle = ["tests"]\n', 'oracle_from = "other"\n', 'evidence = "sealed"\n',
                  'evidence = "author-reachable"\n'):
        try:
            load(prog(X_ROW + extra))
            check(False, f"X1 an external row refuses {extra.strip()}")
        except Finding as e:
            check("a verdict closes an external row" in str(e) and "drop the key" in str(e)
                  and "reviewed-only otherwise" in str(e),
                  f"X1 an external row refuses {extra.strip()}, the fix named: {e}")
    x2 = load(prog(X_ROW))["by_id"]["ext"]
    check(ct.label_of(x2) == REVIEWED_ONLY and x2["evidence"] == REVIEWED_ONLY
          and result_evidence(x2, 0) == REVIEWED_ONLY and result_evidence(x2, 1) == REVIEWED_ONLY
          and effective_label_of({"by_id": {"ext": x2}}, "ext") == REVIEWED_ONLY
          and task_mix([x2])[REVIEWED_ONLY] == 1 and task_mix([x2])["sealed"] == 0
          and not twinnable(x2),
          "X2 an external row is reviewed-only by shape, in a result, as a weakest link and in a mix")
    import review as rv_x
    x3p = prog(X_ROW)
    x3 = load(x3p)
    x_norepo = os.path.join(tempfile.gettempdir(), "x-norepo")
    real_gate, real_human = rv_x.gate_for_row, rv_x.human_verdict
    rv_x.gate_for_row = lambda repo, rid: None      # a verified green verdict for the row
    try:
        for who, want in ((True, "human"), (False, REVIEWED_ONLY)):
            rv_x.human_verdict = lambda repo, rid, who=who: who
            red_x, lines_x = evaluate(x3, x3p, x_norepo, "d" * 40, "x", [x3["by_id"]["ext"]], {}, facts={})
            check(red_x == 0 and lines_x == [f"green  ext driver=external evidence={want} -- a verified verdict"],
                  f"X3 an external row's green prints the verdict's own class ({want}): {lines_x}")
        rv_x.gate_for_row = lambda repo, rid: "the latest verdict is 'red'"
        red_y, lines_y = evaluate(x3, x3p, x_norepo, "d" * 40, "x", [x3["by_id"]["ext"]], {}, facts={})
        check(red_y == 1 and lines_y[0] == "red    ext driver=external evidence=reviewed-only -- the latest verdict is 'red'",
              f"X3b a red verdict is red, and names no stronger class: {lines_y}")
    finally:
        rv_x.gate_for_row, rv_x.human_verdict = real_gate, real_human

    # --- test_paths is tests (the M3 review's F7). Before, an entry naming source was
    # kept whole on the hollow twin and shielded from mutation, and a row whose tests
    # never called the code passed every guard: load refuses what is not test-named,
    # and the twin keeps only what is ---
    TP_ROW7 = ('schema = 2\n[[row]]\nid = "feat"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "x"\n'
               'reviewer = "y"\ncmd = "python3 -m unittest discover -s tests"\nexpect_base_fail = true\n'
               'test_paths = {tp}\n')
    for tp7, loads7 in (('["tests"]', True), ('["tests/unit"]', True), ('["tests/test_calc.py"]', True),
                        ('["tests/x_test.go"]', True), ('["tests", "src/calc.py"]', False),
                        ('["src"]', False), ('["**"]', False), ('["src/works"]', False),
                        ('["tests", "data.json"]', False)):
        try:
            load(prog(TP_ROW7.format(tp=tp7)))
            check(loads7, f"F7 test_paths = {tp7} loads")
        except Finding as e:
            check(not loads7 and "test_paths names tests, not source" in str(e),
                  f"F7 test_paths = {tp7} refuses, the law named: {e}")
    check(ct.tests_kept(["tests", "src/calc.py", "src", "src/works", "tests/test_x.py", "spec/unit",
                        "src/x_test.go", "**"])
          == ["tests", "tests/test_x.py", "spec/unit", "src/x_test.go"],
          f"F7b the twin keeps a test directory, a test file, and nothing else: "
          f"{ct.tests_kept(['tests', 'src/calc.py', 'src', 'src/works', '**'])}")

    # --- the mutation floor (M3): the row's own tests against mutants of its changed source ---
    # F0 a program without a charter is answered without importing environment.py:
    # every contract load asks (each child the selftest starts, run.py, team.py),
    # and the import is that process's to compile. Read from sys.modules, never a clock
    f0 = prog('schema = 2\n[[row]]\nid = "a"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
              'seat = "x"\nreviewer = "y"\ncmd = "grep -q x a"\n')
    r0 = subprocess.run(
        [sys.executable, "-I", "-c",
         "import sys\nsys.path.insert(0, sys.argv[2])\nimport contract\n"
         "contract.load(sys.argv[1])\nsys.exit(1 if 'environment' in sys.modules else 0)",
         f0, os.path.join(ROOT, "bin")], stdin=subprocess.DEVNULL)
    check(r0.returncode == 0, f"F0 a program without a charter loads without importing "
          f"environment.py (rc={r0.returncode})")

    # F1 the row key is a share on a row with its own tests, inside a charter, never
    # below the charter's own floor; the charter's default reaches every row with
    # test_paths, and no row without, and nothing runs without a charter
    TP_ROW = ('schema = 2\n[[row]]\nid = "feat"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "x"\n'
              'reviewer = "y"\ncmd = "python3 -m unittest discover -s tests"\n'
              'expect_base_fail = true\ntest_paths = ["tests"]\n')
    CHARTER = 'schema = 1\nname = "m3"\n[evidence]\nmin_mutation_kill = 0.3\n'

    def floor_files(files):
        d = prog(files["contract"])
        if "charter" in files:
            with open(os.path.join(d, "charter.toml"), "w") as f:
                f.write(files["charter"])
        return d

    def floor_of(files):
        return load(floor_files(files))["by_id"]["feat"]["mutation_floor"]

    def floor_refused(files, needle, label):
        try:
            load(floor_files(files))
            check(False, label)
        except Finding as e:
            check(needle in str(e), f"{label}: {e}")

    for bad_floor in ('min_mutation_kill = "most"', "min_mutation_kill = 1.5",
                      "min_mutation_kill = true"):
        floor_refused({"contract": TP_ROW + bad_floor + "\n", "charter": CHARTER},
                      "share between 0 and 1", f"F1 {bad_floor} is no share")
    floor_refused({"contract": 'schema = 2\n[[row]]\nid = "a"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
                              'seat = "x"\nreviewer = "y"\ncmd = "grep -q x a"\nmin_mutation_kill = 0.5\n',
                   "charter": CHARTER}, "requires test_paths",
                  "F1 a row without its own tests has no floor")
    floor_refused({"contract": TP_ROW + "min_mutation_kill = 0.5\n"}, "needs a charter.toml",
                  "F1 the floor never runs in a program without a charter")
    floor_refused({"contract": TP_ROW + "min_mutation_kill = 0.2\n", "charter": CHARTER},
                  "below the charter's floor 0.3",
                  "F1 a row may ask for more evidence, never less")
    check(floor_of({"contract": TP_ROW, "charter": CHARTER}) == 0.3
          and floor_of({"contract": TP_ROW + "min_mutation_kill = 0.9\n", "charter": CHARTER}) == 0.9
          and floor_of({"contract": TP_ROW + "min_mutation_kill = 0\n",
                        "charter": 'schema = 1\nname = "m3"\n'}) == 0.0
          and floor_of({"contract": TP_ROW}) is None
          and floor_of({"contract": TP_ROW.replace('expect_base_fail = true\ntest_paths = ["tests"]\n', ""),
                        "charter": CHARTER}) is None,
          "F1 the charter's floor is the default for a row with its own tests; a row may raise it")
    # N8a (the third review) the charter's floor reaches a row through its tests: under a
    # charter floor an expect_base_fail row that names no tests is refused at load, the fix
    # named. Before: it loaded with no floor and passed lint
    floor_refused({"contract": TP_ROW.replace('test_paths = ["tests"]\n', ""), "charter": CHARTER},
                  "name the row's tests", "N8a an expect_base_fail row with no test_paths has no floor under a charter floor")
    check(floor_of({"contract": TP_ROW.replace('test_paths = ["tests"]\n', "").replace(
        'expect_base_fail = true\n', '')}) is None,
        "N8a a row with neither tests nor expect_base_fail still has no floor, as before")
    # N8b only "tests ran and failed" is a base-fail: with test_paths transplanted, a base
    # run's rc 4 (a usage error: the path the cmd names is not there) and 2 (no such script)
    # refuse as 5, 126 and 127 do. Before: the proof passed on them
    import types as _types8
    real_check_n8, real_sh_n8, real_pin_n8 = ct.run_check, ct.sh, os.environ.get("CONTRACT_PIN")
    os.environ["CONTRACT_PIN"] = "b" * 40
    ct.sh = lambda _argv, **_k: _types8.SimpleNamespace(returncode=0, stdout="b" * 40 + "\n", stderr="")
    try:
        answers8 = {}
        for code8 in (2, 4, 5, 126, 127, 1):
            ct._BASE_FAIL_CACHE.clear()
            ct.run_check = lambda *_a, _c=code8, **_k: (_c, None, "base", {})
            answers8[code8] = ct._verify_expect_base_fail(
                {"id": "impl", "cmd": f"python3 -m pytest real_tests  # {code8}", "test_paths": ["README.md"],
                 "timeout": 600}, "/nope", "/nope", "d" * 40, "-", {}, "p")
    finally:
        ct.run_check, ct.sh = real_check_n8, real_sh_n8
        ct._BASE_FAIL_CACHE.clear()
        if real_pin_n8 is None:
            os.environ.pop("CONTRACT_PIN", None)
        else:
            os.environ["CONTRACT_PIN"] = real_pin_n8
    check(all(answers8[c8][0] is False and f"exited rc={c8}" in answers8[c8][1] and "usage error" in answers8[c8][1]
              for c8 in (2, 4, 5, 126, 127)) and answers8[1][0] is True,
          f"N8b a base run that did not run the tests is no base-fail: {answers8}")
    # N8c a guard that is already false at runtime is no mutant: TYPE_CHECKING
    muts_tc = mutants_of([("src/calc.py", b"from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    raise ImportError\n"
                                     b"\n\ndef f(a):\n    if a > 1:\n        return 1\n    return a\n")])
    check(not [m for m in muts_tc if m["kind"] == "guard_off" and m["orig"] == "TYPE_CHECKING"]
          and [m["orig"] for m in muts_tc if m["kind"] == "guard_off"] == ["a > 1"],
          f"N8c the generator makes no mutant of a TYPE_CHECKING guard, and still mutates a real one: "
          f"{[(m['kind'], m['orig']) for m in muts_tc]}")
    # F2b (the third review's three roads to zero mutants, each under the floor's own refusal):
    # product code in a file that reads as a test, and a module wrapped in a __main__ guard,
    # yield no mutant and end red, unmeasured; arithmetic-only code, the third road, yields
    # mutants since F2 and is measured
    real_source_r, real_check_r = ct.changed_source, ct.run_check
    # road A through the real changed_source: the product code in a file that reads as a test
    roadA = tempfile.mkdtemp(prefix="roadA.")
    repoA = os.path.join(roadA, "repo")
    os.makedirs(os.path.join(repoA, "src"))

    def gitA(*a):
        subprocess.run(["git", "-C", repoA, *a], check=True, capture_output=True, env=genv5,
                       stdin=subprocess.DEVNULL)
    gitA("init", "-q")
    with open(os.path.join(repoA, "src", "calc.py"), "w") as f:
        f.write("v = 1\n")
    gitA("add", "-A")
    gitA("commit", "-qm", "T0")
    t0A = subprocess.run(["git", "-C", repoA, "rev-parse", "HEAD"], capture_output=True, text=True,
                         check=True).stdout.strip()
    with open(os.path.join(repoA, "src", "calc_test.py"), "w") as f:
        f.write("def f(x):\n    if x > 1:\n        return 1\n    return 0\n")
    gitA("add", "-A")
    gitA("commit", "-qm", "C1: the work in a file that reads as a test")
    c1A = subprocess.run(["git", "-C", repoA, "rev-parse", "HEAD"], capture_output=True, text=True,
                         check=True).stdout.strip()

    def road(source):
        ct.changed_source = lambda *_a, _s=source, **_k: [("src/calc.py", _s)]
        return ct._mutation_floor(dict(sealed, mutation_floor=1.0, timeout=600), "/nope", "/nope",
                                  "d" * 40, "-", {}, "p", "b" * 40, ([], []), 1.0)

    ct.run_check = lambda *_a, **_k: (1, None, "m", {})
    try:
        named = ct.changed_source(repoA, t0A, c1A, ([], []))
        with open(os.path.join(repoA, "src", "helper.py"), "w") as f:
            f.write("def g(x):\n    return x + 1\n")
        gitA("add", "-A")
        gitA("commit", "-qm", "C2: kept helper")
        c2A = subprocess.run(["git", "-C", repoA, "rev-parse", "HEAD"], capture_output=True, text=True,
                             check=True).stdout.strip()
        kept_out = ct.changed_source(repoA, c1A, c2A, (["src/helper.py"], []))
        unkept_out = [p for p, _ in ct.changed_source(repoA, c1A, c2A, ([], []))]
        rcA, noteA, factsA = ct._mutation_floor(dict(sealed, mutation_floor=1.0, timeout=600), "/p", repoA,
                                                c1A, "-", {}, "p", t0A, ([], []), 1.0)
        rcB, noteB, factsB = road(b'if __name__ == "__main__":\n    def f(x):\n        if x > 1:\n'
                                  b'            return 1\n        return 0\n')
        rcC, _noteC, factsC = road(b"def add(a, b):\n    return a + b\n")
    finally:
        ct.changed_source, ct.run_check = real_source_r, real_check_r
    shutil.rmtree(roadA, ignore_errors=True)
    check(kept_out == [] and unkept_out == ["src/helper.py"],
          f"F2b2 changed_source excludes a kept non-test python file: kept={kept_out} unkept={unkept_out}")
    check(named == [] and rcA == 1 and factsA.get("unmeasured") == "no-mutant" and b"unmeasured" in noteA
          and rcB == 1 and factsB.get("unmeasured") == "no-mutant" and b"unmeasured" in noteB
          and rcC == 0 and factsC == {"mutants": "2", "killed": "2"},
          f"F2b the roads to zero mutants end red and unmeasured, and arithmetic-only code is "
          f"measured since F2: A={factsA} B={factsB} C={factsC}")
    # F2 the wall cap sizes the sample (on a coarse rung, so timing noise moves the count
    # rarely); the cap and the diff bound it. N6b (the third review): over one mutant's
    # deadline, the same number the run gives it, so a sample in which every mutant hangs to
    # its deadline fits the wall: before, over twice the rung while a mutant could run four
    # times it (37 mutants of 32 s against 600 s)
    check(mutant_budget(0.05) == (0.25, MUTANT_CAP) and mutant_budget(3) == (4, 37)
          and mutant_budget(16) == (16, 9) and mutant_budget(16.2) == (32, 4)
          and mutant_budget(64) == (64, 2) and mutant_budget(900) == (512, 1)
          and mutant_budget(17, 30) == (32, 20) and mutant_budget(17, 110) == (32, 5)
          and mutant_budget(0.3, 10) == (0.5, MUTANT_CAP)
          and all(n6 * mutant_deadline(600, g6) <= ct.MUTATION_WALL
                  for g6 in ct.RUNGS for n6 in [mutant_budget(g6, 600)[1]])
          and mutant_deadline(600, 0.25) == 10 and mutant_deadline(600, 16) == 64
          and mutant_deadline(60, 16) == 60,
          f"F2 the sample is the wall cap over one mutant's deadline: "
          f"{[mutant_budget(t) for t in (0.05, 3, 16, 16.2, 64, 900)]}")
    # F3 a row past the cap is sampled deterministically and evenly, ends included
    many = [{"id": f"AM-x-{i:04d}"} for i in range(1000)]
    s1, s2 = sample_mutants(many, MUTANT_CAP), sample_mutants(many, MUTANT_CAP)
    check(s1 == s2 and len(s1) == MUTANT_CAP and s1[0] is many[0] and s1[-1] is many[-1]
          and len({m["id"] for m in s1}) == MUTANT_CAP
          and sample_mutants(many[:3], MUTANT_CAP) == many[:3] and sample_mutants(many, 1) == many[:1],
          "F3 a row past the cap is sampled deterministically, evenly spaced, ends included")
    # F4 the generator the project already scores itself with makes the mutants, in its
    # order; test files are never source; what does not parse yields none
    src_f = b"def clamp(v, lo):\n    if v < lo:\n        return lo\n    return v\n"
    muts = mutants_of([("src/calc.py", src_f), ("src/broken.py", b"def x(:\n"),
                       ("src/latin.py", b"v = '\xff'\n")])
    check(len(muts) >= 2 and all(m["file"] == "src/calc.py" for m in muts)
          and [m["id"] for m in muts] == [m["id"] for m in mutants_of([("src/calc.py", src_f)])]
          and TEST_FILE_RE.search("tests/test_a.py") and TEST_FILE_RE.search("pkg/conftest.py")
          and TEST_FILE_RE.search("src/x_test.py") and not TEST_FILE_RE.search("src/latest.py"),
          f"F4 the existing generator makes the mutants, in its order: {[m['id'] for m in muts]}")
    # F4b (the review's F2) the floor's generator carries the wide classes too, so a
    # source with no comparison or guard still has mutants; what the harness scores
    # itself with is the base classes, unchanged
    wide = mutants_of([("src/calc.py", b"def add(a, b):\n    return a + b\n\n\nRATE = 7\n")])
    check([(m["kind"], m["orig"], m["repl"]) for m in wide] == [
        ("arith", "+", "-"), ("ret", "a + b", "None"), ("const", "7", "8")]
          and ct._mutagen().generate_for_source("src/calc.py", "def add(a, b):\n    return a + b\n") == [],
          f"F4b the floor's generator mutates arithmetic, constants and returns: "
          f"{[(m['kind'], m['orig']) for m in wide]}")
    # F7 no mutant is not a met floor: a floor above zero on a source the generator
    # makes no mutant of is red and says so; a floor of zero asks nothing
    real_source7 = ct.changed_source
    ct.changed_source = lambda *_a, **_k: []
    try:
        frow7 = dict(sealed, mutation_floor=1.0, timeout=600)
        rc7, note7, facts7 = ct._mutation_floor(frow7, "/nope", "/nope", "d" * 40, "-", {}, "p", "b" * 40,
                                                ([], []), 0.5)
        rc7z, note7z, facts7z = ct._mutation_floor(dict(frow7, mutation_floor=0.0), "/nope", "/nope",
                                                   "d" * 40, "-", {}, "p", "b" * 40, ([], []), 0.5)
    finally:
        ct.changed_source = real_source7
    check(rc7 == 1 and b"the floor is 1 and the generator makes no mutant of this source; unmeasured" in note7
          and facts7 == {"mutants": "0", "unmeasured": "no-mutant"}
          and rc7z == 0 and note7z == b"" and facts7z == {"mutants": "0"},
          f"F7 no mutant is not a met floor: {rc7} {note7!r} {facts7}")
    # F5 a kill below the floor is red, and the note names the floor, the share, the
    # surviving mutants' ids, the timeouts and the sample; at or above it is green
    surv = [{"id": "AM-calc-0001", "file": "src/calc.py", "line": 2}]
    rc_f, note_f, facts_f = judge_mutants(0.5, 1, 4, surv, 1, "4of40")
    check(rc_f == 1 and b"mutation floor 0.5 not met" in note_f
          and b"killed 1 of 4 mutants (0.25)" in note_f and b"AM-calc-0001 (src/calc.py:2)" in note_f
          and b"1 timed out and 0 lacked a runner or ended by signal" in note_f
          and b"sampled 4 of 40, evenly spaced by position" in note_f
          and facts_f == {"mutants": "4", "killed": "1", "timeouts": "1", "sampled": "4of40"}
          and judge_mutants(0.25, 1, 4, surv) == (0, b"", {"mutants": "4", "killed": "1"})
          and judge_mutants(0.0, 0, 4, surv)[0] == 0,
          "F5 a kill below the floor is red, naming the floor, the share and the survivors")
    # F8 (the M3 review's) a sample under five is red: the wall sizes the sample from the
    # candidate's own run time, and a suite too slow for five mutants measures nothing
    real_source8, real_check8 = ct.changed_source, ct.run_check
    ct.changed_source = lambda *_a, **_k: [("src/big.py", b"".join(f"v{i} = v{i - 1} > 0\n".encode()
                                                                    for i in range(1, 201)))]
    ct.run_check = lambda *_a, **_k: (0, None, "c", {})
    try:
        rc8, note8, facts8 = ct._mutation_floor(dict(sealed, mutation_floor=0.5, timeout=600), "/nope", "/nope",
                                                "d" * 40, "-", {}, "p", "b" * 40, ([], []), 130.0)
        rc8b, _note8b, _facts8b = ct._mutation_floor(dict(sealed, mutation_floor=0.5, timeout=600), "/nope", "/nope",
                                                     "d" * 40, "-", {}, "p", "b" * 40, ([], []), 64.0)
    finally:
        ct.changed_source, ct.run_check = real_source8, real_check8
    check(rc8 == 1 and b"the wall cannot measure this floor" in note8
          and b"took 130 s, so the 600 s wall allows 1 mutant(s) of 400" in note8
          and facts8 == {"unmeasured": "sample-too-small"} and rc8b == 1
          and ct.mutant_budget(130) == (256, 1) and ct.mutant_budget(16.2) == (32, 4),
          f"F8 a sample under five is red, and says what the wall allows: {note8!r}")
    # N6a (the third review) a mutant is killed by a test that fails on it, never by the
    # clock: three mutants answered 124 (timed out), 0 (survived) and 1 (killed) are one kill,
    # one survivor and one reported timeout, and a floor of 0.5 is not met. Before: two kills,
    # green
    def floor_of(codes, floor=0.5):
        ct.changed_source = lambda *_a, **_k: []
        ct.mutants_of = lambda _files: [{"id": f"AM-{i}", "file": "src/a.py", "line": 1,
                                         "start_byte": 0, "end_byte": 1, "repl": "x"}
                                        for i in range(len(codes))]
        answers = iter(codes)

        def answer(row_, *_a, **_k):
            if _k.get("mutate"):
                return next(answers), None, "m", {}
            return 0, None, "c", {}
        ct.run_check = answer
        return ct._mutation_floor(dict(sealed, mutation_floor=floor, timeout=600), "/nope", "/nope",
                                  "d" * 40, "-", {}, "p", "b" * 40, ([], []), 1.0)

    real_mut6 = ct.mutants_of
    try:
        rcA, noteA, factsA = floor_of([124, 0, 1])
        rcB, _noteB, factsB = floor_of([127, 1, 1])
        rcC, _noteC, factsC = floor_of([124, 1, 1], floor=0.9)
        rcD, _noteD, factsD = floor_of([125, 0, 1])
        rcE, _noteE, factsE = floor_of([126, 1, 1])
        rcF, _noteF, factsF = floor_of([-9, 1, 1])
        rc_oom, note_oom, facts_oom = floor_of([137, 0, 1])
    finally:
        ct.changed_source, ct.mutants_of, ct.run_check = real_source8, real_mut6, real_check8
    check(rcA == 1 and factsA == {"mutants": "3", "killed": "1", "timeouts": "1"}
          and b"survived: AM-1 (src/a.py:1)" in noteA
          and b"1 timed out and 0 lacked a runner or ended by signal" in noteA,
          f"N6a a timed-out mutant kills nothing and survives nothing: {factsA} {noteA!r}")
    check(rcB == 0 and factsB == {"mutants": "3", "killed": "2", "not_run": "1"}
          and rcC == 1 and factsC == {"mutants": "3", "killed": "2", "timeouts": "1"},
          f"N6a a mutant with no runner is reported, never a kill: {factsB} {factsC}")
    check(rcD == 1 and factsD == {"mutants": "3", "killed": "1", "timeouts": "1"},
          f"N6a rc 125 is a timeout, never a kill: {factsD}")
    check(rcE == 0 and factsE == {"mutants": "3", "killed": "2", "not_run": "1"},
          f"N6a rc 126 is not_run, never a kill: {factsE}")
    check(rcF == 0 and factsF == {"mutants": "3", "killed": "2", "not_run": "1"},
          f"N6a negative signal rc is not_run, never a kill: {factsF}")
    check(rc_oom == 1 and facts_oom == {"mutants": "3", "killed": "1", "not_run": "1"}
          and b"1 lacked a runner or ended by signal" in note_oom,
          f"N6a a shell-reported SIGKILL cannot satisfy the mutation floor: {facts_oom}")
    # N6c the wall: a mutant starts only with room to be stopped inside the wall, its deadline
    # cut to that room (a row timeout of 119 s on a 32 s rung: five mutants of 119 s, and the
    # fifth, launched at 476 s, gets the 118 s that fit); and the wall is read after the loop
    # too (a last mutant that outlives it is red). Scripted clock
    real_mono6 = ct.time.monotonic
    clock6, seen6 = [1000.0], []

    launches = {}

    def hanging6(row_, *_a, **_k):
        if _k.get("mutate"):
            launches.setdefault("hang", []).append((round(clock6[0] - 1000.0), row_["timeout"]))
            clock6[0] += row_["timeout"]     # the mutant hangs until its deadline, then is stopped
            return 124, None, "m", {}
        return 0, None, "c", {}

    def late6(row_, *_a, **_k):
        got = launches.setdefault("late", [])
        if _k.get("mutate"):
            clock6[0] += 700.0 if len(got) == 4 else 1.0
            got.append((round(clock6[0] - 1000.0), row_["timeout"]))
            return (124 if len(got) == 5 else 1), None, "m", {}
        return 0, None, "c", {}

    ct.time.monotonic = lambda: clock6[0]
    ct.changed_source = lambda *_a, **_k: []
    ct.mutants_of = lambda _f: [{"id": f"AM-{i}", "file": "src/a.py", "line": 1, "start_byte": 0,
                                 "end_byte": 1, "repl": "x"} for i in range(20)]
    ct.run_check = hanging6
    try:
        rc6c, note6c, facts6c = ct._mutation_floor(dict(sealed, mutation_floor=0.5, timeout=119),
                                                   "/nope", "/nope", "d" * 40, "-", {}, "p",
                                                   "b" * 40, ([], []), 17.0)
        ct.run_check = late6
        rc6d, note6d, facts6d = ct._mutation_floor(dict(sealed, mutation_floor=0.5, timeout=110),
                                                   "/nope", "/nope", "d" * 40, "-", {}, "p",
                                                   "b" * 40, ([], []), 17.0)
    finally:
        ct.time.monotonic, ct.changed_source, ct.run_check = real_mono6, real_source8, real_check8
        ct.mutants_of = real_mut6
    hung = launches.get("hang", [])
    check(rc6c == 1 and facts6c == {"mutants": "5", "killed": "0", "timeouts": "5", "sampled": "5of20"}
          and hung == [(0, 119), (119, 119), (238, 119), (357, 119), (476, 118)]
          and all(d6 <= 600 - t6 - ct.WALL_GRACE for t6, d6 in hung)
          and sum(hung[-1]) <= 600,
          f"N6c a mutant starts only with room to be stopped inside the wall, its deadline cut "
          f"to that room: {hung} {facts6c}")
    check(rc6d == 1 and b"ran past its wall budget (600 s)" in note6d and b"over 5 mutants (4 killed)" in note6d,
          f"N6c the wall is read after the loop: a last mutant that outlives it is red: {note6d!r}")
    # F9 the wall itself: a floor whose mutant runs outlast the wall is red and says so
    # (the clock is scripted: every reading 100,000 s later than the last)
    real_mono = ct.time.monotonic
    ticks9 = iter(range(0, 10 ** 9, 10 ** 5))
    ct.time.monotonic = lambda: next(ticks9)
    ct.run_check = lambda *_a, **_k: (0, None, "c", {})
    ct.changed_source = lambda *_a, **_k: [("src/calc.py", b"def f(x):\n    return x > 1\n")]
    try:
        rc9, note9, facts9 = ct._mutation_floor(dict(sealed, mutation_floor=0.5, timeout=600), "/nope", "/nope",
                                                "d" * 40, "-", {}, "p", "b" * 40, ([], []), 0.05)
    finally:
        ct.time.monotonic, ct.run_check, ct.changed_source = real_mono, real_check8, real_source8
    check(rc9 == 1 and b"ran out of its wall budget (600 s) after 0 of 3 mutants (0 killed)" in note9
          and facts9 == {"mutants": "0", "killed": "0"},
          f"F9 a floor that runs out of its wall is red and says so: {note9!r}")
    # F8b the sample is sized from the candidate's own run and from nothing else: the
    # time run_check hands the floor is the candidate's, taken before any twin ran (a
    # suite slow only on its twins is not a slow suite). run_check runs whole here, under
    # a scripted jail that reads each export it is handed and moves a scripted clock
    # (the first level's N7g ran this through bwrap; the row is killed here now)
    # ... with it: the three exports a green row runs in, each as the engine built it,
    # and the floor's receipt and line (the rows CT-line-build, CT-line-run,
    # CT-lint-twin-run, CT-twin-configs and CT-mut-unmeasured-receipt are killed here
    # too; each used to name the first level, a jailed run of 140 s per row)
    import time as _time_mod
    import types as _types
    rc_base = tempfile.mkdtemp(prefix="rcheck.")
    rc_repo = os.path.join(rc_base, "repo")
    os.makedirs(os.path.join(rc_repo, "src"))
    rc_env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                  GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")

    def rc_git(*a):
        subprocess.run(["git", "-C", rc_repo, *a], check=True, capture_output=True, env=rc_env,
                       stdin=subprocess.DEVNULL)

    rc_git("init", "-q")
    os.makedirs(os.path.join(rc_repo, ".git", "info"), exist_ok=True)
    with open(os.path.join(rc_repo, ".git", "info", "attributes"), "w") as f:
        f.write(ct.ATTRIBUTES + "\n")
    for rel5, body5 in (("src/a.py", "v = 1\n"), ("pytest.ini", "[pytest]\n"),
                        ("tests/test_a.py", "def test_a():\n    assert 1\n")):
        fp5 = os.path.join(rc_repo, rel5)
        os.makedirs(os.path.dirname(fp5), exist_ok=True)
        with open(fp5, "w") as f:
            f.write(body5)
    rc_git("add", "-A")
    rc_git("commit", "-qm", "c")
    rc_sha = subprocess.run(["git", "-C", rc_repo, "rev-parse", "HEAD"], capture_output=True,
                            text=True, check=True).stdout.strip()
    rc_prog = os.path.join(rc_base, "prog")
    os.makedirs(os.path.join(rc_prog, "roles"))
    with open(os.path.join(rc_prog, "charter.toml"), "w") as f:
        f.write('schema = 1\nname = "rc"\n[evidence]\nmin_mutation_kill = 0.5\n')
    # the seat-write fence reads the team on every path (N13): this harness measures
    # receipts, not grants, so its seats write all
    with open(os.path.join(rc_prog, "team.toml"), "w") as f:
        f.write('schema = 1\nname = "rc"\n[seat.w]\nrole = "roles/w.md"\nadapter = "stub"\n'
                'write = ["src/**", "tests/**"]\n[seat.r]\nrole = "roles/r.md"\nadapter = "stub"\n')
    for who in ("w", "r"):
        with open(os.path.join(rc_prog, "roles", who + ".md"), "w") as f:
            f.write(f"You are the {who} seat.\n")
    with open(os.path.join(rc_prog, "contract.toml"), "w") as f:
        f.write('schema = 2\n'
                '[[row]]\nid = "x.check"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
                'reviewer = "r"\ncmd = "cat src/a.py"\n'
                '[[row]]\nid = "lint.ruff"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
                'reviewer = "r"\ncmd = "cat src/a.py"\n'
                '[[row]]\nid = "floor.check"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
                'reviewer = "r"\ncmd = "cat src/a.py"\nexpect_base_fail = true\ntest_paths = ["tests"]\n'
                '[[row]]\nid = "feat"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "x"\n'
                'reviewer = "y"\ncmd = "python3 -m unittest discover -s tests"\n'
                'expect_base_fail = true\ntest_paths = ["tests"]\n'
                '[[row]]\nid = "sealed.pytest"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
                'reviewer = "r"\ncmd = "python3 -m pytest -q tests"\noracle = ["tests"]\n'
                '[[row]]\nid = "step2"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
                'reviewer = "r"\ncmd = "cat src/a.py"\nexpect_base_fail = true\ntest_paths = ["tests"]\n'
                'deps = ["floor.check"]\n')
    rc_keys = ("CONTRACT_REPO", "CONTRACT_TIP", "CONTRACT_PIN", "CONTRACT_ARM", "CALL_LOG_FILE")
    rc_old = {k: os.environ.get(k) for k in rc_keys}
    os.environ.update(CONTRACT_REPO=rc_repo, CONTRACT_TIP=rc_sha, CONTRACT_PIN=rc_sha,
                      CONTRACT_ARM="rc", CALL_LOG_FILE=os.path.join(rc_base, "cl.tsv"))
    rc_seen, rc_tc, rc_clock = [], [], [100.0]

    def rc_jail(argv, _timeout, _cap):
        # the export this run was about to run in: the path bound at /w/export
        src = argv[argv.index("/w/export") - 1]

        def has(rel):
            p = os.path.join(src, rel)
            return open(p, "rb").read() if os.path.isfile(p) else None
        rc_seen.append((has("src/a.py"), has("pytest.ini"), has("tests/test_a.py")))
        # the candidate is quick and green; its twins are slow and red (an honest row)
        rc_clock[0] += 1.0 if len(rc_seen) == 1 else 2.5
        return (0 if len(rc_seen) == 1 else 1), b""

    rc_bases = []

    def rc_floor(_row, _prog, _repo, _commit, _arm, _results, _key, base, _keep, t_c):
        rc_tc.append(t_c)
        rc_bases.append((_row["id"], base))
        return 0, b"", {"mutants": "5", "killed": "5"}

    rc_real = ct.run_capped, ct._mutation_floor, ct.time, ct.run_check, ct._verify_expect_base_fail
    ct.run_capped, ct._mutation_floor = rc_jail, rc_floor
    ct.time = _types.SimpleNamespace(monotonic=lambda: rc_clock[0], time=_time_mod.time,
                                     sleep=_time_mod.sleep, gmtime=_time_mod.gmtime,
                                     strftime=_time_mod.strftime)
    try:
        rc_rows = load(rc_prog)
        body5 = b"def test_a():\n    assert 1\n"
        rc_run = ct.run_check(rc_rows["by_id"]["x.check"], rc_prog, rc_repo, rc_sha, "rc", {}, "k",
                              twin=True)
        check(rc_run[0] == 0 and rc_seen == [
                  (b"v = 1\n", b"[pytest]\n", body5),
                  (b"", b"[pytest]\n", b""),                    # a row with no test_paths: its
                  (ct.HOLLOW_LINE, b"[pytest]\n", ct.HOLLOW_LINE)]   # tests are not kept either
              and rc_run[3].get("twin") == TWIN_RED and rc_run[3].get("line") == LINE_RED,
              f"RC1 a green row runs in its own export, then in the empty twin and the one-line "
              f"twin, the runner configs kept on both: {rc_seen} {rc_run[3]}")
        rc_seen.clear()
        ct.run_check(rc_rows["by_id"]["lint.ruff"], rc_prog, rc_repo, rc_sha, "rc", {}, "k", twin=True)
        check(len(rc_seen) == 2 and rc_seen[1][0] == ct.HOLLOW_LINE,
              f"RC2 a linter row runs the one-line twin alone: {rc_seen}")
        rc_seen.clear()
        ct.run_check(rc_rows["by_id"]["floor.check"], rc_prog, rc_repo, rc_sha, "rc", {}, "k", twin=True)
        check(rc_seen[1][2] == body5 and rc_tc == [1.0],
              f"F8b the floor is handed the candidate's own run time, before any twin, and the "
              f"row's own tests stay on the twin: {rc_tc} {rc_seen[1]}")
        # N6a (the guard) on a sealed pytest row the clock's code stays: a run that timed out
        # is 124 for the floor and on the receipt, not the guard's 1. Before: 1
        ct.run_capped = lambda _argv, _timeout, _cap: (124, b"")
        rcG = ct.run_check(rc_rows["by_id"]["sealed.pytest"], rc_prog, rc_repo, rc_sha, "rc", {}, "k")[0]
        ct.run_capped = lambda _argv, _timeout, _cap: (-9, b"")
        rcGs = ct.run_check(rc_rows["by_id"]["sealed.pytest"], rc_prog, rc_repo, rc_sha, "rc", {}, "k")[0]
        ct.run_capped = lambda _argv, _timeout, _cap: (137, b"")
        rc_goom = ct.run_check(rc_rows["by_id"]["sealed.pytest"], rc_prog, rc_repo, rc_sha,
                               "rc", {}, "k", record_log=False, hollow=True)[0]
        ct.run_capped = rc_jail
        check(rcG == 124, f"N6a the guard does not overwrite the clock: a timed-out sealed pytest "
              f"row is rc 124, not 1: {rcG}")
        check(rcGs == -9, f"N6a the guard does not overwrite a signal kill: a negative rc stays -9, not 1: {rcGs}")
        check(rc_goom == 137, f"N6a a sealed pytest twin killed without a receipt keeps rc 137: {rc_goom}")
        # N7 (the third review) a row with deps measures its step's own diff: in a chain
        # T0 -> C1 -> C2 the second step's floor is diffed from C1, the step's parent, as a
        # sealed row's is; a row without deps keeps the pin. Before: diffed from the pin
        with open(os.path.join(rc_repo, "src", "a.py"), "w") as f:
            f.write("v = 2\n")
        rc_git("commit", "-qam", "C1")
        rc_c1 = subprocess.run(["git", "-C", rc_repo, "rev-parse", "HEAD"], capture_output=True,
                               text=True, check=True).stdout.strip()
        with open(os.path.join(rc_repo, "src", "b.py"), "w") as f:
            f.write("v = 3\n")
        rc_git("add", "-A")
        rc_git("commit", "-qm", "C2")
        rc_c2 = subprocess.run(["git", "-C", rc_repo, "rev-parse", "HEAD"], capture_output=True,
                               text=True, check=True).stdout.strip()
        os.environ["CONTRACT_TIP"] = rc_c2
        rc_seen.clear()
        ct.run_check(rc_rows["by_id"]["step2"], rc_prog, rc_repo, rc_c2, "rc", {}, "k", twin=True)
        rc_seen.clear()
        ct.run_check(rc_rows["by_id"]["floor.check"], rc_prog, rc_repo, rc_c2, "rc", {}, "k", twin=True)
        check(dict(rc_bases[-2:]).get("step2") == rc_c1 and dict(rc_bases[-2:]).get("floor.check") == rc_sha,
              f"N7 a row with deps mutates its step's own diff, a row without deps the pin's: "
              f"{[(i, b[:12]) for i, b in rc_bases[-2:]]} C1={rc_c1[:12]} T0={rc_sha[:12]}")
    finally:
        ct.run_capped, ct._mutation_floor, ct.time, ct.run_check, ct._verify_expect_base_fail = rc_real
        for k, v in rc_old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    # F2b no mutant is not a met floor, in the receipt the digest and the pack read; and
    # F8c the row's line says sampled= when the floor sampled (both under a scripted
    # run_check: the refusal and the sampling themselves are F2's and F8's arms above)
    def rc_check(row, _prog, _repo, _commit, _arm, _done, _key, **_kw):
        facts = {"twin": TWIN_RED, "line": LINE_RED}
        if row["id"] == "feat":
            facts.update(killed="5", mutants="5", sampled="5of177")
        else:
            facts.update(mutants="0", unmeasured="no-mutant")
        return (0 if row["id"] == "feat" else 1), "stub.out", "c-" + row["id"], facts

    def rc_base_ok(_row, _prog, _repo, _commit, _arm, _done, _key):
        return True, "", "0" * 40

    ct.run_check, ct._verify_expect_base_fail = rc_check, rc_base_ok
    try:
        ok_nr, recs_nr, _ = evaluate_task_machine_rows(rc_prog, os.getcwd(), rc_sha, rc_sha, "rc2",
                                                       "floor.check", call_log_path=os.path.join(rc_base, "cl.tsv"))
        check(not ok_nr and recs_nr[0]["rc"] == 1
              and recs_nr[0].get("mutation") == "unmeasured: the generator makes no mutant of this source",
              f"F2b a floor that could not run says so in its receipt: {recs_nr}")
        red_fl, lines_fl = evaluate(load(rc_prog), rc_prog, os.getcwd(), rc_sha, "rc3",
                                    [rc_rows["by_id"]["feat"]], {}, facts={})
        check(red_fl == 0 and len(lines_fl) == 1 and "rc=0" in lines_fl[0] and "sampled=5of177" in lines_fl[0],
              f"F8c the row's line says sampled= when the floor sampled: {lines_fl}")
    finally:
        ct.run_check, ct._verify_expect_base_fail = rc_real[3], rc_real[4]
    shutil.rmtree(rc_base, ignore_errors=True)
    # F6 a kept green with a floor is kept only when its mutants were counted
    frow = dict(sealed, mutation_floor=0.5)
    check(kept_result(frow, 0, {"twin": TWIN_RED, "line": LINE_RED}) is False
          and kept_result(frow, 0, {"twin": TWIN_RED, "killed": "4"}) is False
          and kept_result(frow, 0, {"twin": TWIN_RED, "line": LINE_RED, "killed": "4"}) is True
          and kept_result(frow, 1, {}) is True
          and kept_result(sealed, 0, {"twin": TWIN_RED, "line": LINE_RED}) is True
          and kept_result(sealed, 0, {"twin": TWIN_RED}) is False,
          "F6 a kept green with a floor is kept only when its mutants were counted")

    # --- the evidence mix (M3): one task's rows, counted by what their results earned
    g_rows = [
        {"id": "suite", "kind": "run", "evidence": "sealed", "oracle": ["tests"]},
        {"id": "lint", "kind": "run", "evidence": "sealed", "oracle": ["Makefile"], "env": "tests"},
        {"id": "docs", "kind": "run", "evidence": "author-reachable"},
        {"id": "notes", "kind": "run", "evidence": "author-reachable"},
        {"id": "paths", "kind": "git", "evidence": "author-reachable", "require": ["docs/**"]},
        {"id": "sign", "kind": "ruling", "evidence": "human"},
    ]
    g_rec = [{"id": "suite", "rc": 0, "twin": TWIN_RED, "line": LINE_RED, "oracle": ORACLE_RED},
             {"id": "lint", "rc": 0, "twin": TWIN_RED, "line": LINE_RED, "oracle": ORACLE_RED, "env": "tests"},
             {"id": "docs", "rc": 0, "twin": TWIN_GREEN}, {"id": "paths", "rc": 0}]
    g_mix = task_mix(g_rows, g_rec)
    check(g_mix == {REVIEWED_ONLY: 2, "sealed": 2, "author-reachable": 1, "human": 1,
                    "environment_receipts": 1, "reviewed_only_only": False}
          and format_mix(g_mix) == "2 reviewed-only, 2 sealed, 1 author-reachable, "
          "1 human, 1 environment receipt"
          and task_mix([g_rows[0]], [{"id": "suite", "rc": 0, "twin": TWIN_RED, "line": LINE_RED}])[REVIEWED_ONLY] == 1
          and task_mix([g_rows[0]], [{"id": "suite", "rc": 0, "twin": TWIN_RED, "line": LINE_GREEN}])[REVIEWED_ONLY] == 1
          # the digest carries the oracle twin's verdict too (the second review's M3-F17):
          # a sealed row whose oracle twin stayed green is reviewed-only in the mix, and
          # one whose oracle twin timed out is too (an unmeasured twin is never clean)
          and task_mix([g_rows[0]], [{"id": "suite", "rc": 0, "twin": TWIN_RED,
                                      "line": LINE_RED, "oracle": ct.ORACLE_GREEN}])[REVIEWED_ONLY] == 1
          and task_mix([g_rows[0]], [{"id": "suite", "rc": 0, "twin": TWIN_RED,
                                      "line": LINE_RED, "oracle": ct.ORACLE_TIMEOUT}])[REVIEWED_ONLY] == 1
          and task_mix([g_rows[0]], [{"id": "suite", "rc": 0, "twin": TWIN_RED,
                                      "line": LINE_RED, "oracle": ct.ORACLE_RED}])["sealed"] == 1,
          f"G1 a task's mix counts each label, the environment receipts and the git row: {g_mix}")
    # G3 (the review's F3) once a task has passed only what was earned counts: a machine
    # row with no receipt is named and not counted by its shape; a passed task with
    # machine rows and no readable receipts counts nothing and says why; before the
    # pass a row still counts by its shape
    g_passed = task_mix(g_rows, g_rec[:1], passed=True)
    g_missing = task_mix(g_rows, [], passed=True, missing="attempts/a holds no contract.json")
    check(g_passed == {REVIEWED_ONLY: 0, "sealed": 1, "author-reachable": 0, "human": 1,
                       "environment_receipts": 0, "reviewed_only_only": False,
                       "no_receipt": ["lint", "docs", "notes", "paths"]}
          and format_mix(g_passed) == "1 sealed, 1 human; no receipt: lint docs notes paths"
          and g_missing == {REVIEWED_ONLY: 0, "sealed": 0, "author-reachable": 0, "human": 0,
                            "environment_receipts": 0, "reviewed_only_only": False,
                            "receipts_missing": "attempts/a holds no contract.json"}
          and format_mix(g_missing) == "receipts missing (attempts/a holds no contract.json)"
          and task_mix(g_rows, g_rec[:1]) == {REVIEWED_ONLY: 1, "sealed": 2, "author-reachable": 2,
                                              "human": 1, "environment_receipts": 0,
                                              "reviewed_only_only": False}
          and "no_receipt" not in task_mix(g_rows, g_rec)
          and task_mix(g_rows, g_rec[:1], passed=True, signed={"sign"})["human"] == 1
          and task_mix(g_rows, g_rec[:1], passed=True, signed=set())["unsigned"] == ["sign"]
          and format_mix(task_mix(g_rows, g_rec[:1], passed=True, signed=set()))
          == "1 sealed; no receipt: lint docs notes paths; ruling not verified: sign",
          f"G3 a passed task counts only what its receipts earned, and names the rest: "
          f"{g_passed} {g_missing}")
    g_weak = task_mix([g_rows[2]], g_rec[2:])
    check(g_weak[REVIEWED_ONLY] == 1 and g_weak["reviewed_only_only"] is True
          and format_mix(g_weak) == "1 reviewed-only"
          and task_mix([g_rows[0]], g_rec[:1])["reviewed_only_only"] is False
          and task_mix([g_rows[5]])["reviewed_only_only"] is False
          and task_mix([g_rows[2]])["reviewed_only_only"] is False
          and format_mix(task_mix([])) == "no rows",
          "G1b only a task whose every machine row is reviewed-only closes on it alone")

    # G2 the CLI's mix (advance, done): a row that ran wears the label its result
    # earned, a row not run yet its shape's, in a fixed order with zeros left out
    t7 = load(prog(SOUND))
    key7 = ("tests.frozen", "c" * 7, "-")
    lab7 = result_labels(t7, "c" * 7, "-", {key7: (0, "c1")}, {key7: {"twin": TWIN_GREEN}})
    check(lab7 == {"tests.frozen": REVIEWED_ONLY, "ship.signoff": "human"}
          and label_line(lab7.values()) == "1 reviewed-only, 1 human"
          and result_labels(t7, "c" * 7, "-", {}, {})["tests.frozen"] == "sealed"
          and result_labels(t7, "c" * 7, "-", {key7: (0, "c1")}, {key7: {"twin": TWIN_RED}})[
              "tests.frozen"] == REVIEWED_ONLY
          and result_labels(t7, "c" * 7, "-", {key7: (0, "c1")},
                            {key7: {"twin": TWIN_RED, "line": LINE_RED, "oracle": ORACLE_RED}})[
              "tests.frozen"] == "sealed"
          and label_line([]) == "no rows",
          f"G2 the CLI's label mix wears the label each result earned: {lab7}")


    # --- the pin's hollow twin: the label reads the record derive's pin wrote --------
    # P1 the record's verdict: a green needs rc 0 and a red an rc that is not 0. A
    # null, an absent field, or a record that disagrees with itself is a twin that
    # did not run, and is never clean
    def rec(g, r):
        return {"hollow_green": g, "hollow_rc": r}

    # a twin that did not run there -- a timeout or a runner code, a death by signal, a
    # kill for memory -- measured nothing, so it is unknown, never red (the M3
    # verification's F42: judge_twin's law, _twin_unmeasured, asked here too)
    check(ct.pin_twin(rec(True, 0)) == TWIN_GREEN and ct.pin_twin(rec(False, 1)) == TWIN_RED
          and ct.pin_twin(rec(False, 124)) is None and ct.pin_twin(rec(False, 125)) is None
          and ct.pin_twin(rec(False, 126)) is None and ct.pin_twin(rec(False, 127)) is None
          and ct.pin_twin(rec(False, 137)) is None and ct.pin_twin(rec(False, -9)) is None
          and ct.pin_twin(rec(None, None)) is None and ct.pin_twin(rec(True, 1)) is None
          and ct.pin_twin(rec(True, None)) is None and ct.pin_twin(rec(False, 0)) is None
          and ct.pin_twin({"id": "x"}) is None and ct.pin_twin(None) is None
          and ct.pin_twin(rec("true", 0)) is None
          and ct.pin_twin(rec(True, False)) is None,
          "P1 the pin's record is believed only whole: a green with rc 0, a red with a verdict rc, "
          "an unmeasured twin unknown")
    # P1b a derived row whose baseline twin ended 124, 127, 137 or -9 earns no sealed and is
    # named unmeasured on the lines that show the evidence, where one that ended 1 stays a
    # red twin and keeps its own label (the M3 verification's F42: the verifier read
    # `pin_twin='hollow-red' unrun=[] all_unknown=[] ev='sealed'` for rc=124)
    p1b_body = ('schema = 2\n[[row]]\nid = "make.test"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
                'seat = "w"\nreviewer = "r"\ncmd = "make test"\noracle = ["Makefile"]\n')
    marks3 = {"twin": TWIN_RED, "line": LINE_RED, "oracle": ORACLE_RED}
    p1b = {}
    b1 = None
    for p1b_rc in (1, 124, 127, 137, -9):
        b1 = load(prog(p1b_body), hollow={"make.test": rec(False, p1b_rc)})["by_id"]["make.test"]
        p1b[p1b_rc] = (b1["pin_twin"], ct.label_of(b1), result_evidence(b1, 0, marks3),
                       ct.unrun_rows([b1]), task_mix([b1]).get("twin_unrun"))
    check(p1b[1] == (TWIN_RED, "sealed", "sealed", [], None)
          and all(v == (None, REVIEWED_ONLY, REVIEWED_ONLY, ["make.test"], ["make.test"])
                  for k, v in p1b.items() if k != 1)
          and "the hollow twin did not run for make.test (unknown, never clean)"
          in format_mix(task_mix([b1])),
          f"P1b a baseline twin that timed out, lacked its runner, or was killed earns no "
          f"sealed and is named unmeasured; a red one is a red: {p1b}")
    # P2 the label: a derived row whose twin stayed green at the pin is reviewed-only at
    # most, by shape before it runs and by result after. So is one whose twin did not run
    # there: unknown is the weakest label (the M3 review's F5). A twin that went red
    # leaves the row its own label; a row derive cannot name is never touched
    p_body = ('schema = 2\n[[row]]\nid = "make.test"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
              'seat = "w"\nreviewer = "r"\ncmd = "make test"\noracle = ["Makefile"]\n'
              '[[row]]\nid = "make.lint"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
              'reviewer = "r"\ncmd = "make lint"\noracle = ["Makefile"]\n'
              '[[row]]\nid = "make.check"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
              'reviewer = "r"\ncmd = "make check"\noracle = ["Makefile"]\n'
              '[[row]]\nid = "own"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
              'reviewer = "r"\ncmd = "make check"\noracle = ["Makefile"]\n')
    p_rec = {"make.test": {"hollow_green": True, "hollow_rc": 0},
             "make.lint": {"hollow_green": None, "hollow_rc": None, "hollow_why": "the jail refused"},
             "make.check": rec(False, 1), "own": rec(True, 0)}
    p2 = load(prog(p_body), hollow=p_rec)
    b2 = p2["by_id"]
    check(ct.label_of(b2["make.test"]) == REVIEWED_ONLY
          and result_evidence(b2["make.test"], 0, {"twin": TWIN_RED, "line": LINE_RED,
                                                   "oracle": ORACLE_RED}) == REVIEWED_ONLY
          and result_evidence(b2["make.test"], 1, {}) == REVIEWED_ONLY
          and ct.label_of(b2["make.lint"]) == REVIEWED_ONLY
          and result_evidence(b2["make.lint"], 0, {"twin": TWIN_RED, "line": LINE_RED,
                                                   "oracle": ORACLE_RED}) == REVIEWED_ONLY
          and result_evidence(b2["make.lint"], 1, {}) == REVIEWED_ONLY
          and ct.label_of(b2["make.check"]) == "sealed"
          and result_evidence(b2["make.check"], 0, {"twin": TWIN_RED, "line": LINE_RED,
                                                    "oracle": ORACLE_RED}) == "sealed"
          and ct.label_of(b2["own"]) == "sealed" and "pin_twin" not in b2["own"]
          and b2["make.test"]["pin_twin"] == TWIN_GREEN and b2["make.lint"]["pin_twin"] is None,
          "P2 a derived row whose twin stayed green at the pin, or did not run, is reviewed-only "
          "at most; a red twin, or a row derive cannot name, changes nothing")
    check(effective_label_of(p2, "make.test") == REVIEWED_ONLY
          and effective_label_of(p2, "make.check") == "sealed"
          and label_line([ct.label_of(b2["make.test"]), ct.label_of(b2["make.lint"])])
          == "2 reviewed-only"
          and result_labels(p2, "c" * 7, "-", {}, {})["make.test"] == REVIEWED_ONLY
          and result_labels(p2, "c" * 7, "-", {}, {})["make.lint"] == REVIEWED_ONLY,
          "P2b the weakest link, the label line and advance's labels count the pin's verdict, "
          "an unknown twin included")
    p0 = load(prog(p_body))
    check(ct.label_of(p0["by_id"]["make.test"]) == "sealed" and ct.unrun_rows(p0["rows"]) == [],
          "P2c with no record held nothing is said: the rows keep their own labels")
    p9 = load(prog(p_body), hollow=["not", "a", "record"])
    check(ct.unrun_rows(p9["rows"]) == ["make.test", "make.lint", "make.check"]
          and ct.label_of(p9["by_id"]["make.test"]) == REVIEWED_ONLY,
          "P2d a record that is not a record reads as a twin that did not run, for every derived row")
    # P3 the line that shows the evidence says which row's hollow twin did not run, and
    # the row counts as the weakest label there (the M3 review's F5: before, it kept
    # its own label and the mix read 3 sealed)
    p3 = task_mix(p2["rows"], [])
    check(p3[REVIEWED_ONLY] == 2 and p3["sealed"] == 2 and p3["reviewed_only_only"] is False
          and p3["twin_unrun"] == ["make.lint"]
          and format_mix(p3) == "2 reviewed-only, 2 sealed; the hollow twin did not run for "
          "make.lint (unknown, never clean)"
          and "twin_unrun" not in task_mix(p0["rows"])
          and task_mix([b2["make.test"]])["reviewed_only_only"] is True
          and format_mix(task_mix([b2["make.test"]])) == "1 reviewed-only",
          f"P3 the line names the row whose hollow twin did not run: {format_mix(p3)}")
    # P4 no row writes the pin's verdict for itself: neither field, nor the row's own key
    for p_key in ("hollow_green = true", "hollow_rc = 0", 'pin_twin = "hollow-green"'):
        try:
            load(prog(p_body.replace('cmd = "make test"', f'cmd = "make test"\n{p_key}', 1)))
            check(False, f"P4 a row cannot write {p_key} for itself")
        except Finding as e:
            check("unknown key" in str(e) and "no row writes hollow_green or hollow_rc for itself" in str(e)
                  and "drop the key" in str(e),
                  f"P4 a row that writes {p_key} for itself refuses, the law and the fix named: {e}")
    # P5 the gate: a derived row's receipt carries the pin's verdict beside the label its
    # result earned (run_check is scripted here, as in T6)
    real_check5 = ct.run_check
    ct.run_check = lambda row, *_a, **_k: (0, "stub.out", "c-" + row["id"],
                                           {"twin": TWIN_RED, "line": LINE_RED, "oracle": ORACLE_RED})
    try:
        ok5, recs5, sum5 = evaluate_task_machine_rows(
            p5p := prog(p_body), os.path.join(tempfile.gettempdir(), "norepo-p5"), "d" * 40,
            "e" * 40, "p5", "make.test", call_log_path=os.path.join(tempfile.gettempdir(), "none-p5.tsv"),
            hollow=p_rec)
    finally:
        ct.run_check = real_check5
    r5 = {r["id"]: r for r in recs5}
    check(ok5 and r5["make.test"]["evidence"] == REVIEWED_ONLY
          and r5["make.test"]["pin_twin"] == TWIN_GREEN
          and r5["make.lint"]["evidence"] == REVIEWED_ONLY and r5["make.lint"]["pin_twin"] is None
          and r5["make.check"]["pin_twin"] == TWIN_RED and "pin_twin" not in r5["own"]
          and "make.test=green[reviewed-only]" in sum5 and "make.lint=green[reviewed-only]" in sum5
          and "make.check=green[sealed]" in sum5,
          f"P5 the gate's receipts carry the pin's verdict beside the earned label: {sum5}")
    # P5b a task cannot close on machine evidence that is all unknown (the M3 review's F5,
    # ruling 6): a derived row on its own, green, whose twin did not run at the pin, is
    # reviewed-only and the gate says no, naming the row; an unknown row among known ones
    # is only the weakest link (P5's task closes), and no machine row is nothing to refuse
    p_body_u = p_body + ('[[row]]\nid = "go.test"\nstage = "t"\ndesc = "d"\nkind = "run"\nseat = "w"\n'
                         'reviewer = "r"\ncmd = "go test ./..."\noracle = ["go.mod"]\n')
    rec_u = {"go.test": {"hollow_green": None, "hollow_rc": None, "hollow_why": "the jail refused"},
             "make.test": rec(True, 0), "make.check": rec(False, 1)}
    ct.run_check = lambda row, *_a, **_k: (0, "stub.out", "c-" + row["id"],
                                           {"twin": TWIN_RED, "line": LINE_RED, "oracle": ORACLE_RED})
    try:
        ok_u, recs_u, sum_u = evaluate_task_machine_rows(
            prog(p_body_u), os.path.join(tempfile.gettempdir(), "norepo-u"), "d" * 40, "e" * 40, "p5b",
            "go.test", call_log_path=os.path.join(tempfile.gettempdir(), "none-p5.tsv"), hollow=rec_u)
    finally:
        ct.run_check = real_check5
    check(not ok_u and len(recs_u) == 1 and recs_u[0]["evidence"] == REVIEWED_ONLY and recs_u[0]["rc"] == 0
          and "unknown, never clean: the hollow twin did not run at the pin for go.test, so the task "
          "cannot close on it" in sum_u
          and ct.all_unknown([b2["make.test"], b2["make.lint"], b2["make.check"], b2["own"]]) == []
          and ct.all_unknown([]) == []
          and ct.all_unknown([dict(b2["own"], id="go.test", pin_twin=None)]) == ["go.test"],
          f"P5b a task whose machine evidence is all unknown cannot close: {sum_u}")
    # P5c the promote gate says the same, before it reads a result: a run that holds an
    # empty record makes every derived row unknown
    check(ct.held_record({}) == {} and ct.held_record({"derived_hollow": ["x"]}) == {}
          and ct.held_record({"derived_hollow": {"a": {}}}) == {"a": {}} and ct.held_record(None) == {},
          "P5c a run that holds no record, or something that is not one, holds an empty record")

    # P6 the run's record: advance and done read it from the run they are named with, a
    # run without one holds an empty record (every derived row then reads as a twin that
    # did not run: the M3 review's F5, where before nothing was said), and a bad name or a
    # missing run refuses, the fix named
    p6_home = tempfile.mkdtemp(prefix="ev-run.")
    old_home = os.environ.get("OPERATOR_HOME")
    os.environ["OPERATOR_HOME"] = p6_home
    try:
        for r6 in ("r6", "r0"):
            os.makedirs(os.path.join(p6_home, "runs", r6))
            with open(os.path.join(p6_home, "runs", r6, "run.json"), "w") as f:
                json.dump({"state": "running", **({"derived_hollow": p_rec} if r6 == "r6" else {})}, f)
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            ct._say_unrun(load(prog(p_body), hollow=ct.run_hollow("r6")))
        said0 = io.StringIO()
        with contextlib.redirect_stdout(said0):
            ct._say_unrun(load(prog(p_body), hollow=ct.run_hollow("r0")))
        check(ct.run_hollow("r6") == p_rec and ct.run_hollow(None) is None and ct.run_hollow("r0") == {}
              and said.getvalue() == "the hollow twin did not run for make.lint (unknown, never clean)\n"
              and said0.getvalue() == ("the hollow twin did not run for make.test make.lint make.check "
                                       "(unknown, never clean)\n"),
              f"P6 the run's record is read whole, a run without one holds an empty record, and the "
              f"line names the rows: {said.getvalue()!r} {said0.getvalue()!r}")
        for bad_run, needle in ((os.path.join("..", "x"), "must be"), ("nope", "start one: run.py start")):
            try:
                ct.run_hollow(bad_run)
                check(False, f"P6b the run name {bad_run!r} refuses")
            except ct.Void as e:
                check(needle in str(e), f"P6b a bad run name or a missing run refuses, the fix named: {e}")
        for argv6, needle in ((["contract.py", "done", prog(p_body), "--run"], "usage: contract.py done"),
                              (["contract.py", "done", prog(p_body), "--run", "nope"],
                               "start one: run.py start")):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                try:
                    ct.main(argv6)
                    check(False, f"P6c {argv6[3:]} refuses before anything runs")
                except SystemExit as e:
                    check(e.code == 2 and needle in err.getvalue(),
                          f"P6c {argv6[3:]} refuses before anything runs, the fix named: "
                          f"{err.getvalue()[-110:]!r}")
    finally:
        if old_home is None:
            os.environ.pop("OPERATOR_HOME", None)
        else:
            os.environ["OPERATOR_HOME"] = old_home
        shutil.rmtree(p6_home, ignore_errors=True)


    # OC the oracle twin (the second review's M3-F17): sealed means the check was shown
    # to read the pinned oracle. A sealed row's green runs once more against the
    # candidate's export with every oracle body one line of text; a green that stays
    # green there never read its oracle and is reviewed-only, its line naming the twin
    # (oracle=oracle-green). A twin that timed out is a third verdict, named, never a
    # red; an unmeasured twin is never clean. run_check runs whole here, under a
    # scripted jail that reads each export it is handed (a jailed run of this shape is
    # four runs a green; the arms live here, not in the first level, so the suite the
    # ratchet runs stays flat)
    oc_base = tempfile.mkdtemp(prefix="oc.")
    oc_repo = os.path.join(oc_base, "repo")
    os.makedirs(os.path.join(oc_repo, "src"))
    os.makedirs(os.path.join(oc_repo, "tests"))
    oc_env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                  GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")

    def oc_git(*a):
        subprocess.run(["git", "-C", oc_repo, *a], check=True, capture_output=True, env=oc_env,
                       stdin=subprocess.DEVNULL)

    oc_git("init", "-q")
    os.makedirs(os.path.join(oc_repo, ".git", "info"), exist_ok=True)
    with open(os.path.join(oc_repo, ".git", "info", "attributes"), "w") as f:
        f.write(ct.ATTRIBUTES + "\n")
    with open(os.path.join(oc_repo, "src", "app.py"), "w") as f:
        f.write("v = 1\n")
    with open(os.path.join(oc_repo, "tests", "test_a.py"), "w") as f:
        f.write("def test_a():\n    raise AssertionError('the pinned suite fails')\n")
    oc_git("add", "-A")
    oc_git("commit", "-qm", "base")
    oc_pin = subprocess.run(["git", "-C", oc_repo, "rev-parse", "HEAD"], capture_output=True,
                            text=True, check=True).stdout.strip()
    with open(os.path.join(oc_repo, "src", "app.py"), "w") as f:
        f.write("v = 2\nv = 3\nv = 4\n")
    oc_git("add", "-A")
    oc_git("commit", "-qm", "cand")
    oc_tip = subprocess.run(["git", "-C", oc_repo, "rev-parse", "HEAD"], capture_output=True,
                            text=True, check=True).stdout.strip()
    oc_prog = os.path.join(oc_base, "prog")
    os.makedirs(os.path.join(oc_prog, "roles"))
    # the seat-write fence reads the team on every path (N13): this harness measures
    # labels, not grants, so its seat writes all
    with open(os.path.join(oc_prog, "team.toml"), "w") as f:
        f.write('schema = 1\nname = "oc"\n[seat.w]\nrole = "roles/w.md"\nadapter = "stub"\n'
                'write = ["src/**", "tests/**"]\n[seat.r]\nrole = "roles/r.md"\nadapter = "stub"\n')
    for who in ("w", "r"):
        with open(os.path.join(oc_prog, "roles", who + ".md"), "w") as f:
            f.write(f"You are the {who} seat.\n")
    with open(os.path.join(oc_prog, "contract.toml"), "w") as f:
        f.write('schema = 2\n'
                '[[row]]\nid = "r.wrongfile"\nstage = "s"\ndesc = "reads src, never the oracle"\n'
                'kind = "run"\nseat = "w"\nreviewer = "r"\n'
                'cmd = "sed -n 2p src/app.py | grep -q ."\noracle = ["tests"]\n'
                '[[row]]\nid = "r.glob"\nstage = "s"\ndesc = "names no literal path"\n'
                'kind = "run"\nseat = "w"\nreviewer = "r"\n'
                'cmd = "cat src/* | wc -l | grep -qv \'^0$\'"\noracle = ["tests"]\n'
                '[[row]]\nid = "r.progstat"\nstage = "s"\ndesc = "stats the program dir"\n'
                'kind = "run"\nseat = "w"\nreviewer = "r"\n'
                'cmd = "test -f $PROG/contract.toml"\noracle = ["tests"]\n'
                '[[row]]\nid = "honest.check"\nstage = "s"\ndesc = "reads the work and its tests"\n'
                'kind = "run"\nseat = "w"\nreviewer = "r"\n'
                'cmd = "grep -q \'def test_a\' tests/test_a.py && grep -qx \'v = 2\' src/app.py"\n'
                'oracle = ["tests"]\n'
                '[[row]]\nid = "bare.check"\nstage = "s"\ndesc = "no oracle: no oracle twin"\n'
                'kind = "run"\nseat = "w"\nreviewer = "r"\n'
                'cmd = "cat src/app.py"\n')
    oc_keys = ("CONTRACT_REPO", "CONTRACT_TIP", "CONTRACT_PIN", "CONTRACT_ARM", "CALL_LOG_FILE")
    oc_old = {k: os.environ.get(k) for k in oc_keys}
    os.environ.update(CONTRACT_REPO=oc_repo, CONTRACT_TIP=oc_tip, CONTRACT_PIN=oc_pin,
                      CONTRACT_ARM="oc", CALL_LOG_FILE=os.path.join(oc_base, "cl.tsv"))
    oc_seen = []

    def oc_jail(argv, _timeout, _cap):
        # the export this run was about to run in, and the command: the verdicts the
        # checks themselves would answer (the pinned suite fails, so a check that ran
        # it could not be green). The oracle lands read-only OVER the export (a
        # --ro-bind whose destination is under /w/export), so a read of the export's
        # copy must go through the bind: that is what the oracle twin hollows.
        src_dir = argv[argv.index("/w/export") - 1]
        cmd = argv[-1]
        over = {}
        for i, a in enumerate(argv):
            if a == "--ro-bind" and i + 2 < len(argv) and argv[i + 2].startswith("/w/export/"):
                over[argv[i + 2][len("/w/export/"):]] = argv[i + 1]

        def rd(rel):
            for k, src in over.items():
                if rel == k or rel.startswith(k + "/"):
                    p = os.path.join(src, rel[len(k) + 1:])
                    return open(p, "rb").read() if os.path.isfile(p) else None
            p = os.path.join(src_dir, rel)
            return open(p, "rb").read() if os.path.isfile(p) else None
        app, tests = rd("src/app.py"), rd("tests/test_a.py")
        if tests == ct.HOLLOW_LINE:
            # the oracle twin: the oracle loses its body and the candidate's own files
            # keep theirs -- a check that reads the work still answers by the work, so
            # only a check that reads the oracle goes red
            oc_seen.append(("oracle", app[:9] if app else None, tests[:9]))
            return (0 if "tests/test_a.py" not in cmd else 1), b""
        if app is not None and app.startswith(b"v = 2"):
            oc_seen.append(("cand", app[:9], (tests or b"")[:9]))
            return 0, b""
        if app == ct.HOLLOW_LINE:
            oc_seen.append(("line", app[:9], (tests or b"")[:9]))
        else:
            oc_seen.append(("empty", (app or b"")[:9], (tests or b"")[:9]))
        # the twins: the work gone (every body emptied) or one line of text -- a check
        # that counts a glob over src answers by the tree's shape, a check that stats
        # $PROG answers green whatever the bodies hold, the rest go red
        if "src/*" in cmd:
            return (0 if app == ct.HOLLOW_LINE else 1), b""
        if "$PROG" in cmd:
            return 0, b""
        return 1, b""

    oc_real = ct.run_capped, ct.run_check
    ct.run_capped = oc_jail
    try:
        rows = load(oc_prog)
        r = ct.run_check(rows["by_id"]["r.wrongfile"], oc_prog, oc_repo, oc_tip, "oc", {}, "k",
                         twin=True)
        check(r[0] == 0 and r[3].get("twin") == TWIN_RED and r[3].get("line") == LINE_RED
              and r[3].get("oracle") == ct.ORACLE_GREEN
              and result_evidence(rows["by_id"]["r.wrongfile"], 0, r[3]) == REVIEWED_ONLY,
              f"OC1 a sealed row whose check never reads its oracle is reviewed-only, its "
              f"line naming the twin: {r[3]}")
        check([k for k, *_ in oc_seen if k == "oracle"] == ["oracle"]
              and oc_seen[-1][1] is not None and oc_seen[-1][1].startswith(b"v = 2")
              and oc_seen[-1][2] == ct.HOLLOW_LINE[:9],
              f"OC1b the oracle twin's export holds the oracle one line and the candidate's "
              f"own bodies untouched: {oc_seen}")
        # the reviewer's shapes 2 and 3 (M3-F17): a glob that names no pinned path, and
        # a stat of $PROG, each read reviewed-only under the oracle twin too -- the pin
        # decided nothing in any of the three
        oc_seen.clear()
        r = ct.run_check(rows["by_id"]["r.glob"], oc_prog, oc_repo, oc_tip, "oc", {}, "k",
                         twin=True)
        check(r[0] == 0 and r[3].get("oracle") == ct.ORACLE_GREEN
              and result_evidence(rows["by_id"]["r.glob"], 0, r[3]) == REVIEWED_ONLY,
              f"OC1c a check that names no pinned path by a glob is reviewed-only: {r[3]}")
        oc_seen.clear()
        r = ct.run_check(rows["by_id"]["honest.check"], oc_prog, oc_repo, oc_tip, "oc", {}, "k",
                         twin=True)
        check(r[0] == 0 and r[3].get("twin") == TWIN_RED and r[3].get("line") == LINE_RED
              and r[3].get("oracle") == ct.ORACLE_RED
              and result_evidence(rows["by_id"]["honest.check"], 0, r[3]) == "sealed",
              f"OC2 an honest sealed row (a check that reads its tests) still reads sealed: "
              f"{r[3]}")
        oc_seen.clear()
        r = ct.run_check(rows["by_id"]["r.progstat"], oc_prog, oc_repo, oc_tip, "oc", {}, "k",
                         twin=True)
        check(r[0] == 0 and r[3].get("twin") == TWIN_GREEN and r[3].get("line") == LINE_GREEN
              and r[3].get("oracle") == ct.ORACLE_GREEN
              and result_evidence(rows["by_id"]["r.progstat"], 0, r[3]) == REVIEWED_ONLY,
              f"OC3 a row that stats $PROG stays green on every twin, and is reviewed-only "
              f"(the reviewer's shape 3): {r[3]}")
        oc_seen.clear()
        r = ct.run_check(rows["by_id"]["bare.check"], oc_prog, oc_repo, oc_tip, "oc", {}, "k",
                         twin=True)
        check(len(oc_seen) == 3 and "oracle" not in r[3] and "oracle" not in ct.twin_marks(
                  rows["by_id"]["bare.check"]),
              f"OC4 a row with no oracle runs no oracle twin and files no mark for it: "
              f"{len(oc_seen)} runs, {r[3]}")
        oc_seen.clear()
        r_no = ct.run_check(rows["by_id"]["bare.check"], oc_prog, oc_repo, oc_tip, "oc", {}, "k",
                            record_log=False, hollow="oracle")
        check(r_no == (None, None, "twin-not-run", {}) and not oc_seen,
              f"OC4b a direct hollow=oracle call on a row with no oracle returns twin-not-run: {r_no} {oc_seen}")
        wf = rows["by_id"]["r.wrongfile"]
        check(ct.twin_marks(wf) == ("twin", "line", "oracle")
              and not ct.kept_result(wf, 0, {"twin": TWIN_RED, "line": LINE_RED})
              and ct.kept_result(wf, 0, {"twin": TWIN_RED, "line": LINE_RED,
                                         "oracle": ct.ORACLE_GREEN}),
              f"OC5 a kept green of a sealed row carries the third mark, or it is filed "
              f"again: {ct.twin_marks(wf)}")
        t = {"id": "suite", "kind": "run", "oracle": ["tests"], "evidence": "sealed"}
        check(ct.judge_twin(t, 0, 124, None)[1].get("twin") == ct.TWIN_TIMEOUT
              and ct.judge_twin(t, 0, 127, None)[1].get("twin") == ct.TWIN_TIMEOUT
              and ct.judge_twin(t, 0, 1, None)[1].get("twin") == TWIN_RED
              and ct.judge_twin(t, 0, None, 125)[1].get("line") == ct.LINE_TIMEOUT
              and ct.judge_twin(t, 0, None, None, 124)[1].get("oracle") == ct.ORACLE_TIMEOUT
              and result_evidence(t, 0, {"twin": ct.TWIN_TIMEOUT}) == REVIEWED_ONLY
              and result_evidence(t, 0, {"oracle": ct.ORACLE_TIMEOUT}) == REVIEWED_ONLY
              and result_evidence(t, 0, {"twin": TWIN_RED, "line": LINE_RED,
                                         "oracle": ct.ORACLE_RED}) == "sealed",
              "OC6 a twin that timed out is a third verdict, named, never a red, and an "
              "unmeasured twin is never clean")
        # OC6b (M2-F31) a twin killed by a signal (rc < 0) or OOM / shell signal (rc >= 128)
        # is filed as *-timeout (never *-red), its note says it did not end by its own exit
        # and names the signal, and result_evidence reads reviewed-only
        sig_cases = [(-9, b"SIGKILL"), (-11, b"SIGSEGV"), (137, b"SIGKILL"), (139, b"SIGSEGV")]
        sig_ok = True
        for src, sname in sig_cases:
            _, sf, sn = ct.judge_twin(t, 0, src, src, src)
            if not (sf == {"twin": ct.TWIN_TIMEOUT, "line": ct.LINE_TIMEOUT,
                           "oracle": ct.ORACLE_TIMEOUT}
                    and result_evidence(t, 0, sf) == REVIEWED_ONLY
                    and b"did not end by its own exit" in sn and sname in sn):
                sig_ok = False
        _, sf128, sn128 = ct.judge_twin(t, 0, 128, 1, 1)
        _, sf124, sn124 = ct.judge_twin(t, 0, 124, 1, 1)
        check(sig_ok
              and sf128.get("twin") == ct.TWIN_TIMEOUT and b"did not end by its own exit" in sn128
              and sf124.get("twin") == ct.TWIN_TIMEOUT and b"did not end by its own exit" in sn124
              and ct.judge_twin(t, 0, 1, 1, 1) == (0, {"twin": TWIN_RED, "line": LINE_RED,
                                                       "oracle": ct.ORACLE_RED}, b""),
              "OC6b a signal-killed or OOM twin is filed as *-timeout with its signal named")
        # OC6b2 end-to-end through run_check: a twin that dies with SIGKILL (-9) or OOM (137)
        # files hollow-timeout, reads reviewed-only, and writes the signal note to its runfile
        for sig_rc in (-9, 137):
            def _sig_jail(argv, _to, _cap, _sr=sig_rc):
                src_p = argv[argv.index("/w/export") - 1]
                with open(os.path.join(src_p, "src", "app.py"), "rb") as _f:
                    body = _f.read()
                if body == b"" or body.startswith(ct.HOLLOW_LINE[:9]):
                    return _sr, b""
                return 0, b"ok\n"
            ct.run_capped = _sig_jail
            r_sig = ct.run_check(rows["by_id"]["honest.check"], oc_prog, oc_repo, oc_tip,
                                 f"sig{abs(sig_rc)}", {}, "k", twin=True)
            with open(r_sig[1], "rb") as _rf:
                rf_bytes = _rf.read()
            check(r_sig[0] == 0 and r_sig[3].get("twin") == ct.TWIN_TIMEOUT
                  and r_sig[3].get("line") == ct.LINE_TIMEOUT
                  and result_evidence(rows["by_id"]["honest.check"], 0, r_sig[3]) == REVIEWED_ONLY
                  and b"did not end by its own exit" in rf_bytes and b"SIGKILL" in rf_bytes,
                  f"OC6b2 run_check with signal rc={sig_rc} files hollow-timeout and names SIGKILL: "
                  f"{r_sig[3]} {rf_bytes[-160:]!r}")
        ct.run_capped = oc_jail
        # OC6c (M2-F31; item 6) result_evidence is an allow-list over every expected mark:
        # any missing expected mark, unknown verdict, empty string, None, timeout or green
        # reads reviewed-only; only every expected mark present and *_RED earns the label
        lint_row = {"id": "lint.ruff", "kind": "run", "evidence": "sealed"}
        lint_or = {"id": "lint.ruff", "kind": "run", "evidence": "sealed", "oracle": ["Makefile"]}
        plain_row = {"id": "suite", "kind": "run", "evidence": "sealed"}
        check(result_evidence(t, 0, None) == REVIEWED_ONLY
              and result_evidence(t, 0, {}) == REVIEWED_ONLY
              and result_evidence(t, 0, {"twin": TWIN_RED}) == REVIEWED_ONLY
              and result_evidence(t, 0, {"twin": TWIN_RED, "line": LINE_RED}) == REVIEWED_ONLY
              and result_evidence(t, 0, {"twin": TWIN_RED, "oracle": ct.ORACLE_RED}) == REVIEWED_ONLY
              and result_evidence(t, 0, {"line": LINE_RED, "oracle": ct.ORACLE_RED}) == REVIEWED_ONLY
              and result_evidence(plain_row, 0, {"twin": TWIN_RED}) == REVIEWED_ONLY
              and result_evidence(plain_row, 0, {"line": LINE_RED}) == REVIEWED_ONLY
              and result_evidence(plain_row, 0, {"twin": TWIN_RED, "line": LINE_RED}) == "sealed"
              and result_evidence(lint_or, 0, {"line": LINE_RED}) == REVIEWED_ONLY
              and result_evidence(lint_or, 0, {"oracle": ct.ORACLE_RED}) == REVIEWED_ONLY
              and result_evidence(lint_or, 0, {"line": LINE_RED, "oracle": ct.ORACLE_RED}) == "sealed"
              and result_evidence(t, 0, {"twin": "hollow-bogus", "line": LINE_RED,
                                         "oracle": ct.ORACLE_RED}) == REVIEWED_ONLY
              and result_evidence(t, 0, {"twin": "", "line": LINE_RED,
                                         "oracle": ct.ORACLE_RED}) == REVIEWED_ONLY
              and result_evidence(t, 0, {"twin": None, "line": LINE_RED,
                                         "oracle": ct.ORACLE_RED}) == REVIEWED_ONLY
              and result_evidence(t, 0, {"twin": TWIN_RED, "line": "line-bogus",
                                         "oracle": ct.ORACLE_RED}) == REVIEWED_ONLY
              and result_evidence(t, 0, {"twin": TWIN_RED, "line": LINE_RED,
                                         "oracle": "oracle-bogus"}) == REVIEWED_ONLY
              and result_evidence(lint_row, 0, {"twin": TWIN_RED}) == REVIEWED_ONLY
              and result_evidence(lint_row, 0, {"line": LINE_RED}) == "sealed"
              and result_evidence(t, 0, {"twin": TWIN_RED, "line": LINE_RED,
                                         "oracle": ct.ORACLE_RED}) == "sealed",
              "OC6c result_evidence demands every expected mark present and *_RED; any missing or unknown mark reads reviewed-only")
    finally:
        ct.run_capped, ct.run_check = oc_real
        for k, v in oc_old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(oc_base, ignore_errors=True)

    print(f"evidence-check: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "evidence-check: FAIL")
    return 0 if ok[0] and not bad[0] else 1


if __name__ == "__main__":
    sys.exit(main())
