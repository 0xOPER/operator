#!/usr/bin/env python3
"""init -- a program's first door: scaffolding, the signer, the hook instance.

`operator init <dir> --template feature` writes team.toml, contract.toml and
roles/ from the shipped template so a stranger edits instead of blank-filing.
`--key` registers the signing key's public half in the signers file and REFUSES
a plain key: a signing key without a passphrase protects nothing that outlives
a session, and the refusal names how to make one. `--hook <log>` renders the
audit hook instance a CLI loads: two lines naming the run's log in the
environment and exec'ing the tracked source from the read-only core, so the
instance is never tracked and never writable by a run.

usage: init.py <dir> [--template feature|plan|research] [--key <keyfile>] [--hook <logfile>]
       init.py --selftest
exit: 0 done, 1 refused (each names its fix), 2 usage or VOID
"""
import json
import os
import shlex
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bin"))
import ruling as ruling_mod  # noqa: E402

JSON_SCHEMA = 1
NAMESPACE = "operator-ruling,operator-review"
HOOK_TEMPLATE = """#!/bin/sh
OPERATOR_HOOK_LOG={log} exec {core} "$@"
"""
# a template whose rows read checks/ of the work repository says so where the
# author will see it (the second review's M3-F21: the oracle pins the work
# repository's checks/ at the base commit, and the rows run the pinned copy)
TEMPLATE_NOTES = {
    "research": ("checks/ must be committed in the work repository before the base "
                 "commit the contract pin names: the rows' oracle pins it there, and "
                 "every row runs the pinned copy (python3 -I checks/...), never the "
                 "program's own $PROG/checks"),
}


class Void(Exception):
    pass


class Refused(Exception):
    pass


def key_is_plain(key):
    """True when the key decrypts with an empty passphrase. ssh-keygen only
    touches the private half; a passphrase-less key answers -y with no input."""
    r = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", key],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)
    return r.returncode == 0


def cmd_init(directory, template, key, hook_log):
    if not os.path.isdir(directory):
        try:
            os.makedirs(directory, exist_ok=True)
        except OSError as e:
            raise Void(f"can't create {directory}: {e}")
    wrote = []
    if template:
        import re as _re
        if not _re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", template):
            raise Refused(f"invalid template {template!r}; pick feature, plan, or research")
        src = os.path.join(ROOT, "profiles", "templates", template)
        if not os.path.isdir(src):
            raise Refused(f"no template {template!r} under profiles/templates; "
                          "pick feature, plan, or research, or run without --template to scaffold by hand")
        for name in sorted(os.listdir(src)):
            s = os.path.join(src, name)
            d = os.path.join(directory, name)
            if os.path.exists(d):
                continue
            if os.path.isdir(s):
                shutil_copytree(s, d)
            else:
                with open(s, "rb") as f, open(d, "wb") as g:
                    g.write(f.read())
            wrote.append(name)
    registered = False
    if key:
        if not os.path.isfile(key):
            raise Refused(f"no key at {key}; pass the private half's path "
                          "(the .pub must sit beside it)")
        if not os.path.isfile(key + ".pub"):
            raise Refused(f"no {key}.pub beside the key; generate the pair together")
        if key_is_plain(key):
            raise Refused("a plain key signs anything that steals it; make a "
                          "passphrase key: ssh-keygen -t ed25519 -f <key>, then "
                          "register it with ssh-agent or $SSH_ASKPASS")
        sf = ruling_mod.signers_file()
        os.makedirs(os.path.dirname(sf), exist_ok=True)
        pub = open(key + ".pub").read().strip()
        principal_host = os.path.basename(os.path.abspath(directory)) or "program"
        line = f'owner@{principal_host} namespaces="{NAMESPACE}" {pub}\n'
        existing = []
        if os.path.isfile(sf):
            existing = open(sf).read().splitlines(True)
        if not any(pub in l for l in existing):
            with open(sf, "a") as f:
                f.write(line)
        os.chmod(sf, 0o600)
        registered = True
    rendered = None
    if hook_log:
        if any(ord(c) < 0x20 or ord(c) == 0x7f for c in hook_log):
            # the instance is a shell script: a newline or a control character in the
            # log's name is not a path, it is a second command waiting to run
            raise Refused(f"the log path carries a control character or newline "
                          f"({hook_log!r}); name a plain path")
        core = os.path.join(ROOT, "bin", "audit-hook.py")
        rendered = os.path.join(directory, "hook-instance.sh")
        if os.path.exists(rendered):
            raise Refused(f"hook-instance.sh already exists in {directory}; an "
                          "edited instance is yours -- move it aside or delete "
                          "it to re-render")
        # both paths quoted: a log path with a space, a ; or a $() is one word,
        # never a command the hook runs (the second review's M3-F22)
        with open(rendered, "w") as f:
            f.write(HOOK_TEMPLATE.format(log=shlex.quote(hook_log), core=shlex.quote(core)))
        os.chmod(rendered, 0o755)
        wrote.append("hook-instance.sh")
    return {"schema": JSON_SCHEMA, "dir": directory, "template": template,
            "wrote": wrote, "signer_registered": registered, "hook": rendered,
            "notes": [TEMPLATE_NOTES[template]] if template in TEMPLATE_NOTES else []}


def shutil_copytree(src, dst):
    import shutil
    shutil.copytree(src, dst)


def main(argv):
    if len(argv) < 2 or argv[1].startswith("-"):
        print("usage: init.py <dir> [--template feature] [--key <keyfile>] "
              "[--hook <logfile>]", file=sys.stderr)
        return 2
    try:
        doc = cmd_init(argv[1], _flag(argv, "--template"), _flag(argv, "--key"),
                       _flag(argv, "--hook"))
    except Refused as e:
        print(f"init: {e}", file=sys.stderr)
        return 1
    except Void as e:
        print(f"init: VOID, {e}", file=sys.stderr)
        return 2
    print(json.dumps(doc, ensure_ascii=True, sort_keys=True))
    return 0


def _flag(argv, name):
    if name in argv and argv.index(name) + 1 < len(argv):
        return argv[argv.index(name) + 1]
    return None


def selftest():
    """Room-safe: the template lands and validates, a plain key refuses with the
    command that fixes it, a passphrase key registers once, and the rendered
    hook instance names the log and execs the tracked source."""
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, (1 << 30)))
    import shutil as _sh
    ok, bad = [0], [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    base = tempfile.mkdtemp(prefix="init-rt.")
    home = os.path.join(base, "home")
    os.makedirs(home)
    old = os.environ.get("OPERATOR_HOME")
    os.environ["OPERATOR_HOME"] = home
    try:
        # A the feature template lands and validates through both loaders
        d = os.path.join(base, "prog")
        doc = cmd_init(d, "feature", None, None)
        check(sorted(doc["wrote"]) == ["checks", "contract.toml", "roles", "team.toml"],
              f"A template files: {doc['wrote']}")
        import team as team_mod
        import contract as contract_mod
        team_mod.load(d)
        contract_mod.load(d)
        rl_f = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "contract.py"), "lint", d],
                              capture_output=True, text=True)
        check(rl_f.returncode == 0 and "findings=0 unanchored=0" in rl_f.stdout,
              "A the feature template validates and passes contract lint, every row anchored: "
              f"{rl_f.stdout}{rl_f.stderr}")
        # A2 the template's docs check can fail: green on a document that says
        # something, red on the four bytes the old row went green on
        dc = os.path.join(d, "checks", "docs_check.py")
        import contextlib
        import importlib.util
        import io
        spec_dc = importlib.util.spec_from_file_location("docs_check", dc)
        dc_mod = importlib.util.module_from_spec(spec_dc)
        spec_dc.loader.exec_module(dc_mod)

        def docs_rc(body):
            doc_md = os.path.join(base, "doc.md")
            with open(doc_md, "w", encoding="utf-8") as f:
                f.write(body)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = dc_mod.main(["docs_check.py", doc_md])
            return rc, err.getvalue()

        real_doc = ("# The feature\n\n## What it does\n\nIt adds the thing to the other thing and "
                    "returns the sum, and it does so without changing the order of the "
                    "arguments, the type of the result or the errors a bad call raises. "
                    "The old behaviour is kept for every caller that passed two numbers, and "
                    "the function is pure: it reads nothing and writes nothing.\n\n"
                    "## How to call it\n\nCall `add(a, b)` with two numbers; the result is their "
                    "sum. Anything else raises `TypeError`, as before.\n")
        rc_real, err_real = docs_rc(real_doc)
        check(rc_real == 0, f"A2 the docs check greens a document with a title, sections and prose: {err_real}")
        rc_four, err_four = docs_rc("# ab")
        check(rc_four == 1 and "no section" in err_four and "words of prose" in err_four,
              f"A2 the docs check reds four bytes with a heading: rc={rc_four} {err_four}")
        rc_todo, err_todo = docs_rc(real_doc + "\nTODO: write the rest\n")
        rc_code, err_code = docs_rc("```\n# not a title\n```\n")
        rc_none, err_none = docs_rc("")
        check(rc_todo == 1 and "placeholder" in err_todo and rc_code == 1 and "no title" in err_code
              and rc_none == 1 and "empty" in err_none,
              f"A2 a placeholder, a heading that is only code, and nothing at all are red: "
              f"{err_todo} {err_code} {err_none}")
        # A2b the fence law (the second review's M3-F23): a document with no prose
        # cannot pass on its code's headings and words -- the ~~~ inside a ``` block
        # used to end the code, and the code's words counted; and a placeholder in a
        # code example is not one left in the text: the scan reads the prose and the
        # headings, never the code
        rc_fence, err_fence = docs_rc(
            "# The feature\n\n## What it does\n\n```python\n"
            "def f():\n    ~~~\n    these words are the code's own and the toggle counts "
            "them as prose, one two three four five six seven eight nine ten eleven "
            "twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty "
            "twentyone twentytwo twentythree twentyfour twentyfive twentysix\n    ~~~\n```\n")
        rc_codeph, err_codeph = docs_rc(real_doc + "\n```python\n# the old name is kept "
                                        "as an alias: xxx_old_name(a, b)\n```\n")
        check(rc_fence == 1 and "words of prose" in err_fence and rc_codeph == 0,
              f"A2b a fence-bypass document reds and a placeholder in code greens: "
              f"{err_fence} rc_codeph={rc_codeph} {err_codeph}")

        # B a second init over the same dir writes nothing, loses nothing
        doc2 = cmd_init(d, "feature", None, None)
        check(doc2["wrote"] == [], "B re-init over existing files writes nothing")

        # C a plain key refuses with the fix named; a passphrase key registers once
        plain = os.path.join(base, "plain")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", plain,
                        "-C", "plain"], capture_output=True)
        try:
            cmd_init(d, None, plain, None)
            check(False, "C a plain key refuses")
        except Refused as e:
            check("passphrase" in str(e) and "ssh-keygen -t ed25519" in str(e),
                  f"C the refusal names the fix: {e}")
        locked = os.path.join(base, "locked")
        askpass = os.path.join(base, "askpass.sh")
        with open(askpass, "w") as f:
            f.write("#!/bin/sh\necho open-sesame\n")
        os.chmod(askpass, 0o755)
        env = {**os.environ, "SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force",
               "DISPLAY": ":0"}
        r = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "open-sesame",
                            "-f", locked, "-C", "locked"], capture_output=True, env=env)
        check(r.returncode == 0, "C fixture passphrase key made")
        check(key_is_plain(plain) and not key_is_plain(locked),
              "C plainness probe discriminates")
        doc3 = cmd_init(d, None, locked, None)
        check(doc3["signer_registered"], "C a passphrase key registers")
        sf = ruling_mod.signers_file()
        body = open(sf).read()
        check(body.count("ssh-ed25519") == 1 and "operator-ruling" in body,
              f"C exactly one restricted signer: {body[:80]}")
        cmd_init(d, None, locked, None)
        check(open(sf).read() == body, "C a second registration doesn't duplicate")

        # D the rendered hook names the log and execs the tracked source
        doc4 = cmd_init(os.path.join(base, "p2"), None, None,
                        os.path.join(base, "p2", "run.log"))
        body = open(doc4["hook"]).read()
        core = os.path.join(ROOT, "bin", "audit-hook.py")
        check(f"OPERATOR_HOOK_LOG=" in body and core in body and "exec" in body,
              f"D the hook instance renders: {body!r}")
        r = subprocess.run(["/bin/sh", doc4["hook"], "post_tool_use"], input="{}",
                           capture_output=True, text=True,
                           env={**os.environ, "OPERATOR_HOOK_LOG":
                                os.path.join(base, "p2", "run.log")})
        check(r.returncode == 0 and
              os.path.exists(os.path.join(base, "p2", "run.log")),
              f"D the instance execs the tracked hook: {r.stderr[:80]}")

        # D2 a log path with a space renders a WORKING hook (the second review's
        # M3-F22: the paths used to be interpolated raw, and the instance died on
        # the space with `with: command not found`); a ; or a $() in the path is
        # one word, never a command; a control character refuses
        spaced = os.path.join(base, "dir with space")
        os.makedirs(spaced)
        doc4s = cmd_init(os.path.join(base, "p2s"), None, None, os.path.join(spaced, "hook.log"))
        r = subprocess.run(["/bin/sh", doc4s["hook"], "post_tool_use"], input="{}",
                           capture_output=True, text=True,
                           env={**os.environ, "OPERATOR_HOOK_LOG": os.path.join(spaced, "hook.log")})
        check(r.returncode == 0 and os.path.exists(os.path.join(spaced, "hook.log")),
              f"D2 a space in the log path renders a working hook: rc={r.returncode} {r.stderr[:80]}")
        sneaky = os.path.join(base, "p2x")
        pwned = os.path.join(base, "pwned")
        # a ; in the log path is ONE WORD: the instance writes the literal file (no
        # slash after the ;, so the literal path is writable) and no command runs
        doc4x = cmd_init(sneaky, None, None, f"{base}/evil.log; touch pwned")
        body4x = open(doc4x["hook"]).read()
        r = subprocess.run(["/bin/sh", doc4x["hook"], "post_tool_use"], input="{}",
                           cwd=base, capture_output=True, text=True)
        check(r.returncode == 0 and not os.path.exists(pwned)
              and os.path.exists(f"{base}/evil.log; touch pwned") and "touch" in body4x,
              f"D2 a ; in the log path is one word, not a command: rc={r.returncode} "
              f"{body4x!r} {r.stderr[:80]}")
        try:
            cmd_init(os.path.join(base, "p2n"), None, None, f"{base}/new\nline.log")
            check(False, "D2 a newline in the log path refuses")
        except Refused as e:
            check("control character" in str(e), f"D2 the refusal names the law: {e}")
        # a $() in the log path is one word too: no substitution runs (the review ran a
        # command through the log path); both paths shlex-quoted in the template
        pwned2 = os.path.join(base, "pwned2")
        doc4y = cmd_init(os.path.join(base, "p2y"), None, None, f"{base}/$(touch pwned2).log")
        r = subprocess.run(["/bin/sh", doc4y["hook"], "post_tool_use"], input="{}",
                           cwd=base, capture_output=True, text=True)
        check(r.returncode == 0 and not os.path.exists(pwned2),
              f"D2 a $() in the log path is one word, not a substitution: rc={r.returncode} "
              f"{r.stderr[:80]}")

        # F a second --hook refuses rather than clobber the rendered instance
        try:
            cmd_init(os.path.join(base, "p2"), None, None,
                     os.path.join(base, "p2", "other.log"))
            check(False, "F a second --hook refuses")
        except Refused as e:
            check("hook-instance.sh already exists" in str(e) and "move it aside" in str(e),
                  f"F the refusal names the instance and its fix: {e}")
        check(open(doc4["hook"]).read() == body, "F the first instance is unchanged")

        # E an unknown or traversal template refuses with what exists; plan & research validate
        for bad_tpl in ("nope", "../migration"):
            try:
                cmd_init(os.path.join(base, "p3"), bad_tpl, None, None)
                check(False, f"E bad template {bad_tpl} refuses")
            except Refused as e:
                check("pick feature" in str(e), f"E names the choice ({bad_tpl}): {e}")
        for tpl in ("plan", "research"):
            dt = os.path.join(base, f"tpl-{tpl}")
            doc_t = cmd_init(dt, tpl, None, None)
            team_mod.load(dt)
            ct_t = contract_mod.load(dt)
            rl_t = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "contract.py"), "lint", dt],
                                  capture_output=True, text=True)
            check(rl_t.returncode == 0,
                  f"E2 {tpl} template scaffolds, validates, and passes contract lint: {rl_t.stdout}{rl_t.stderr}")
            if tpl == "plan":
                # E3 the plan template runs on any repository (the M3 review's F9): its
                # rows carry no oracle (one named a checks/ of the work repository that
                # they never read, and every row was VOID on a repository without one),
                # they read author-reachable, the rows that read plan.md are anchored by
                # expect_base_fail (red until a plan exists), and their control is the
                # two tools over the control plan the program ships -- green exactly
                # when the tools run, never a goal's check passing before its goal is
                # met (the second review's M3-F16). The rows running green on such a
                # repository is the first level's (contract.py, arm D9)
                ctl3 = ct_t["by_id"]
                check(not any(r["oracle"] or r.get("oracle_from") for r in ct_t["rows"])
                      and all(r["evidence"] == "author-reachable" for r in ct_t["rows"])
                      and ctl3["goals.lint"].get("expect_base_fail") is True
                      and ctl3["goals.forge"].get("expect_base_fail") is True
                      and not ctl3["goals.control"].get("expect_base_fail")
                      and ctl3["goals.lint"].get("control") == "goals.control"
                      and ctl3["goals.forge"].get("control") == "goals.control",
                      "E3 the plan template's rows carry no oracle, read author-reachable, "
                      "the plan's readers are anchored, and their control is the tools "
                      "over the shipped fixture: "
                      f"{[(r['id'], r['oracle'], r.get('expect_base_fail')) for r in ct_t['rows']]}")
                check(os.path.isfile(os.path.join(ROOT, "profiles", "templates", "plan",
                                                  "checks", "control-plan.md")),
                      "E3 the control plan the program holds beside the tools exists")
            if tpl == "research":
                # E4 the research template is consistent about where checks/ lives (the
                # second review's M3-F21): the rows pin the work repository's checks/ at
                # the base commit and run the pinned copy, init's output says to commit
                # it, and lint names a repository without one with the fix (a VOID at
                # run time before). The rows running green on an honest candidate is
                # the first level's (contract.py, arm D8)
                check(doc_t["notes"] and "before the base commit" in doc_t["notes"][0]
                      and "pinned copy" in doc_t["notes"][0],
                      f"E4 init's output says where checks/ lives: {doc_t['notes']}")
                # every command that reads a check runs the staged copy from the work
                # repository (`python3 -I checks/...`), never the program's own
                # `$PROG/checks` -- the row that read the program's copy would read
                # reviewed-only after the oracle twin, which is the truth about it
                _cmds = [r["cmd"] for r in ct_t["rows"]] + [ct_t["setup"].get("cmd", "")]
                check(any(c.startswith("python3 -I checks/") for c in _cmds)
                      and all("$PROG" not in c for c in _cmds if "checks/" in c),
                      f"E4 the research template's checks all run the staged copy: {_cmds}")
                repo4 = os.path.join(base, "repo4")
                os.makedirs(os.path.join(repo4, "docs"))
                with open(os.path.join(repo4, "docs", "notes.md"), "w") as f:
                    f.write("# notes\n")
                subprocess.run(["git", "-C", repo4, "init", "-q"], capture_output=True)
                os.makedirs(os.path.join(repo4, ".git", "info"), exist_ok=True)
                with open(os.path.join(repo4, ".git", "info", "attributes"), "w") as f:
                    f.write(contract_mod.ATTRIBUTES + "\n")
                ge4 = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                       "GIT_AUTHOR_EMAIL": "t@example.invalid",
                       "GIT_COMMITTER_EMAIL": "t@example.invalid"}
                subprocess.run(["git", "-C", repo4, "add", "-A"], capture_output=True, env=ge4)
                subprocess.run(["git", "-C", repo4, "commit", "-qm", "base"], capture_output=True,
                               env=ge4)
                pin4 = subprocess.run(["git", "-C", repo4, "rev-parse", "HEAD"],
                                      capture_output=True, text=True).stdout.strip()
                env4 = {**os.environ, "CONTRACT_REPO": repo4, "CONTRACT_PIN": pin4,
                        "CONTRACT_TIP": pin4}
                rl4 = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "contract.py"),
                                      "lint", dt], capture_output=True, text=True, env=env4)
                check(rl4.returncode == 1 and "isn't a directory at the pin" in rl4.stdout
                      and "the fix:" in rl4.stdout,
                      f"E4 lint names the missing checks/ at the pin with the fix: "
                      f"{rl4.stdout}{rl4.stderr}")

        print(f"selftest: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "selftest: FAIL")
        return 0 if ok[0] and not bad[0] else 1
    finally:
        if old is None:
            del os.environ["OPERATOR_HOME"]
        else:
            os.environ["OPERATOR_HOME"] = old
        _sh.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        sys.exit(selftest())
    sys.exit(main(sys.argv))
