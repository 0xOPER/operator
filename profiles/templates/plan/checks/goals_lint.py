#!/usr/bin/env python3
"""goals_lint -- a plan's goals can all FAIL.

A goal row that can't fail is a rubber stamp: trivial cmds, scaffold descs,
checks that mirror the plan's own words, and checks that only ask whether a
path exists all pass hollow. This lints the plan's goal list (one '## <id>'
section per goal, each naming its check command) and refuses what
contract.py's own lint would refuse, and the existence check with it: a goal
whose check is `test -f src/new.py` is met by any file at that path.

A check that needs one BYTE of a file is met by any file with a body: `test -s`,
`[ -n "$(cat f)" ]`, `grep -q . f`, a command that only reads the path. The
shapes the lint can read it names (one_byte_shape); what it cannot read it
measures (hollow_green). The measurement runs the check TWICE, in the engine's
own two hollow twins of a candidate, ahead of the candidate (docs/charter.md,
section 8): in an EMPTY tree, where every path the check names exists with no
body, and in a ONE-LINE tree, where every path it names holds one line of text
(HOLLOW_LINE, the engine's own; a glob gets two names per `*`, so `cat src/* |
wc -l` has something to count). Green on the empty tree: the check cannot fail
for missing work -- the plan stage's base state is an empty tree -- refused.
Green on the one-line tree: it needs a byte of a file, refused. Not measured
(it did not finish in time): refused, named -- an unmeasured check is never
passed.

What the measurement does not catch, said plainly: a check that reads a file
which already exists and will not change (`grep -q Plan plan.md`) fails in
both trees -- the work's own documents are not hollowed -- and a check that
needs exactly N lines of a file passes for any N the trees do not plant. The
trees are the twins the engine measures a candidate against, so a check that
beats them beats the engine's own measurement too; that weakness rides the
review, as it does for a row.

The check's commands run only inside the check jail (UTS hostname engine-jail,
zero effective capabilities, and a read-only root mount; bin/lib/jail.py,
bwrap_args): a plan is model-written, and its commands are the work's, never
this linter's. Reading a plan and refusing it by shape needs no jail and stays
possible anywhere; the measurement and the forge refuse outside it, naming how
to run them (through contract.py, the row's check, or the room a suite builds:
bwrap --ro-bind / / --unshare-net --cap-drop ALL --unshare-uts --hostname
engine-jail --dev /dev --proc /proc --tmpfs /tmp ...).
"""
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

TRIVIAL = {"true", "false", ":", "pass", "exit 0", "exit 1", "echo ok"}
SHELL_META = (";", "|", "&", "(", ")", "<", ">", "$", "`", "\n", "\r")
OPERATORS = (";", "&&", "||", "|", "\n")
KEYWORDS = {"then", "do", "else", "{", "!", "time", "exec"}
BLOCK_END = {"fi", "done", "esac", "}", "else"}
CONDITION = {"if", "elif", "while", "until"}
# the multi-word trivial heads: the check is decided before its work begins
TRIVIAL_HEADS = ("exit 0", "exit 1", "echo ok")
# a command that only reads a path and exits 0: green for any file at the path
READERS = ("cat", "head", "tail", "wc", "stat", "file", "du", "ls", "readlink", "realpath",
           "md5sum", "sha1sum", "sha256sum", "sha512sum", "cksum")
ANY_LINE = re.compile(r"[\^\$\.\*\+?]*")   # a pattern every non-empty line matches
# the one body of every path: the same line as the engine's one-line twin (HOLLOW_LINE in
# bin/contract.py; test/evidence-check.py holds them equal)
HOLLOW_LINE = "hollow twin 0123456789 the quick brown fox jumps over the lazy dog\n"
# the measurement's budget for one tree; a check past it is not measured, and an
# unmeasured check is never passed. The override is a test seam (no promise): the
# suite that arms "not measured" sets it low so nothing waits out the clock.
MEASURE_TIMEOUT = int(os.environ.get("OPERATOR_LINT_MEASURE_TIMEOUT") or 30)


def _has_zero_caps(status_path="/proc/self/status"):
    try:
        with open(status_path, encoding="utf-8") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    val = line.split(":", 1)[1].strip()
                    return bool(val) and set(val) == {"0"}
    except OSError:
        return False
    return False


def _root_is_ro(mountinfo_path="/proc/self/mountinfo"):
    root_opts = None
    try:
        with open(mountinfo_path, encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 6 and parts[4] == "/":
                    root_opts = parts[5].split(",")
    except OSError:
        return False
    return root_opts is not None and "ro" in root_opts


def in_check_jail(hostname_path="/proc/sys/kernel/hostname",
                  status_path="/proc/self/status",
                  mountinfo_path="/proc/self/mountinfo"):
    """True inside a check jail: UTS hostname is engine-jail, zero effective
    capabilities (CapEff all zeros in /proc/self/status), and a read-only root
    mount (ro in /proc/self/mountinfo; M2-F30). No environment variable can say
    it; the jail itself does."""
    try:
        with open(hostname_path, encoding="utf-8") as f:
            if f.read().strip() != "engine-jail":
                return False
    except OSError:
        return False
    if not _has_zero_caps(status_path):
        return False
    if not _root_is_ro(mountinfo_path):
        return False
    return True


def NOT_JAILED(cmd_name):
    return (f"a plan's commands run only inside the check jail (this is the check jail's "
            f"own law, not an option): run {cmd_name} through contract.py -- the row's "
            f"check -- or in the room a suite builds: bwrap --ro-bind / / --unshare-net "
            f"--cap-drop ALL --unshare-uts --hostname engine-jail --dev /dev --proc /proc "
            f"--tmpfs /tmp ...")


def existence_class(cmd):
    """One `test`/`[` over literal operands: it asks whether a path exists, so any
    file at that path meets the goal. A substitution, a chain or another tool is
    not this shape."""
    if any(ch in cmd for ch in SHELL_META):
        return False
    try:
        toks = shlex.split(cmd)
    except ValueError:
        return False
    return bool(toks) and os.path.basename(toks[0]) in ("test", "[")


def shell_words(cmd):
    """The command as the shell splits it: its words, and each operator (`;`, `&&`,
    `||`, `|`, a newline, a redirection) as a word of its own. None when the
    command does not split."""
    try:
        lx = shlex.shlex(cmd, posix=True, punctuation_chars=";&|\n<>")
        lx.whitespace_split = True
        return list(lx)
    except ValueError:
        return None


def deciding_commands(cmd):
    """The simple commands whose exit is, or can be, the check's: the last one, and
    every one that follows a `||` (it rescues a failing check). Each is its words
    without redirections and without the keywords that may lead it."""
    words = shell_words(cmd)
    if words is None:
        return []
    simples, cur = [], []
    for w in words:
        if w in OPERATORS:
            simples.append((w == "||", cur))
            cur = []
        else:
            cur.append(w)
    simples.append((False, cur))
    out = []
    for i, (after_or, parts) in enumerate(simples):
        if not parts or (i != len(simples) - 1 and not after_or):
            continue
        argv, skip = [], False
        for w in parts:
            if skip:
                skip = False        # the operand of a redirection
            elif w.startswith(">") or w.startswith("<"):
                skip = True
            else:
                argv.append(w)
        while argv and (argv[0] in KEYWORDS or argv[0] in CONDITION):
            argv = argv[1:] if argv[0] in KEYWORDS else []   # a condition decides nothing
        if argv and argv[0] not in BLOCK_END:
            out.append(argv)
    return out


def one_byte_shape(cmd):
    """The shapes of a check that needs one byte of a file and the lint can read:
    a deciding `test`/`[` over `-s`, or over a substitution that reads a file; a
    `grep -q` whose pattern every non-empty line matches; a command that only
    reads a path. The reason, or None."""
    why = None
    for argv in deciding_commands(cmd):
        name = os.path.basename(argv[0])
        if name in ("test", "[") and not why:
            for i, w in enumerate(argv[1:], 1):
                if w == "-s" or (w in ("-n", "-z") and i + 1 < len(argv) and argv[i + 1].startswith("$(")) \
                        or (not w.startswith("-") and w.startswith("$(") and "cat " in w):
                    why = (f"needs one byte of a file ({cmd!r}): `test -s`, or a test over what a "
                           "file holds, is met by any file with a body")
        elif name in ("grep", "egrep", "fgrep") and "q" in "".join(
                a[1:] for a in argv[1:] if re.fullmatch(r"-[a-zA-Z]+", a)) and not why:
            pat = next((a for a in argv[1:] if not a.startswith("-")), "")
            if ANY_LINE.fullmatch(pat):
                why = f"needs one line of a file ({cmd!r}): the pattern matches any non-empty line"
        elif name in READERS and not why:
            why = f"only reads a path and exits 0 ({cmd!r}): met by any file at the path"
    return why


def trivial_tail(cmd):
    """A chain separator (`;`, `&&`, `||`, a newline) before a trivial or an echoing
    command: whatever ran before it, its rc is thrown away -- the check answers with
    the trivial's, or echo's 0. The reason, or None."""
    for m in re.finditer(r"(?:;|&&|\|\||\n)\s*([^\s;&|`][^;&|`]*)", cmd):
        words = m.group(1).split()
        if not words:
            continue
        head = os.path.basename(words[0])
        joined = " ".join(words[:2]).lower()
        if head in ("true", ":", "false", "pass") or joined in TRIVIAL_HEADS or head == "echo":
            return (f"throws the failing command's rc away ({cmd!r}): after "
                    f"{m.group(0).split()[0]!r} the check answers with {words[0]!r}")
    return None


EMBEDDED = re.compile(r"[\w./*?-]+")   # the path-like pieces inside a word (a one-liner's
PATH_LIKE = re.compile(r"\w+\.\w+$")   # code), the globs among them


def _plant(work, rel, body):
    """One path in the synthetic tree: a file holding `body` (a directory when the
    word ends in /). Refuses any `..` part or any path whose resolved location
    leaves `work` (M2-F30). A word the file system will not take as a name is nothing."""
    parts = [p for p in rel.replace("\\", "/").split("/") if p]
    if not parts or ".." in parts or os.path.isabs(rel):
        return False
    work_real = os.path.realpath(work)
    fp = os.path.realpath(os.path.join(work_real, *parts))
    if not fp.startswith(work_real + os.sep):
        return False
    try:
        if rel.endswith("/"):
            os.makedirs(fp, exist_ok=True)
        else:
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            with open(fp, "w", encoding="utf-8") as f:
                f.write(body)
    except (OSError, ValueError):
        return False
    return True


def _expand_glob(w, limit=16):
    """Expand every `*` and `?` wildcard in `w` into concrete names (two choices per
    wildcard, capped at `limit`), never leaving literal `*` or `?` in planted paths."""
    out = [w]
    while any("*" in s or "?" in s for s in out):
        nxt = []
        for s in out:
            idxs = [i for i in (s.find("*"), s.find("?")) if i >= 0]
            if not idxs:
                nxt.append(s)
                continue
            pos = min(idxs)
            for ch in "ab":
                nxt.append(s[:pos] + ch + s[pos + 1:])
                if len(nxt) >= limit:
                    break
            if len(nxt) >= limit:
                break
        out = nxt
    return [s for s in out if "*" not in s and "?" not in s]


def hollow_tree(cmd, work, body):
    """Every path the check names, holding `body`: a word that is not an option,
    an assignment or a command of the path is taken for a path; inside a word
    that is not one thing (a one-liner's code), every piece with a directory or
    a file's extension is. A glob gets matches: every `*` and `?` expanded into
    concrete names, so `cat src/* | wc -l` and `src/*/*.py` have something to match."""
    words = shell_words(cmd)

    def plant(w):
        if (not w or w[0] in "-~/{$`\\\"" or "=" in w or w in OPERATORS or w.startswith("..")
                or any(c in w for c in "$`{}<>\"' \t") or not re.search(r"[\w./-]", w)
                or shutil.which(w)):
            return
        if "*" in w or "?" in w:
            for expanded in _expand_glob(w):
                _plant(work, expanded, body)
            return
        _plant(work, w, body)

    for w in words or []:
        plant(w)
        for piece in EMBEDDED.findall(w):
            if "/" in piece or PATH_LIKE.fullmatch(piece):
                plant(piece)


def hollow_green(cmd, work, body):
    """Whether the check is green in a tree where every path it names holds `body`
    ("" for the empty tree, HOLLOW_LINE for the one-line one). None when it did
    not finish in time: not measured."""
    hollow_tree(cmd, work, body)
    try:
        r = subprocess.run(["/bin/sh", "-c", cmd], cwd=work, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=MEASURE_TIMEOUT)
    except subprocess.TimeoutExpired:
        return None
    return r.returncode == 0


def selftest():
    ok, bad = [0], [0]

    def check(cond, msg):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {msg}", file=sys.stderr)

    base = tempfile.mkdtemp(prefix="gl-selftest.")
    try:
        # J1 in_check_jail requires hostname engine-jail, zero CapEff, and read-only /
        h_ok = os.path.join(base, "h_ok")
        h_bad = os.path.join(base, "h_bad")
        s_ok = os.path.join(base, "s_ok")
        s_bad = os.path.join(base, "s_bad")
        m_ro = os.path.join(base, "m_ro")
        m_rw = os.path.join(base, "m_rw")
        m_over = os.path.join(base, "m_over")
        open(h_ok, "w").write("engine-jail\n")
        open(h_bad, "w").write("hostbox\n")
        open(s_ok, "w").write("Name:\tpython3\nCapEff:\t0000000000000000\n")
        open(s_bad, "w").write("Name:\tpython3\nCapEff:\t0000000000000001\n")
        open(m_ro, "w").write("279 219 0:45 /newroot / ro,nosuid,nodev - tmpfs tmpfs rw\n")
        open(m_rw, "w").write("279 219 253:1 / / rw,nosuid,nodev - ext4 /dev/root rw\n")
        open(m_over, "w").write(
            "279 219 0:45 /newroot / ro,nosuid - tmpfs tmpfs rw\n"
            "280 279 253:1 / / rw,nosuid - ext4 /dev/root rw\n"
        )
        check(in_check_jail(h_ok, s_ok, m_ro) is True, "J1 all three jail conditions hold")
        check(in_check_jail(h_bad, s_ok, m_ro) is False, "J1b wrong hostname refused")
        check(in_check_jail(h_ok, s_bad, m_ro) is False, "J1c non-zero CapEff refused")
        check(in_check_jail(h_ok, s_ok, m_rw) is False, "J1d UTS-only rw root refused")
        check(in_check_jail(h_ok, s_ok, m_over) is False, "J1e overmounted rw root refused")
        check("--ro-bind / / --unshare-net --cap-drop ALL --unshare-uts --hostname engine-jail"
              in NOT_JAILED("goals_lint.py"),
              "J1f NOT_JAILED names the three-property bwrap command")

        # P1 _plant refuses internal .. and symlink escapes outside work
        work = os.path.join(base, "work")
        outside = os.path.join(base, "outside")
        os.makedirs(work)
        os.makedirs(outside)
        hollow_tree("grep -q foo a/../../ESCAPED.txt", work, "planted\n")
        check(not os.path.exists(os.path.join(base, "ESCAPED.txt"))
              and _plant(work, "a/../../ESCAPED.txt", "x") is False
              and _plant(work, "a/../inside.txt", "x") is False
              and not os.path.exists(os.path.join(work, "inside.txt")),
              "P1 inner .. is refused and writes nothing outside or across work")
        os.symlink(outside, os.path.join(work, "link"))
        check(_plant(work, "link/escape.txt", "x") is False
              and not os.path.exists(os.path.join(outside, "escape.txt")),
              "P1b symlink escape outside work is refused by realpath")
        check(_plant(work, "src/ok.py", "body\n") is True
              and os.path.isfile(os.path.join(work, "src/ok.py")),
              "P1c normal relative path still plants inside work")

        # G1 multi-star / ? globs expand every wildcard with no literal * or ? left
        work2 = os.path.join(base, "work2")
        os.makedirs(work2)
        hollow_tree("python3 -m unittest src/*/*.py pkg/*/t?.py", work2, "planted\n")
        planted = []
        for root_d, _, files in os.walk(work2):
            for fn in files:
                planted.append(os.path.relpath(os.path.join(root_d, fn), work2))
        check(all("*" not in p and "?" not in p for p in planted)
              and {"src/a/a.py", "src/a/b.py", "src/b/a.py", "src/b/b.py",
                   "pkg/a/ta.py", "pkg/b/tb.py"} <= set(planted),
              f"G1 multi-star and ? globs expand every wildcard: {sorted(planted)}")

        # O1 --only <gid> lints the whole plan's shape once and measures only <gid> (M2-F34)
        marker = os.path.join(base, "sibling.ran")
        p_only = os.path.join(base, "only.md")
        with open(p_only, "w", encoding="utf-8") as f:
            f.write("# P\n\n## g.one\n\ndesc: first\n"
                    "check: `python3 -c \"raise SystemExit(1)\"`\n\n"
                    "## g.two\n\ndesc: second\n"
                    f"check: `python3 -c \"open({marker!r}, 'a').write('x'); raise SystemExit(1)\"`\n")
        p_shape = os.path.join(base, "only_shape.md")
        with open(p_shape, "w", encoding="utf-8") as f:
            f.write("# P\n\n## g.one\n\ndesc: first\n"
                    "check: `python3 -c \"raise SystemExit(1)\"`\n\n"
                    "## g.two\n\ndesc: bad shape\ncheck: `true`\n")
        real_jail = globals()["in_check_jail"]
        globals()["in_check_jail"] = lambda *_a, **_k: True
        try:
            rc_o1 = main(["goals_lint.py", p_only, "--only", "g.one"])
            rc_o2 = main(["goals_lint.py", p_only, "--only", "g.missing"])
            rc_o3 = main(["goals_lint.py", p_shape, "--only", "g.one"])
        finally:
            globals()["in_check_jail"] = real_jail
        check(rc_o1 == 0 and not os.path.exists(marker),
              f"O1 --only g.one skips measuring sibling g.two: rc={rc_o1} ran={os.path.exists(marker)}")
        check(rc_o2 == 1, f"O1b unknown --only goal refuses: rc={rc_o2}")
        check(rc_o3 == 1, f"O1c --only still lints the whole plan's shape: rc={rc_o3}")

        # E1 existence_class catches test/[ directly and main() refuses them even when
        # hollow_green does not pass (test -d fails on a file planted by hollow_tree)
        check(existence_class("test -f src/x.py") is True
              and existence_class("[ -e src/x.py ]") is True
              and existence_class("test -f src/x.py && python3 -m unittest tests.test_a") is False,
              "E1 existence_class recognizes bare test/[ and admits chained work")
        p_ex1 = os.path.join(base, "exist1.md")
        p_ex2 = os.path.join(base, "exist2.md")
        with open(p_ex1, "w", encoding="utf-8") as f:
            f.write("# P\n\n## g.ex\n\ndesc: exist\ncheck: `test -d src/x.py`\n")
        with open(p_ex2, "w", encoding="utf-8") as f:
            f.write("# P\n\n## g.ex\n\ndesc: exist\ncheck: `[ -d src/x.py ]`\n")
        globals()["in_check_jail"] = lambda *_a, **_k: True
        try:
            rc_e1 = main(["goals_lint.py", p_ex1])
            rc_e2 = main(["goals_lint.py", p_ex2])
        finally:
            globals()["in_check_jail"] = real_jail
        check(rc_e1 == 1 and rc_e2 == 1,
              f"E1b main refuses existence checks that fail hollow_green: rc={rc_e1},{rc_e2}")
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print(f"selftest: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "selftest: FAIL")
    return 0 if ok[0] and not bad[0] else 1


def main(argv):
    if len(argv) == 2 and argv[1] == "--selftest":
        return selftest()
    args = argv[1:]
    only_gid = None
    pos = []
    i = 0
    while i < len(args):
        if args[i] == "--only":
            if i + 1 >= len(args) or only_gid is not None:
                print("usage: goals_lint.py <plan.md> [--only <goal-id>] | --selftest", file=sys.stderr)
                return 2
            only_gid = args[i + 1]
            i += 2
        elif args[i].startswith("--"):
            print("usage: goals_lint.py <plan.md> [--only <goal-id>] | --selftest", file=sys.stderr)
            return 2
        else:
            pos.append(args[i])
            i += 1
    if len(pos) != 1:
        print("usage: goals_lint.py <plan.md> [--only <goal-id>] | --selftest", file=sys.stderr)
        return 2
    plan_path = pos[0]
    try:
        with open(plan_path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as e:
        print(f"goals_lint: {plan_path} can't be read: {e}", file=sys.stderr)
        return 1
    heads = list(re.finditer(r"^## ([a-z0-9][a-z0-9._-]{0,63})$", text, re.M))
    if not heads:
        print("goals_lint: no '## <id>' goal sections in the plan", file=sys.stderr)
        return 1
    if only_gid is not None and not any(h.group(1) == only_gid for h in heads):
        print(f"goals_lint: unknown goal id for --only: {only_gid}", file=sys.stderr)
        return 1
    bad = []
    needs_jail = False
    work = tempfile.mkdtemp(prefix="goals-lint.")
    try:
        for i, h in enumerate(heads):
            gid = h.group(1)
            end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
            section = text[h.end():end]  # by header SPANS: a goal id that is a
            # prefix of another's can't shadow its section (the review fired it)
            m = re.search(r"check:\s*`(.+?)`", section)
            if not m:
                bad.append(f"{gid}: no check: `command` line")
                continue
            cmd = m.group(1).strip()
            low = cmd.lower()
            if low in TRIVIAL:
                bad.append(f"{gid}: check is trivial ({cmd!r})")
            # bypass shapes: an always-true tail or HEAD, a chain separator that throws
            # the failing command's rc away, or a test over bare literals passes when
            # the goal is unmet (the review ran all four past) -- a path operand is
            # meaningful, a bare word is not
            if re.search(r"(\|\||&&)\s*(true|:|exit 0)\s*$", low):
                bad.append(f"{gid}: check short-circuits true ({cmd!r})")
            if low.split() and (low.split()[0].rstrip(";") in TRIVIAL
                                or " ".join(low.split()[:2]).rstrip(";") in TRIVIAL_HEADS):
                bad.append(f"{gid}: check begins trivial ({cmd!r})")
            _tt = trivial_tail(cmd)
            if _tt:
                bad.append(f"{gid}: check {_tt}")
            if existence_class(cmd):
                bad.append(f"{gid}: check only asks that a path exists ({cmd!r}); run the "
                           "goal's work instead, its tests or its command")
            _t = re.fullmatch(r"(test|\[)\s+(.*)", cmd)
            if _t:
                _ops = re.sub(r"^[A-Za-z]+\s+", "", _t.group(2))
                _ops = _ops.replace('"', "").replace("'", "")
                if "/" not in _ops and not re.search(r"[$`]", _ops):
                    bad.append(f"{gid}: check tests only bare literals ({cmd!r})")
            if re.search(r"desc:\s*(todo|tbd|placeholder)\b", section, re.I):
                bad.append(f"{gid}: desc is scaffold")
            if any(b.startswith(f"{gid}:") for b in bad):
                continue    # named already: the shapes need no run
            why = one_byte_shape(cmd)
            if why:
                bad.append(f"{gid}: check {why}; run the goal's work instead, its tests "
                           "or its command")
                continue
            if only_gid is not None and gid != only_gid:
                continue
            if not in_check_jail():
                # the measurement runs the plan's command: inside the check jail only
                needs_jail = True
                continue
            for tree_name, body in (("empty", ""), ("one-line", HOLLOW_LINE)):
                tree = os.path.join(work, f"g{i}.{tree_name}")
                os.makedirs(tree, exist_ok=True)
                measured = hollow_green(cmd, tree, body)
                if measured is None:
                    bad.append(f"{gid}: check did not finish in {MEASURE_TIMEOUT}s in the "
                               f"{tree_name} tree; not measured, and an unmeasured check "
                               "is never passed")
                    break
                if measured:
                    bad.append(f"{gid}: check {cmd!r} is green in a tree where every path it "
                               + ("names exists with no body: it cannot fail for missing "
                                  "work, and the plan stage starts with no work; "
                                  if tree_name == "empty" else
                                  "names holds one line of text: it needs a byte of a "
                                  "file, not the goal's work; ")
                               + "run the goal's work instead, its tests or its command")
                    break
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for b in bad:
        print(f"goals_lint: {b}", file=sys.stderr)
    if needs_jail and not bad:
        print("goals_lint: " + NOT_JAILED("goals_lint.py"), file=sys.stderr)
        return 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
