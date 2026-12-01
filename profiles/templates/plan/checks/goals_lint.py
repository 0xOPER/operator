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

The check's commands run only inside the check jail (a UTS namespace named
engine-jail, bin/lib/jail.py, bwrap_args): a plan is model-written, and its
commands are the work's, never this linter's. Reading a plan and refusing it
by shape needs no jail and stays possible anywhere; the measurement and the
forge refuse outside it, naming how to run them (through contract.py, the
row's check, or the room a suite builds: bwrap --unshare-uts --hostname
engine-jail ...).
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


def in_check_jail():
    """True inside a check jail: a UTS namespace named engine-jail (bin/lib/jail.py,
    bwrap_args). No environment variable can say it; the jail itself does."""
    try:
        with open("/proc/sys/kernel/hostname", encoding="utf-8") as f:
            return f.read().strip() == "engine-jail"
    except OSError:
        return False


def NOT_JAILED(cmd_name):
    return (f"a plan's commands run only inside the check jail (this is the check jail's "
            f"own law, not an option): run {cmd_name} through contract.py -- the row's "
            f"check -- or in the room a suite builds: bwrap --unshare-uts --hostname "
            f"engine-jail ...")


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


EMBEDDED = re.compile(r"[\w./-*?]+")   # the path-like pieces inside a word (a one-liner's
PATH_LIKE = re.compile(r"\w+\.\w+$")   # code), the globs among them


def _plant(work, rel, body):
    """One path in the synthetic tree: a file holding `body` (a directory when the
    word ends in /). A word the file system will not take as a name is nothing."""
    fp = os.path.join(work, rel)
    try:
        if rel.endswith("/"):
            os.makedirs(fp, exist_ok=True)
        else:
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            with open(fp, "w", encoding="utf-8") as f:
                f.write(body)
    except (OSError, ValueError):
        pass


def hollow_tree(cmd, work, body):
    """Every path the check names, holding `body`: a word that is not an option,
    an assignment or a command of the path is taken for a path; inside a word
    that is not one thing (a one-liner's code), every piece with a directory or
    a file's extension is. A glob gets matches: two names per `*`, so
    `cat src/* | wc -l` has something to count."""
    words = shell_words(cmd)

    def plant(w):
        if (not w or w[0] in "-~/{$`\\\"" or "=" in w or w in OPERATORS or w.startswith("..")
                or any(c in w for c in "$`{}<>\"' \t") or not re.search(r"[\w./-]", w)
                or shutil.which(w)):
            return
        if "*" in w or "?" in w:
            # a glob: two concrete names per `*` (the trees have something to match)
            for n in "ab":
                _plant(work, w.replace("*", n, 1).replace("?", n, 1), body)
            return
        _plant(work, w, body)

    for w in words or []:
        plant(w)
        for piece in EMBEDDED.findall(w):
            if "/" in piece or PATH_LIKE.fullmatch(piece):
                plant(piece)


def hollow_green(cmd, work, body):
    """Whether the check is green in a tree where every path it names holds `body`
    (b"" for the empty tree, HOLLOW_LINE for the one-line one). None when it did
    not finish in time: not measured."""
    hollow_tree(cmd, work, body)
    try:
        r = subprocess.run(["/bin/sh", "-c", cmd], cwd=work, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=MEASURE_TIMEOUT)
    except subprocess.TimeoutExpired:
        return None
    return r.returncode == 0


def main(argv):
    if len(argv) != 2:
        print("usage: goals_lint.py <plan.md>", file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as e:
        print(f"goals_lint: {argv[1]} can't be read: {e}", file=sys.stderr)
        return 1
    heads = list(re.finditer(r"^## ([a-z0-9][a-z0-9._-]{0,63})$", text, re.M))
    if not heads:
        print("goals_lint: no '## <id>' goal sections in the plan", file=sys.stderr)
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
            if not in_check_jail():
                # the measurement runs the plan's command: inside the check jail only
                needs_jail = True
                continue
            for tree_name, body in (("empty", b""), ("one-line", HOLLOW_LINE)):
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
