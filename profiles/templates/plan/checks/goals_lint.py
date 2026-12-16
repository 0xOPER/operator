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
measures (hollow_green): the check runs once in a tree where every path it
names holds one line of text, which is the engine's own one-line twin of a
candidate, ahead of the candidate. A check that is green there cannot fail on
the goal's work. A plan has no candidate yet when it is linted, so this is the
closest tree to it; where a row runs, the engine measures the same thing
against the candidate itself (docs/charter.md, section 8).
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
# a command that only reads a path and exits 0: green for any file at the path
READERS = ("cat", "head", "tail", "wc", "stat", "file", "du", "ls", "readlink", "realpath",
           "md5sum", "sha1sum", "sha256sum", "sha512sum", "cksum")
ANY_LINE = re.compile(r"[\^\$\.\*\+?]*")   # a pattern every non-empty line matches
# the one body of every path: the same line as the engine's one-line twin (HOLLOW_LINE in
# bin/contract.py; test/evidence-check.py holds them equal)
HOLLOW_LINE = "hollow twin 0123456789 the quick brown fox jumps over the lazy dog\n"
MEASURE_TIMEOUT = 30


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


EMBEDDED = re.compile(r"[\w./-]+")   # the path-like pieces inside a word (a one-liner's code)
PATH_LIKE = re.compile(r"\w+\.\w+$")


def hollow_tree(cmd, work):
    """Every path the check names, holding one line: a word that is not an option,
    an assignment or a command of the path is taken for a path; inside a word
    that is not one thing (a one-liner's code), every piece with a directory or
    a file's extension is."""
    words = shell_words(cmd)

    def plant(w):
        if (not w or w[0] in "-~/{$`\\\"" or "=" in w or w in OPERATORS or w.startswith("..")
                or any(c in w for c in "$`*?[]{}<>\"' \t") or not re.search(r"[\w./-]", w)
                or shutil.which(w)):
            return
        fp = os.path.join(work, w)
        try:
            if w.endswith("/"):
                os.makedirs(fp, exist_ok=True)
            else:
                os.makedirs(os.path.dirname(fp), exist_ok=True)
                with open(fp, "w", encoding="utf-8") as f:
                    f.write(HOLLOW_LINE)
        except (OSError, ValueError):
            pass   # a word the file system will not take as a name: nothing to plant

    for w in words or []:
        plant(w)
        for piece in EMBEDDED.findall(w):
            if "/" in piece or PATH_LIKE.fullmatch(piece):
                plant(piece)


def hollow_green(cmd, work):
    """Whether the check is green in a tree where every path it names holds one
    line of text. None when it did not finish in time: not measured."""
    hollow_tree(cmd, work)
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
    text = open(argv[1], encoding="utf-8", errors="replace").read()
    heads = list(re.finditer(r"^## ([a-z0-9][a-z0-9._-]{0,63})$", text, re.M))
    if not heads:
        print("goals_lint: no '## <id>' goal sections in the plan", file=sys.stderr)
        return 1
    bad = []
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
            # bypass shapes: an always-true tail, a trivial HEAD, or a test over
            # bare literals passes when the goal is unmet (the review ran all
            # three past) -- a path operand is meaningful, a bare word is not
            if re.search(r"(\|\||&&)\s*(true|:|exit 0)\s*$", low):
                bad.append(f"{gid}: check short-circuits true ({cmd!r})")
            if low.split() and low.split()[0].rstrip(";") in TRIVIAL:
                bad.append(f"{gid}: check begins trivial ({cmd!r})")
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
            goal_work = os.path.join(work, f"g{i}")
            os.makedirs(goal_work)
            measured = hollow_green(cmd, goal_work)
            if measured is None:
                print(f"goals_lint: {gid}: check did not finish in {MEASURE_TIMEOUT}s in the "
                      "one-line tree; not measured", file=sys.stderr)
            elif measured:
                bad.append(f"{gid}: check {cmd!r} is green in a tree where every path it "
                           "names holds one line of text: it needs a byte of a file, not the "
                           "goal's work; run the goal's work instead, its tests or its command")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for b in bad:
        print(f"goals_lint: {b}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
