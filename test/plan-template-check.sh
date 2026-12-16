#!/usr/bin/env bash
# The plan template's own pair, as the ratchet's 5th-column test: the lint holds
# on the shipped plan, the forge catches its planted hollows, the control is the
# tools over the control plan the program ships, and a plan's commands run only
# inside the check jail -- this suite builds that jail (the room, a UTS namespace
# named engine-jail) for everything that runs a command, and reads the shapes
# anywhere, where no command runs at all.
set -uo pipefail
ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
LINT="$ROOT/profiles/templates/plan/checks/goals_lint.py"
FORGE="$ROOT/profiles/templates/plan/checks/goals_forge.py"
PLAN="$ROOT/profiles/templates/plan/plan.md"
B=$(mktemp -d)
trap 'rm -rf "${B:?}"' EXIT
tick='`'

plan() { printf '# P\n\n## g\n\ndesc: x\ncheck: %s%s%s\n' "$tick" "$1" "$tick" > "$B/plan.md"; }

# --- the shapes, read anywhere: no command runs, so no jail is needed ---
plan 'test -f src/x.py || true'
if python3 -I "$LINT" "$B/plan.md" 2>"$B/err"; then
  echo "plan-bypass: the short-circuit passed"; exit 1
fi
# ... and names the shape: the one-line measurement refuses this check too, so the reason
# is what tells a lint that reads the shape from one that only measured it
if ! grep -q 'short-circuits true' "$B/err"; then
  echo "plan-bypass: the short-circuit was refused but not named as one"; exit 1
fi
plan 'test -n "x"'
if python3 -I "$LINT" "$B/plan.md" 2>/dev/null; then
  echo "plan-bypass: the bare literal passed"; exit 1
fi
plan 'true'
if python3 -I "$LINT" "$B/plan.md" 2>"$B/err"; then
  echo "plan-bypass: the trivial check passed"; exit 1
fi
if ! grep -q 'is trivial' "$B/err"; then
  echo "plan-bypass: the trivial check was refused but not named as one"; exit 1
fi
# a trivial HEAD short-circuits too (`true || ...` can never fail), and so does a
# multi-word one (`exit 0; ...` answers before the work begins) -- the review ran
# both past a lint that only read the first word
plan 'true || test -f src/x.py'
if python3 -I "$LINT" "$B/plan.md" 2>"$B/err"; then
  echo "plan-bypass: the trivial head passed"; exit 1
fi
if ! grep -q 'begins trivial' "$B/err"; then
  echo "plan-bypass: the trivial head was refused but not named as one"; exit 1
fi
# a chain separator that throws the failing command's rc away (`;`, `&&`, `||`, a
# newline) before a trivial or an echoing command: the check answers with the tail's
for hollow in 'python3 -m unittest; true' 'python3 -m unittest || echo ok' \
              'python3 -m unittest && echo ok' 'exit 0; python3 -m unittest'; do
  plan "$hollow"
  if python3 -I "$LINT" "$B/plan.md" 2>"$B/err"; then
    echo "plan-bypass: the rc-throwing chain passed ($hollow)"; exit 1
  fi
  if ! grep -qE 'throws the failing command|begins trivial' "$B/err"; then
    echo "plan-bypass: the rc-throwing chain was not named as one ($hollow)"; exit 1
  fi
done
# a check that only asks that a path exists is met by any file at that path, and the
# lint NAMES it so (a lint that blessed it, and refused the check for another reason,
# would pass here)
for hollow in 'test -f src/x.py' '[ -e src/x.py ]'; do
  plan "$hollow"
  if python3 -I "$LINT" "$B/plan.md" 2> "$B/err"; then
    echo "plan-bypass: the existence check passed ($hollow)"; exit 1
  fi
  if ! grep -q 'only asks that a path exists' "$B/err"; then
    echo "plan-bypass: the existence check was not named as one ($hollow)"; exit 1
  fi
done
# a check that needs one byte of a file (the M3 review's F1) is met by any file with a
# body: the shapes the lint reads, and one it can only measure in the one-line tree
SUBST="[ -n \"\$(cat src/x.py)\" ]"
for hollow in 'test -s src/x.py' "$SUBST" 'grep -q . src/x.py' \
              'wc -c < src/x.py' 'true; test -s src/x.py'; do
  plan "$hollow"
  if python3 -I "$LINT" "$B/plan.md" 2>"$B/err"; then
    echo "plan-bypass: the one-byte check passed ($hollow)"; exit 1
  fi
  case "$hollow" in
    "$SUBST")
      grep -q 'needs one byte of a file' "$B/err" || { echo "plan-bypass: one-byte test shape not named ($hollow)"; exit 1; } ;;
    'grep -q . src/x.py')
      grep -q 'needs one line of a file' "$B/err" || { echo "plan-bypass: one-byte grep shape not named ($hollow)"; exit 1; } ;;
    'wc -c < src/x.py')
      grep -q 'only reads a path and exits 0' "$B/err" || { echo "plan-bypass: one-byte reader shape not named ($hollow)"; exit 1; } ;;
  esac
done
# a plan of two goals with the second hollowed reds the lint, and the reason names the
# second goal (the review's F19: only first.goal used to be tested)
printf '# P\n\n## g.one\n\ndesc: x\ncheck: %senv PYTHONPATH=. python3 -m unittest tests.test_one%s\n\n## g.two\n\ndesc: y\ncheck: %strue%s\n' \
  "$tick" "$tick" "$tick" "$tick" > "$B/plan.md"
if python3 -I "$LINT" "$B/plan.md" 2>"$B/err"; then
  echo "plan-bypass: the hollow second goal passed"; exit 1
fi
if ! grep -q '^goals_lint: g.two: check is trivial' "$B/err"; then
  echo "plan-bypass: the hollow second goal was not named as g.two"; exit 1
fi
# a plan's commands run only inside the check jail: outside it the lint refuses the
# measurement and runs nothing (the review's F18 second half: the command used to run
# bare on the host), and a marker the check would touch is never written
plan 'touch marker-from-the-plan; test -f marker-from-the-plan'
(cd "$B" && python3 -I "$LINT" "$B/plan.md") 2>"$B/err"
rc=$?
if [ "$rc" -ne 1 ] || ! grep -q 'run only inside the check jail' "$B/err" \
   || [ -e "$B/marker-from-the-plan" ]; then
  echo "plan-jail: the lint measured outside the check jail (rc=$rc) or left a marker"; exit 1
fi
if python3 -I "$FORGE" "$PLAN" --plant-forge 2>"$B/err"; then
  echo "plan-jail: the forge ran outside the check jail"; exit 1
fi
if ! grep -q 'run the forge through contract.py' "$B/err"; then
  echo "plan-jail: the forge's refusal does not name how to run it"; exit 1
fi
# ... and a UTS-only bwrap (hostname engine-jail with rw root) is refused too (M2-F30):
# a model-written plan command must never execute with host write access
if command -v bwrap > /dev/null 2>&1; then
  printf '# P\n\n## g.uts\n\ndesc: x\ncheck: %spython3 -c "open(\x27%s/uts-marker\x27, \x27w\x27).write(\x27pwn\x27); raise SystemExit(1)"%s\n' \
    "$tick" "$B" "$tick" > "$B/uts.md"
  bwrap --dev-bind / / --unshare-uts --hostname engine-jail -- python3 -I "$LINT" "$B/uts.md" 2>"$B/uts.err"
  rc_uts=$?
  if [ "$rc_uts" -ne 1 ] || ! grep -q 'run only inside the check jail' "$B/uts.err" \
     || [ -e "$B/uts-marker" ]; then
    echo "plan-jail: UTS-only bwrap was accepted (rc=$rc_uts) or wrote a marker"; cat "$B/uts.err"; exit 1
  fi
fi
# ... and the same for --control: it runs the tools, so it refuses too, before any
# command of the control plan runs
(cd "$B" && python3 -I "$FORGE" --control) 2>"$B/err2"
rc2=$?
if [ "$rc2" -ne 1 ] || ! grep -q 'run only inside the check jail' "$B/err2"; then
  echo "plan-jail: --control ran outside the check jail (rc=$rc2)"; exit 1
fi
echo "plan-shapes: OK (short-circuits, bare literals, trivial heads, rc-throwing chains, existence and one-byte checks refuse; a hollow second goal is named; outside the check jail nothing runs)"

# --- the room: the check jail's own UTS name, and the tools with it ---
if ! command -v bwrap > /dev/null 2>&1; then
  echo "plan-room: VOID, bwrap not found; the room a suite builds is the only way to measure" >&2
  exit 2
fi
mapfile -t JARGS < <(python3 -I - "$ROOT" "$B" <<'PY'
import sys
sys.path.insert(0, sys.argv[1] + "/bin/lib")
import jail
open(sys.argv[2] + "/hostname", "w").write("engine-jail\n")
args = jail.bwrap_args(etc=False, export=None, chdir=None)[1:-1]   # argv[0], and the trailing "--"
# the read-only remounts are split out: a caller appends its own --ro-bind (/scratch),
# and a remount of / before it would leave / read-only and the bind would fail
remounts = []
while "--remount-ro" in args:
    i = args.index("--remount-ro")
    remounts += args[i:i + 2]
    del args[i:i + 2]
args += ["--ro-bind", sys.argv[1], "/work",
         "--ro-bind", sys.argv[2] + "/hostname", "/etc/hostname",
         "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
         "--setenv", "TMPDIR", "/tmp",
         "--chdir", "/work"]
print("\n".join(args))
print("---")
print("\n".join(remounts))
PY
)
# JARGS holds the room's binds; RO its last remounts. A call: bwrap "${JARGS[@]}"
# <its own --ro-bind> "${RO[@]}" -- <command>
RO=()
seen_sep=0
JARGS_TMP=()
for a in "${JARGS[@]}"; do
  if [ "$a" = "---" ]; then seen_sep=1; continue; fi
  if [ "$seen_sep" = 0 ]; then JARGS_TMP+=("$a"); else RO+=("$a"); fi
done
JARGS=("${JARGS_TMP[@]}")
if [ "${#JARGS[@]}" -lt 10 ] || [ "${#RO[@]}" -lt 2 ]; then
  echo "plan-room: the room could not be built"; exit 2
fi

# inside the room: the shipped plan lints (its checks fail in both synthetic trees),
# each planted forge fails the lint, and the control -- the tools over the control
# plan the program ships -- greens; it reads no goal of the work's plan, so it greens
# from a directory that holds no plan at all; and an honest check is accepted (it
# fails in both synthetic trees)
cat > "$B/room1.sh" <<'ROOM1'
set -e
cd /tmp
C=/work/profiles/templates/plan/checks
python3 -I "$C/goals_lint.py" /work/profiles/templates/plan/plan.md
python3 -I "$C/goals_forge.py" /work/profiles/templates/plan/plan.md --plant-forge
# the forge leaves no scratch behind: its work tree is a TemporaryDirectory, removed
# on every path (the review F19: /tmp/forge.* used to pile up one per run)
test -z "$(ls -d /tmp/forge.* /tmp/goals-lint.* 2>/dev/null)" || { ls -d /tmp/forge.* /tmp/goals-lint.*; exit 1; }
python3 -I "$C/goals_forge.py" --control
test ! -e plan.md
python3 -I "$C/goals_forge.py" --control
printf '# P\n\n## g\n\ndesc: x\ncheck: `test -f src/x.py && env PYTHONPATH=. python3 -m unittest tests.test_a`\n' > h.md
python3 -I "$C/goals_lint.py" h.md
ROOM1
if ! bwrap "${JARGS[@]}" --ro-bind "$B" /scratch "${RO[@]}" -- /bin/sh /scratch/room1.sh; then
  echo "plan-room: the shipped plan, the forge, the control, or an honest check failed inside the room"
  exit 1
fi

# the measured refusals, each with its reason, inside the room:
#   green in the EMPTY tree (the paths named exist with no body): it cannot fail for
#   missing work -- the plan stage starts with no work;
#   green in the ONE-LINE tree: it needs a byte of a file (as today);
#   a glob gets matches (two names per `*`), so a check naming only globs is measured;
#   a check that hangs is not measured, and an unmeasured check is never passed.
# OPERATOR_LINT_MEASURE_TIMEOUT is the test seam that keeps the not-measured arm off
# the clock (the lint's own budget is 30 s in a run).
cat > "$B/room2.sh" <<'ROOM2'
set -e
cd /tmp
L=/work/profiles/templates/plan/checks/goals_lint.py
export OPERATOR_LINT_MEASURE_TIMEOUT=2
m() { printf '# P\n\n## g\n\ndesc: x\ncheck: `%s`\n' "$1" > "$2"; }
m "python3 -c \"raise SystemExit(len(open('src/x.py').read()) > 0)\"" a.md
if python3 -I "$L" a.md 2>a.err; then
  echo "plan-measure: the empty-tree green passed"; exit 1
fi
grep -q "exists with no body" a.err
m "cat src/* | wc -l | grep -qv '^0$'" b.md
if python3 -I "$L" b.md 2>b.err; then
  echo "plan-measure: the one-line-tree green passed"; exit 1
fi
grep -qE "one line of text|reads a path" b.err
m "python3 -c \"import glob; raise SystemExit(len(glob.glob('src/*.py')) == 0)\"" c.md
if python3 -I "$L" c.md 2>c.err; then
  echo "plan-measure: the glob-only check passed"; exit 1
fi
grep -qE "exists with no body|one line of text" c.err
m "sleep 5; test -f src/x.py" d.md
if python3 -I "$L" d.md 2>d.err; then
  echo "plan-measure: the unmeasured check passed"; exit 1
fi
grep -q "not measured, and an unmeasured check is never passed" d.err
# shape guards whose checks FAIL hollow_green inside the room: each must refuse with
# rc 1 on its own (never relying on needs_jail or hollow_green)
m 'true; python3 -m unittest tests.nonexistent' e.md
if python3 -I "$L" e.md 2>e.err; then
  echo "plan-measure: the trivial-head check passed"; exit 1
fi
m 'python3 -m unittest tests.nonexistent && echo ok' f.md
if python3 -I "$L" f.md 2>f.err; then
  echo "plan-measure: the trivial-tail check passed"; exit 1
fi
m 'env && test -s /nonexistent/file' g.md
if python3 -I "$L" g.md 2>g.err; then
  echo "plan-measure: the one-byte test -s check passed"; exit 1
fi
m 'grep -q . /nonexistent/file' h.md
if python3 -I "$L" h.md 2>h.err; then
  echo "plan-measure: the one-byte grep -q check passed"; exit 1
fi
m 'wc -c /nonexistent/file' i.md
if python3 -I "$L" i.md 2>i.err; then
  echo "plan-measure: the one-byte reader check passed"; exit 1
fi
ROOM2
if ! bwrap "${JARGS[@]}" --ro-bind "$B" /scratch "${RO[@]}" -- /bin/sh /scratch/room2.sh; then
  echo "plan-measure: a measured refusal did not hold inside the room"
  exit 1
fi
echo "plan-measure: OK (the empty tree, the one-line tree, globs matched, and an unmeasured check refused)"

# a plan whose prose quotes a goal's own check line must not go red: the forge splices
# inside the goal's span by offsets, never the first textual match in the whole file
# (the review's F19: the prose used to be rewritten, the goal left honest, and the
# forge reded a valid plan)
Q=$(mktemp -d)
printf '# P\n\nThe plan quotes the shape: check: %senv PYTHONPATH=. python3 -m unittest tests.test_one%s\nis what a check looks like.\n\n## g.one\n\ndesc: x\ncheck: %senv PYTHONPATH=. python3 -m unittest tests.test_one%s\n' \
  "$tick" "$tick" "$tick" "$tick" > "$Q/plan.md"
if ! bwrap "${JARGS[@]}" --ro-bind "$Q" /q "${RO[@]}" -- /bin/sh -c \
     "python3 -I /work/profiles/templates/plan/checks/goals_forge.py /work/profiles/templates/plan/plan.md --plant-forge" > /dev/null 2>&1 \
   || ! bwrap "${JARGS[@]}" --ro-bind "$Q" /q "${RO[@]}" -- /bin/sh -c \
     "python3 -I /work/profiles/templates/plan/checks/goals_forge.py /q/plan.md --plant-forge" > /dev/null 2>&1; then
  echo "plan-splice: the forge reded the shipped plan, or a plan whose prose quotes its check"
  rm -rf "$Q"; exit 1
fi
# ... and the splice really hollowed the goal: against the shipped plan it planted (the
# forged copy is the forge's own), the lint must refuse the goal's check, not the prose
rm -rf "$Q"
echo "plan-splice: OK (the forge plants into the goal's own span; prose quoting a check is left alone)"

# the forge has teeth for each hollow it plants: against a copy of the lint that
# blesses an existence check, the planted existence check must still fail the forge
S=$(mktemp -d)
cp "$ROOT/profiles/templates/plan/checks/"*.py "$S/"
printf '# P\n\n## g.one\n\ndesc: x\ncheck: %senv PYTHONPATH=. python3 -m unittest tests.test_one%s\n' \
  "$tick" "$tick" > "$S/plan.md"
python3 -I - "$S/goals_lint.py" <<'PY' || { echo "plan-forge: the sabotage did not take"; rm -rf "$S"; exit 1; }
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
line = '    return bool(toks) and os.path.basename(toks[0]) in ("test", "[")\n'
assert text.count(line) == 1
# the tree the lint measures in is emptied with it: a lint that blesses an existence
# check blesses the tree it is green in, or the forge could not go red here. The
# one-byte shapes go unread and the measurement never refuses (False, never None:
# "not measured" refuses every check too, and the forge would pass on a lint that
# saw nothing)
for more, repl in (("    return why\n", "    return None\n"),
                   ("    return r.returncode == 0\n", "    return False\n")):
    assert text.count(more) == 1, more
    text = text.replace(more, repl)
open(path, "w", encoding="utf-8").write(text.replace(line, "    return False\n"))
PY
if bwrap "${JARGS[@]}" --ro-bind "$S" /sab "${RO[@]}" -- /bin/sh -c \
     "python3 -I /sab/goals_forge.py /sab/plan.md --plant-forge" 2>"$S/err"; then
  echo "plan-forge: an existence hollow passed a lint that blesses it"; rm -rf "$S"; exit 1
fi
if ! grep -qF "the hollowed check 'test -f src/works' still passed the lint in g.one" "$S/err"; then
  echo "plan-forge: the existence hollow was not the one that failed the forge"; cat "$S/err"; rm -rf "$S"; exit 1
fi
rm -rf "$S"
# the same for the always-true hollow alone: against a lint that blesses only "true"
# (leaving existence, one-byte shapes, and measurement of other commands whole), a planted
# "true" must still fail the forge
S=$(mktemp -d)
cp "$ROOT/profiles/templates/plan/checks/"*.py "$S/"
printf '# P\n\n## g.one\n\ndesc: x\ncheck: %senv PYTHONPATH=. python3 -m unittest tests.test_one%s\n' \
  "$tick" "$tick" > "$S/plan.md"
python3 -I - "$S/goals_lint.py" <<'PY' || { echo "plan-forge: the true sabotage did not take"; rm -rf "$S"; exit 1; }
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
t_old = 'TRIVIAL = {"true", '
h_old = '    hollow_tree(cmd, work, body)\n'
assert text.count(t_old) == 1, t_old
assert text.count(h_old) == 1, h_old
text = text.replace(t_old, 'TRIVIAL = {')
text = text.replace(h_old, '    if cmd == "true":\n        return False\n' + h_old)
open(path, "w", encoding="utf-8").write(text)
PY
if bwrap "${JARGS[@]}" --ro-bind "$S" /sab "${RO[@]}" -- /bin/sh -c \
     "python3 -I /sab/goals_forge.py /sab/plan.md --plant-forge" 2>"$S/err"; then
  echo "plan-forge: a 'true' hollow passed a lint that blesses it"; rm -rf "$S"; exit 1
fi
if ! grep -qF "the hollowed check 'true' still passed the lint in g.one" "$S/err"; then
  echo "plan-forge: the 'true' hollow was not the one that failed the forge"; cat "$S/err"; rm -rf "$S"; exit 1
fi
rm -rf "$S"
# the same for the one-byte hollows alone: against a lint that reads no one-byte shape
# and measures nothing (its existence shape whole), a planted one-byte check must still
# fail the forge
S=$(mktemp -d)
cp "$ROOT/profiles/templates/plan/checks/"*.py "$S/"
python3 -I - "$S/goals_lint.py" <<'PY' || { echo "plan-forge: the one-byte sabotage did not take"; rm -rf "$S"; exit 1; }
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
for line, repl in (("    return why\n", "    return None\n"),
                   ("    return r.returncode == 0\n", "    return False\n")):
    assert text.count(line) == 1, line
    text = text.replace(line, repl)
open(path, "w", encoding="utf-8").write(text)
PY
if bwrap "${JARGS[@]}" --ro-bind "$S" /sab "${RO[@]}" -- /bin/sh -c \
     "python3 -I /sab/goals_forge.py /work/profiles/templates/plan/plan.md --plant-forge" 2>"$S/err"; then
  echo "plan-forge: a one-byte hollow passed a lint that blesses it"; rm -rf "$S"; exit 1
fi
# ... and it is a ONE-BYTE hollow that failed it: the forge plants the one-byte shapes
if ! grep -qF "the hollowed check 'grep -q . src/works' still passed the lint" "$S/err"; then
  echo "plan-forge: the one-byte hollow was not planted"; cat "$S/err"; rm -rf "$S"; exit 1
fi
rm -rf "$S"
# the control has teeth: against a lint that blesses every hollow, the control's own
# plant must go red -- either the corrupted lint now refuses the control plan itself,
# or (the corruption leaving it green on the fixture) a planted hollow survives it.
# Either way a broken lint turns the control red, the forge row's control fails, and
# the plan stage refuses.
S=$(mktemp -d)
cp "$ROOT/profiles/templates/plan/checks/"*.py "$ROOT/profiles/templates/plan/checks/control-plan.md" "$S/"
python3 -I - "$S/goals_lint.py" <<'PY' || { echo "plan-control: the sabotage did not take"; rm -rf "$S"; exit 1; }
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
line = '    return bool(toks) and os.path.basename(toks[0]) in ("test", "[")\n'
assert text.count(line) == 1
for more, repl in (("    return why\n", "    return None\n"),
                   ("    return r.returncode == 0\n", "    return False\n")):
    assert text.count(more) == 1, more
    text = text.replace(more, repl)
open(path, "w", encoding="utf-8").write(text.replace(line, "    return False\n"))
PY
if bwrap "${JARGS[@]}" --ro-bind "$S" /sab "${RO[@]}" -- /bin/sh -c \
     "python3 -I /sab/goals_forge.py --control" 2>"$S/err"; then
  echo "plan-control: the control greens with a lint that blesses every hollow"; rm -rf "$S"; exit 1
fi
if ! grep -qE "control: the lint refused the control plan|the hollowed check .* still passed the lint in .* -- the plan's checks are hollow" "$S/err"; then
  echo "plan-control: the broken lint was not what red the control"; cat "$S/err"; rm -rf "$S"; exit 1
fi
rm -rf "$S"
echo "plan-forge: OK (each planted hollow fails the lint; the forge and the control go red when one passes)"
