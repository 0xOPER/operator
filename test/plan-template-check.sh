#!/usr/bin/env bash
# The plan template's own pair, as the ratchet's 5th-column test: the lint
# holds on the shipped plan, and the forge catches its planted hollow.
set -uo pipefail
ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
  "$ROOT/profiles/templates/plan/plan.md" || exit 1
python3 -I "$ROOT/profiles/templates/plan/checks/goals_forge.py" \
  "$ROOT/profiles/templates/plan/plan.md" --plant-forge || exit 1
echo "plan-template: OK (lint holds, forge caught)"

# bypass shapes refuse: an always-true tail, a trivial head, bare literals
B=$(mktemp -d)
printf '# P\n\n## g\n\ndesc: x\ncheck: `test -f src/x.py || true`\n' > "$B/plan.md"
if python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
     "$B/plan.md" 2>"$B/err"; then
  echo "plan-bypass: the short-circuit passed"; rm -rf "$B"; exit 1
fi
# ... and names the shape: the one-line measurement refuses this check too, so the reason
# is what tells a lint that reads the shape from one that only measured it
if ! grep -q 'short-circuits true' "$B/err"; then
  echo "plan-bypass: the short-circuit was refused but not named as one"; rm -rf "$B"; exit 1
fi
printf '# P\n\n## g\n\ndesc: x\ncheck: `test -n "x"`\n' > "$B/plan.md"
if python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
     "$B/plan.md" 2>/dev/null; then
  echo "plan-bypass: the bare literal passed"; rm -rf "$B"; exit 1
fi
# a check that IS a trivial word (`true`) is a goal that cannot fail
printf '# P\n\n## g\n\ndesc: x\ncheck: `true`\n' > "$B/plan.md"
if python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
     "$B/plan.md" 2>"$B/err"; then
  echo "plan-bypass: the trivial check passed"; rm -rf "$B"; exit 1
fi
if ! grep -q 'is trivial' "$B/err"; then
  echo "plan-bypass: the trivial check was refused but not named as one"; rm -rf "$B"; exit 1
fi
# a trivial HEAD short-circuits too (`true || ...` can never fail), a shape
# the always-true TAIL regex never sees
printf '# P\n\n## g\n\ndesc: x\ncheck: `true || test -f src/x.py`\n' > "$B/plan.md"
if python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
     "$B/plan.md" 2>"$B/err"; then
  echo "plan-bypass: the trivial head passed"; rm -rf "$B"; exit 1
fi
if ! grep -q 'begins trivial' "$B/err"; then
  echo "plan-bypass: the trivial head was refused but not named as one"; rm -rf "$B"; exit 1
fi
# a check that only asks that a path exists is met by any file at that path, and the
# lint NAMES it so (a lint that blessed it, and refused the check for another reason,
# would pass here)
TICK='`'
for hollow in 'test -f src/x.py' '[ -e src/x.py ]'; do
  printf '# P\n\n## g\n\ndesc: x\ncheck: %s%s%s\n' "$TICK" "$hollow" "$TICK" > "$B/plan.md"
  if python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
       "$B/plan.md" 2> "$B/err"; then
    echo "plan-bypass: the existence check passed ($hollow)"; rm -rf "$B"; exit 1
  fi
  if ! grep -q 'only asks that a path exists' "$B/err"; then
    echo "plan-bypass: the existence check was not named as one ($hollow)"; rm -rf "$B"; exit 1
  fi
done
# a check that needs one byte of a file (the M3 review's F1) is met by any file with a
# body: the shapes the lint reads, and one it can only measure in the one-line tree
SUBST="[ -n \"\$(cat src/x.py)\" ]"
for hollow in 'test -s src/x.py' "$SUBST" 'grep -q . src/x.py' \
              'wc -c < src/x.py' 'true; test -s src/x.py'; do
  printf '# P\n\n## g\n\ndesc: x\ncheck: %s%s%s\n' "$TICK" "$hollow" "$TICK" > "$B/plan.md"
  if python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
       "$B/plan.md" 2>/dev/null; then
    echo "plan-bypass: the one-byte check passed ($hollow)"; rm -rf "$B"; exit 1
  fi
done
cat > "$B/plan.md" <<'PLAN'
# P

## g

desc: x
check: `python3 -c "raise SystemExit(open('src/x.py').read().count('x') == 0)"`
PLAN
if python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
     "$B/plan.md" 2>/dev/null; then
  echo "plan-bypass: the one-byte one-liner passed"; rm -rf "$B"; exit 1
fi
# an honest check is not refused: it fails in the one-line tree
HONEST='test -f src/x.py && env PYTHONPATH=. python3 -m unittest tests.test_a'
printf '# P\n\n## g\n\ndesc: x\ncheck: %s%s%s\n' "$TICK" "$HONEST" "$TICK" > "$B/plan.md"
if ! python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
     "$B/plan.md" 2> "$B/err"; then
  echo "plan-bypass: an honest check was refused:"; cat "$B/err"; rm -rf "$B"; exit 1
fi
rm -rf "$B"
echo "plan-bypass: OK (short-circuits, bare literals, trivial checks, heads, existence and one-byte checks refuse)"

# the forge has teeth for each hollow it plants: against a copy of the lint that
# blesses an existence check, the planted existence check must still fail the forge
S=$(mktemp -d)
cp "$ROOT/profiles/templates/plan/checks/"*.py "$S/"
python3 -I - "$S/goals_lint.py" <<'PY' || { echo "plan-forge: the sabotage did not take"; rm -rf "$S"; exit 1; }
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
line = '    return bool(toks) and os.path.basename(toks[0]) in ("test", "[")\n'
assert text.count(line) == 1
# the tree the lint measures in is emptied with it: a lint that blesses an existence
# check blesses the tree it is green in, or the forge could not go red here
for more in ("    return why\n", "    return r.returncode == 0\n"):
    assert text.count(more) == 1, more
    text = text.replace(more, "    return False\n" if "rc" in more else "    return None\n")
open(path, "w", encoding="utf-8").write(text.replace(line, "    return False\n"))
PY
if python3 -I "$S/goals_forge.py" "$ROOT/profiles/templates/plan/plan.md" --plant-forge \
     2>"$S/err"; then
  echo "plan-forge: an existence hollow passed a lint that blesses it"; rm -rf "$S"; exit 1
fi
# ... and it is the existence hollow that failed it: this lint blesses the one-byte hollows
# too, so the forge's own words say which one passed
if ! grep -qF "the hollowed check 'test -f src/works' still passed the lint" "$S/err"; then
  echo "plan-forge: the existence hollow was not the one that failed the forge"; rm -rf "$S"; exit 1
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
if python3 -I "$S/goals_forge.py" "$ROOT/profiles/templates/plan/plan.md" --plant-forge \
     2>/dev/null; then
  echo "plan-forge: a one-byte hollow passed a lint that blesses it"; rm -rf "$S"; exit 1
fi
rm -rf "$S"
echo "plan-forge: OK (each planted hollow fails the lint; the forge goes red when one passes)"
