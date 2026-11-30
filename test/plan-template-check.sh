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
     "$B/plan.md" 2>/dev/null; then
  echo "plan-bypass: the short-circuit passed"; rm -rf "$B"; exit 1
fi
printf '# P\n\n## g\n\ndesc: x\ncheck: `test -n "x"`\n' > "$B/plan.md"
if python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
     "$B/plan.md" 2>/dev/null; then
  echo "plan-bypass: the bare literal passed"; rm -rf "$B"; exit 1
fi
# a check that IS a trivial word (`true`) is a goal that cannot fail
printf '# P\n\n## g\n\ndesc: x\ncheck: `true`\n' > "$B/plan.md"
if python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
     "$B/plan.md" 2>/dev/null; then
  echo "plan-bypass: the trivial check passed"; rm -rf "$B"; exit 1
fi
# a trivial HEAD short-circuits too (`true || ...` can never fail), a shape
# the always-true TAIL regex never sees
printf '# P\n\n## g\n\ndesc: x\ncheck: `true || test -f src/x.py`\n' > "$B/plan.md"
if python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
     "$B/plan.md" 2>/dev/null; then
  echo "plan-bypass: the trivial head passed"; rm -rf "$B"; exit 1
fi
# a check that only asks that a path exists is met by any file at that path
TICK='`'
for hollow in 'test -f src/x.py' '[ -e src/x.py ]'; do
  printf '# P\n\n## g\n\ndesc: x\ncheck: %s%s%s\n' "$TICK" "$hollow" "$TICK" > "$B/plan.md"
  if python3 -I "$ROOT/profiles/templates/plan/checks/goals_lint.py" \
       "$B/plan.md" 2>/dev/null; then
    echo "plan-bypass: the existence check passed ($hollow)"; rm -rf "$B"; exit 1
  fi
done
rm -rf "$B"
echo "plan-bypass: OK (short-circuits, bare literals, trivial checks, heads and existence checks refuse)"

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
open(path, "w", encoding="utf-8").write(text.replace(line, "    return False\n"))
PY
if python3 -I "$S/goals_forge.py" "$ROOT/profiles/templates/plan/plan.md" --plant-forge \
     2>/dev/null; then
  echo "plan-forge: an existence hollow passed a lint that blesses it"; rm -rf "$S"; exit 1
fi
rm -rf "$S"
echo "plan-forge: OK (each planted hollow fails the lint; the forge goes red when one passes)"
