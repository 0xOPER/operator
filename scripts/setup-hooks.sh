#!/usr/bin/env bash
# setup-hooks.sh -- install tracked .githooks/ (pre-commit, commit-msg, pre-push)
# into this clone via git config core.hooksPath .githooks.
#
# usage:
#   scripts/setup-hooks.sh [--configure-identity]
#   scripts/setup-hooks.sh --selftest          room-safe: the push gate's battery step skips itself in the room
#   scripts/setup-hooks.sh --first-level       outside the room: proves that step really runs
# exit: 0 installed / selftest OK, 1 a check or hook failed, 2 VOID
set -uo pipefail
LC_ALL=C
export LC_ALL
exec </dev/null

ROOT=$(cd -- "$(dirname -- "$(readlink -f -- "$0")")/.." && pwd)
WANT_NAME="HashedViking"
WANT_EMAIL="6432677+HashedViking@users.noreply.github.com"
WANT_ID="$WANT_NAME <$WANT_EMAIL>"

STUB_BATTERY='#!/bin/sh
# stub battery: the push gate only needs it to run inside the room
echo "ran=1 ok=1 fail=0 skipped=0 exceptions=0 floor=1"'

selftest() {
  # "" is the room-safe suite. --first-level is the same suite outside the
  # room, where the push gate's cleanroom battery step can really run: inside
  # the room that step reads "already inside cleanroom" and skips itself.
  local mode=${1:-} label=selftest fl=0
  [ "$mode" = --first-level ] && { label=first-level; fl=1; }
  local T rc=0 out r sample hook_path sub_sha
  unset GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL
  T=$(mktemp -d) || exit 2
  trap 'rm -rf "${T:?}"' EXIT
  [ "$fl" = 1 ] && mkdir -p "$T/fh"

  git init -q --bare "$T/remote.git" || exit 2
  git init -q -b main "$T/work" || exit 2

  mkdir -p "$T/work/.githooks" "$T/work/scripts" "$T/work/test/lint"
  for h in pre-commit commit-msg pre-push; do
    cp "$ROOT/.githooks/$h" "$T/work/.githooks/$h" || exit 2
    chmod +x "$T/work/.githooks/$h" || exit 2
  done
  cp "$ROOT/scripts/setup-hooks.sh" "$T/work/scripts/setup-hooks.sh" || exit 2
  chmod +x "$T/work/scripts/setup-hooks.sh" || exit 2
  cp "$ROOT/scripts/release-lint.py" "$T/work/scripts/release-lint.py" || exit 2
  chmod +x "$T/work/scripts/release-lint.py" || exit 2
  cp "$ROOT/test/lint/tier-a.tsv" "$T/work/test/lint/tier-a.tsv" || exit 2
  # The push gate's battery step needs a room and a battery: the room is the
  # real one, the battery is a stub that only has to run INSIDE the room.
  cp "$ROOT/test/cleanroom.sh" "$T/work/test/cleanroom.sh" || exit 2
  chmod +x "$T/work/test/cleanroom.sh" || exit 2
  printf '%s\n' "$STUB_BATTERY" > "$T/work/scripts/run-all-selftests.sh"
  chmod +x "$T/work/scripts/run-all-selftests.sh" || exit 2
  printf '.githooks/commit-msg\n.githooks/pre-commit\n.githooks/pre-push\nkeep-list\nscripts/release-lint.py\nscripts/run-all-selftests.sh\nscripts/setup-hooks.sh\ntest/cleanroom.sh\ntest/lint/tier-a.tsv\n' | LC_ALL=C sort -u > "$T/work/keep-list"

  git -C "$T/work" remote add origin "$T/remote.git"
  git -C "$T/work" config user.name "Wrong User"
  git -C "$T/work" config user.email "wrong@example.com"
  git -C "$T/work" config commit.gpgsign false
  git -C "$T/work" add -A
  # Seed base commit before hooks are installed
  GIT_AUTHOR_NAME="$WANT_NAME" GIT_AUTHOR_EMAIL="$WANT_EMAIL" \
  GIT_COMMITTER_NAME="$WANT_NAME" GIT_COMMITTER_EMAIL="$WANT_EMAIL" \
  git -C "$T/work" -c commit.gpgsign=false commit -qm "seed base" || exit 2

  # When /bin/bash is older than 4.4 (e.g. macOS stock bash 3.2), place it first on
  # PATH so #!/usr/bin/env bash inside the hooks runs under bash < 4.4 and catches
  # set -u empty-array expansion regressions.
  hook_path="$PATH"
  if [ -x /bin/bash ] && /bin/bash -c 'exit $(( (BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4)) ? 0 : 1 ))' 2>/dev/null; then
    mkdir -p "$T/oldbash"
    ln -s /bin/bash "$T/oldbash/bash"
    hook_path="$T/oldbash:$PATH"
  fi

  # Install hooks via setup-hooks.sh
  out=$(PATH="$hook_path" OPERATOR_TIER_B=/nonexistent "$T/work/scripts/setup-hooks.sh" 2>&1); r=$?
  hp=$(git -C "$T/work" config --get core.hooksPath || true)
  { [ "$r" -eq 0 ] && [ "$hp" = ".githooks" ]; } || { echo "FAIL install: rc=$r hp=$hp $out" >&2; rc=1; }

  wgit() {
    PATH="$hook_path" OPERATOR_TIER_B=/nonexistent git -C "$T/work" "$@"
  }
  wpush() {
    # At first level the push runs under a home of its own, so the gate cannot
    # read "already inside cleanroom" and skip the step under test.
    if [ "$fl" = 1 ]; then
      HOME="$T/fh" PATH="$hook_path" OPERATOR_TIER_B=/nonexistent git -C "$T/work" push "$@"
    else
      wgit push "$@"
    fi
  }

  # 1. Wrong identity refused (names fix), then accepted after --configure-identity
  printf 'ok\n' > "$T/work/note.txt"
  printf 'note.txt\n' >> "$T/work/keep-list"
  LC_ALL=C sort -u -o "$T/work/keep-list" "$T/work/keep-list"
  wgit add note.txt keep-list
  out=$(wgit commit -m "try wrong identity" 2>&1); r=$?
  { [ "$r" -ne 0 ] && printf '%s' "$out" | grep -q -- '--configure-identity'; } || {
    echo "FAIL 1a wrong identity not refused with fix: rc=$r $out" >&2; rc=1
  }
  out=$("$T/work/scripts/setup-hooks.sh" --configure-identity 2>&1); r=$?
  [ "$r" -eq 0 ] || { echo "FAIL 1b --configure-identity: rc=$r $out" >&2; rc=1; }
  out=$(wgit commit -m "add note with valid identity" 2>&1); r=$?
  [ "$r" -eq 0 ] || { echo "FAIL 1c valid identity commit failed: rc=$r $out" >&2; rc=1; }
  # 1d. Wrong author with valid committer refused; 1e. Wrong committer with valid author refused
  printf 'id-check\n' > "$T/work/note.txt"
  wgit add note.txt
  out=$(GIT_AUTHOR_NAME="Wrong Author" GIT_AUTHOR_EMAIL="wrong-a@example.com" \
        GIT_COMMITTER_NAME="$WANT_NAME" GIT_COMMITTER_EMAIL="$WANT_EMAIL" \
        wgit commit -m "wrong author only" 2>&1); r=$?
  [ "$r" -ne 0 ] || { echo "FAIL 1d wrong author with valid committer not refused: rc=$r $out" >&2; rc=1; }
  out=$(GIT_AUTHOR_NAME="$WANT_NAME" GIT_AUTHOR_EMAIL="$WANT_EMAIL" \
        GIT_COMMITTER_NAME="Wrong Committer" GIT_COMMITTER_EMAIL="wrong-c@example.com" \
        wgit commit -m "wrong committer only" 2>&1); r=$?
  [ "$r" -ne 0 ] || { echo "FAIL 1e wrong committer with valid author not refused: rc=$r $out" >&2; rc=1; }
  wgit checkout -q HEAD -- note.txt

  # 2. File missing from keep-list refused, then accepted once listed
  printf 'unlisted\n' > "$T/work/unlisted.txt"
  wgit add unlisted.txt
  out=$(wgit commit -m "unlisted file" 2>&1); r=$?
  { [ "$r" -ne 0 ] && printf '%s' "$out" | grep -q 'keep-list'; } || {
    echo "FAIL 2a unlisted file not refused: rc=$r $out" >&2; rc=1
  }
  printf 'unlisted.txt\n' >> "$T/work/keep-list"
  LC_ALL=C sort -u -o "$T/work/keep-list" "$T/work/keep-list"
  wgit add keep-list
  out=$(wgit commit -m "listed file" 2>&1); r=$?
  [ "$r" -eq 0 ] || { echo "FAIL 2b listed file commit failed: rc=$r $out" >&2; rc=1; }

  # 3. Symlink refused, then accepted when replaced with regular file
  ln -s note.txt "$T/work/badlink"
  printf 'badlink\n' >> "$T/work/keep-list"
  LC_ALL=C sort -u -o "$T/work/keep-list" "$T/work/keep-list"
  wgit add badlink keep-list
  out=$(wgit commit -m "add symlink" 2>&1); r=$?
  { [ "$r" -ne 0 ] && printf '%s' "$out" | grep -q 'symlink'; } || {
    echo "FAIL 3a symlink not refused: rc=$r $out" >&2; rc=1
  }
  wgit rm -q --cached badlink
  rm -f "$T/work/badlink"
  printf 'regular\n' > "$T/work/badlink"
  wgit add badlink keep-list
  out=$(wgit commit -m "replace symlink with regular file" 2>&1); r=$?
  [ "$r" -eq 0 ] || { echo "FAIL 3b regular file replacement failed: rc=$r $out" >&2; rc=1; }
  # 3c. Gitlink (mode 160000 submodule entry) refused, then cleaned up
  sub_sha=$(wgit rev-parse HEAD)
  printf 'submod\n' >> "$T/work/keep-list"
  LC_ALL=C sort -u -o "$T/work/keep-list" "$T/work/keep-list"
  wgit add keep-list
  wgit update-index --add --cacheinfo "160000,$sub_sha,submod"
  out=$(wgit commit -m "add gitlink" 2>&1); r=$?
  { [ "$r" -ne 0 ] && printf '%s' "$out" | grep -q 'gitlink'; } || {
    echo "FAIL 3c gitlink not refused: rc=$r $out" >&2; rc=1
  }
  wgit rm -q --cached submod
  grep -vx 'submod' "$T/work/keep-list" > "$T/work/keep-list.tmp" && mv "$T/work/keep-list.tmp" "$T/work/keep-list"
  wgit add keep-list

  # 4. Co-authored-by trailer refused by commit-msg, then accepted without trailer.
  #    The note is rewritten to a length of its own, and the staged text must be
  #    what the arm wrote: git stages a changed size whatever the file's times
  #    say. A same-size rewrite depended on them. Once the index was written in
  #    a second later than the file's, git reads the file by its times alone, and
  #    a rewrite stamped with the second the index already holds for it read as
  #    unchanged: `git add` staged nothing, and the two commits below had nothing
  #    to commit. A clock that steps back does that (the dev VM's guest agent
  #    steps it by 1.2 s for a moment): the red of 2026-11-30, a cold runner and
  #    a loaded VM
  printf 'v2 of the note\n' > "$T/work/note.txt"
  wgit add note.txt
  [ "$(wgit show :note.txt)" = "v2 of the note" ] || {
    echo "FAIL 4a the staged note is not what the arm wrote: $(wgit show :note.txt)" >&2; rc=1
  }
  out=$(wgit commit -m "$(printf 'update note\n\nCo-authored-by: Helper <h@example.com>')" 2>&1); r=$?
  { [ "$r" -ne 0 ] && printf '%s' "$out" | grep -qi 'co-authored-by'; } || {
    echo "FAIL 4a Co-authored-by trailer not refused: rc=$r $out" >&2; rc=1
  }
  out=$(wgit commit -m "update note cleanly" 2>&1); r=$?
  [ "$r" -eq 0 ] || { echo "FAIL 4b clean commit message failed: rc=$r $out" >&2; rc=1; }

  # 5. Tier-A hit refused by pre-commit, then accepted once scrubbed
  sample=$(python3 -I -c 'import sys; print(sys.argv[1][::-1])' 'moc.buhtig.ylperon.sresu@ecila')
  printf 'contact %s\n' "$sample" > "$T/work/note.txt"
  wgit add note.txt
  out=$(wgit commit -m "plant tier-a hit" 2>&1); r=$?
  { [ "$r" -ne 0 ] && printf '%s' "$out" | grep -q 'release-lint'; } || {
    echo "FAIL 5a tier-A hit not refused: rc=$r $out" >&2; rc=1
  }
  printf 'clean text\n' > "$T/work/note.txt"
  wgit add note.txt
  out=$(wgit commit -m "scrub tier-a hit" 2>&1); r=$?
  [ "$r" -eq 0 ] || { echo "FAIL 5b scrubbed commit failed: rc=$r $out" >&2; rc=1; }

  # 6. Malformed SVG and broken Python/shell syntax refused, then accepted
  printf '<svg xmlns="http://www.w3.org/2000/svg"><g></svg>\n' > "$T/work/icon.svg"
  printf 'def broken(:\n' > "$T/work/mod.py"
  printf '#!/bin/sh\nif then\n' > "$T/work/sub.sh"
  printf 'icon.svg\nmod.py\nsub.sh\n' >> "$T/work/keep-list"
  LC_ALL=C sort -u -o "$T/work/keep-list" "$T/work/keep-list"
  wgit add icon.svg mod.py sub.sh keep-list
  out=$(wgit commit -m "broken syntax" 2>&1); r=$?
  [ "$r" -ne 0 ] || { echo "FAIL 6a broken syntax/SVG not refused" >&2; rc=1; }
  printf '#!/bin/sh\nexit 0\n' > "$T/work/sub.sh"
  wgit add sub.sh
  out=$(wgit commit -m "still broken py and svg" 2>&1); r=$?
  [ "$r" -ne 0 ] || { echo "FAIL 6b broken py not refused" >&2; rc=1; }
  printf 'x = 1\n' > "$T/work/mod.py"
  wgit add mod.py
  out=$(wgit commit -m "still broken svg" 2>&1); r=$?
  { [ "$r" -ne 0 ] && printf '%s' "$out" | grep -q 'SVG'; } || {
    echo "FAIL 6c malformed SVG not refused: rc=$r $out" >&2; rc=1
  }
  printf '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10"/></svg>\n' > "$T/work/icon.svg"
  wgit add icon.svg
  out=$(SETUP_HOOKS_STRICT_PATH=1 PATH="/usr/bin:/bin" OPERATOR_TIER_B=/nonexistent git -C "$T/work" commit -m "valid sh py svg" 2>&1); r=$?
  [ "$r" -eq 0 ] || { echo "FAIL 6d valid syntax/SVG commit failed: rc=$r $out" >&2; rc=1; }

  # 7. pre-push: clean push succeeds; --no-verify bad commit is caught by pre-push, then fixed
  out=$(wpush -q origin main 2>&1); r=$?
  [ "$r" -eq 0 ] || { echo "FAIL 7a initial clean push failed: rc=$r $out" >&2; rc=1; }

  # 7a-ctl (first level only): a battery that FAILS must refuse the push. The
  # gate runs the battery inside the room, where the tree is /work/operator, so
  # it has to hand the room the repo-relative path: an absolute host path
  # cannot exist there, and every Linux push was refused. This control proves
  # the step really ran; a skipped step would let the push through.
  if [ "$fl" = 1 ]; then
    printf '%s\n' '#!/bin/sh' 'echo "FAIL stub battery" >&2' 'exit 1' > "$T/work/scripts/run-all-selftests.sh"
    printf 'ctl\n' > "$T/work/note.txt"
    wgit add note.txt
    wgit commit -qm "control commit" || { echo "FAIL 7a-ctl the control commit" >&2; rc=1; }
    out=$(wpush -q origin main 2>&1); r=$?
    { [ "$r" -ne 0 ] && printf '%s' "$out" | grep -q 'cleanroom selftest battery failed'; } || {
      echo "FAIL 7a-ctl a failing battery did not refuse the push: rc=$r $out" >&2; rc=1
    }
    git -C "$T/work" reset -q --hard HEAD~1
  fi

  printf 'leak %s\n' "$sample" > "$T/work/note.txt"
  wgit add note.txt
  wgit commit --no-verify -qm "bypassed pre-commit leak"
  out=$(wgit push origin main 2>&1); r=$?
  { [ "$r" -ne 0 ] && printf '%s' "$out" | grep -q 'pre-push: REFUSED'; } || {
    echo "FAIL 7b pre-push did not block --no-verify leak: rc=$r $out" >&2; rc=1
  }
  wgit reset -q --hard HEAD~1
  printf 'clean after reset\n' > "$T/work/note.txt"
  wgit add note.txt
  wgit commit -qm "clean pushable commit"
  out=$(wgit push -q origin main 2>&1); r=$?
  [ "$r" -eq 0 ] || { echo "FAIL 7c clean push after reset failed: rc=$r $out" >&2; rc=1; }

  # 8. A push from a linked worktree. Git hands the gate that repository as an absolute
  #    GIT_DIR, and nothing the gate runs may inherit it: a selftest that builds a scratch
  #    repository would commit onto the branch being pushed and turn the repository bare.
  #    A sentinel rides the pushed tree where the gate's Rekor step runs, and records what
  #    its environment held.
  cat > "$T/work/scripts/verify-rekor.py" <<'PY'
#!/usr/bin/env python3
# A stand-in for the Rekor check that reports the environment the push gate handed it.
import os
import sys

out = os.environ.get("HOOK_SENTINEL_OUT")
if out:
    with open(out, "w") as f:
        f.write("GIT_DIR=" + os.environ.get("GIT_DIR", "<unset>") + "\n")
sys.exit(0)
PY
  chmod +x "$T/work/scripts/verify-rekor.py"
  printf 'claims\n' > "$T/work/CLAIMS.md"
  printf '{}\n' > "$T/work/claims-rekor.json"
  printf 'none\n' > "$T/work/claims.pub"
  printf 'CLAIMS.md\nclaims-rekor.json\nclaims.pub\nscripts/verify-rekor.py\n' >> "$T/work/keep-list"
  LC_ALL=C sort -u -o "$T/work/keep-list" "$T/work/keep-list"
  wgit add CLAIMS.md claims-rekor.json claims.pub scripts/verify-rekor.py keep-list
  out=$(wgit commit -qm "a sentinel for the push gate's environment" 2>&1); r=$?
  [ "$r" -eq 0 ] || { echo "FAIL 8a sentinel commit failed: rc=$r $out" >&2; rc=1; }
  git -C "$T/work" worktree add -q -b topic "$T/topic" 2>/dev/null
  printf 'from the linked worktree\n' > "$T/topic/note.txt"
  out=$(PATH="$hook_path" OPERATOR_TIER_B=/nonexistent git -C "$T/topic" add note.txt 2>&1); r=$?
  out=$(PATH="$hook_path" OPERATOR_TIER_B=/nonexistent git -C "$T/topic" commit -qm "a commit from a linked worktree" 2>&1); r=$?
  [ "$r" -eq 0 ] || { echo "FAIL 8b commit in the linked worktree failed: rc=$r $out" >&2; rc=1; }
  want=$(git -C "$T/topic" rev-parse HEAD)
  out=$(HOOK_SENTINEL_OUT="$T/sentinel" PATH="$hook_path" OPERATOR_TIER_B=/nonexistent git -C "$T/topic" push -q origin topic 2>&1); r=$?
  [ "$r" -eq 0 ] || { echo "FAIL 8c push from the linked worktree failed: rc=$r $out" >&2; rc=1; }
  got=$(git -C "$T/topic" rev-parse HEAD)
  [ "$got" = "$want" ] || { echo "FAIL 8d the push moved the worktree's branch: $want -> $got" >&2; rc=1; }
  [ "$(git -C "$T/work" rev-parse topic)" = "$want" ] || { echo "FAIL 8e the push moved the branch another way" >&2; rc=1; }
  [ "$(git -C "$T/work" config --get core.bare || echo false)" != "true" ] || {
    echo "FAIL 8f the push turned the repository bare" >&2; rc=1
  }
  { [ -f "$T/sentinel" ] && grep -qx 'GIT_DIR=<unset>' "$T/sentinel"; } || {
    echo "FAIL 8g the push gate handed its repository to what it ran: $(cat "$T/sentinel" 2>/dev/null)" >&2
    rc=1
  }
  git -C "$T/work" worktree remove --force "$T/topic" 2>/dev/null

  if [ "$rc" -eq 0 ]; then
    echo "$label: OK (install, identity, keep-list, symlink, commit-msg, tier-a, syntax-svg, pre-push, linked-worktree-push)"
  else
    echo "$label: FAIL" >&2
  fi
  exit "$rc"
}

case "${1:-}" in
  --selftest) selftest ;;
  --first-level) selftest --first-level ;;
esac

cfg_id=0
for arg in "$@"; do
  case "$arg" in
    --configure-identity) cfg_id=1 ;;
    -h|--help)
      sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "setup-hooks: unknown argument '$arg' (usage: scripts/setup-hooks.sh [--configure-identity | --selftest])" >&2
      exit 2
      ;;
  esac
done

if [ ! -e "$ROOT/.git" ]; then
  echo "setup-hooks: VOID, $ROOT has no .git directory" >&2
  exit 2
fi

for h in pre-commit commit-msg pre-push; do
  if [ ! -f "$ROOT/.githooks/$h" ]; then
    echo "setup-hooks: VOID, missing $ROOT/.githooks/$h" >&2
    exit 2
  fi
  chmod +x "$ROOT/.githooks/$h"
done

git -C "$ROOT" config core.hooksPath .githooks || exit 2

# Remove any legacy untracked .git/hooks/pre-push now folded into tracked .githooks/pre-push
git_dir=$(git -C "$ROOT" rev-parse --git-dir 2>/dev/null || echo "$ROOT/.git")
case "$git_dir" in
  /*) ;;
  *) git_dir="$ROOT/$git_dir" ;;
esac
if [ -f "$git_dir/hooks/pre-push" ]; then
  rm -f "$git_dir/hooks/pre-push"
fi

if [ "$cfg_id" -eq 1 ]; then
  git -C "$ROOT" config user.name "$WANT_NAME"
  git -C "$ROOT" config user.email "$WANT_EMAIL"
  git -C "$ROOT" config commit.gpgsign false
  git -C "$ROOT" config tag.gpgSign false
fi

cur_name=$(git -C "$ROOT" config --get user.name 2>/dev/null || true)
cur_email=$(git -C "$ROOT" config --get user.email 2>/dev/null || true)
echo "setup-hooks: core.hooksPath=.githooks (pre-commit, commit-msg, pre-push active)"
if [ "$cur_name <$cur_email>" != "$WANT_ID" ]; then
  echo "setup-hooks: note: repo identity is '$cur_name <$cur_email>'; run 'scripts/setup-hooks.sh --configure-identity' to set '$WANT_ID'"
fi
exit 0
