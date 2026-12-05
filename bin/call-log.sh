#!/usr/bin/env bash
# call-log -- a hash-committed call log. Each row records only hashes of argv, stdout
# and stderr, plus the exit code, optional key fields and a link to the previous row,
# so editing any row breaks every later one. Payloads are never stored. A receipt cites
# a call id, and verify and bind show the machinery ran it.
#
# Key fields (v2) are how the engine files a check result: `record <label> --key row=<id>
# --key commit=<sha> --key arm=<sha> -- cmd...`, so a result is keyed by row id, commit
# and arm ruling hash and a re-run under a new key never matches a stored one. Rows are
# schema v2: ts id label keys argv_h out_h err_h rc prev row_sha, ten columns.
#
# A same-user process can rewrite the whole log and its chain, so this detects edits
# and doesn't prevent them. Cutting rows off the end can't be detected at all without an
# outside anchor. The append holds an exclusive flock, so parallel writers chain instead
# of racing; a writer that can't take the lock in 30 s is rc 3.
#
# usage:
#   call-log.sh record <label> [--key k=v]... -- <cmd...>   run and commit (prints call_id). Exits with
#                                                           the command's code, and no id on stdout means no row
#   call-log.sh verify                        chain integrity check (rc0)
#   call-log.sh bind <call_id>                rc0 if the id exists and the chain holds
#   call-log.sh show <call_id>                the row (hashes only)
#   call-log.sh --selftest
# env: CALL_LOG_FILE (default $OPERATOR_HOME/call-log.tsv)
# exit: 0 ok, 1 verify or bind failed, 2 usage, 3 lock busy
set -uo pipefail
PATH=/usr/bin:/bin:$PATH

HERE=$(cd -- "$(dirname -- "$(readlink -f -- "$0")")" && pwd)
ROOT=$(cd -- "$HERE/.." && pwd)
. "$ROOT/bin/lib/paths"
LOG="${CALL_LOG_FILE:-$OPERATOR_HOME/call-log.tsv}"

sha() { sha256sum | cut -d' ' -f1; }

_last_sha() { tail -1 "$LOG" 2>/dev/null | awk -F'\t' '{print $NF}'; }

# True when the log has bytes and its last one is not a newline. The byte is
# read as a number, never through command substitution: `$(tail -c 1)` drops a
# NUL byte, so a log ending in 0x00 would pass and the next row would be glued
# onto the half row (hygiene H2c).
_unterminated() { # LOG
  local last
  [ -s "$1" ] || return 1
  last=$(tail -c 1 "$1" | od -An -tu1 | tr -d ' \n')
  [ "$last" != 10 ]
}

cmd_record() { # label, then --key k=v pairs, then --, then argv
  [ $# -ge 1 ] || { echo 'usage: call-log.sh record <label> [--key k=v]... -- <cmd...>' >&2; return 2; }
  local label="$1" keys="" k kv; shift
  while [ "${1:-}" = --key ]; do
    kv=$2; shift 2
    k=${kv%%=*}
    local val=${kv#*=}
    [[ $k =~ ^[a-z][a-z0-9_]{0,30}$ && $kv == *=* && $val =~ ^[A-Za-z0-9._-]{0,199}$ ]] \
      || { echo "call-log: a key pair must be name=value, name [a-z][a-z0-9_]*, value letters digits . _ - only: $kv" >&2; return 2; }
    keys+="${keys:+,}$kv"
  done
  [ $# -ge 2 ] && [ "$1" = "--" ] || { echo 'usage: call-log.sh record <label> [--key k=v]... -- <cmd...>' >&2; return 2; }
  shift
  case "$label" in *[[:cntrl:]]*) echo "call-log: a label can't hold control characters" >&2; return 2 ;; esac
  local rc id prev rowdir ts row   # out and err stay global: the EXIT trap outlives this function
  rowdir=$(dirname -- "$LOG"); mkdir -p "$rowdir"
  (umask 077; : >>"$LOG") 2>/dev/null || { echo "call-log: can't write $LOG, command not run" >&2; return 2; }
  # Fast pre-check before running the command: an already-unterminated log refuses
  # with no side effect (M2-F29). The locked check below stays the authority, since
  # another writer can crash mid-row between the two (M3-F28).
  [ -s "$LOG" ] && _unterminated "$LOG" \
    && { echo "call-log: the log's last row has no newline, refusing to glue a row onto it, command not run" >&2; return 2; }
  out=$(mktemp) || return 2; err=$(mktemp) || { rm -f -- "$out"; return 2; }
  # INT, TERM and HUP end the record through the EXIT trap below, so a killed record
  # leaves no payload temp behind: exit is the conventional code for each (M3-F29)
  trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP
  trap 'rm -f -- "${out:-}" "${err:-}"' EXIT
  ( exec -- "$@" ) >"$out" 2>"$err"; rc=$?
  local argv_h out_h err_h
  argv_h=$(printf '%s\0' "$@" | sha)
  out_h=$(sha <"$out"); err_h=$(sha <"$err")
  [ -n "$keys" ] || keys=-
  # The read-append pair runs under one exclusive lock, so parallel records chain.
  exec 9>>"$LOG" || { echo "call-log: can't open $LOG, command rc=$rc" >&2; return 2; }
  if ! flock -w 30 9; then echo "call-log: the log is locked after 30 s, command rc=$rc" >&2; exec 9>&-; return 3; fi
  if [ -s "$LOG" ] && _unterminated "$LOG"; then
    echo "call-log: the log's last row has no newline, refusing to glue a row onto it, command rc=$rc" >&2; exec 9>&-; return 2
  fi
  prev=$(tail -1 "$LOG" 2>/dev/null | awk -F'\t' '{print $NF}')
  id="c$(date -u +%Y%m%dT%H%M%SZ)-$RANDOM"
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)   # once: a second boundary between two calls broke the row hash
  row=$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' "$ts" "$id" "$label" "$keys" "$argv_h" "$out_h" "$err_h" "$rc" "$prev")
  # the row hash binds the run's token when one is set: a jailed worker that
  # somehow reached the log path still can't forge a row that verifies
  if [ -n "${CALL_LOG_TOKEN:-}" ]; then
    rh=$(printf '%s' "$row" | openssl dgst -sha256 -hmac "$CALL_LOG_TOKEN" | awk '{print $NF}')
  else
    rh=$(printf '%s' "$row" | sha)
  fi
  printf '%s\t%s\n' "$row" "$rh" >&9 || { echo "call-log: could not write $LOG, command rc=$rc" >&2; exec 9>&-; return 2; }
  exec 9>&-
  echo "$id"
  return "$rc"
}

cmd_verify() { # recompute every row hash; each row's row_sha must match and chain
  # TAB is IFS whitespace, so `read` would collapse the empty prev
  # field of a first row. Split on unit-separator (non-whitespace) instead.
  local ts id label keys ah oh eh rc prev rh line=0 bad=0 last="" fields raw
  [ -f "$LOG" ] && [ -r "$LOG" ] || { echo "call-log: no log to verify: $LOG" >&2; return 1; }
  exec 8<"$LOG"
  flock -s 8
  while IFS= read -r raw <&8 || [ -n "$raw" ]; do
    fields=$(printf '%s' "$raw" | tr '\t' '\037')
    IFS=$'\037' read -r ts id label keys ah oh eh rc prev rh <<<"$fields"
    line=$((line+1))
    _rowp=$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' "$ts" "$id" "$label" "$keys" "$ah" "$oh" "$eh" "$rc" "$prev")
    _plain=$(printf '%s' "$_rowp" | sha)
    _ok=0
    [ "$rh" = "$_plain" ] && {
      if [ -n "${CALL_LOG_TOKEN:-}" ]; then
        echo "call-log: row $line is a PLAIN row in a token run (forged or pre-token)" >&2; bad=1
      else
        _ok=1
      fi
    }
    if [ "$_ok" = 0 ] && [ -n "${CALL_LOG_TOKEN:-}" ]; then
      _hmac=$(printf '%s' "$_rowp" | openssl dgst -sha256 -hmac "$CALL_LOG_TOKEN" | awk '{print $NF}')
      [ "$rh" = "$_hmac" ] || { echo "call-log: row $line hash mismatch" >&2; bad=1; }
    elif [ "$_ok" = 0 ]; then
      echo "call-log: row $line hash mismatch" >&2; bad=1
    fi
    [ "$prev" != "$last" ] \
      && { echo "call-log: row $line chain break (prev=$prev want=$last)" >&2; bad=1; }
    last="$rh"
  done
  exec 8<&-
  return "$bad"
}

_row() { ID="$1" awk -F'\t' '$2==ENVIRON["ID"]{print; exit}' "$LOG"; }

cmd_bind() {
  cmd_verify || return 1
  [ -n "$(_row "$1")" ] || { echo "call-log: no such call id: $1" >&2; return 1; }
}

selftest() {
  local rc=0 id1 id2 id3 id4
  # tmp is global, because the EXIT trap outlives this function
  tmp=$(mktemp -d) || exit 2
  trap 'rm -rf "${tmp:?}"' EXIT
  export CALL_LOG_FILE="$tmp/call.tsv"
  LOG="$CALL_LOG_FILE"
  self=$(readlink -f "$0")
  TMPDIR_PROBE="$tmp/tmpd"; mkdir -p "$TMPDIR_PROBE"; recordtmp() { TMPDIR="$TMPDIR_PROBE" "$self" "$@"; }
  # A record, show and bind. The row holds the real output hash and exit code.
  id1=$(recordtmp record test-label -- /bin/echo hello) || rc=1
  [ "$(cmd_show "$id1" | cut -f6)" = "$(echo hello | sha)" ] || { echo "A: output hash"; rc=1; }
  [ "$(cmd_show "$id1" | cut -f8)" = 0 ] || { echo "A: exit code"; rc=1; }
  cmd_bind "$id1" || { echo "A: bind"; rc=1; }
  [ "$(cmd_show "$id1" | cut -f3)" = test-label ] || { echo "A: label"; rc=1; }
  [ "$(cmd_show "$id1" | cut -f5)" = "$(printf '%s\0' /bin/echo hello | sha)" ] || { echo "A: argv hash"; rc=1; }
  [ "$(cmd_show "$id1" | cut -f7)" = "$(: | sha)" ] || { echo "A: stderr hash"; rc=1; }
  [ "$(cmd_show "$id1" | cut -f4)" = "-" ] || { echo "A: no keys reads as -"; rc=1; }
  [ "$(ls -A "$TMPDIR_PROBE" | wc -l)" = 0 ] || { echo "A: payload temp left behind"; rc=1; }
  # B a failing command is recorded with its exit code, and the chain still verifies
  id2=$("$self" record test-label -- /bin/false) && { echo "B: record hid the command's failure"; rc=1; }
  [ "$(cmd_show "$id2" | cut -f8)" = 1 ] || { echo "B: exit code"; rc=1; }
  cmd_verify || { echo "B: verify"; rc=1; }
  # C rows with the same command get different ids
  [ "$id1" != "$id2" ] || { echo "C: ids collide"; rc=1; }
  # D a fabricated id is refused on a log that verifies, so only the id check can refuse it
  cmd_bind "c-nope" 2>/dev/null && { echo "D: fabricated id passed"; rc=1; }
  # E a chain break is caught: dropping a middle row leaves each row's own hash intact
  id3=$("$self" record test-label -- /bin/echo third) || rc=1
  cp "$LOG" "$tmp/good.tsv"
  sed -i '2d' "$LOG"
  cmd_verify 2>/dev/null && { echo "E: chain break undetected"; rc=1; }
  # F an edited row is caught, and bind refuses on a log that doesn't verify
  cp "$tmp/good.tsv" "$LOG"
  sed -i '1s/\t[0-9a-f]\{64\}\t/\t0000000000000000000000000000000000000000000000000000000000000000\t/' "$LOG"
  cmd_verify 2>/dev/null && { echo "F: edit undetected"; rc=1; }
  cmd_bind "$id3" 2>/dev/null && { echo "F: bind passed on a broken log"; rc=1; }
  # F2 a forged last row with no newline, a deleted first row and a missing log all fail
  cp "$tmp/good.tsv" "$LOG"; printf 'x\tc-forged\tl\t0\t0\t0\t0\t0\t0' >> "$LOG"
  cmd_verify 2>/dev/null && { echo "F2: unterminated row passed"; rc=1; }
  cp "$tmp/good.tsv" "$LOG"; sed -i '1d' "$LOG"
  cmd_verify 2>/dev/null && { echo "F2: deleted first row passed"; rc=1; }
  rm -f "$LOG"
  cmd_verify 2>/dev/null && { echo "F2: missing log verified"; rc=1; }
  # F3 a control character in a label can't poison the log, and a command with no argv is usage
  "$self" record "$(printf 'a\tb')" -- /bin/true >/dev/null 2>&1; [ $? = 2 ] || { echo "F3: tab in a label"; rc=1; }
  "$self" record lbl -- >/dev/null 2>&1; [ $? = 2 ] || { echo "F3: record with no command"; rc=1; }
  "$self" bind >/dev/null 2>&1; [ $? = 2 ] || { echo "F3: bind with no id"; rc=1; }
  "$self" show >/dev/null 2>&1; [ $? = 2 ] || { echo "F3: show with no id"; rc=1; }
  # F4 a row that can't be written is rc 2, so no receipt cites a row that doesn't exist;
  # the preflight's own sentence names the log (the newline check must not stand in for it)
  mkdir -p "$tmp/adir"; CALL_LOG_FILE="$tmp/adir" "$self" record lbl -- touch "$tmp/ran" >/dev/null 2>"$tmp/f4err"; f4rc=$?
  { [ "$f4rc" = 2 ] && [ ! -e "$tmp/ran" ] && grep -q "can't write" "$tmp/f4err"; } || { echo "F4: unwritable log, the command ran anyway, or the wrong refusal (rc=$f4rc err=$(cat "$tmp/f4err"))"; rc=1; }
  CALL_LOG_FILE="$tmp/gone.tsv" "$self" record lbl -- sh -c 'rm -f "$CALL_LOG_FILE"; mkdir "$CALL_LOG_FILE"' >/dev/null 2>&1; [ $? = 2 ] || { echo "F4: the command broke the log"; rc=1; }
  # F5 a builtin isn't a command, so no word can skip the row. The default path is used and created.
  [ "$("$self" record lbl -- return 0)" != "" ] || { echo "F5: return skipped the row"; rc=1; }
  # and no word is read as an assignment: that would be a row saying rc 0 for a command that never ran
  "$self" record lbl -- FOO=bar >/dev/null 2>&1; [ $? = 127 ] || { echo "F5: an assignment read as a command that passed"; rc=1; }
  "$self" record lbl -- -a x >/dev/null 2>&1; [ $? = 127 ] || { echo "F5: a leading dash read as an option"; rc=1; }
  mkdir -p "$tmp/a=b"; printf '#!/bin/sh\ntouch "$1"\n' > "$tmp/a=b/tool"; chmod +x "$tmp/a=b/tool"
  "$self" record lbl -- "$tmp/a=b/tool" "$tmp/ran2" >/dev/null 2>&1; [ -e "$tmp/ran2" ] || { echo "F5: a path holding = didn't run"; rc=1; }
  env -u CALL_LOG_FILE OPERATOR_HOME="$tmp/fresh/deep" "$self" record lbl -- /bin/true >/dev/null; [ -s "$tmp/fresh/deep/call-log.tsv" ] || { echo "F5: default path"; rc=1; }
  # F6 an unknown id and a bad verb, and an id spelled with an escape, are refused
  "$self" show c-nope >/dev/null 2>&1; [ $? = 1 ] || { echo "F6: show of an unknown id"; rc=1; }
  "$self" nosuch >/dev/null 2>&1; [ $? = 2 ] || { echo "F6: bad verb"; rc=1; }
  mkdir -p "$tmp/vdir"; verr=$(CALL_LOG_FILE="$tmp/vdir" "$self" verify 2>&1 >/dev/null); { [ $? = 1 ] && printf '%s' "$verr" | grep -q 'no log to verify'; } || { echo "F6: verify on a directory: $verr"; rc=1; }
  # H key pairs ride the row in order, a malformed pair is refused before the command runs, and v1 rows fail
  id5=$(recordtmp record test-label --key row=tests.frozen --key commit=0123abc --key arm=deadbee -- /bin/echo keyed) || rc=1
  [ "$(cmd_show "$id5" | cut -f4)" = "row=tests.frozen,commit=0123abc,arm=deadbee" ] || { echo "H: keys"; rc=1; }
  recordtmp record test-label --key row -- /bin/true >/dev/null 2>&1; [ $? = 2 ] || { echo "H: a pair without ="; rc=1; }
  recordtmp record test-label --key Row=x -- /bin/true >/dev/null 2>&1; [ $? = 2 ] || { echo "H: an uppercase name"; rc=1; }
  recordtmp record test-label --key "row=$(printf 'a\tb')" -- /bin/true >/dev/null 2>&1; [ $? = 2 ] || { echo "H: a control character"; rc=1; }
  [ -e "$TMPDIR_PROBE/ran" ] || true; recordtmp record test-label --key row=x -- touch "$TMPDIR_PROBE/ran" >/dev/null 2>&1; r=$?
  { [ "$r" = 0 ] && [ -e "$TMPDIR_PROBE/ran" ]; } || { echo "H: a refused key never ran its command, or a good one didn't run (rc=$r)"; rc=1; }
  cmd_verify || { echo "H: verify with keys"; rc=1; }
  cp "$LOG" "$tmp/v2.tsv"; printf 'x\tc-old\tl\t%s\t%s\t%s\t0\t%s\t%s' "$(printf x | sha)" "$(printf x | sha)" "$(printf x | sha)" "$(printf x | sha)" "$(printf x | sha)" >> "$LOG"
  cmd_verify 2>/dev/null && { echo "H: a v1 row passed as v2"; rc=1; }
  cp "$tmp/v2.tsv" "$LOG"
  # H2 an unterminated tail row refuses a new record, so no id ever cites a glued row
  cp "$LOG" "$tmp/term.tsv"; printf 'x' >> "$LOG"
  recordtmp record test-label -- /bin/true >/dev/null 2>&1; [ $? = 2 ] || { echo "H2: appended onto an unterminated log"; rc=1; }
  cp "$tmp/term.tsv" "$LOG"
  # I parallel records chain under the lock instead of racing
  PLOG=$tmp/par.tsv; export CALL_LOG_FILE="$PLOG"; LOG="$PLOG"; : >"$LOG"
  for i in 1 2 3 4 5 6 7 8; do "$self" record par -- /bin/echo "$i" >/dev/null & done; wait
  [ "$(grep -c . "$LOG")" = 8 ] || { echo "I: parallel rows lost"; rc=1; }
  cmd_verify || { echo "I: parallel chain"; rc=1; }
  export CALL_LOG_FILE="$tmp/call.tsv"; LOG="$CALL_LOG_FILE"
  # G a citation of a reset log's old row is refused, and an empty log binds nothing
  : >"$LOG"
  cmd_bind "$id1" 2>/dev/null && { echo "G: bind on an empty log"; rc=1; }
  id4=$("$self" record test-label -- /bin/echo fresh)
  cmd_bind "$id1" 2>/dev/null && { echo "G: stale id passed"; rc=1; }
  cmd_bind "\\143${id4#c}" 2>/dev/null && { echo "G: an escaped id passed"; rc=1; }
  # H the token law: rows HMAC-bind the run's token; a plain row in a token
  # run names itself forged, and a token row verifies
  tlog=$tmp/token.tsv; export CALL_LOG_FILE=$tlog CALL_LOG_TOKEN=run-secret-1
  LOG=$tlog
  "$self" record tok-label -- /bin/echo tok >/dev/null 2>&1 || { echo "H: token record" >&2; rc=1; }
  cmd_verify >/dev/null 2>&1 || { echo "H: token row verifies" >&2; rc=1; }
  # a correctly-CHAINED plain row (recorded with no token into a copy):
  # in a token run it must name itself and fail
  cp "$tlog" "$tmp/plain-copy.tsv"
  LOG="$tmp/plain-copy.tsv"
  export CALL_LOG_FILE="$tmp/plain-copy.tsv"
  unset CALL_LOG_TOKEN
  "$self" record plain-label -- /bin/echo p >/dev/null 2>&1 || { echo "H: plain record into the copy" >&2; rc=1; }
  export CALL_LOG_TOKEN=run-secret-1
  LOG="$tmp/plain-copy.tsv"
  vout=$(cmd_verify 2>&1; echo "rc=$?")
  printf '%s' "$vout" | grep -q "PLAIN row in a token run" \
    || { echo "H: a plain row in a token run passed ($vout)" >&2; rc=1; }
  cmd_verify >/dev/null 2>&1 && { echo "H: the plain copy verified under a token" >&2; rc=1; }
  LOG="$tlog"
  # without the token those rows CANNOT verify -- the binding is the point
  unset CALL_LOG_TOKEN
  cmd_verify >/dev/null 2>&1 && { echo "H: token rows verified with no token" >&2; rc=1; }
  # H2 the WRONG token names the mismatch: a row HMAC-bound to one secret
  # must not quietly pass under another
  export CALL_LOG_TOKEN=run-secret-2
  vout2=$(cmd_verify 2>&1; echo "rc=$?")
  printf '%s' "$vout2" | grep -q "hash mismatch" \
    || { echo "H2: a row bound to another token passed ($vout2)" >&2; rc=1; }
  cmd_verify >/dev/null 2>&1 && { echo "H2: the wrong token verified" >&2; rc=1; }
  unset CALL_LOG_TOKEN CALL_LOG_FILE
  # J the last-row check runs under the lock (the M3 verification's F28): a helper
  # holds the lock and writes a row with no newline while a second writer waits on
  # it; the waiter refuses with the same sentence and the log holds what the helper
  # wrote and nothing of the waiter's. The waiter's command is its signal that it is
  # about to take the lock: it runs before the lock under either law, so no arm
  # waits on a clock.
  jdir=$tmp/j; mkdir -p "$jdir"
  jlog=$tmp/j.tsv; export CALL_LOG_FILE="$jlog"; LOG="$jlog"
  "$self" record first -- /bin/echo one >/dev/null || rc=1
  cp "$LOG" "$jdir/seed.tsv"
  printf 'half-row-with-no-newline' >> "$jdir/seed.tsv"
  jstop=$jdir/stop; jheld=$jdir/held; jran=$jdir/ran
  # an interrupted selftest still writes every helper's stop file: no arm can leave
  # a helper looping (COMMON.md, the 2026-11-30 incident); the stop files live under
  # tmp, so they are written before it goes
  trap '{ [ -n "${jstop:-}" ] && : > "$jstop"; [ -n "${kstop:-}" ] && : > "$kstop"; rm -rf "${tmp:?}"; } 2>/dev/null' EXIT
  cat > "$jdir/helper.sh" <<'HELPER'
#!/bin/bash
# hold the log's lock, wait for the writer to reach it, write half a row, let go
set -u
log=$1 held=$2 ran=$3 stop=$4
exec 9>>"$log" || exit 2
flock -w 30 9 || exit 3
: > "$held"
i=0; while [ ! -e "$ran" ] && [ ! -e "$stop" ]; do
  i=$((i+1)); [ "$i" -gt 4000 ] && break; sleep 0.005
done
printf 'half-row-with-no-newline' >&9
exec 9>&-
HELPER
  chmod +x "$jdir/helper.sh"
  "$jdir/helper.sh" "$jlog" "$jheld" "$jran" "$jstop" &
  jhelper=$!
  i=0; while [ ! -e "$jheld" ]; do i=$((i+1)); [ "$i" -gt 4000 ] && break; sleep 0.005; done
  jerr=$("$self" record second -- touch "$jran" 2>&1 >/dev/null); jrc=$?
  : > "$jstop"                     # the helper's stop file: written whatever this arm decides
  wait "$jhelper" 2>/dev/null
  { [ "$jrc" = 2 ] && printf '%s' "$jerr" | grep -q "no newline" && [ "$(sha <"$LOG")" = "$(sha <"$jdir/seed.tsv")" ]; } \
    || { echo "J: a writer past the check did not refuse a half row (rc=$jrc err=$jerr log=[$(tail -c 40 "$LOG")])"; rc=1; }
  cp "$jdir/seed.tsv" "$LOG"
  # K a record ended by INT, TERM or HUP ends through the EXIT trap (the M3
  # verification's F29): no row, no payload temp under TMPDIR, the conventional code.
  # Job control, because a non-interactive shell's background job inherits INT ignored.
  kdir=$tmp/k; mkdir -p "$kdir"
  klog=$tmp/k.tsv; export CALL_LOG_FILE="$klog"; LOG="$klog"
  "$self" record first -- /bin/echo one >/dev/null || rc=1
  krows=$(grep -c . "$klog")
  kstop=$kdir/stop
  cat > "$kdir/wait.sh" <<'WAIT'
#!/bin/sh
touch "$1"
i=0; while [ ! -e "$2" ]; do i=$((i+1)); [ "$i" -gt 6000 ] && break; sleep 0.005; done
WAIT
  for sig in INT TERM HUP; do
    case "$sig" in INT) want=130 ;; TERM) want=143 ;; HUP) want=129 ;; esac
    kprobe=$kdir/probe-$sig; rm -rf "$kprobe"; mkdir -p "$kprobe"
    rm -f "$kdir/ran-$sig" "$kstop"
    set -m
    TMPDIR="$kprobe" "$self" record "sig-$sig" -- /bin/sh "$kdir/wait.sh" "$kdir/ran-$sig" "$kstop" >/dev/null 2>&1 &
    kpid=$!
    set +m
    i=0; while [ ! -e "$kdir/ran-$sig" ]; do i=$((i+1)); [ "$i" -gt 4000 ] && break; sleep 0.005; done
    kill -"$sig" "$kpid" 2>/dev/null
    : > "$kstop"                   # the recorded command can always die
    wait "$kpid" 2>/dev/null; krc=$?
    kleft=$(find "$kprobe" -mindepth 1 -maxdepth 1 | wc -l)
    knew=$(grep -c . "$klog")
    { [ "$krc" = "$want" ] && [ "$kleft" = 0 ] && [ "$knew" = "$krows" ]; } \
      || { echo "K: $sig left rc=$krc (want $want), $kleft payload temp(s), rows $krows->$knew"; rc=1; }
  done
  # L fast pre-check before running the command, and fd 9 closed on every failure
  # return (the M2 verification's F29): a corrupt log refuses before any side effect,
  # and an in-process cmd_record failing on lock or corrupt log leaves no fd 9 open
  ldir=$tmp/l; mkdir -p "$ldir"
  llog=$tmp/l.tsv; export CALL_LOG_FILE="$llog"; LOG="$llog"
  printf 'half-row-no-newline' > "$llog"
  lerr=$("$self" record pre -- touch "$ldir/sent-bad" 2>&1 >/dev/null); lrc=$?
  { [ "$lrc" = 2 ] && [ ! -e "$ldir/sent-bad" ] \
      && printf '%s' "$lerr" | grep -q "no newline" \
      && printf '%s' "$lerr" | grep -q "command not run"; } \
    || { echo "L1: corrupt log ran command or wrong message (rc=$lrc sent=$([ -e "$ldir/sent-bad" ] && echo 1 || echo 0) err=$lerr)"; rc=1; }
  : > "$llog"
  "$self" record pre-ok -- touch "$ldir/sent-ok" >/dev/null 2>&1; lrc=$?
  { [ "$lrc" = 0 ] && [ -e "$ldir/sent-ok" ]; } \
    || { echo "L1: sound log did not run command (rc=$lrc)"; rc=1; }
  # L1b: a log whose last byte is NUL is unterminated too. Read through
  # $(tail -c 1) the byte vanishes and the command would run (hygiene H2c).
  "$self" record nul-seed -- /bin/true >/dev/null || rc=1
  printf '\0' >> "$llog"
  lerr=$("$self" record pre -- touch "$ldir/sent-nul" 2>&1 >/dev/null); lrc=$?
  { [ "$lrc" = 2 ] && [ ! -e "$ldir/sent-nul" ] \
      && printf '%s' "$lerr" | grep -q "no newline" \
      && printf '%s' "$lerr" | grep -q "command not run"; } \
    || { echo "L1b: NUL-ended log ran command or wrong message (rc=$lrc sent=$([ -e "$ldir/sent-nul" ] && echo 1 || echo 0) err=$lerr)"; rc=1; }
  # L1c: record with no label answers its usage instead of dying on set -u
  env -u CALL_LOG_FILE "$self" record >"$ldir/o4" 2>"$ldir/e4"; lrc=$?
  { [ "$lrc" = 2 ] && grep -q "usage: call-log.sh record" "$ldir/e4"; } \
    || { echo "L1c: record with no label (rc=$lrc err=$(cat "$ldir/e4" 2>/dev/null))"; rc=1; }
  : > "$llog"
  # L2a: in-process cmd_record failing on flock returns 3 and closes fd 9
  (
    exec 7>>"$llog"
    flock -x 7
    (
      exec 7>&-
      flock() { command flock -n 9; }
      cmd_record fd-lock -- /bin/true >"$ldir/o1" 2>"$ldir/e1"; frc=$?
      [ "$frc" = 3 ] || exit 11
      { true >&9; } 2>/dev/null && exit 12
      [ -e "/proc/$BASHPID/fd/9" ] && exit 13
      exit 0
    ); sub=$?
    exec 7>&-
    exit "$sub"
  ); lrc=$?
  [ "$lrc" = 0 ] || { echo "L2a: lock-busy cmd_record left fd 9 open or wrong rc (sub=$lrc err=$(cat "$ldir/e1" 2>/dev/null))"; rc=1; }
  # L2b: in-process cmd_record failing on locked corrupt-log check returns 2, names
  # command rc, closes fd 9 and releases the lock
  : > "$llog"
  "$self" record seed -- /bin/true >/dev/null || rc=1
  cat > "$ldir/half.sh" <<'HALF'
#!/bin/sh
printf half >> "$1"
HALF
  (
    cmd_record fd-corrupt -- /bin/sh "$ldir/half.sh" "$llog" >"$ldir/o2" 2>"$ldir/e2"; crc=$?
    [ "$crc" = 2 ] || exit 21
    grep -q "no newline" "$ldir/e2" || exit 22
    grep -q "command rc=0" "$ldir/e2" || exit 23
    { true >&9; } 2>/dev/null && exit 24
    [ -e "/proc/$BASHPID/fd/9" ] && exit 25
    exec 9>>"$llog" && flock -n 9 || exit 26
    exec 9>&-
    exit 0
  ); lrc=$?
  [ "$lrc" = 0 ] || { echo "L2b: corrupt-log cmd_record left fd 9 open/locked or wrong rc (sub=$lrc err=$(cat "$ldir/e2" 2>/dev/null))"; rc=1; }
  # L2d: in-process cmd_record failing on the locked NUL check returns 2 and writes
  # no row: the recorded command leaves a half row ending in NUL after the pre-check
  # passed, and the locked check must see it (hygiene H2c)
  : > "$llog"
  cat > "$ldir/halfnul.sh" <<'HALFNUL'
#!/bin/sh
printf 'half-row-with-no-newline' >> "$1"
printf '\0' >> "$1"
HALFNUL
  (
    cmd_record fd-corrupt-nul -- /bin/sh "$ldir/halfnul.sh" "$llog" >"$ldir/o5" 2>"$ldir/e5"; nrc=$?
    [ "$nrc" = 2 ] || exit 41
    grep -q "no newline" "$ldir/e5" || exit 42
    grep -q "command rc=0" "$ldir/e5" || exit 43
    [ "$(wc -c <"$llog")" = 25 ] || exit 44
    { true >&9; } 2>/dev/null && exit 45
    exit 0
  ); lrc=$?
  [ "$lrc" = 0 ] || { echo "L2d: NUL-ended log cmd_record wrong rc, wrote a row or left fd 9 (sub=$lrc size=$(wc -c <"$llog") err=$(cat "$ldir/e5" 2>/dev/null))"; rc=1; }
  # L2c: in-process cmd_record failing on the row write returns 2, names command rc,
  # closes fd 9 and releases the lock (hygiene H2b part B): reopen fd 9 read-only
  # under a real exclusive flock so printf >&9 hits a real write failure
  : > "$llog"
  (
    flock() { exec 9<"$LOG" && command flock -x 9; }
    cmd_record fd-writefail -- /bin/true >"$ldir/o3" 2>"$ldir/e3"; wrc=$?
    [ "$wrc" = 2 ] || exit 31
    grep -q "could not write" "$ldir/e3" || exit 32
    grep -q "command rc=0" "$ldir/e3" || exit 33
    { true <&9; } 2>/dev/null && exit 34
    [ -e "/proc/$BASHPID/fd/9" ] && exit 35
    exec 8>>"$llog" && command flock -n 8 || exit 36
    exec 8>&-
    exit 0
  ); lrc=$?
  [ "$lrc" = 0 ] || { echo "L2c: writefail cmd_record left fd 9 open/locked or wrong rc (sub=$lrc err=$(cat "$ldir/e3" 2>/dev/null))"; rc=1; }
  unset CALL_LOG_FILE
  if [ "$rc" -eq 0 ]; then
    echo "selftest: OK (record, exit code, ids, fabricated, chain break, edit, stale, keys, unterm, token, parallel, newline-under-lock, signals, fd9-close, unterm-precheck, unterm-nul)"
  else
    echo "selftest: FAIL (see above)" >&2
  fi
  return "$rc"
}

cmd_show() { local r; r=$(_row "$1"); [ -n "$r" ] || return 1; printf '%s\n' "$r"; }

case "${1:-}" in
  record) shift; cmd_record "$@" ;;
  verify) cmd_verify ;;
  bind|show) [ $# -ge 2 ] || { echo "usage: call-log.sh $1 <call_id>" >&2; exit 2; }; "cmd_$1" "$2" ;;
  --selftest) selftest; exit $? ;;
  *) sed -n '2,/^set -/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
