#!/usr/bin/env python3
"""reach -- a seat's network, from the charter the owner signed.

A charter's [reach] is the network policy of a program (docs/charter.md): a
profile (closed, dev or research), extra hosts to allow, hosts to deny, pins,
and the declared rule: how many hosts may be declared for a while
(declared_max) and for how long (declared_ttl). A seat asks for its share
with `network = ["pypi.org", ...]` in team.toml, and the charter bounds it: a
host the charter does not cover refuses where the team loads, `*` is the
charter's whole reach and never more, and a deny beats every allow: a plain
name on the deny list denies that host and every subdomain of it, a leading
dot the subdomains alone (denied(), the one law for validate, the policy
writer and net.allow). Without a charter a program is closed: no seat has a
network.

`reach.py allow <program-dir> --seat <seat> --host <host>` is net.allow, the
operator seat's verb (the manager inherits it): one host on 443 for one seat
that already holds a network grant, for declared_ttl seconds while fewer than
declared_max are live. Never a denied host, never a grant the seat lacks.
Every declaration is a row in the call log, and the log is the record: a
live one is a `net-allow` row read back under today's charter and team, and
rides the seat's next turn. <program>/runs/reach-declared.json is a cache of
the live ones, outside the signed closure, that grants nothing of its own.

`reach.py policy <program-dir> --seat <seat>` prints the egress policy the
seat's jail runs. bin/egress-proxy.py re-reads the policy file on every
connection. The proxy serves port 443; another port is a pin in the charter.

The read class is reach too (docs/charter.md): the charter's [reach].read
lists the host directories a seat may read, and check_read refuses a seat's
grant outside them (a listed directory, or one inside it).

usage: reach.py policy <program-dir> --seat <seat>
       reach.py allow <program-dir> --seat <seat> --host <host> [--by who]
       reach.py check <program-dir> --seat <seat>
       reach.py --selftest
exit: 0 ok, 1 refused or a finding, 2 usage or VOID, 3 the call log is locked
"""
import contextlib
import datetime
import fcntl
import hashlib
import hmac
import importlib.util
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bin"))
import environment as env_mod  # noqa: E402

PIN_RE = env_mod.PIN_RE

# a category is a list of hosts; a leading dot means its subdomains
CATEGORIES = {
    "registries": ("pypi.org", "files.pythonhosted.org"),
    "docs": ("github.com", ".githubusercontent.com"),
    "vcs": ("github.com",),
}
# `web` is not a list: any global address on 80 and 443
PROFILES = {"closed": (), "dev": ("registries", "docs", "vcs", "declared"),
            "research": ("registries", "docs", "vcs", "web", "declared")}
PROXY_PORT = 3129           # the egress face inside the jail
DEFAULT_TTL = 3600          # a declaration's life when the charter names none
AT_SKEW = 60                # seconds a row's `at` may differ from its stamp, or sit in the future
DECLARED_FILE = os.path.join("runs", "reach-declared.json")   # outside the signed closure
DECLARED_LOCK = ".reach-declared.lock"                        # the declarers' lock, beside the log
DECLARED_WAIT = 10            # seconds a declarer waits for the one before it: inside the 60 s the
                              # door's client waits for an answer, and past it a refusal names the fix


class Void(Exception):
    pass


class Refused(Exception):
    pass


class Finding(Exception):
    pass


class Locked(Exception):
    pass


def die(msg, code):
    print(f"reach: {msg}", file=sys.stderr)
    sys.exit(code)


def rule_matches(host, rule):
    """`*`, exact, or a leading-dot subdomain rule (subdomains only), as the proxy reads it."""
    return rule == "*" or host == rule or (rule.startswith(".") and host.endswith(rule))


def denied(reach, host):
    """Whether the charter's deny list covers this host. A plain name denies
    that host and every subdomain of it; a leading dot (the proxy's own form)
    denies the subdomains alone. The one law for validate, the policy writer
    and net.allow: the engine's halves don't get to disagree about it."""
    for d in reach["deny"]:
        d = d.lstrip("!")
        if rule_matches(host, d) or (not d.startswith(".") and rule_matches(host, "." + d)):
            return True
    return False


def deny_lines(reach):
    """The proxy's deny rules for the charter's list, in its own language: a
    plain name is two rules, the host and its subdomains; a dot is one."""
    lines = []
    for d in reach["deny"]:
        d = d.lstrip("!")
        lines.append(f"!{d}")
        if not d.startswith("."):
            lines.append(f"!.{d}")
    return lines


def reach_of(prog):
    """The charter's [reach] with its defaults. A program without a charter is closed.
    The charter is law only while it stands and parses (M2-F1 part 3): a charter with
    any finding -- past [standing].not_after, a malformed [reach].read entry, an
    unknown key -- refuses here, naming the first, so every door that reads the
    charter through this one (check_grant, check_read, policy, allow, declared_of)
    refuses with it. Without this, a charter whose date had passed still bound read
    directories and opened egress."""
    doc = env_mod.charter(prog)
    if doc is not None:
        bad = env_mod.charter_findings(doc, prog)
        if bad:
            raise Finding(f"{prog}/charter.toml: {bad[0]}"
                          + (f" (and {len(bad) - 1} more)" if len(bad) > 1 else ""))
    reach = doc.get("reach") if doc is not None and isinstance(doc.get("reach"), dict) else {}
    max_, ttl = reach.get("declared_max", 0), reach.get("declared_ttl", DEFAULT_TTL)
    return {"profile": reach.get("profile", "closed"),
            "allow": [h for h in reach.get("allow", []) if isinstance(h, str)],
            "deny": [h for h in reach.get("deny", []) if isinstance(h, str)],
            "pins": [p for p in reach.get("pins", []) if isinstance(p, str)],
            "read": [p for p in reach.get("read", []) if isinstance(p, str)],
            "declared_max": max_ if type(max_) is int and max_ > 0 else 0,
            "declared_ttl": ttl if type(ttl) is int and ttl > 0 else DEFAULT_TTL}


def profile_hosts(reach):
    """The hosts a profile's named categories cover (`web` is not a list)."""
    out = []
    for cat in PROFILES.get(reach["profile"], ()):
        for h in CATEGORIES.get(cat, ()):
            if h not in out:
                out.append(h)
    return out


def covers(reach, host):
    """(covered, why): whether the charter's reach covers this host."""
    if denied(reach, host):
        return False, f"{host} is on the charter's deny list"
    if "web" in PROFILES.get(reach["profile"], ()):
        return True, ""
    if any(rule_matches(host, r) for r in reach["allow"] + profile_hosts(reach)):
        return True, ""
    return False, (f"{host} is outside the charter's reach (profile {reach['profile']}, "
                   f"allowed: {', '.join(reach['allow']) or 'none'})")


def seat_hosts(hosts):
    """The seat's grant as bare hosts. A port other than 443 is a finding: the
    proxy serves 443, and another port is a pin in the charter, not a grant."""
    out = []
    for h in hosts:
        host, sep, port = h.rpartition(":")
        if sep and port.isdigit():
            if port != "443":
                raise Finding(f"network names {h!r} with a port other than 443: the egress proxy "
                              "serves 443 only; pin the port in the charter's [reach].pins instead")
            out.append(host)
        else:
            out.append(h)
    return out


def check_grant(prog, hosts):
    """Refuses a grant the charter doesn't cover. Finding names the fix."""
    reach = reach_of(prog)
    bare = seat_hosts(hosts)
    for h in bare:
        if h == "*":
            if reach["profile"] == "closed":
                raise Finding('network = ["*"] asks for the charter\'s whole reach and the charter is '
                              "closed (no profile): open a profile in [reach] (the owner signs), or "
                              "name the hosts")
            continue
        ok, why = covers(reach, h)
        if not ok:
            raise Finding(f"network: {why}; add the host to [reach].allow or widen the profile "
                          "(the owner signs), or drop it")


def check_read(prog, paths):
    """Refuses a read grant the charter doesn't cover (docs/charter.md, the read
    class): each directory is one the charter lists in [reach].read, or one inside
    it. Finding names the fix. An entry of that list is one clean absolute host
    directory or the charter is no law here: read_refusal says so (an empty entry
    made `p.startswith(r + "/")` true for every absolute path, M2-F1 part 3), and
    reach_of asks the charter's findings before this reads the list, so the one
    law has one home. A second loop here would be unreachable through every door."""
    listed = reach_of(prog)["read"]
    for p in paths:
        if not any(p == r or p.startswith(r + "/") for r in listed):
            raise Finding(f"read: {p!r} is outside the charter's read directories (listed: "
                          f"{', '.join(listed) or 'none'}); add it to [reach].read (the owner "
                          "signs), or drop it")


def policy(prog, hosts, seat=None):
    """The egress proxy's policy lines for one seat's jail. With a seat's name,
    its live declarations (allow) ride with their expiry."""
    reach = reach_of(prog)
    bare = seat_hosts(hosts)
    check_grant(prog, hosts)
    lines = ["# the boundary: the charter's reach, narrowed to this seat"]
    lines += deny_lines(reach)
    allowed = bare
    if "*" in bare:
        # the charter's whole reach: its categories and allow list, plus the
        # web when the profile has it. Never a bare star under a narrower profile
        allowed = sorted(set(reach["allow"]) | set(profile_hosts(reach)))
        if "web" in PROFILES.get(reach["profile"], ()):
            allowed.append("*")
    # the text says what the proxy does: a denied host is never also an allow line
    allowed = [h for h in allowed if h == "*" or not denied(reach, h)]
    lines += allowed
    for d in (declared_of(prog) if seat else []):
        if d["seat"] == seat:
            lines.append(f"{d['host']} until {d['until']}")
    allowed_set = set(allowed)
    lines += [f"pin {m.group(1)} {m.group(5)} {m.group(6)}" for p in reach["pins"]
              if env_mod.pin_ok(p) and (m := PIN_RE.fullmatch(p)) and m.group(1) in allowed_set]
    if seat:
        broken = log_break()
        if broken:
            lines.append(f"# {break_notice(broken)}")
    return lines


def stamp(ts):
    """The proxy's expiry stamp, strict: 2030-01-01T00:00:00Z, UTC."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _key_epoch(text):
    """The epoch of a log key's stamp (2030-01-01T000000Z: the log's keys take no
    colon), or None when it won't parse."""
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H%M%SZ").replace(
            tzinfo=datetime.timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def _call_log_path():
    """The call log's path, as bin/call-log.sh resolves it (None when VOID)."""
    path = os.environ.get("CALL_LOG_FILE")
    if path:
        return path
    import spawn as spawn_mod
    try:
        return os.path.join(spawn_mod.operator_home(), "call-log.tsv")
    except spawn_mod.Void:
        return None


def verify_log(path, label=None, token=None):
    """One pass over the call log under a shared flock, mirroring call-log.sh
    verify (bin/call-log.sh): first nine fields joined by TAB, SHA-256 (or
    HMAC-SHA-256 when CALL_LOG_TOKEN is set, where a plain hash is a forged or
    pre-token row), and each row's prev equal to the hash before it (empty on
    row 1). Returns (rows, break_reason): the verified rows up to the first
    break (filtered to `label` when given), and None when the whole log
    verifies or the first break's reason when it does not."""
    tok = os.environ.get("CALL_LOG_TOKEN", "") if token is None else (token or "")
    tok_bytes = tok.encode("utf-8", "surrogateescape") if tok else None
    out, last = [], b""
    with open(path, "rb") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_SH)
        try:
            for lineno, raw in enumerate(f, 1):
                line = raw[:-1] if raw.endswith(b"\n") else raw
                cols = line.split(b"\t")
                if len(cols) != 10:
                    return out, f"row {lineno} malformed ({len(cols)} columns)"
                row_bytes, prev, rh = b"\t".join(cols[:9]), cols[8], cols[9]
                if tok_bytes:
                    want = hmac.digest(tok_bytes, row_bytes, "sha256").hex().encode("ascii")
                else:
                    want = hashlib.sha256(row_bytes).hexdigest().encode("ascii")
                if not hmac.compare_digest(rh, want):
                    if tok_bytes and hmac.compare_digest(
                            rh, hashlib.sha256(row_bytes).hexdigest().encode("ascii")):
                        return out, f"row {lineno} is a PLAIN row in a token run (forged or pre-token)"
                    return out, f"row {lineno} hash mismatch"
                if prev != last:
                    return out, f"row {lineno} chain break"
                last = rh
                if label is not None and cols[2].decode("utf-8", "replace") != label:
                    continue
                keys_s = cols[3].decode("utf-8", "replace")
                try:
                    keys = dict(kv.split("=", 1) for kv in keys_s.split(",") if "=" in kv)
                except ValueError:
                    continue
                out.append({**keys, "receipt": cols[1].decode("utf-8", "replace"),
                            "_ts": cols[0].decode("utf-8", "replace"),
                            "_rc": cols[7].decode("utf-8", "replace")})
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    return out, None


def logged(label):
    """The call log's verified rows of one label, oldest first: each row's keys,
    with the row's id as `receipt`, its stamp as `_ts` and its exit code as `_rc`.
    Reads under the log's shared lock and stops at the first break, naming it
    once on stderr. Silent only when the log does not exist yet."""
    path = _call_log_path()
    if not path:
        return []
    try:
        rows, broken = verify_log(path, label=label)
    except FileNotFoundError:
        return []
    except OSError as e:
        name = os.path.basename(path.rstrip(os.sep)) or path
        print(f"reach: call log ({name}) could not be read: {e.strerror or e}; "
              "ignoring declarations", file=sys.stderr)
        return []
    if broken:
        print(f"reach: call log did not verify ({broken}); ignoring that row and everything after it",
              file=sys.stderr)
    return rows


def log_break():
    """The first break's reason in the call log, or None when the log is absent,
    unreadable, or verifies whole."""
    path = _call_log_path()
    if not path:
        return None
    try:
        _, broken = verify_log(path)
    except OSError:
        return None
    return broken


def break_notice(broken):
    """The one sentence naming a broken call log and its fix, shared by
    allow(), policy() and the operator brief."""
    return (f"the call log is broken ({broken}); post-break declarations are "
            "not live; repair or rotate the call log before declaring hosts")


def _row_epoch(text):
    """The epoch of a log row's own timestamp (2030-01-01T00:00:00Z), or None."""
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def declared_of(prog, now=None):
    """The live declarations of a program, oldest first: host, seat, until, by,
    at and receipt. The call log is the record: every declaration is a
    `net-allow` row, which allow() alone writes. Each row is read back under
    today's charter and team before it is policy: a bare lower-case name that
    is not denied, a seat that still holds a network grant, a profile that
    still carries the declared rule, a lifetime no longer than today's ttl,
    and today's number (the oldest stay). The store under runs/ is what
    allow() wrote last and grants nothing of its own (review F14: a stray or
    hand-written file was policy as read, a pin line included). An expired
    declaration leaves the list; it never leaves the log."""
    now = time.time() if now is None else now
    reach = reach_of(prog)
    if reach["declared_max"] <= 0 or "declared" not in PROFILES.get(reach["profile"], ()):
        return []
    import team as team_mod
    try:
        _, seats, _ = team_mod.load(prog)
    except (team_mod.Finding, team_mod.Void):
        return []
    mine = env_mod.program_id(prog)
    out, skew_noted, bad_at_noted = [], False, False
    for d in logged("net-allow"):
        if d.get("_rc") != "0":
            continue
        if d.get("prog") != mine:
            continue
        host, seat = d.get("host"), d.get("seat")
        row_ts = _row_epoch(d.get("_ts"))
        until = _key_epoch(d.get("until"))
        if "at" not in d:   # a row from before the row carried `at` is dated by its own time
            at = _row_epoch(d.get("_ts"))
        else:
            at = _key_epoch(d.get("at"))
            if at is None:
                if not bad_at_noted:
                    print(f"reach: ignoring net-allow row {d['receipt']}: malformed at", file=sys.stderr)
                    bad_at_noted = True
                continue
        if not (isinstance(host, str) and team_mod.HOST_RE.fullmatch(host) and ":" not in host
                and host == host.lower() and not _is_address(host) and not denied(reach, host)):
            continue
        if not (seats.get(seat) or {}).get("network"):
            continue
        # `at` is bounded against the row's own stamp and against `now`, within
        # AT_SKEW so a 1 s wall-clock step-back never drops a fresh row while a
        # future-dated `at` (e.g. 2099) cannot defeat declared_ttl
        if at is not None:
            skew_why = None
            if row_ts is None or at < row_ts - AT_SKEW or at > row_ts + AT_SKEW:
                skew_why = f"at is more than {AT_SKEW} s from the row's stamp"
            elif at > now + AT_SKEW:
                skew_why = f"at is more than {AT_SKEW} s in the future"
            if skew_why:
                if not skew_noted:
                    print(f"reach: ignoring net-allow row {d['receipt']}: {skew_why}", file=sys.stderr)
                    skew_noted = True
                continue
        if at is None or until is None or not now < until or until - at > reach["declared_ttl"]:
            continue
        out.append({"host": host, "seat": seat, "until": stamp(until), "by": d.get("by", "-"),
                    "at": stamp(at), "receipt": d["receipt"]})
    return out[:reach["declared_max"]]


_PROXY = None


def _proxy_mod():
    """Load bin/egress-proxy.py once so reach and the proxy share one address-form law."""
    global _PROXY
    if _PROXY is None:
        spec = importlib.util.spec_from_file_location(
            "egress_proxy", os.path.join(ROOT, "bin", "egress-proxy.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _PROXY = mod
    return _PROXY


def _is_address(host):
    """True when `host` is an IPv4 address form (through egress-proxy.py's
    structural test: dotted, octal, hex or short integer) or an IP literal."""
    if _proxy_mod().is_address_form(host):
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _declared_lock_path():
    """The declarers' lock path beside the call log, both resolved, so every
    program that shares a log holds one lock."""
    log = _call_log_path()
    if not log:
        raise Void("the call log path could not be resolved, so nothing was declared")
    log_dir = os.path.realpath(os.path.dirname(os.path.realpath(log)))
    return os.path.realpath(os.path.join(log_dir, DECLARED_LOCK))


def _declared_lock(prog=None):
    """The declarers' lock (the review's open question 11, moved beside the
    shared call log in M2-F15): allow()'s read-then-write is one held section
    across every program sharing the log, so two declarers at once can't race.
    It waits for the one before it, then reads what that one wrote, and no
    longer than DECLARED_WAIT (the door's review, P3: with no bound, the doors
    serving the request waited while the client timed out). The blocking call
    is a thread's own; the caller waits on the event of its return, never on a
    clock asked again and again. A caller that ran out of the bound is refused,
    naming it and the fix, and the thread closes the descriptor when its call
    returns, so a lock that comes late is never held for nobody."""
    path = _declared_lock_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    except OSError as e:
        raise Void(f"the reach lock ({path}) could not be opened, so nothing was declared: {e}")
    got = threading.Condition()
    # took: None while the call waits, then True or the OSError it raised; gone: the caller left
    state = {"took": None, "gone": False}

    def take():
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            state["took"] = True
        except OSError as e:
            state["took"] = e
        with got:
            if state["gone"]:
                os.close(fd)
            got.notify_all()

    threading.Thread(target=take, daemon=True).start()
    try:
        with got:
            got.wait_for(lambda: state["took"] is not None, DECLARED_WAIT)
            took = state["took"]
            if took is None:
                state["gone"] = True
                raise Refused(f"another declarer holds the reach lock ({DECLARED_LOCK}) and it "
                              f"was not free in {DECLARED_WAIT} s: nothing was declared. Ask again in a "
                              "moment; if it stays held, the operator looks at who holds it")
        if took is not True:
            raise took   # the lock could not be asked: VOID, as it was
        yield
    finally:
        if not state["gone"]:
            os.close(fd)


# the assignment, not the decorator: a line reading "@" + "contextlib." is an
# e-mail shape to the release lint's history step (bin/run.py does the same)
declared_lock = contextlib.contextmanager(_declared_lock)


def allow(prog, seat, host, by="cli"):
    """net.allow (docs/charter.md): one host on 443 for one seat, for the
    charter's declared lifetime and inside its declared number. It widens a
    network grant the seat already holds and never opens one; it never touches
    the deny list. Every declaration is a row in the call log, or it is nothing.
    Returns the declaration, with its receipt."""
    import team as team_mod
    reach = reach_of(prog)
    if reach["declared_max"] <= 0:
        raise Refused("the charter's declared_max is 0, so nobody declares a host: the owner signs "
                      "a number in [reach] to open the rule")
    if "declared" not in PROFILES.get(reach["profile"], ()):
        raise Refused(f"the {reach['profile']} profile doesn't carry the declared rule")
    try:
        _, seats, _ = team_mod.load(prog)
    except (team_mod.Finding, team_mod.Void) as e:
        raise Void(str(e))
    if not ((seats.get(seat) or {}).get("network")):
        raise Refused(f"seat {seat!r} holds no network grant: net.allow widens a grant and never "
                      "opens one (network in team.toml, which the owner signs)")
    if not isinstance(host, str) or not team_mod.HOST_RE.fullmatch(host) or ":" in host \
            or host != host.lower() or _is_address(host):
        raise Refused(f"{host!r} isn't a bare host name: no port, no address (an address is a pin "
                      "in [reach].pins, which the owner signs)")
    if not isinstance(by, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,31}", by):
        raise Refused("who declares must be a short lower-case name (--by)")
    if denied(reach, host):
        raise Refused(f"{host} is on the charter's deny list: net.allow never touches it")
    if covers(reach, host)[0]:
        raise Refused(f"{host} is already inside the charter's reach: nothing to declare")
    with declared_lock(prog):
        broken = log_break()
        if broken:
            raise Void(break_notice(broken))
        live = declared_of(prog)
        for d in live:
            if d["seat"] == seat and d["host"] == host:
                raise Refused(f"{host} is declared for seat {seat} until {d['until']}")
        if len(live) >= reach["declared_max"]:
            raise Refused(f"{len(live)} hosts are declared and the charter's declared_max is "
                          f"{reach['declared_max']}: the first expires at "
                          f"{min(d['until'] for d in live)}, or the owner raises declared_max")
        now = time.time()
        entry = {"host": host, "seat": seat, "until": stamp(now + reach["declared_ttl"]),
                 "by": by, "at": stamp(now)}
        entry["receipt"] = _store(prog, live + [entry], entry)
    return entry


def _store(prog, entries, entry):
    """The declarations file and its log row land together or not at all.
    Returns the row's call id. A recorded command that exits non-zero wrote a
    row with that rc, which declared_of never counts, so the store is put back
    and the declaration is refused, naming the command's exit code (hygiene
    H2c: allow() answered a live declaration the log refused to honour)."""
    path = os.path.join(prog, DECLARED_FILE)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    before = open(path, encoding="utf-8").read() if os.path.exists(path) else None
    fd, tmp = tempfile.mkstemp(prefix=".reach-", dir=os.path.dirname(path))
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(entries, indent=1, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)

    def rollback():
        if before is None:
            os.unlink(path)
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(before)

    argv = [os.path.join(ROOT, "bin", "call-log.sh"), "record", "net-allow",
            "--key", f"host={entry['host']}", "--key", f"seat={entry['seat']}",
            "--key", f"until={entry['until'].replace(':', '')}", "--key", f"at={entry['at'].replace(':', '')}",
            "--key", f"by={entry['by']}", "--key", f"prog={env_mod.program_id(prog)}",
            "--", "cat", path]
    r = env_mod.sh(argv)
    call_id = r.stdout.strip()
    if call_id and r.returncode == 0:
        return call_id
    rollback()
    if call_id:
        raise Void(f"the recorded command for the declaration exited {r.returncode}, so its row "
                   "grants nothing: nothing was declared")
    if r.returncode == 3:
        raise Locked("the call log is locked")
    raise Void(f"the call log refused the declaration's row, so nothing was declared: "
               f"{r.stderr.strip()[:200]}")
def flag(argv, name, default=None):
    if name in argv and argv.index(name) + 1 < len(argv):
        return argv[argv.index(name) + 1]
    return default


def seat_grant(prog, seat):
    """The seat's network grant from team.toml: [] without one."""
    import team as team_mod
    try:
        _, seats, _ = team_mod.load(prog)
    except (team_mod.Finding, team_mod.Void) as e:
        raise Void(str(e))
    doc = seats.get(seat) or {}
    return list(doc.get("network") or [])


def main(argv):
    if argv[1:] == ["--selftest"]:
        return selftest()
    if len(argv) >= 4 and argv[1] == "policy" and flag(argv, "--seat"):
        prog, seat = argv[2], flag(argv, "--seat")
        try:
            print("\n".join(policy(prog, seat_grant(prog, seat), seat)))
        except (Refused, Finding) as e:
            die(str(e), 1)
        except Void as e:
            die(str(e), 2)
        return 0
    if len(argv) >= 4 and argv[1] == "allow" and flag(argv, "--seat") and flag(argv, "--host"):
        try:
            e = allow(argv[2], flag(argv, "--seat"), flag(argv, "--host"), by=flag(argv, "--by", "cli"))
        except Locked as e:
            die(str(e), 3)
        except (Refused, Finding) as e:
            die(str(e), 1)
        except Void as e:
            die(str(e), 2)
        print(f"reach: OK (net.allow {e['host']} for {e['seat']} until {e['until']})")
        return 0
    if len(argv) >= 4 and argv[1] == "check" and flag(argv, "--seat"):
        prog, seat = argv[2], flag(argv, "--seat")
        try:
            check_grant(prog, seat_grant(prog, seat))
        except (Refused, Finding) as e:
            die(str(e), 1)
        except Void as e:
            die(str(e), 2)
        print(f"reach: OK ({seat}: {', '.join(seat_grant(prog, seat)) or 'no network'})")
        return 0
    print("usage: reach.py policy <program-dir> --seat <seat> | "
          "allow <program-dir> --seat <seat> --host <host> [--by who] | "
          "check <program-dir> --seat <seat> | --selftest", file=sys.stderr)
    return 2


# --- selftest ----------------------------------------------------------------------------


def selftest():
    """The room suite: the cover law, the profile, deny, pins, ports, the policy text."""
    import tempfile
    import shutil
    ok, bad = [0], [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    def refused(fn, needle, label):
        try:
            fn()
        except (Refused, Finding) as e:
            check(needle in str(e), f"{label}: {e}")
        except Void as e:
            check(False, f"{label} VOIDed instead of refusing: {e}")
        else:
            check(False, f"{label} was accepted")

    base = tempfile.mkdtemp(prefix="reach-st.")
    try:
        prog = os.path.join(base, "prog")
        os.makedirs(prog)
        with open(os.path.join(prog, "contract.toml"), "w") as f:
            f.write('schema = 2\n[[row]]\nid = "r1"\nstage = "s"\ndesc = "d"\nkind = "run"\n'
                    'seat = "w"\nreviewer = "r"\ncmd = "true"\n')
        cpath = os.path.join(prog, "charter.toml")

        def charter(text):
            with open(cpath, "w") as f:
                f.write(text)

        # A no charter is closed: nothing is covered, and a seat's grant refuses
        check(reach_of(prog)["profile"] == "closed", "A no charter is the closed profile")
        refused(lambda: check_grant(prog, ["pypi.org"]), "closed",
                "A a closed program refuses any network")
        refused(lambda: policy(prog, ["*"]), "closed", "A `*` on a closed program refuses")
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\n')
        check(covers(reach_of(prog), "pypi.org")[0] and covers(reach_of(prog), "github.com")[0]
              and covers(reach_of(prog), "raw.githubusercontent.com")[0],
              "B the dev profile covers its registries, docs and forges")
        check(not covers(reach_of(prog), "outside.test")[0], "B a host outside the profile is not covered")
        refused(lambda: check_grant(prog, ["outside.test"]), "outside the charter's reach",
                "B a seat can't name a host the charter doesn't cover")
        check(policy(prog, ["pypi.org"]) == ["# the boundary: the charter's reach, narrowed to this seat",
                                             "pypi.org"],
              f"B the policy is the seat's hosts: {policy(prog, ['pypi.org'])}")
        # C an allow list widens the reach; a deny beats every allow
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "closed"\nallow = ["api.example.org", ".corp.example"]\n'
                'deny = ["bad.example.org"]\n')
        check(covers(reach_of(prog), "api.example.org")[0] and covers(reach_of(prog), "x.corp.example")[0],
              "C an allow list covers its hosts and subdomains")
        refused(lambda: check_grant(prog, ["bad.example.org"]), "deny list",
                "C a denied host is not covered")
        # C1 a deny name denies the host and every subdomain of it; a host that
        # merely ends the same way is not denied (review F5: the deny list held
        # for exact names only, so www.bad.example.org was reachable)
        refused(lambda: check_grant(prog, ["www.bad.example.org"]), "deny list",
                "C1 a subdomain of a denied host is not covered either")
        check("outside the charter's reach" in covers(reach_of(prog), "notbad.example.org")[1]
              and "outside the charter's reach" in covers(reach_of(prog), "bad.example.org.evil.test")[1],
              "C1 a host that merely contains a denied name is not denied")
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "closed"\nallow = ["api.example.org"]\n'
                'deny = [".blocked.example"]\n')
        check("deny list" in covers(reach_of(prog), "a.b.blocked.example")[1]
              and "outside the charter's reach" in covers(reach_of(prog), "blocked.example")[1],
              "C2 a leading dot on the deny list denies the subdomains alone, as the proxy reads it")
        # D `*` is the charter's reach and never more
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\nallow = ["api.example.org"]\n'
                'deny = ["github.com"]\n')
        lines = policy(prog, ["*"])
        check("!github.com" in lines and "!.github.com" in lines and "api.example.org" in lines
              and "pypi.org" in lines and "*" not in lines and "github.com" not in lines,
              f"D `*` becomes the charter's reach, deny first (the host and its subdomains), never a star, "
              f"a denied host dropped: {lines}")
        check(policy(prog, ["api.example.org"]) == ["# the boundary: the charter's reach, narrowed to this seat",
                                                    "!github.com", "!.github.com", "api.example.org"],
              "D a narrowed seat keeps the charter's deny lines")
        # D1 the two halves agree (review F5: they didn't): what the engine
        # writes as deny lines, the proxy's own law refuses, for the host and
        # for every subdomain of it. A leading dot is one rule, subdomains alone
        import importlib.util
        spec = importlib.util.spec_from_file_location("egress_proxy", os.path.join(ROOT, "bin", "egress-proxy.py"))
        proxy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(proxy)
        rules = [(ln, None) for ln in lines if ln.startswith("!")]
        check(all(proxy.allowed(h, rules) == (False, "deny") for h in ("github.com", "git.github.com", "a.b.github.com")),
              "D1 the proxy's own law refuses the denied host and its subdomains")
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "closed"\nallow = ["api.example.org"]\n'
                'deny = [".blocked.example"]\n')
        dotted = [(ln, None) for ln in policy(prog, ["api.example.org"]) if ln.startswith("!")]
        check(dotted == [("!.blocked.example", None)]
              and proxy.allowed("a.b.blocked.example", dotted) == (False, "deny")
              and proxy.allowed("blocked.example", dotted) == (False, "not on the boundary"),
              f"D2 a leading dot is written as one rule the proxy reads as subdomains alone: {dotted}")
        # E pins ride for allowed hosts only
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "closed"\nallow = ["api.example.org", "other.example"]\n'
                'pins = ["api.example.org=192.0.2.10:8443", "other.example=192.0.2.11:8443"]\n')
        lines = policy(prog, ["api.example.org"])
        check(lines[-1] == "pin api.example.org 192.0.2.10 8443" and not any("other.example" in ln for ln in lines),
              f"E a pin rides for an allowed host only: {lines}")
        check("web" in PROFILES["research"], "F the research profile carries the web")
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "research"\n')
        check(covers(reach_of(prog), "anything.example")[0], "F research covers any host")
        check("*" in policy(prog, ["*"]), "F under research a `*` seat gets the web as a star line")
        check("*" not in policy(prog, ["api.example.org"]), "F a narrowed seat never gets the web")
        # G a port other than 443 is a finding; 443 is the host
        refused(lambda: policy(prog, ["api.example.org:8443"]), "serves 443 only",
                "G a grant with another port refuses")
        check(seat_hosts(["a.example:443", "b.example"]) == ["a.example", "b.example"],
              "G :443 is the bare host")
        # R the read class: the charter's [reach].read lists the directories a
        # seat may read, and a grant is one of them or inside one -- never the
        # parent, never a sibling sharing the prefix, and nothing without a list
        charter('schema = 1\nname = "st"\n[reach]\nread = ["/datasets/x"]\n')
        try:
            covered = (check_read(prog, ["/datasets/x"]) is None
                       and check_read(prog, ["/datasets/x/y/z"]) is None)
        except (Refused, Finding) as e:
            covered = f"refused: {e}"
        check(covered is True, f"R a listed directory, and one inside it, are covered: {covered}")
        check(reach_of(prog)["read"] == ["/datasets/x"], "R the charter's list is the reach's")
        for path in ("/datasets", "/datasets/x2", "/datasets/y", "/other"):
            refused(lambda p=path: check_read(prog, [p]), "outside the charter's read directories",
                    f"R {path} is not covered")
        refused(lambda: check_read(prog, ["/datasets/x", "/other"]),
                "outside the charter's read directories", "R one uncovered path refuses the grant")
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\n')
        check(reach_of(prog)["read"] == [], "R a charter with no read list covers nothing")
        refused(lambda: check_read(prog, ["/datasets/x"]), "outside the charter's read directories",
                "R a profile alone opens no read")
        # R-standing the charter is law only while it stands and parses
        # (M2-F1 part 3): every door reads it through reach_of, so a charter
        # with a finding refuses there, naming it -- past [standing].not_after
        # the doors bound read directories and opened egress before this
        charter('schema = 1\nname = "st"\n[standing]\nnot_after = "2000-01-01T00:00:00Z"\n'
                '[reach]\nprofile = "dev"\nread = ["/datasets/x"]\n')
        refused(lambda: reach_of(prog), "not_after has passed",
                "R-standing a charter past its not_after refuses at the door that reads it")
        refused(lambda: policy(prog, ["pypi.org"]), "not_after has passed",
                "R-standing the policy writer refuses too: no egress under an expired charter")
        refused(lambda: check_read(prog, ["/datasets/x"]), "not_after has passed",
                "R-standing and so does the read door")
        # R-read-empty an entry that is not one clean absolute path refuses by
        # name, before any grant is compared: the empty entry made every
        # absolute path covered (M2-F1 part 3). The law lives in read_refusal,
        # which the charter's findings ask of every entry, and reach_of raises
        # the first finding, so the refusal reaches every door
        for entry, why, label in [
            ('""', "is not an absolute host path", "R-read-empty the empty entry"),
            ('"relative/dir"', "is not an absolute host path", "R-read-empty a relative entry"),
            ('"/datasets/x/"', "one clean absolute path", "R-read-empty a trailing slash"),
            ('"/datasets//x"', "one clean absolute path", "R-read-empty a doubled slash"),
            ('"/datasets/x/../y"', "one clean absolute path", "R-read-empty a `..` segment"),
            ('"/"', "is the host's own /", "R-read-empty the host root"),
        ]:
            charter(f'schema = 1\nname = "st"\n[reach]\nread = [{entry}]\n')
            refused(lambda: check_read(prog, ["/any/path"]), why,
                    f"{label} refuses, and names the shape")
            refused(lambda: policy(prog, ["pypi.org"]), why,
                    f"{label} refuses the policy writer too")
        # H the declared rule (docs/charter.md): net.allow widens a grant the
        # seat already holds, inside the charter's number and lifetime; every
        # one is a row in the call log; a denied host, an address, a port and
        # a seat without a grant refuse, naming the fix
        old_log = os.environ.get("CALL_LOG_FILE")
        os.environ["CALL_LOG_FILE"] = os.path.join(base, "call-log.tsv")

        def put(name, text):
            with open(os.path.join(prog, name), "w", encoding="utf-8") as f:
                f.write(text)

        def logged():
            p = os.environ["CALL_LOG_FILE"]
            return [ln.split("\t")[3] for ln in
                    (open(p, encoding="utf-8").read().splitlines() if os.path.exists(p) else [])
                    if len(ln.split("\t")) == 10 and ln.split("\t")[2] == "net-allow"]

        def bare(e):
            return {k: v for k, v in e.items() if k != "receipt"}

        os.makedirs(os.path.join(prog, "roles"), exist_ok=True)
        put("roles/w.md", "You are the worker seat.\n")
        put("team.toml", 'schema = 1\nname = "t"\nmax_parallel = 1\n[seat.w]\nrole = "roles/w.md"\n'
            'adapter = "stub"\nnetwork = ["api.example.org"]\n[seat.x]\nrole = "roles/w.md"\n'
            'adapter = "stub"\n')
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "closed"\nallow = ["api.example.org"]\n'
                'deny = ["bad.example.org"]\ndeclared_max = 2\ndeclared_ttl = 3600\n')
        refused(lambda: allow(prog, "w", "docs.example.net"), "doesn't carry the declared rule",
                "H a closed profile doesn't carry the declared rule")
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\ndeclared_max = 0\n')
        refused(lambda: allow(prog, "w", "docs.example.net"), "declared_max is 0",
                "H a charter with declared_max 0 lets nobody declare")
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\nallow = ["api.example.org"]\n'
                'declared_max = 2\ndeclared_ttl = 3600\ndeny = ["bad.example.org"]\n')
        refused(lambda: allow(prog, "x", "docs.example.net"), "holds no network grant",
                "H a seat without a network grant is never opened by net.allow")
        refused(lambda: allow(prog, "nope", "docs.example.net"), "holds no network grant",
                "H a seat that isn't on the team refuses the same way")
        for shape in ("docs.example.net:8443", "192.0.2.10", "Docs.Example.net", "docs.example.net/x"):
            refused(lambda h=shape: allow(prog, "w", h), "bare host name",
                    f"H {shape} isn't a bare host name")
        refused(lambda: allow(prog, "w", "bad.example.org"), "deny list",
                "H a denied host is never declared")
        # H a subdomain of a denied host is a denied host (review F5: this one
        # was declared, and a row was in the call log for it)
        refused(lambda: allow(prog, "w", "www.bad.example.org"), "deny list",
                "H a subdomain of a denied host is never declared")
        refused(lambda: allow(prog, "w", "pypi.org"), "already inside",
                "H a host the charter already covers is not declared again")
        for bad_by in ("not a name!", "", "Ops", "x" * 33, "op\nwho", None):
            refused(lambda b=bad_by: allow(prog, "w", "docs.example.net", by=b), "who declares must be",
                    f"H who declares is a short lower-case name, not {bad_by!r}")
        check(not logged() and not os.path.exists(os.path.join(prog, DECLARED_FILE)),
              "H nothing refused left a row or a file")
        t0 = time.time()
        e1 = allow(prog, "w", "docs.example.net", by="op")
        check(e1["until"] in (stamp(t0 + 3600), stamp(t0 + 3601)) and e1["by"] == "op"
              and e1["receipt"] and json.load(open(os.path.join(prog, DECLARED_FILE))) == [bare(e1)],
              f"H a declaration names its host, seat, expiry and receipt: {e1}")
        check(logged() == [f"host=docs.example.net,seat=w,until={e1['until'].replace(':', '')}"
                           f",at={e1['at'].replace(':', '')},by=op,prog={env_mod.program_id(prog)}"],
              f"H every declaration is a row in the call log: {logged()}")
        head = ["# the boundary: the charter's reach, narrowed to this seat", "!bad.example.org",
                "!.bad.example.org", "api.example.org"]
        check(policy(prog, ["api.example.org"], seat="w") == head + [f"docs.example.net until {e1['until']}"],
              f"H a live declaration rides its seat's policy, with its expiry: "
              f"{policy(prog, ['api.example.org'], seat='w')}")
        check(policy(prog, ["api.example.org"], seat="x") == head
              and policy(prog, ["api.example.org"]) == head,
              "H another seat's policy, and one asked without a seat, carry no declaration")
        # H the declaration and its row land together or not at all: a call log
        # that refuses the row leaves no declaration and the store as it was
        store_path = os.path.join(prog, DECLARED_FILE)
        store_before = open(store_path, encoding="utf-8").read()
        rows_before = logged()
        good_log = os.environ["CALL_LOG_FILE"]
        bad_log = os.path.join(base, "unwritable-log")
        os.makedirs(bad_log, exist_ok=True)
        os.environ["CALL_LOG_FILE"] = bad_log   # a directory: lock beside it opens, call-log.sh refuses
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                allow(prog, "w", "unlogged.example.net")
            check(False, "H a declaration whose row the call log refused was made")
        except Void as e:
            check("nothing was declared" in str(e),
                  f"H a call log that refuses the row declares nothing: {e}")
        finally:
            os.environ["CALL_LOG_FILE"] = good_log
        check(open(store_path, encoding="utf-8").read() == store_before and logged() == rows_before
              and [bare(d) for d in declared_of(prog)] == [bare(e1)],
              "H and the store, the log and the live list are as they were")
        refused(lambda: allow(prog, "w", "docs.example.net"), "is declared for seat w until",
                "H the same host for the same seat is refused while it is live")
        e2 = allow(prog, "w", "second.example.net")
        refused(lambda: allow(prog, "w", "third.example.net"), "declared_max is 2",
                "H the charter's number is the ceiling")
        check(len(logged()) == 2 and len(declared_of(prog)) == 2, "H two declarations, two rows")
        check(declared_of(prog, now=time.time() + 7200) == []
              and [bare(d) for d in declared_of(prog, now=time.time() + 1800)] == [bare(e1), bare(e2)]
              and [d["receipt"] for d in declared_of(prog)] == [e1["receipt"], e2["receipt"]],
              "H an expired declaration is not live; a live one is, oldest first, its receipt the log row's")
        # H the store under runs/ is a cache, never the record (review F14: a
        # hand-written file was policy as read, a star and a pin line included)
        live_text = head + [f"docs.example.net until {e1['until']}", f"second.example.net until {e2['until']}"]
        put(DECLARED_FILE, json.dumps([
            {"host": "*", "seat": "w", "until": stamp(time.time() + 3600), "by": "op", "at": stamp(time.time())},
            {"host": "evil.example.net\npin api.example.org 192.0.2.5 22\nsetup", "seat": "w",
             "until": stamp(time.time() + 3600), "by": "op", "at": stamp(time.time())},
            {"host": "gone.example.net", "seat": "w", "until": stamp(time.time() - 10), "by": "op",
             "at": stamp(time.time() - 4000)}]))
        check(policy(prog, ["api.example.org"], seat="w") == live_text,
              f"H a hand-written store adds nothing and removes nothing: {policy(prog, ['api.example.org'], seat='w')}")
        # H the log's rows are the record, each read back under today's charter
        # and team: a row that isn't a bare name, names a denied host, a seat
        # without a grant, a lifetime past the ttl, or a time already past
        # is not policy
        def forge(host, seat="w", until=None, at=None, dated=True, row_ts=None, prog_key=None):
            now_f = time.time()
            pk = env_mod.program_id(prog) if prog_key is None else prog_key
            keys = (f"host={host},seat={seat},until={(until or stamp(now_f + 600)).replace(':', '')}"
                    f",by=op" + (f",at={(at or stamp(now_f)).replace(':', '')}" if dated else "")
                    + (f",prog={pk}" if pk else ""))
            p = os.environ["CALL_LOG_FILE"]
            prev = ""
            if os.path.exists(p):
                with open(p, encoding="utf-8") as f:
                    lines_f = f.read().splitlines()
                if lines_f:
                    prev = lines_f[-1].split("\t")[-1]
            ts_col = row_ts or at or stamp(now_f)
            row = "\t".join([ts_col, "cFORGED", "net-allow", keys, "-", "-", "-", "0", prev])
            tok = os.environ.get("CALL_LOG_TOKEN", "")
            if tok:
                rh = hmac.digest(tok.encode("utf-8", "surrogateescape"),
                                 row.encode("utf-8"), "sha256").hex()
            else:
                rh = hashlib.sha256(row.encode("utf-8")).hexdigest()
            with open(p, "a", encoding="utf-8") as f:
                f.write(f"{row}\t{rh}\n")
        for host, seat, until, at, why in (("*", "w", None, None, "a star"),
                                           ("192.0.2.5", "w", None, None, "an address"),
                                           ("Docs.Example.Net", "w", None, None, "an upper-case name"),
                                           ("bad.example.org", "w", None, None, "a denied host"),
                                           ("noone.example.net", "x", None, None, "a seat without a grant"),
                                           ("noone.example.net", "nope", None, None, "a seat not on the team"),
                                           ("long.example.net", "w", stamp(time.time() + 7200), stamp(time.time()),
                                            "a lifetime past the ttl"),
                                           ("old.example.net", "w", stamp(time.time() - 10), stamp(time.time() - 4000),
                                            "a time already past")):
            forge(host, seat, until, at)
            check(policy(prog, ["api.example.org"], seat="w") == live_text,
                  f"H a log row that is {why} is not policy: {host}")
        # H a row from before the row carried `at` is dated by its own time, so
        # a declaration made before that change lives out its lifetime; and by
        # that time it can already have passed
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\nallow = ["api.example.org"]\n'
                'deny = ["bad.example.org"]\ndeclared_max = 8\ndeclared_ttl = 3600\n')   # room for what follows
        forge("rowtime.example.net", dated=False)
        check([d["host"] for d in declared_of(prog)][-1] == "rowtime.example.net",
              f"H a row without `at` is dated by the row's own time: {declared_of(prog)[-1:]}")
        forge("rowpast.example.net", until=stamp(time.time() - 10), at=stamp(time.time() - 4000), dated=False)
        check(not any(d["host"] == "rowpast.example.net" for d in declared_of(prog)),
              "H and by that time it can already have passed")
        # H today's charter rules the live list: a closed rule empties it, a
        # smaller number keeps the oldest, a shorter ttl drops the longer lives
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "closed"\nallow = ["api.example.org"]\n'
                'deny = ["bad.example.org"]\ndeclared_max = 2\ndeclared_ttl = 3600\n')
        check(declared_of(prog) == [] and policy(prog, ["api.example.org"], seat="w") == head,
              "H a profile that no longer carries the rule empties the live list")
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\nallow = ["api.example.org"]\n'
                'deny = ["bad.example.org"]\ndeclared_max = 0\n')
        check(declared_of(prog) == [], "H a declared_max of 0 empties the live list")
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\nallow = ["api.example.org"]\n'
                'deny = ["bad.example.org"]\ndeclared_max = 1\ndeclared_ttl = 3600\n')
        check([bare(d) for d in declared_of(prog)] == [bare(e1)]
              and policy(prog, ["api.example.org"], seat="w") == head + [f"docs.example.net until {e1['until']}"],
              f"H today's number is kept, the oldest first: {declared_of(prog)}")
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\nallow = ["api.example.org"]\n'
                'deny = ["bad.example.org"]\ndeclared_max = 5\ndeclared_ttl = 60\n')
        check(declared_of(prog) == [], "H a lifetime longer than today's ttl is not live")
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\nallow = ["api.example.org"]\n'
                'deny = ["bad.example.org"]\ndeclared_max = 5\ndeclared_ttl = 3600\n')
        put("team.toml", 'schema = 1\nname = "t"\nmax_parallel = 1\n[seat.w]\nrole = "roles/w.md"\n'
            'adapter = "stub"\n')
        check(declared_of(prog) == [], "H a seat that no longer holds a grant keeps no declaration")
        put("team.toml", 'schema = 1\nname = "t"\nmax_parallel = 1\n[seat.w]\nrole = "roles/w.md"\n'
            'adapter = "stub"\nnetwork = ["api.example.org"]\n[seat.x]\nrole = "roles/w.md"\n'
            'adapter = "stub"\n')
        allow(prog, "w", "fresh.example.net")
        check([d["host"] for d in declared_of(prog)] == ["docs.example.net", "second.example.net",
                                                        "rowtime.example.net", "fresh.example.net"],
              "H the next declaration joins the live ones, in the log's order")
        charter('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\nallow = ["api.example.org"]\n'
                'deny = ["bad.example.org"]\ndeclared_max = 8\ndeclared_ttl = 3600\n')   # room for what follows
        # H one declarer at a time (the review's open question 11): the
        # read-then-write is one held section, so a second declarer waits and
        # then reads what the first wrote. The lock is held here, by this
        # thread: the other declarer must still be waiting when it is released
        lock_fd = os.open(_declared_lock_path(), os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        outcome = []

        def second_declarer():
            try:
                outcome.append(allow(prog, "w", "locked.example.net"))
            except (Refused, Void, Locked) as e:
                outcome.append(e)
        waiter = threading.Thread(target=second_declarer)
        waiter.start()
        deadline = time.monotonic() + 0.6
        while not outcome and time.monotonic() < deadline:
            time.sleep(0.01)
        waiting = waiter.is_alive() and not outcome
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
        waiter.join(timeout=30)
        check(waiting and outcome and isinstance(outcome[0], dict)
              and [d["host"] for d in declared_of(prog)][-1] == "locked.example.net",
              f"H a second declarer waits for the lock, then reads what was written: "
              f"waiting={waiting} {outcome}")
        # H the wait is bounded (the door's review, P3): with the lock held, a
        # declarer waits the named bound and no longer, and is refused naming
        # it and the fix, with no row and no change to the store. The bound is
        # the suite's own here; then, the lock free again, the declaration
        # goes through: the late take of the wait that gave up released it
        lock_fd = os.open(_declared_lock_path(), os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        real_wait, rows_held, store_held = DECLARED_WAIT, logged(), open(store_path, encoding="utf-8").read()
        globals()["DECLARED_WAIT"] = 0.1
        try:
            t_held = time.monotonic()
            try:
                allow(prog, "w", "held.example.net")
                held = "declared while the lock was held"
            except Exception as e:
                held = e
        finally:
            globals()["DECLARED_WAIT"] = real_wait
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
        check(isinstance(held, Refused) and "was not free in 0.1 s: nothing was declared. Ask again" in str(held)
              and time.monotonic() - t_held < 5,
              f"H a declarer that waits past the bound is refused, naming it and the fix: {held!r} "
              f"after {time.monotonic() - t_held:.1f}s")
        check(logged() == rows_held and open(store_path, encoding="utf-8").read() == store_held,
              "H and it left no row and changed no store")
        e_held = allow(prog, "w", "held.example.net")
        check(isinstance(e_held, dict) and [d["host"] for d in declared_of(prog)][-1] == "held.example.net",
              f"H once the lock is free the declaration goes through: {e_held}")
        me = os.path.abspath(__file__)

        def at_the_door(*args):
            return subprocess.run([sys.executable, "-I", me, *args], capture_output=True, text=True,
                                  env=dict(os.environ), stdin=subprocess.DEVNULL)

        r_c = at_the_door("allow", prog, "--seat", "w", "--host", "cli.example.net", "--by", "op")
        check(r_c.returncode == 0 and "net.allow cli.example.net for w until" in r_c.stdout,
              f"H the verb's own door: rc={r_c.returncode} {r_c.stdout!r} {r_c.stderr[-120:]!r}")
        r_c = at_the_door("allow", prog, "--seat", "x", "--host", "cli2.example.net")
        check(r_c.returncode == 1 and "holds no network grant" in r_c.stderr,
              f"H a refusal at the door names the fix and exits 1: rc={r_c.returncode} {r_c.stderr[-100:]!r}")
        r_c = at_the_door("policy", prog, "--seat", "w")
        check(r_c.returncode == 0 and any(ln.startswith("cli.example.net until ") for ln in r_c.stdout.splitlines()),
              f"H the policy door prints the declaration: {r_c.stdout!r}")
        # V the in-Python verifier (M2-F15): one pass over the bytes under a
        # shared flock, mirroring call-log.sh verify rule for rule; verified
        # rows up to the first break stay live, the break is named once on
        # stderr, and declared_of counts net-allow rows only with rc == 0.
        # Every shape is compared against call-log.sh verify on the same log.
        old_tok = os.environ.get("CALL_LOG_TOKEN")
        cl_bin = os.path.join(ROOT, "bin", "call-log.sh")
        read_logged = globals()["logged"]

        def cl_record(log_p, host, cmd="/bin/true", tok=None, prog_key=None):
            env_v = {k: v for k, v in os.environ.items() if k != "CALL_LOG_TOKEN"}
            env_v["CALL_LOG_FILE"] = log_p
            if tok is not None:
                env_v["CALL_LOG_TOKEN"] = tok
            now_v = time.time()
            pk = env_mod.program_id(prog) if prog_key is None else prog_key
            argv_r = [cl_bin, "record", "net-allow", "--key", f"host={host}", "--key", "seat=w",
                      "--key", f"until={stamp(now_v + 1800).replace(':', '')}",
                      "--key", f"at={stamp(now_v).replace(':', '')}", "--key", "by=op"]
            if pk:
                argv_r += ["--key", f"prog={pk}"]
            argv_r += ["--", cmd]
            return subprocess.run(argv_r, capture_output=True, text=True, env=env_v, stdin=subprocess.DEVNULL)

        def cl_verify(log_p, tok=None):
            env_v = {k: v for k, v in os.environ.items() if k != "CALL_LOG_TOKEN"}
            env_v["CALL_LOG_FILE"] = log_p
            if tok is not None:
                env_v["CALL_LOG_TOKEN"] = tok
            return subprocess.run([cl_bin, "verify"], capture_output=True, text=True,
                                  env=env_v, stdin=subprocess.DEVNULL)

        def logged_with_err(label):
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                got = read_logged(label)
            return got, buf.getvalue()

        try:
            vdir = os.path.join(base, "verify")
            os.makedirs(vdir)
            charter('schema = 1\nname = "st"\n[reach]\nprofile = "dev"\nallow = ["api.example.org"]\n'
                    'deny = ["bad.example.org"]\ndeclared_max = 8\ndeclared_ttl = 3600\n')
            # V1 good plain log: verify_log and call-log.sh verify agree
            vlog = os.path.join(vdir, "good.tsv")
            os.environ["CALL_LOG_FILE"] = vlog
            os.environ.pop("CALL_LOG_TOKEN", None)
            for h in ("v1.example", "v2.example", "v3.example"):
                r_rec = cl_record(vlog, h)
                check(r_rec.returncode == 0 and r_rec.stdout.strip(), f"V1 record {h}: rc={r_rec.returncode}")
            v_sh = cl_verify(vlog)
            v_rows, v_why = verify_log(vlog, label="net-allow")
            got_v, err_v = logged_with_err("net-allow")
            check(v_sh.returncode == 0 and v_why is None
                  and [r["host"] for r in v_rows] == ["v1.example", "v2.example", "v3.example"]
                  and [r["host"] for r in got_v] == ["v1.example", "v2.example", "v3.example"]
                  and err_v == ""
                  and [d["host"] for d in declared_of(prog)] == ["v1.example", "v2.example", "v3.example"],
                  f"V1 good log agrees with call-log.sh verify: sh={v_sh.returncode} why={v_why!r} err={err_v!r}")
            good_lines = open(vlog, encoding="utf-8").read().splitlines()
            # V2 edited row: both fail with hash mismatch; rows before break stay live, break named once
            elog = os.path.join(vdir, "edited.tsv")
            with open(elog, "w", encoding="utf-8") as f:
                f.write("\n".join([good_lines[0], good_lines[1].replace("v2.example", "evil.example"),
                                   good_lines[2]]) + "\n")
            os.environ["CALL_LOG_FILE"] = elog
            v_sh = cl_verify(elog)
            v_rows, v_why = verify_log(elog, label="net-allow")
            got_v, err_v = logged_with_err("net-allow")
            check(v_sh.returncode != 0 and v_why is not None and "hash mismatch" in v_why
                  and [r["host"] for r in got_v] == ["v1.example"]
                  and len(err_v.splitlines()) == 1 and "row 2" in err_v,
                  f"V2 edited row agrees with call-log.sh verify: sh={v_sh.returncode} why={v_why!r} "
                  f"got={[r['host'] for r in got_v]} err={err_v!r}")
            # V3 removed middle row (chain break): both fail with chain break; row 3 dropped
            blog = os.path.join(vdir, "broken.tsv")
            with open(blog, "w", encoding="utf-8") as f:
                f.write("\n".join([good_lines[0], good_lines[2]]) + "\n")
            os.environ["CALL_LOG_FILE"] = blog
            v_sh = cl_verify(blog)
            v_rows, v_why = verify_log(blog, label="net-allow")
            got_v, err_v = logged_with_err("net-allow")
            check(v_sh.returncode != 0 and v_why is not None and "chain break" in v_why
                  and [r["host"] for r in got_v] == ["v1.example"]
                  and len(err_v.splitlines()) == 1 and "chain break" in err_v,
                  f"V3 chain break agrees with call-log.sh verify: sh={v_sh.returncode} why={v_why!r} "
                  f"got={[r['host'] for r in got_v]} err={err_v!r}")
            # V3b malformed row (<10 columns): both fail, nothing after it passes
            mlog = os.path.join(vdir, "malformed.tsv")
            with open(mlog, "w", encoding="utf-8") as f:
                f.write(good_lines[0] + "\nbad-row-only-two\tcols\n" + good_lines[2] + "\n")
            os.environ["CALL_LOG_FILE"] = mlog
            v_sh = cl_verify(mlog)
            v_rows, v_why = verify_log(mlog, label="net-allow")
            got_v, err_v = logged_with_err("net-allow")
            check(v_sh.returncode != 0 and v_why is not None and "malformed" in v_why
                  and [r["host"] for r in got_v] == ["v1.example"]
                  and len(err_v.splitlines()) == 1,
                  f"V3b malformed row agrees with call-log.sh verify: sh={v_sh.returncode} why={v_why!r}")
            # V4 forged row appended under a token (and wrong token)
            tlog = os.path.join(vdir, "token.tsv")
            tok = "reach-st-secret-token"
            r_rec = cl_record(tlog, "tok1.example", tok=tok)
            check(r_rec.returncode == 0 and r_rec.stdout.strip(), f"V4 token record: rc={r_rec.returncode}")
            os.environ["CALL_LOG_FILE"] = tlog
            os.environ["CALL_LOG_TOKEN"] = tok
            v_sh = cl_verify(tlog, tok=tok)
            v_rows, v_why = verify_log(tlog, label="net-allow")
            got_v, err_v = logged_with_err("net-allow")
            check(v_sh.returncode == 0 and v_why is None
                  and [r["host"] for r in got_v] == ["tok1.example"] and err_v == "",
                  f"V4 good token log agrees with call-log.sh verify: sh={v_sh.returncode} why={v_why!r}")
            tok_line = open(tlog, encoding="utf-8").read().splitlines()[0]
            flog = os.path.join(vdir, "forged-tok.tsv")
            with open(flog, "w", encoding="utf-8") as f:
                f.write(tok_line + "\n")
                f.write("\t".join([stamp(time.time()), "cFORGE", "net-allow",
                                   f"host=forged.example,seat=w,until={stamp(time.time() + 1800).replace(':', '')},"
                                   f"at={stamp(time.time()).replace(':', '')},by=op",
                                   "-", "-", "-", "0", "BADPREV", "BADSHA"]) + "\n")
            os.environ["CALL_LOG_FILE"] = flog
            v_sh = cl_verify(flog, tok=tok)
            v_rows, v_why = verify_log(flog, label="net-allow")
            got_v, err_v = logged_with_err("net-allow")
            check(v_sh.returncode != 0 and v_why is not None and "hash mismatch" in v_why
                  and [r["host"] for r in got_v] == ["tok1.example"]
                  and len(err_v.splitlines()) == 1,
                  f"V4 forged row under token agrees with call-log.sh verify: sh={v_sh.returncode} why={v_why!r}")
            os.environ["CALL_LOG_FILE"] = tlog
            os.environ["CALL_LOG_TOKEN"] = "wrong-token"
            v_sh = cl_verify(tlog, tok="wrong-token")
            v_rows, v_why = verify_log(tlog, label="net-allow")
            check(v_sh.returncode != 0 and v_why is not None and v_rows == [],
                  f"V4 wrong token agrees with call-log.sh verify: sh={v_sh.returncode} why={v_why!r}")
            # V5 plain row appended in a token run: both refuse as PLAIN row in a token run
            plog = os.path.join(vdir, "plain-in-tok.tsv")
            with open(plog, "w", encoding="utf-8") as f:
                f.write(tok_line + "\n")
            r_rec = cl_record(plog, "plain.example", tok=None)
            check(r_rec.returncode == 0, f"V5 plain record onto token log: rc={r_rec.returncode}")
            os.environ["CALL_LOG_FILE"] = plog
            os.environ["CALL_LOG_TOKEN"] = tok
            v_sh = cl_verify(plog, tok=tok)
            v_rows, v_why = verify_log(plog, label="net-allow")
            got_v, err_v = logged_with_err("net-allow")
            check(v_sh.returncode != 0 and "PLAIN row in a token run" in v_sh.stderr
                  and v_why is not None and "PLAIN row in a token run" in v_why
                  and [r["host"] for r in got_v] == ["tok1.example"]
                  and len(err_v.splitlines()) == 1,
                  f"V5 plain row in token run agrees with call-log.sh verify: sh={v_sh.returncode} "
                  f"why={v_why!r} got={[r['host'] for r in got_v]}")
            # V6 row with rc=1: chain verifies, declared_of refuses rc != 0
            rclog = os.path.join(vdir, "rc1.tsv")
            os.environ["CALL_LOG_FILE"] = rclog
            os.environ.pop("CALL_LOG_TOKEN", None)
            r_ok = cl_record(rclog, "okrc.example", cmd="/bin/true")
            r_bad = cl_record(rclog, "badrc.example", cmd="/bin/false")
            check(r_ok.returncode == 0 and r_bad.returncode == 1,
                  f"V6 record rc=0 and rc=1: ok={r_ok.returncode} bad={r_bad.returncode}")
            v_sh = cl_verify(rclog)
            v_rows, v_why = verify_log(rclog, label="net-allow")
            check(v_sh.returncode == 0 and v_why is None
                  and [(r["host"], r["_rc"]) for r in v_rows] == [("okrc.example", "0"), ("badrc.example", "1")]
                  and [d["host"] for d in declared_of(prog)] == ["okrc.example"],
                  f"V6 rc=1 row verifies in chain but is not live in declared_of: "
                  f"sh={v_sh.returncode} why={v_why!r} live={[d['host'] for d in declared_of(prog)]}")
            # D the declared rule made true (M2-F15): program-scoped rows, at
            # bounded within AT_SKEW of the row stamp and never in the future,
            # and one lock beside the shared call log.
            # D1 reviewer shape 1: a forged row (BADPREV, BADSHA, rc=1, 2099)
            # under a token is not live in declared_of or policy
            d1log = os.path.join(vdir, "d1-forged.tsv")
            with open(d1log, "w", encoding="utf-8") as f:
                f.write("\t".join([
                    stamp(time.time()), "forged-id", "net-allow",
                    f"host=forged.example,seat=w,until=2099-01-01T010000Z,at=2099-01-01T000000Z,"
                    f"by=op,prog={env_mod.program_id(prog)}",
                    "-", "-", "-", "1", "BADPREV", "BADSHA"]) + "\n")
            os.environ["CALL_LOG_FILE"] = d1log
            os.environ["CALL_LOG_TOKEN"] = tok
            buf_d1 = io.StringIO()
            with contextlib.redirect_stderr(buf_d1):
                d1_live = declared_of(prog)
                d1_pol = policy(prog, ["api.example.org"], seat="w")
            check(d1_live == [] and not any("forged.example" in ln for ln in d1_pol),
                  f"D1 forged row (BADPREV/BADSHA/rc=1/2099) is not live: {d1_live}")
            os.environ.pop("CALL_LOG_TOKEN", None)
            # D2 reviewer shape 2 & skew bounds: a lawful row dated 2099 is not
            # live; at 30 s from its stamp is live; at 120 s early, 120 s late,
            # or 120 s in the future is not live, and the reason is said once
            d2log = os.path.join(vdir, "d2-skew.tsv")
            os.environ["CALL_LOG_FILE"] = d2log
            t_ref = time.time()
            forge("ok-early30.example", at=stamp(t_ref - 30), until=stamp(t_ref + 1800), row_ts=stamp(t_ref))
            forge("ok-late30.example", at=stamp(t_ref + 30), until=stamp(t_ref + 1800), row_ts=stamp(t_ref))
            forge("bad-2099-rownow.example", at="2099-01-01T00:00:00Z", until="2099-01-01T01:00:00Z",
                  row_ts=stamp(t_ref))
            forge("bad-2099-both.example", at="2099-01-01T00:00:00Z", until="2099-01-01T01:00:00Z",
                  row_ts="2099-01-01T00:00:00Z")
            forge("bad-early120.example", at=stamp(t_ref - 120), until=stamp(t_ref + 1800), row_ts=stamp(t_ref))
            forge("bad-late120.example", at=stamp(t_ref + 120), until=stamp(t_ref + 1800), row_ts=stamp(t_ref))
            forge("bad-future120.example", at=stamp(t_ref + 120), until=stamp(t_ref + 1800),
                  row_ts=stamp(t_ref + 120))
            buf_d2 = io.StringIO()
            with contextlib.redirect_stderr(buf_d2):
                d2_live = declared_of(prog, now=t_ref)
            check([d["host"] for d in d2_live] == ["ok-early30.example", "ok-late30.example"]
                  and len(buf_d2.getvalue().splitlines()) == 1,
                  f"D2 skew bounds (30 s live, 120 s and 2099 dropped, stderr once): "
                  f"live={[d['host'] for d in d2_live]} err={buf_d2.getvalue()!r}")
            # Also check late-skew specifically when now == row_ts + 120 (not in future)
            d2b_log = os.path.join(vdir, "d2-late.tsv")
            os.environ["CALL_LOG_FILE"] = d2b_log
            forge("bad-late120-notfuture.example", at=stamp(t_ref + 120), until=stamp(t_ref + 1800),
                  row_ts=stamp(t_ref))
            buf_d2b = io.StringIO()
            with contextlib.redirect_stderr(buf_d2b):
                d2b_live = declared_of(prog, now=t_ref + 120)
            check(d2b_live == [] and "from the row's stamp" in buf_d2b.getvalue(),
                  f"D2b at 120 s after row stamp is dropped even when not in future: "
                  f"live={d2b_live} err={buf_d2b.getvalue()!r}")
            # D3 reviewer shape 3: declaration for program A is not live for
            # program B and does not spend B's declared_max; a row with no prog
            # counts for no program; a symlink to A shares A's key
            prog_b = os.path.join(base, "prog-b")
            os.makedirs(os.path.join(prog_b, "roles"))
            for fn, content in (
                ("roles/w.md", "You are the worker seat.\n"),
                ("contract.toml", 'schema = 2\n[[row]]\nid = "r1"\nstage = "s"\ndesc = "d"\n'
                                  'kind = "run"\nseat = "w"\nreviewer = "r"\ncmd = "true"\n'),
                ("charter.toml", 'schema = 1\nname = "stb"\n[reach]\nprofile = "dev"\n'
                                 'allow = ["api.example.org"]\ndeny = ["bad.example.org"]\n'
                                 'declared_max = 1\ndeclared_ttl = 3600\n'),
                ("team.toml", 'schema = 1\nname = "tb"\nmax_parallel = 1\n[seat.w]\nrole = "roles/w.md"\n'
                              'adapter = "stub"\nnetwork = ["api.example.org"]\n'),
            ):
                with open(os.path.join(prog_b, fn), "w", encoding="utf-8") as f:
                    f.write(content)
            d3log = os.path.join(vdir, "d3-shared.tsv")
            os.environ["CALL_LOG_FILE"] = d3log
            e_a = allow(prog, "w", "only-for-a.example", by="op")
            cl_record(d3log, "noprog.example", prog_key="")
            prog_link = os.path.join(base, "prog-link")
            os.symlink(prog, prog_link)
            check([d["host"] for d in declared_of(prog)] == ["only-for-a.example"]
                  and [d["host"] for d in declared_of(prog_link)] == ["only-for-a.example"]
                  and declared_of(prog_b) == []
                  and not any("only-for-a.example" in ln for ln in policy(prog_b, ["api.example.org"], seat="w")),
                  f"D3 prog A's row and a no-prog row do not leak to prog B: "
                  f"a={declared_of(prog)} b={declared_of(prog_b)}")
            e_b = allow(prog_b, "w", "own-for-b.example", by="op")
            check(e_b["host"] == "own-for-b.example"
                  and [d["host"] for d in declared_of(prog_b)] == ["own-for-b.example"]
                  and [d["host"] for d in declared_of(prog)] == ["only-for-a.example"],
                  f"D3 prog B's declared_max=1 is not spent by prog A: a={e_a['host']} b={e_b['host']}")
            # D4 two programs over one log hold one lock beside the log
            check(_declared_lock_path() == os.path.realpath(os.path.join(os.path.dirname(os.path.realpath(d3log)),
                                                                         DECLARED_LOCK)),
                  f"D4 lock sits beside the resolved call log: {_declared_lock_path()}")
            with open(os.path.join(prog_b, "charter.toml"), "w", encoding="utf-8") as f:
                f.write('schema = 1\nname = "stb"\n[reach]\nprofile = "dev"\nallow = ["api.example.org"]\n'
                        'deny = ["bad.example.org"]\ndeclared_max = 3\ndeclared_ttl = 3600\n')
            real_wait_d4 = DECLARED_WAIT
            globals()["DECLARED_WAIT"] = 0.1
            try:
                with declared_lock(prog):
                    try:
                        allow(prog_b, "w", "cross-lock.example", by="op")
                        d4_res = "declared while prog A held the shared lock"
                    except Exception as e:
                        d4_res = e
            finally:
                globals()["DECLARED_WAIT"] = real_wait_d4
            check(isinstance(d4_res, Refused) and "was not free in 0.1 s" in str(d4_res),
                  f"D4 prog A's lock blocks prog B over the same log: {d4_res!r}")
            e_b2 = allow(prog_b, "w", "cross-lock.example", by="op")
            check(e_b2["host"] == "cross-lock.example",
                  f"D4 once prog A releases the shared lock, prog B declares: {e_b2}")
            # A address forms at allow() and declared_of() (M2-F16, reach half):
            # _is_address shares egress-proxy.py's is_address_form so alternate
            # IPv4 notations are refused at both doors as not a bare host name.
            # Spell them from parts: this tree carries no public IP literals.
            alog = os.path.join(vdir, "addr.tsv")
            os.environ["CALL_LOG_FILE"] = alog
            addr_shapes = (".".join(("1",) * 4), "0x%08x" % 0x01010101, str(0x01010101),
                           ".".join(("1", "1")), ".".join(("0177", "0", "0", "1")))
            for cand in addr_shapes:
                check(_is_address(cand) and _proxy_mod().is_address_form(cand),
                      f"A _is_address agrees with egress-proxy.is_address_form on {cand}")
                refused(lambda h=cand: allow(prog, "w", h),
                        "isn't a bare host name: no port, no address",
                        f"A allow() refuses address form {cand}")
                forge(cand)
            check(not _is_address("ok-addr.example") and not _proxy_mod().is_address_form("ok-addr.example"),
                  "A ordinary host name is not an address form")
            check(declared_of(prog) == []
                  and not any(any(c in ln for c in addr_shapes)
                              for ln in policy(prog, ["api.example.org"], seat="w")),
                  f"A declared_of() refuses every address form: {declared_of(prog)}")
            e_ok = allow(prog, "w", "ok-addr.example", by="op")
            check([d["host"] for d in declared_of(prog)] == ["ok-addr.example"]
                  and e_ok["host"] == "ok-addr.example",
                  f"A ordinary host name still declares and stays live: {e_ok}")
            # F36 broken call log (M2-F36): allow() refuses as Void before writing
            # the store or a row, naming the break and the fix; policy() writes the
            # same sentence as a trailing `#` comment that egress-proxy load_policy
            # still loads; a sound log declares as before with no comment.
            f36log = os.path.join(vdir, "f36-broken.tsv")
            os.environ["CALL_LOG_FILE"] = f36log
            e_f36 = allow(prog, "w", "f36-ok1.example", by="op")
            store_f36 = open(store_path, encoding="utf-8").read()
            with open(f36log, "a", encoding="utf-8") as f:
                f.write("\t".join([stamp(time.time()), "cBROKEN", "net-allow",
                                   "host=bad.example,seat=w", "-", "-", "-", "0",
                                   "BADPREV", "BADSHA"]) + "\n")
            log_f36_broken = open(f36log, encoding="utf-8").read()
            try:
                allow(prog, "w", "f36-after.example", by="op")
                f36_err = None
            except Void as e:
                f36_err = e
            check(f36_err is not None and "row 2 hash mismatch" in str(f36_err)
                  and "repair or rotate the call log before declaring hosts" in str(f36_err),
                  f"F36 allow() refuses on a broken call log as Void naming break and fix: {f36_err!r}")
            check(open(store_path, encoding="utf-8").read() == store_f36
                  and open(f36log, encoding="utf-8").read() == log_f36_broken
                  and e_f36["host"] == "f36-ok1.example",
                  "F36 refused declaration leaves store and call log unchanged")
            buf_f36 = io.StringIO()
            with contextlib.redirect_stderr(buf_f36):
                f36_live = declared_of(prog)
                f36_pol = policy(prog, ["api.example.org"], seat="w")
            want_comment = f"# {break_notice('row 2 hash mismatch')}"
            check([d["host"] for d in f36_live] == ["f36-ok1.example"]
                  and f36_pol[-1] == want_comment
                  and any(ln.startswith("f36-ok1.example until ") for ln in f36_pol)
                  and not any("f36-after.example" in ln for ln in f36_pol),
                  f"F36 policy() on broken log ends with break comment and drops post-break hosts: {f36_pol}")
            pol_file = os.path.join(vdir, "f36-policy")
            with open(pol_file, "w", encoding="ascii") as f:
                f.write("\n".join(f36_pol) + "\n")
            rules_f36, pins_f36, setup_f36 = _proxy_mod().load_policy(pol_file)
            rule_hosts = [r[0] for r in rules_f36]
            check(setup_f36 is False and pins_f36 == {}
                  and "api.example.org" in rule_hosts and "f36-ok1.example" in rule_hosts
                  and not any(h.startswith("#") for h in rule_hosts),
                  f"F36 egress-proxy load_policy ignores the trailing break comment: {rules_f36}")
            f36good = os.path.join(vdir, "f36-good.tsv")
            os.environ["CALL_LOG_FILE"] = f36good
            e_g1 = allow(prog, "w", "f36-sound1.example", by="op")
            e_g2 = allow(prog, "w", "f36-sound2.example", by="op")
            pol_good = policy(prog, ["api.example.org"], seat="w")
            check(log_break() is None and e_g1["host"] == "f36-sound1.example"
                  and e_g2["host"] == "f36-sound2.example"
                  and [d["host"] for d in declared_of(prog)] == ["f36-sound1.example", "f36-sound2.example"]
                  and not any("call log is broken" in ln for ln in pol_good),
                  f"F36 sound log declares as before with no break comment: {pol_good}")
            # F37 (M2-F37): logged() is silent only on FileNotFoundError and names
            # any other OSError once on stderr with the basename; declared_of()
            # falls back to row_ts only when `at` is absent, dropping a malformed
            # `at` and naming it once.
            os.environ["CALL_LOG_FILE"] = os.path.join(vdir, "does-not-exist-yet.tsv")
            got_miss, err_miss = logged_with_err("net-allow")
            check(got_miss == [] and err_miss == "",
                  f"F37 missing call log is silent: got={got_miss} err={err_miss!r}")
            f37dir = os.path.join(vdir, "dir-as-log")
            os.makedirs(f37dir)
            os.environ["CALL_LOG_FILE"] = f37dir
            got_dir, err_dir = logged_with_err("net-allow")
            buf_dir = io.StringIO()
            with contextlib.redirect_stderr(buf_dir):
                live_dir = declared_of(prog)
            check(got_dir == [] and live_dir == []
                  and len(err_dir.splitlines()) == 1 and "dir-as-log" in err_dir
                  and vdir not in err_dir,
                  f"F37 directory as call log names basename once on stderr and yields no declaration: "
                  f"got={got_dir} err={err_dir!r}")
            f37at = os.path.join(vdir, "f37-malformed-at.tsv")
            os.environ["CALL_LOG_FILE"] = f37at
            t_f37 = time.time()
            forge("bad-at1.example", at="garbage", until=stamp(t_f37 + 1800), row_ts=stamp(t_f37))
            forge("bad-at2.example", at="not-a-date", until=stamp(t_f37 + 1800), row_ts=stamp(t_f37))
            forge("legacy-noat.example", dated=False, until=stamp(t_f37 + 1800), row_ts=stamp(t_f37))
            forge("good-at.example", at=stamp(t_f37), until=stamp(t_f37 + 1800), row_ts=stamp(t_f37))
            buf_at = io.StringIO()
            with contextlib.redirect_stderr(buf_at):
                live_at = declared_of(prog, now=t_f37)
            check([d["host"] for d in live_at] == ["legacy-noat.example", "good-at.example"]
                  and len(buf_at.getvalue().splitlines()) == 1 and "malformed at" in buf_at.getvalue(),
                  f"F37 malformed at is dropped and named once while absent at keeps row_ts fallback: "
                  f"live={[d['host'] for d in live_at]} err={buf_at.getvalue()!r}")
            # K call-log record discriminator (hygiene H2b part B, extended by H2c):
            # rc 3 is Locked and any other non-id exit is Void when no id came; a
            # recorded command that exits non-zero wrote a row declared_of never
            # counts, so _store puts the store back and raises Void naming its rc
            klog = os.path.join(vdir, "k-rec.tsv")
            orig_rc_sh = env_mod.sh
            t_k = time.time()
            entry_k = {"host": "k-rec.example", "seat": "w", "until": stamp(t_k + 1800),
                       "by": "op", "at": stamp(t_k)}
            entry_k2 = {"host": "k-lock.example", "seat": "w", "until": stamp(t_k + 1800),
                        "by": "op", "at": stamp(t_k)}
            try:
                os.environ["CALL_LOG_FILE"] = klog
                store_before_k = open(store_path, encoding="utf-8").read()

                def _rc_sh_cmd_rc3(argv, **kw):
                    cut = argv.index("--")
                    return orig_rc_sh(argv[:cut + 1] + ["/bin/sh", "-c", "exit 3"], **kw)

                env_mod.sh = _rc_sh_cmd_rc3
                try:
                    cid_k = _store(prog, [entry_k], entry_k)
                    check(False, f"K _store returned on a recorded command rc=3: {cid_k!r}")
                except Void as e:
                    check("exited 3" in str(e), f"K a recorded command rc=3 is Void naming its rc: {e}")
                except Locked as e:
                    check(False, f"K _store raised Locked on a recorded command rc=3: {e!r}")
                env_mod.sh = orig_rc_sh
                k_rows = open(klog, encoding="utf-8").read().splitlines() if os.path.exists(klog) else []
                check(len(k_rows) == 1 and open(store_path, encoding="utf-8").read() == store_before_k,
                      f"K _store rolls the store back when its row's command exits 3: rows={len(k_rows)}")
                env_mod.sh = lambda argv, **kw: subprocess.CompletedProcess(
                    argv, 3, "", "call-log: the log is locked after 30 s, command rc=0\n")
                try:
                    _store(prog, [entry_k, entry_k2], entry_k2)
                    check(False, "K _store locked with no id raises Locked")
                except Locked as e:
                    check("locked" in str(e) and open(store_path, encoding="utf-8").read() == store_before_k,
                          f"K _store locked with no id raises Locked and rolls back: {e}")
                env_mod.sh = orig_rc_sh
                k_baddir = os.path.join(vdir, "k-unwritable-dir")
                os.mkdir(k_baddir)
                os.environ["CALL_LOG_FILE"] = k_baddir
                try:
                    _store(prog, [entry_k, entry_k2], entry_k2)
                    check(False, "K _store refused with no id raises Void")
                except Void as e:
                    check("nothing was declared" in str(e)
                          and open(store_path, encoding="utf-8").read() == store_before_k,
                          f"K _store refused with no id raises Void and rolls back: {e}")
            finally:
                env_mod.sh = orig_rc_sh
        finally:
            if old_tok is None:
                os.environ.pop("CALL_LOG_TOKEN", None)
            else:
                os.environ["CALL_LOG_TOKEN"] = old_tok
        if old_log is None:
            os.environ.pop("CALL_LOG_FILE", None)
        else:
            os.environ["CALL_LOG_FILE"] = old_log
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print(f"selftest: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "selftest: FAIL")
    return 0 if ok[0] and not bad[0] else 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (Refused, Finding) as e:
        die(str(e), 1)
    except Locked as e:
        die(str(e), 3)
    except Void as e:
        print(f"reach: VOID, {e}", file=sys.stderr)
        sys.exit(2)
    except OSError as e:
        print(f"reach: VOID, {e}", file=sys.stderr)
        sys.exit(2)
