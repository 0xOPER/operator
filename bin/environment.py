#!/usr/bin/env python3
"""environment -- signed environments: where a program's work may run besides the jail.

A program declares its environments in charter.toml as [[environment.<name>]]
blocks (docs/charter.md): an image pinned by digest, the runtime, devices, host
mounts, the network, limits, the user and its writable scratch. The block sits
inside the signed closure like every other program file, so an edited
environment is an edited program: the arm ruling no longer verifies.

This tool is the only container client. A caller brings an environment name, a
command and a work directory; everything else comes from the signed spec: no
network, a read-only rootfs, every capability dropped, no new privileges, the
spec's user (never root, and the engine's own uid, so the files it writes stay
the engine's), memory, CPU, process and wall limits. The image is never pulled:
it must be present locally under exactly that digest. The arm ruling is
verified before every run.

Every run leaves a receipt in the hash-chained call log: environment, image,
argv hash, exit code, duration, runtime. A contract row with env = "<name>"
runs its check through the same door, with the pinned oracle and runner
configs mounted read-only over the export exactly as the jail binds them.

A 137 exit the door did not cause (neither wall clock nor turn abort) is a
memory kill only on a witness: State.OOMKilled at the exit, an oom action in
the daemon's event stream read once after the exit, or State.OOMKilled read
once more before the container goes (for a kill whose event was lost). When
any witness says so, meta["oom"] is true and the front door reports
"(killed by its memory limit)". When the stream is blind and the flag reads
false on both reads (including a runaway killed before the daemon's OOM
watcher is attached), the run is reported unwitnessed: rc=137, meta["oom"]
false, and the front door says "(killed, cause unknown)", never red and never
claimed as a memory kill.

A seat with env = ["<name>"] gets the door inside its jail as a socket
(Door here, bin/lib/op-env.py there): the engine serves it, one request at a
time, grants and budget checked on this side. The turn's end is the run's end.
When the runtime, or the call log, refuses a run, the seat gets a fixed reason
it can act on; the component's own text, which can name host paths, stays in
the engine's log (its stderr), where nobody jailed reads it (review F13).

Every run is labelled with what it is: the environment, the program, the run and
the attempt it belongs to, and the engine process that launched it. No run
outlives its engine: at every tick's start and before a door opens, the engine
removes what a dead engine of the same program left in the daemon, by id and
with a row in the call log, and touches nothing it cannot prove its own (reap).

The read class (docs/charter.md section 5) is a host directory a seat may
read, bound read-only at its own path. The charter lists the directories
([reach].read, checked here); a seat's grant names one of them or a directory
inside it; and every path meets the environment's mount law plus a stricter
one (read_refusal): no link anywhere on the path, never at or above the
engine's own tree, its state or the program, never a credential directory,
never a home.

usage: environment.py validate <program-dir> [--json]
       environment.py run <program-dir> --env NAME [--work DIR] [--timeout S] [--run NAME]
                          [--json] -- <cmd...>
       environment.py --selftest | --first-level
env: OPERATOR_HOME, CALL_LOG_FILE, CONTRACT_REPO and CONTRACT_PIN when the arm
     ruling closes over a base commit (or the run that holds them: --run, and
     the worker's own run at the door), OPERATOR_CONTAINER_CLI (test seam: a
     fixture under test/ in the runtime's shape, honoured inside a selftest
     only), OPERATOR_REQUIRE_LIVE=1
     (the first-level suite's live container arms may not skip: exit 2)
exit: 0 the command's own code, 1 refused or a finding, 2 usage or VOID,
      3 the call log is locked
"""
import contextlib
import datetime
import errno
import hashlib
import io
import ipaddress
import json
import os
import pwd
import re
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bin"))

CHARTER = "charter.toml"
SCHEMA = 1
CHARTER_KEYS = ("schema", "name", "standing", "purse", "reach", "evidence",
                "reserved", "environment")
ENV_REQUIRED = ("image", "runtime", "user", "limits")
ENV_KEYS = {"image": str, "runtime": str, "devices": list, "mounts": list,
            "network": str, "rootfs": str, "writable": list, "user": str,
            "limits": dict}
LIMIT_KEYS = {"memory": str, "cpus": (int, float), "pids": int, "wall": int}
# podman follows a rootless-identity probe: its uid mapping is not the engine's
RUNTIMES = ("docker",)
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
DIGEST_RE = re.compile(r"^(?:[a-z0-9][a-z0-9._/-]{0,255}@)?sha256:([0-9a-f]{64})$")
SIZE_RE = re.compile(r"^[0-9]+[kmg]$")
STAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
USER_RE = re.compile(r"^([1-9][0-9]{0,9}):([1-9][0-9]{0,9})$")
# a host, or (for [reach].allow and .deny) a leading dot: the proxy's "every subdomain"
HOST_RE = re.compile(r"^\.?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
MOUNT_RE = re.compile(r"^(/[A-Za-z0-9._+/-]*):(ro|rw)$")
WRITABLE_RE = re.compile(r"^(/[A-Za-z0-9._+-]+(?:/[A-Za-z0-9._+-]+)*):([0-9]+[kmg])$")
# the operator's vouch for a reach host: host=address:port (bin/reach.py reads it)
PIN_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*"
                    r")=((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$")
# a host path an environment may never mount: the roots of the host itself and
# the daemon's sockets. The engine's own tree and state join at validate time.
# Every member is a SUBTREE, by whole path segments: /etc refuses /etc/ssl, and
# /dev does not refuse /developer (in_subtree). /home is the one exact member
# here and no subtree: /home itself is above every home, and a home is the
# homes law's (read_refusal's loop, where a directory in the engine's own
# user's home is the owner's to name). /root is a subtree below: the engine
# refuses to run an environment as root, so everything under /root is another
# user's home.
SYSTEM_PATHS = ("/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32",
                "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/usr",
                "/var", "/var/lib", "/var/lib/containers", "/var/lib/docker",
                "/var/lib/podman", "/var/run", "/run/docker", "/run/podman",
                "/run/user", "/snap")
# the host's own roots, as subtrees, by whole path segments (M2-F2): /etc/ssl,
# /boot/grub, /usr/local/etc and /var/log are all inside one of these, and
# /developer is not /dev. Each is refused whole, literal and resolved. /home is
# not here (it is an exact member of SYSTEM_PATHS: a read root under the
# engine's own user's home is the owner's to name, the reviewer never asked for
# more, and a CI runner's whole world -- its CLIs included -- lives under
# /home/runner). /root is here: no environment runs as root.
SYSTEM_TREES = ("/etc", "/usr", "/boot", "/bin", "/sbin", "/lib", "/lib32", "/lib64",
                "/root", "/snap", "/var", "/run", "/proc", "/sys", "/dev")
SOCKETS = ("docker.sock", "podman.sock", "containerd.sock", "crio.sock",
           "containers.sock")
# the door's own paths INSIDE a container: a spec never mounts a host directory
# onto one, nor anything below one (a subtree: /work/sub was mountable before
# M2-F2). /opt is the same law for the adapters' CLI tree (OPERATOR_CLI_DIR
# binds at /opt/cli, bin/spawn.py). /tmp is the one member asked EXACTLY: on the
# host it is where data and every fixture lives, and the rooms law already
# refuses its root whole; inside a container /tmp belongs to the door
RESERVED = ("/work", "/tmp", "/w", "/prog", "/env", "/engine", "/opt")
RESERVED_SUBTREES = tuple(r for r in RESERVED if r != "/tmp")
# the read class: a credential or SSH directory by its path components (the
# names the release lint refuses)
CREDENTIAL_DIRS = {(".ssh",), (".aws",), (".kube",), (".docker",), (".gnupg",),
                   (".claude",), (".codex",), (".config", "gh")}
# /dev paths that are the host itself, not a device for a program
HOST_DEVICES = ("/dev/mem", "/dev/kmem", "/dev/kmsg", "/dev/console", "/dev/port", "/dev/cpu",
                "/dev/vmci", "/dev/memproxy")
FSIZE = 512 * 1024 * 1024  # RLIMIT_FSIZE of every run, the jail's own limit (bin/spawn.py, bin/contract.py)
LOG_CAP = 1024 * 1024     # the first bytes kept, as the jail's run_capped keeps them
LOG_MAX = "4m"            # the daemon's log rotation: a printing runaway costs disk, not the host
POLL = 0.25
KILL_GRACE = 30           # seconds a killed run gets to die before the door gives up on it
# the witness of a 137 the door did not cause (memory_kill): the daemon's client has
# WITNESS_CONNECT seconds to show its stream, and the read has WITNESS_WAIT from the
# stream's first byte. Measured on the VM's real daemon (2026-11-30: an OOM-killed
# container, its exit seen as the door sees it): the `oom` action comes with the
# stream's first bytes, at most 6 ms after them in 70 runs, 50 of them under 16 and
# 64 busy loops; the first byte came 18 ms after the exit idle, 89 ms under 16 loops
# and 240 ms under 64. On CI's loaded runner (run 46509955089) the client took most
# of two seconds to connect, and the old bound had no more than that to give.
# The `oom` itself can come late: on CI's runners it arrived more than two seconds
# after the stream's first byte four times on 2026-12-01 (runs 46619121306 and
# 46693796818, arm L4; 46661867195 and that day's first battery, arm L4b), each
# time for a kill 0.4 s after the start, on a runner under load. The read ends the
# moment the event arrives, so the bound costs only the unwitnessed case
WITNESS_CONNECT = 10        # seconds the client has to show the daemon's stream (its start is the host's)
WITNESS_WAIT = 10           # seconds the stream is read for an `oom` logged late: five times the latest CI showed
FAKE = os.path.join(ROOT, "test", "lib", "fake-container.py")
# the worker's door: the environment socket a jail may carry when its seat holds env grants
ENV_SOCK = "/op-envd.sock"        # the socket inside the jail
ENV_WORK = "/w/envwork"           # the seat's staged directory in the jail; /work inside the environment
ENV_CLIENT = "/engine/op-env.py"  # the jailed client (bin/lib/op-env.py), read-only
DOOR_OUT = 16 * 1024              # what one answer carries back to the jail
DOOR_IN = 512 * 1024              # the largest request the door reads
DOOR_READ = 10                    # seconds the door waits for one request to arrive whole
RUNTIME_CALL = 120                # seconds any one call to the runtime may take
MAX_ARGS, MAX_ARG = 64, 4096
WORK_FILES, WORK_BYTES = 20000, 1024 * 1024 * 1024   # the receipt's fingerprint budget, at most
# what a run is, on the daemon (review F6): the environment, the program, the run, the
# attempt, and the engine process that launched it (boot id, pid, the pid's start time)
L_ENV, L_PROGRAM, L_RUN, L_ATTEMPT, L_LAUNCH = ("operator.env", "operator.program", "operator.run",
                                                "operator.attempt", "operator.launcher")
LAUNCH_RE = re.compile(r"^([0-9a-f-]{0,36}):([0-9]{1,10}):([0-9]{1,20})$")
REAP_FORMAT = "{{.Id}} {{.Name}} {{.State.Status}} {{json .Config.Labels}}"   # one line per container
KEY_RE = re.compile(r"[^A-Za-z0-9._-]")   # what a call-log key's value may hold
# what a seat is told when an engine component's own error text would otherwise
# reach it (review F13): the text can name host paths, and stays in the engine's log
RUN_REFUSED = ("the runtime refused to start the run. The daemon's message is in the engine's "
               "log, where nobody jailed reads it: ask again, and if it is refused twice, "
               "tell the operator to look")
LOG_REFUSED = ("the engine's call log refused this run's receipt, so the run leaves no record and "
               "nothing unrecorded counts. The operator's log says why: tell the operator")


class Void(Exception):
    pass


class Refused(Exception):
    pass


class Finding(Exception):
    pass


class Locked(Exception):
    pass


def die(msg, code):
    print(f"environment: {msg}", file=sys.stderr)
    sys.exit(code)


def note(msg):
    """A line for the engine's own log, its stderr: what no jailed seat reads."""
    print(f"environment: {msg}", file=sys.stderr, flush=True)


def sh(argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL, **kw)


def runtime_sh(argv, **kw):
    """One call to the container runtime, with a deadline: a daemon that hangs
    is VOID, never a thread of the door held for good (review F12)."""
    try:
        return sh(argv, timeout=RUNTIME_CALL, **kw)
    except subprocess.TimeoutExpired:
        raise Void(f"the runtime didn't answer `{argv[1] if len(argv) > 1 else argv[0]}` "
                   f"within {RUNTIME_CALL} s")


def room_roots():
    """The directories the engine's own rooms may live in: the two candidates
    of short_dir, /tmp and the temp dir, once each and never /. Each is the
    engine's own, whole, on any host: every door's socket room (op-envd-,
    op-ctld-, op-egress-) is a private directory of the engine's uid inside
    one, and a jailed seat is that uid too (room_refusal)."""
    return tuple(c for c in dict.fromkeys(("/tmp", tempfile.gettempdir())) if c != os.sep)


def short_dir():
    """Where an AF_UNIX socket may live: the shortest writable of the room
    roots. A socket path is capped at 108 bytes; an attempt's is not short."""
    return min((c for c in room_roots()
                if os.path.isdir(c) and os.access(c, os.W_OK)), key=len)


def room_refusal(host):
    """Why nothing mounts, reads or binds ro one of the engine's own room
    roots (room_roots), or anything ABOVE one, or None when `host` is neither.
    The literal and its resolution are both asked, as every fence here asks
    them: a link to a room root binds the rooms, and a root named through a
    link is the root; a directory holding a root binds the rooms with it (the
    M2 verification's F34). The threat: a seat that could reach a root could
    reach every seat's socket room (the door's review, question 4)."""
    roots = room_roots()
    mine = {os.path.normpath(r) for r in roots} | {os.path.realpath(r) for r in roots}
    for c in (os.path.normpath(host), os.path.realpath(host)):
        if c in mine:
            return (f"{host!r} is the engine's own rooms, where its doors' sockets live: "
                    "name a directory of yours below it")
        for r in mine:
            if in_subtree(r, (c,)):
                return (f"{host!r} is above the engine's own rooms ({r}), where its doors' "
                        "sockets live: name a directory of yours beside them, never one that "
                        "holds them")
    return None


def extra_roots():
    """The engine's own tree and its state: what no environment may mount, the
    same two roots a seat's ro paths may never touch (bin/team.py)."""
    import team as team_mod
    return team_mod.engine_roots()


# --- the charter ------------------------------------------------------------------------


def charter(prog):
    """The parsed charter.toml, or None for a program that declares none (the
    degenerate charter: no reach, no environments)."""
    path = os.path.join(prog, CHARTER)
    if not os.path.lexists(path):
        return None
    if os.path.islink(path) or not os.path.isfile(path):
        raise Finding(f"{CHARTER} must be a regular file")
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise Finding(f"{CHARTER} doesn't parse: {e}")
    except OSError as e:
        raise Void(f"{CHARTER} can't be read: {e}")
    return doc


def _number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _intext(v):
    return isinstance(v, str) and bool(v) and "\x00" not in v and not any(ord(c) < 32 for c in v)


def _utf8_ok(text):
    """Whether `text` encodes as UTF-8. A lone surrogate doesn't: it would raise
    out of the runtime call."""
    try:
        text.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _hosts(v):
    return isinstance(v, list) and all(isinstance(h, str) and HOST_RE.fullmatch(h) for h in v)


def _stamp_epoch(text):
    """The epoch of the charter's stamp (2030-01-01T00:00:00Z, UTC), or None."""
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def charter_findings(doc, prog=None, walk=False):
    """Every finding of one charter; an empty list is a valid charter. The sections
    later milestones enforce (purse, reach, evidence, reserved) are shape-checked
    here and nothing more, except [reach].read: the read class's directories meet
    the path law now (read_refusal), with the program among the roots when named;
    and [standing].not_after past its date, when nothing of the charter is law.
    Runtime callers (specs, reach_of) ask the path law without walking (`walk=False`);
    validate (`walk=True`) walks what each root holds."""
    out = []
    if type(doc.get("schema")) is not int or doc["schema"] != SCHEMA:
        out.append(f"schema must be the integer {SCHEMA}, not {doc.get('schema')!r}")
    for k in doc:
        if k not in CHARTER_KEYS:
            out.append(f"unknown key {k!r}: the charter names {', '.join(CHARTER_KEYS)}")
    if not isinstance(doc.get("name"), str) or not ID_RE.fullmatch(doc["name"]):
        out.append(f"name must be [a-z0-9][a-z0-9._-]{{0,63}}, not {doc.get('name')!r}")
    sections = (("standing", ("not_after",)),
                ("purse", ("usd", "minutes", "context", "concurrency")),
                ("reach", ("profile", "declared_max", "declared_ttl", "allow", "deny", "pins",
                           "read")),
                ("evidence", ("min_mutation_kill",)),
                ("reserved", ("extra",)))
    body_of = {}
    for sec, keys in sections:
        if sec not in doc:
            continue
        body = doc[sec]
        if not isinstance(body, dict):
            out.append(f"[{sec}] must be a table")
            continue
        body_of[sec] = body
        for k in body:
            if k not in keys:
                out.append(f"[{sec}] takes {', '.join(keys)}, not {k!r}")
    standing, purse = body_of.get("standing", {}), body_of.get("purse", {})
    reach, evidence, reserved = body_of.get("reach", {}), body_of.get("evidence", {}), body_of.get("reserved", {})
    if "not_after" in standing and not (isinstance(standing["not_after"], str)
                                        and STAMP_RE.fullmatch(standing["not_after"])):
        out.append("[standing] not_after takes 2030-01-01T00:00:00Z, UTC")
    if "not_after" in standing and _stamp_epoch(standing["not_after"]) is not None \
            and _stamp_epoch(standing["not_after"]) <= time.time():
        # the charter is standing until the owner says it stops: past that
        # date nothing of it is law (the review's open question 12)
        out.append(f"[standing] not_after has passed: the charter stood until {standing['not_after']}; "
                   "the owner signs a new date")
    for k in ("usd", "minutes", "context"):
        if k in purse and not (_number(purse[k]) and purse[k] >= 0):
            out.append(f"[purse] {k} must be a non-negative number")
    if "concurrency" in purse and not (type(purse["concurrency"]) is int and purse["concurrency"] >= 1):
        out.append("[purse] concurrency must be an integer of at least 1")
    if "profile" in reach and reach["profile"] not in ("closed", "dev", "research"):
        out.append(f"[reach] profile is closed, dev or research, not {reach['profile']!r}")
    for k, low in (("declared_max", 0), ("declared_ttl", 1)):
        if k in reach and not (type(reach[k]) is int and reach[k] >= low):
            out.append(f"[reach] {k} must be an integer of at least {low}")
    for k in ("allow", "deny"):
        if k in reach and not _hosts(reach[k]):
            out.append(f"[reach] {k} must be a list of hosts")
    if "pins" in reach and not (isinstance(reach["pins"], list)
                                and all(pin_ok(p) for p in reach["pins"])):
        out.append("[reach] pins is a list of 'host=address:port' (an IPv4 address, a port below 65536)")
    if "read" in reach and not (isinstance(reach["read"], list)
                                and all(isinstance(p, str) for p in reach["read"])):
        out.append("[reach] read is a list of absolute host directories")
    for p in (reach.get("read") if isinstance(reach.get("read"), list) else []):
        if isinstance(p, str):
            why = read_refusal(p, read_roots(prog), walk=walk)
            if why:
                out.append(f"[reach] read {why}")
    if "min_mutation_kill" in evidence and not (
            _number(evidence["min_mutation_kill"]) and 0 <= evidence["min_mutation_kill"] <= 1):
        out.append("[evidence] min_mutation_kill is a share between 0 and 1")
    if "extra" in reserved and not (isinstance(reserved["extra"], list)
                                    and all(isinstance(x, str) and ID_RE.fullmatch(x)
                                            for x in reserved["extra"])):
        out.append("[reserved] extra must be a list of names, [a-z0-9][a-z0-9._-]{0,63}")
    out += environment_findings(doc, prog)
    return out


def pin_ok(pin):
    """A charter pin is 'host=IPv4:port' with a real address and a real port."""
    m = isinstance(pin, str) and PIN_RE.fullmatch(pin)
    if not m:
        return False
    try:
        ipaddress.ip_address(m.group(5))
    except ValueError:
        return False
    return int(m.group(6)) <= 65535


def in_subtree(path, trees):
    """Whether `path` is one of `trees`, or below one, by whole path segments:
    /etc/ssl is in /etc's subtree, /developer is not in /dev's (M2-F2). The host
    root holds everything, so no tree list can be asked without it."""
    return any(path == t or (t == "/" and path.startswith("/")) or
               (t != "/" and path.startswith(t + "/")) for t in trees)


def mount_refusal(host, roots=None, homes=None):
    """Why an environment may not mount this host path, or None when it may. One
    law for a mount, a read and an ro path (M2-F2, question 3): one clean
    absolute path, the host's own roots as SUBTREES (in_subtree: /etc and
    everything below it), the container sockets, the engine's own tree and state
    and everything they hold or sit above, the paths the door uses inside an
    environment (and /opt, where the adapters' CLI tree binds), the engine's own
    rooms, and `_credential_home_link_refusal` (never a credential or SSH
    directory, never a home directory or anything above one, never inside
    another user's home, and no link anywhere on the path). The literal and the
    resolved path are both asked for every one of them: a link into a system
    tree or onto a daemon's socket is a bind of that tree (the review's table)."""
    import team as team_mod
    if roots is None:
        roots = extra_roots()
    p = os.path.normpath(host)
    if p != host or "//" in host:
        return f"{host!r}: write it as one clean absolute path"
    cands = (p, os.path.realpath(p))
    if any(c in SYSTEM_PATHS for c in cands):
        # the message today's arms pin: the exact member named
        return f"{host!r} is the host's own {p}: a spec mounts data, never the host"
    if any(c.rsplit("/", 1)[-1].endswith(".sock") or any(s in c for s in SOCKETS)
           for c in cands):
        return f"{host!r} is a container socket: the engine is the only container client"
    # the ro law of bin/team.py, literal and resolved: inside the engine's tree
    # or state, or an ANCESTOR of either, crosses it. Asked before the host's own
    # roots so a path inside the engine's tree names the engine it would expose,
    # even where that tree sits under /var or /home (the review's table, M2-F6)
    if any(team_mod.crosses_engine(c, roots) for c in cands):
        return f"{host!r} is the engine's own tree or state, or names an ancestor of it"
    if any(in_subtree(c, SYSTEM_TREES) for c in cands):
        return f"{host!r} is a system path: a spec mounts data, never the host"
    if any(in_subtree(c, RESERVED_SUBTREES) or c.startswith("/w/") or c in RESERVED
           for c in cands):
        return f"{host!r} is a path the door uses inside the environment"
    return room_refusal(host) or _credential_home_link_refusal(host, homes)


def read_roots(prog=None):
    """The roots a read path may never touch or hold: the engine's own tree and
    its state (extra_roots, as for a mount: the default state root too, when
    OPERATOR_HOME names none, since every run directory, and so every attempt's
    writable world, is under it), and the program."""
    return extra_roots() + ((os.path.realpath(prog),) if prog else ())


def read_refusal(host, roots=(), homes=None, walk=True):
    """Why a seat may not read this host path, or None when it may. The environment's
    mount law first (mount_refusal: one clean absolute path, never the host root, a
    system path or prefix, a container socket, at, inside or above an engine root --
    the fence of bin/team.py, the program a root here too -- a path the door uses),
    then the stricter law the read class demands (docs/charter.md section 5): never
    a credential or SSH directory; never a home directory or anything above one,
    whoever's it is (each tool keeps its credentials in its user's home), and never
    inside another user's; no link anywhere on the path (a link moves the bind's
    target off what was checked). Those last two are `_credential_home_link_refusal`,
    the one home of the law a prefix bound whole must meet too (M2-F19).
    `homes` is the user database as (uid, home) pairs -- the selftest brings its
    own. Existence is the caller's to ask: a charter is law, a grant is a directory
    on this host. Last, what the root HOLDS (read_root_refusal): a FIFO, a socket,
    a mount or a tree past the walk's budget refuses it, because the bind is
    recursive and read-only stops none of them (M2-F4, M2-F5). `walk=False` asks
    the path alone, for the callers that check a path the engine itself is about
    to create."""
    if not host.startswith("/"):
        return f"{host!r} is not an absolute host path"
    why = mount_refusal(host, roots, homes)
    if why:
        return why
    why = _credential_home_link_refusal(host, homes)
    if why:
        return why
    p = os.path.normpath(host)
    if walk and os.path.isdir(p):
        held = read_root_refusal(p)
        if held:
            return f"{host!r} {held}"
    return None


def _path_link_refusal(host):
    """No link anywhere on `host`'s path: a link moves what is bound off what was
    checked. Asked by _credential_home_link_refusal (a seat's read) and by
    cli_prefix_refusal (every adapter jail's CLI tree, M2-F19)."""
    parts = os.path.normpath(host).split("/")[1:]
    for i in range(1, len(parts) + 1):
        cur = "/".join([""] + parts[:i])
        if os.path.islink(cur):
            return f"{host!r} has a link on its path ({cur!r}): name the real directory"
        if not os.path.lexists(cur):
            break
    return None


def _credential_home_link_refusal(host, homes=None, links=True):
    """The read class's own half that needs no descriptor and reads nothing: never
    a credential or SSH directory; never a home directory or anything above one;
    never inside another user's home; and (when `links` is true) no link anywhere
    on the path. Asked by read_refusal (a seat's read), and by cli_prefix_refusal
    (every adapter jail's CLI tree, M2-F19), because both bind a host directory
    whole, read-only, and neither may carry a home, a credential tree or a link's
    target into the jail."""
    p = os.path.normpath(host)
    parts = p.split("/")[1:]
    for i, part in enumerate(parts):
        if (part,) in CREDENTIAL_DIRS or (i and tuple(parts[i - 1:i + 1]) in CREDENTIAL_DIRS):
            return (f"{host!r} names a credential or SSH directory "
                    f"({'/'.join([''] + parts[:i + 1])}): a seat never reads one")
    me = os.getuid()
    if homes is None:
        db = [(e.pw_uid, e.pw_dir) for e in pwd.getpwall()]
        env_home = os.environ.get("HOME", "")
        if env_home.startswith("/"):
            db.append((me, env_home))
    else:
        db = homes
    for uid, home in db:
        # each home, normalised and resolved, asked in both directions (M2-F3):
        # where /home is a link (/home -> /var/home, as Fedora Silverblue,
        # CoreOS and ostree hosts make it) the real ancestor of every home
        # passed, and with it every .ssh, .aws, .gnupg, .claude, .codex and
        # .config/gh inside them; a pw_dir with a trailing slash escaped the
        # "inside another user's home" test because home + "/" doubled it
        cands = {os.path.normpath(h) for h in (home, os.path.realpath(home))}
        for h in cands - {"/", ""}:
            if not h.startswith("/"):
                continue
            if h == p or h.startswith(p + "/"):
                return (f"{host!r} is a home directory, or holds one ({h}): every credential "
                        "directory in a home would ride the bind")
            if uid != me and p.startswith(h + "/"):
                return f"{host!r} is inside another user's home ({h}): a seat never reads one"
    return _path_link_refusal(host) if links else None


# what a read root may HOLD (M2-F4, M2-F5): bwrap --ro-bind is a recursive bind,
# so a mount at or under a listed root crosses into the jail unseen by islink and
# realpath; and MS_NODEV, MS_RDONLY, --unshare-net and --unshare-ipc do not stop
# a FIFO or a pathname socket inside it (connect() on an AF_UNIX socket by inode
# works across a network namespace and needs the inode's write permission, not
# the mount's; a FIFO's pipe is the host's). So the engine looks at what the root
# holds, by descriptor, before anything is bound. The walk STATS ONLY: it never
# opens a file, so it costs one lstat a turn per entry and reads no dataset
READ_ENTRIES = 100000          # entries one read-root walk names before it refuses (a budget, not a
                               # limit: a dataset larger than this refuses and says so, never half-checks)
READ_DEPTH = 64                # directory levels one read-root walk descends


def _read_root_reason(name, st, links=False):
    """Why one entry under a read root refuses the root, or None. Only the kinds
    that cross a read-only bind carry a signal into the host: a FIFO and a
    pathname socket. A device node is refused by the bind itself (MS_NODEV), and
    a link is not followed here (O_NOFOLLOW opens it and says what it is); when
    `links` is true (a contract row's `ro` directory, M3-F29), a symlink inside
    the directory refuses too."""
    if stat.S_ISFIFO(st.st_mode):
        return f"holds a FIFO ({name})"
    if stat.S_ISSOCK(st.st_mode):
        return f"holds a socket ({name})"
    if links and stat.S_ISLNK(st.st_mode):
        return f"holds a symlink ({name})"
    return None


def read_root_refusal(host, fd=None, links=False):
    """Why a seat may not bind this host directory as a read root, or None when it
    may: what the root HOLDS is part of the law (M2-F4, M2-F5). Walked by
    descriptor, lstat only (nothing under the root is opened for reading, so a
    turn's cost is one lstat per entry and no dataset byte), O_NOFOLLOW on each
    directory, to READ_ENTRIES entries and READ_DEPTH levels: a FIFO or a socket
    of any name refuses the root, and so does a walk that could not finish
    inside its budget (a root the engine cannot see whole is not bound half).
    On Linux /proc/self/mountinfo is read too: a mount point below the root, or
    a root whose covering mount is a bind into another tree, refuses it (the
    bind is recursive and would carry the foreign tree in).

    `fd` is the descriptor the CALLER opened (bin/spawn.py's open_read_root,
    which is also what --ro-bind-fd binds): then the inode walked here IS the
    inode bound, one open for both questions. Without it the root is opened,
    walked and closed, which is what validate asks (no bind follows)."""
    own = fd is None
    if own:
        try:
            fd = os.open(host, OPEN_DIR)
        except OSError as e:
            return f"can't be opened to see what it holds ({e.strerror or e})"
    try:
        seen, stop = _read_walk(fd, host, 0, [READ_ENTRIES], links=links)
    finally:
        if own:
            os.close(fd)
    if seen is not None:
        return seen
    if stop == "budget":
        return (f"holds more than {READ_ENTRIES} entries or is deeper than {READ_DEPTH} "
                "levels, so the engine can't see all of it: name a smaller dataset")
    if stop == "unreadable":
        return ("holds a directory the engine can't read, so it can't see all of it: check "
                "the directory's permissions (the walk names every entry and opens none for "
                "reading)")
    return _mountinfo_refusal(host)


def _read_walk(dfd, host, depth, budget, links=False):
    """One directory of a read root, by descriptor. Returns (reason, stop): the
    reason a kind refuses it, and "budget" or "unreadable" when the walk ended
    before it was whole (each its own sentence above, because each has its own
    fix). Recursion is depth-first inside the loop: one subdirectory is opened,
    walked and closed before the next is named, so a directory wider than the
    engine's descriptor limit keeps no more than READ_DEPTH open at once.
    `budget` is a one-element list so every level spends the same count."""
    try:
        with os.scandir(dfd) as it:
            entries = list(it)
    except OSError:
        return None, "unreadable"
    for e in entries:
        budget[0] -= 1
        if budget[0] < 0:
            return None, "budget"
        try:
            st = os.stat(e.name, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            return None, "unreadable"
        why = _read_root_reason(os.path.join(host, e.name), st, links=links)
        if why:
            return why, None
        if stat.S_ISDIR(st.st_mode):
            if depth + 1 > READ_DEPTH:
                return None, "budget"
            try:
                sub = os.open(e.name, OPEN_DIR, dir_fd=dfd)
            except OSError:
                return None, "unreadable"
            try:
                why, stop = _read_walk(sub, os.path.join(host, e.name), depth + 1, budget, links=links)
            finally:
                os.close(sub)
            if why or stop:
                return why, stop
    return None, None


PSEUDO_FS = frozenset({
    "proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "securityfs",
    "debugfs", "tracefs", "configfs", "pstore", "efivarfs", "bpf",
    "binfmt_misc", "fusectl", "hugetlbfs", "mqueue", "autofs", "nsfs",
})


def _mountinfo_refusal(host, path="/proc/self/mountinfo"):
    """Why a read root may not be bound because of a mount (M2-F4, M2-F22), or
    None. On Linux /proc/self/mountinfo lists every mount of this namespace; its
    fields are id, parent, major:minor, mount root, mount point, options, ...,
    '-', fstype, source, super options. A mount point strictly below the root is
    a foreign tree the recursive bind would carry in; the longest-prefix mount
    covering the root (ancestor mounts included) refuses whenever it sits on a
    kernel or pseudo filesystem, has a mount root other than /, or binds a root
    already mounted elsewhere (such as a bind of /). The octal escapes (\\040 a
    space, \\011 a tab, \\012 a newline, \\134 a backslash) are decoded before
    comparing. A host without mountinfo (this Mac) has nothing to read. `path` is
    the seam the selftest brings its own listing through, as `clock` and `homes`
    are elsewhere: the room cannot mount, and the law is this function's."""
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    real = os.path.realpath(host)
    best = None
    first_point = {}
    for line in lines:
        left, sep, right = line.partition(" - ")
        fields = left.split(" ")
        if len(fields) < 5:
            continue
        dev = fields[2]
        mount_root = _mount_unescape(fields[3])
        point = _mount_unescape(fields[4])
        fstype = _mount_unescape(right.split(" ", 1)[0]) if sep and right else ""
        first_point.setdefault((dev, mount_root), point)
        covers = (point == "/" or point in (real, host)
                  or (point != "/" and (real.startswith(point + "/")
                                        or host.startswith(point + "/"))))
        if covers:
            if best is None or len(point) >= len(best[0]):
                best = (point, mount_root, dev, fstype)
        elif point.startswith(real.rstrip("/") + "/"):
            return (f"holds a mount of another tree below it ({point}): the bind is recursive "
                    "and would carry it into the jail")
    if best is None:
        return None
    bpoint, broot, bdev, bfstype = best
    if bfstype in PSEUDO_FS:
        return (f"sits on a kernel or pseudo filesystem ({bfstype!r} at {bpoint!r}): "
                "a seat reads data, never a kernel interface")
    if bpoint != "/" and (broot not in ("/", "")
                          or first_point.get((bdev, broot)) != bpoint):
        return (f"is itself a bind of another tree (its covering mount's root is {broot!r}): "
                "name the directory in the tree that holds it")
    return None


def _mount_unescape(text):
    """A mountinfo field with its octal escapes decoded (\\040 a space, \\011 a
    tab, \\012 a newline, \\134 a backslash)."""
    out, i = [], 0
    while i < len(text):
        if text[i] == "\\" and i + 3 < len(text) + 1 and re.fullmatch(r"[0-7]{3}", text[i + 1:i + 4]):
            out.append(chr(int(text[i + 1:i + 4], 8)))
            i += 4
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _device_name_refusal(path):
    if path == "/dev/net" or path.startswith("/dev/net/"):
        return f"{path!r} is the network stack's own control node: a program gets its network from [reach], never from a device"
    if path in HOST_DEVICES:
        return f"{path!r} is the host itself, not a device for a program"
    return None


def device_refusal(path):
    """Why an environment may not bind this /dev path, or None when it may.
    The host's own memory, log and console and the network stack's control
    nodes are refused by name, on every host; anything else that exists must
    be a character device (a block device is the host's disk, a directory or a
    file under /dev is not a device). One that doesn't exist here is the run's
    Void, since it may exist on the host that runs the environment."""
    if os.path.normpath(path) != path or "//" in path:
        return f"{path!r} must be a normalized device path"
    real = os.path.realpath(path)
    why = _device_name_refusal(path) or _device_name_refusal(real)
    if why:
        return why
    if path.startswith("/dev/") and not real.startswith("/dev/"):
        return f"{path!r} resolves outside /dev"
    try:
        st = os.stat(path)
    except OSError:
        return None
    if not stat.S_ISCHR(st.st_mode):
        return f"{path!r} is not a character device: a block device is the host's disk"
    return None


def environment_findings(doc, prog=None):
    # TOML reads [[environment.<name>]] as environment = {name: [block, ...]}: one
    # block per environment, and a repeated header appends to the same name.
    # `prog` is the program whose charter this is: with it, a mount meets the
    # SAME roots a read does (read_roots), so mounts = ["<prog>:rw"] -- a
    # container overwriting the program's signed files -- refuses (M2-F6)
    out = []
    envs = doc.get("environment", {})
    if not isinstance(envs, dict):
        return [f"[environment] holds one [[environment.<name>]] block per environment, "
                f"not {type(envs).__name__}"]
    for name, blocks in envs.items():
        w = f"environment {name!r}"
        if not ID_RE.fullmatch(name):
            out.append(f"environment names are [a-z0-9][a-z0-9._-]{{0,63}}, not {name!r}")
        if not isinstance(blocks, list) or not blocks or not all(isinstance(b, dict) for b in blocks):
            out.append(f"{w}: declare it as [[environment.{name}]]")
            continue
        if len(blocks) > 1:
            out.append(f"{w}: declared twice")
        spec = blocks[0]
        for k in spec:
            if k not in ENV_KEYS:
                out.append(f"{w}: unknown key {k!r}; the spec names {', '.join(sorted(ENV_KEYS))}")
        for k in ENV_REQUIRED:
            if k not in spec:
                out.append(f"{w}: {k} is required")
        if "image" in spec and not (isinstance(spec["image"], str) and DIGEST_RE.fullmatch(spec["image"])):
            out.append(f"{w}: image {spec['image']!r} must be pinned by digest: "
                       "`name@sha256:<64 hex>` or a local image id `sha256:<64 hex>`; "
                       "a tag moves, so it is refused")
        if "runtime" in spec and spec["runtime"] not in RUNTIMES:
            out.append(f"{w}: runtime is {' or '.join(RUNTIMES)}, not {spec['runtime']!r}"
                       + (" (podman follows a rootless-identity probe)"
                          if spec["runtime"] == "podman" else ""))
        if "devices" in spec:
            devs = spec["devices"]
            if not isinstance(devs, list) or not all(
                    isinstance(d, str) and (d == "gpu" or (d.startswith("/dev/") and ".." not in d
                                                           and _intext(d))) for d in devs):
                out.append(f"{w}: devices are 'gpu' or /dev paths, not {devs!r}")
            else:
                for d in devs:
                    why = device_refusal(d) if d != "gpu" else None
                    if why:
                        out.append(f"{w}: device {why}")
        if "mounts" in spec:
            mounts = spec["mounts"]
            if not isinstance(mounts, list) or not all(isinstance(m, str) for m in mounts):
                out.append(f"{w}: mounts is a list of '/host/path:ro' or '/host/path:rw'")
            else:
                for m in mounts:
                    mt = MOUNT_RE.fullmatch(m)
                    if not mt:
                        out.append(f"{w}: mount {m!r} must be '/host/path:ro' or '/host/path:rw'")
                        continue
                    why = mount_refusal(mt.group(1), read_roots(prog))
                    if why:
                        out.append(f"{w}: mount {why}")
        if "network" in spec and spec["network"] != "none":
            out.append(f"{w}: network is 'none' in this build (reach is a later milestone), "
                       f"not {spec['network']!r}")
        if "rootfs" in spec and spec["rootfs"] != "ro":
            out.append(f"{w}: rootfs is 'ro'; scratch space is a writable tmpfs, not the rootfs")
        if "writable" in spec:
            wr = spec["writable"]
            if not isinstance(wr, list) or not all(isinstance(x, str) for x in wr):
                out.append(f"{w}: writable is a list of '/path:size'")
            else:
                for x in wr:
                    wt = WRITABLE_RE.fullmatch(x)
                    if not wt:
                        out.append(f"{w}: writable {x!r} must be '/path:size' with a size like 256m")
                    elif wt.group(1) in RESERVED or wt.group(1).startswith("/w/"):
                        out.append(f"{w}: writable {x!r} names a path the door uses; pick another")
        if "user" in spec and not (isinstance(spec["user"], str) and USER_RE.fullmatch(spec["user"])):
            out.append(f"{w}: user is 'uid:gid' with both above zero (never root), "
                       f"not {spec['user']!r}")
        if "limits" in spec:
            lim = spec["limits"]
            if not isinstance(lim, dict) or set(lim) != set(LIMIT_KEYS):
                out.append(f"{w}: limits names memory, cpus, pids and wall, all four")
            else:
                if not (isinstance(lim["memory"], str) and SIZE_RE.fullmatch(lim["memory"])):
                    out.append(f"{w}: limits.memory is a size like 512m or 4g")
                if not (_number(lim["cpus"]) and lim["cpus"] > 0):
                    out.append(f"{w}: limits.cpus is a positive number")
                if not (type(lim["pids"]) is int and lim["pids"] >= 1):
                    out.append(f"{w}: limits.pids is an integer of at least 1")
                if not (type(lim["wall"]) is int and lim["wall"] >= 1):
                    out.append(f"{w}: limits.wall is the ceiling of one run, in seconds")
    return out


def specs(prog):
    """name -> environment spec with its defaults filled. Finding names the first bad one."""
    doc = charter(prog)
    if doc is None:
        return {}
    bad = charter_findings(doc, prog)
    if bad:
        raise Finding(f"{CHARTER}: {bad[0]}" + (f" (and {len(bad) - 1} more)" if len(bad) > 1 else ""))
    out = {}
    for name, blocks in doc.get("environment", {}).items():
        spec = blocks[0]
        out[name] = {**spec, "network": "none", "rootfs": "ro",
                     "devices": spec.get("devices", []), "mounts": spec.get("mounts", []),
                     "writable": spec.get("writable", [])}
    return out


def environment(prog, name):
    envs = specs(prog)
    if name not in envs:
        raise Refused(f"no environment {name!r} in {CHARTER}; declared here: "
                      f"{', '.join(sorted(envs)) or 'none'} (docs/charter.md)")
    return envs[name]


def _ruled_base(doc, run_name=None, run_dir=None):
    """For the duration of a verification, the base the ruling closed over. The
    owner signs with CONTRACT_REPO exported (docs/quickstart.md), so the closure
    names a base; the engine's own environment holds neither value, and without
    them the recomputed closure has no base and no longer equals the signed
    bytes. When neither is set, both come from the run: its parent clone and
    run.json's base_commit. What was there before is restored after. One law
    for every verifier: the worker's door, the front door and spawn.verify."""
    saved_cr, saved_cp = os.environ.get("CONTRACT_REPO"), os.environ.get("CONTRACT_PIN")
    if not saved_cr and ((doc.get("closure") or {}).get("base")):
        if run_dir is None and run_name:
            import spawn as spawn_mod
            run_dir = spawn_mod.run_dir_of(run_name)
        parent = os.path.join(run_dir, "parent") if run_dir else None
        if parent and os.path.isdir(os.path.join(parent, ".git")):
            os.environ["CONTRACT_REPO"] = parent
            runfile = os.path.join(run_dir, "run.json")
            if not saved_cp and os.path.isfile(runfile):
                try:
                    base = json.load(open(runfile, encoding="utf-8")).get("base_commit")
                    if base:
                        os.environ["CONTRACT_PIN"] = str(base)
                except (OSError, ValueError):
                    pass
    try:
        yield
    finally:
        for k, v in (("CONTRACT_REPO", saved_cr), ("CONTRACT_PIN", saved_cp)):
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


# the assignment, not the decorator: a line reading "@" + "contextlib." is an
# e-mail shape to the release lint's history step (bin/run.py does the same)
ruled_base = contextlib.contextmanager(_ruled_base)


def require_signed(prog, run_name=None, run_dir=None):
    """The arm ruling covers the program as it stands: an environment is signed
    with everything else in it, never on its own. Every run re-verifies it,
    over the base it closed over (ruled_base)."""
    import ruling as ruling_mod
    newest = ruling_mod.newest(prog, "arm")
    if newest is None:
        raise Refused(f"no arm ruling exists for {prog}: sign the program first "
                      "(operator ruling sign <dir> --kind arm)")
    name, doc = newest
    rname = run_name if run_name is not None else (
        os.path.basename(os.path.normpath(run_dir)) if run_dir else None)
    try:
        with ruled_base(doc, run_name, run_dir):
            ruling_mod.verify_one(prog, name, doc, run_name=rname)
    except ruling_mod.Refused as e:
        base = ((doc.get("closure") or {}).get("base") or "")[:12]
        how = (f"The ruling closes over base {base} of the work repository: pass the "
               "CONTRACT_REPO and CONTRACT_PIN it was signed with, or name the run "
               "(--run) to take them from it; or " if base else "")
        raise Refused(f"the environment is not signed: {e}. {how}re-sign the program "
                      "(operator ruling sign <dir> --kind arm) with the values it "
                      "will run with")
    except ruling_mod.Void as e:
        raise Void(str(e))


# --- the door: the only container client ------------------------------------------------


# said by a suite in its own process (selftest_mode) and by nothing else: no
# environment variable can say it, so there is no host-level switch that turns
# the door into "run it on the host" (review, open question 8)
_SELFTEST = False


def selftest_mode():
    """A suite calls this, in its own process, before it uses the fixture
    runtime: the one way OPERATOR_CONTAINER_CLI is honoured."""
    global _SELFTEST
    _SELFTEST = True


def runtime_cli(spec):
    seam = os.environ.get("OPERATOR_CONTAINER_CLI")
    if seam:
        if not _SELFTEST:
            raise Refused("OPERATOR_CONTAINER_CLI is honoured inside a selftest only: the shipped "
                          "fixture isolates nothing, so it is never a runtime of choice; unset it")
        real = os.path.realpath(seam)
        if not real.startswith(os.path.join(ROOT, "test") + os.sep) or not os.access(real, os.X_OK):
            raise Refused("OPERATOR_CONTAINER_CLI names a fixture under test/ or stays unset: "
                          "it is a test seam, never a runtime of choice")
        return real
    exe = shutil.which(spec["runtime"])
    if not exe:
        raise Void(f"no {spec['runtime']} on PATH: run on the host that has the runtime "
                   "the signed spec names")
    return exe


def require_image(cli, spec):
    image = spec["image"]
    r = runtime_sh([cli, "image", "inspect", "--format", "{{.Id}}", image])
    if r.returncode != 0:
        raise Refused(f"image {image} isn't present locally and the engine never pulls; "
                      f"bring it yourself: {spec['runtime']} pull {image}")


def require_user(spec):
    uid = int(spec["user"].split(":")[0])
    if uid == os.getuid():
        return
    if os.getuid() == 0:
        raise Refused("the engine runs as root and an environment's user is never root: "
                      "run the engine as a plain user")
    raise Refused(f"the environment runs as uid {uid} but the engine is uid {os.getuid()}, "
                  f"so the files it writes would not be the engine's: set user = "
                  f"\"{os.getuid()}:{os.getgid()}\" in the signed spec, or run on the host "
                  f"whose uid is {uid}")


def _mount_flag(m):
    """A spec mount 'HOST:MODE' as the runtime's 'HOST:HOST:MODE': the same path inside."""
    host, mode = m.rsplit(":", 1)
    return f"{host}:{host}:{mode}"


def run_argv(cli, spec, name, cname, work, cmd, envs, mounts, cwd, work_mount=True, labels=()):
    """The one argv shape. Everything the spec and the door decide is explicit here.
    `labels` say what the run is (run_labels)."""
    lim = spec["limits"]
    argv = [cli, "run", "-d", "--name", cname, "--label", f"{L_ENV}={name}",
            "--network", spec["network"], "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", spec["user"],
            "--memory", lim["memory"], "--memory-swap", lim["memory"],
            "--cpus", str(lim["cpus"]), "--pids-limit", str(lim["pids"]),
            # the jail's own limits on disk (review F8): no file past FSIZE, no core
            "--ulimit", f"fsize={FSIZE}", "--ulimit", "core=0",
            "--log-driver", "json-file", "--log-opt", f"max-size={LOG_MAX}",
            "--log-opt", "max-file=1",
            "--tmpfs", "/tmp:size=64m,mode=1777"]
    for kv in labels:
        argv += ["--label", kv]
    for w in spec["writable"]:
        path, size = w.rsplit(":", 1)
        argv += ["--tmpfs", f"{path}:size={size},mode=1777"]
    if work_mount:
        argv += ["-v", f"{work}:/work:rw"]
    for src, dst, mode in mounts:
        argv += ["-v", f"{src}:{dst}:{mode}"]
    for m in spec["mounts"]:
        argv += ["-v", _mount_flag(m)]
    if "gpu" in spec["devices"]:
        argv += ["--gpus", "all"]
    for d in spec["devices"]:
        if d != "gpu":
            argv += ["--device", f"{d}:{d}"]
    for k, v in envs:
        argv += ["-e", f"{k}={v}"]
    if cwd:
        argv += ["-w", cwd]
    return argv + ["--", spec["image"], *cmd]


def _binds_ok(src, dst, mode):
    return (os.path.isabs(src) and dst.startswith("/") and mode in ("ro", "rw")
            and ":" not in src and "," not in src and ":" not in dst and "," not in dst)


def memory_kill(cli, target, since):
    """Whether the daemon's own event stream says a run that exited 137 was killed
    by its memory limit: an `oom` action for that container, read once after the
    exit, so it does not race with it. The daemon can publish the exit before it
    sets State.OOMKilled (CI run 46429382758: arm L4 read `exited 137 false`), so
    the flag alone is not a cause. The read never loses the witness to its own
    bound (CI run 46509955089: the bound began before the client was started, and
    on a loaded runner the client took most of it to connect). The client has
    WITNESS_CONNECT seconds to show the daemon's stream; from its first byte (a
    container's `create` and `start` events are behind it) the read has
    WITNESS_WAIT seconds for the `oom`, on the monotonic clock. `--until` lies a
    minute past both, so the read's own bound ends it, never the daemon's. A
    daemon that can't be asked says no: nothing is claimed without a witness."""
    until = int(time.time()) + WITNESS_CONNECT + WITNESS_WAIT + 60
    try:
        p = subprocess.Popen([cli, "events", "--since", str(int(since) - 5), "--until", str(until),
                              "--filter", f"container={target}", "--format", "{{.Action}}"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    except OSError:
        return False
    try:
        seen, began = b"", None   # began: the monotonic moment the stream's first byte came
        while True:
            left = WITNESS_CONNECT if began is None else WITNESS_WAIT - (time.monotonic() - began)
            if left <= 0 or not select.select([p.stdout], [], [], left)[0]:
                return False      # the bound passed: no stream came, or no `oom` in it
            chunk = os.read(p.stdout.fileno(), 4096)
            if not chunk:
                return False      # the daemon ended the stream
            if began is None:
                began = time.monotonic()
            seen += chunk
            if b"oom" in (b"\n" + seen).split(b"\n"):
                return True
    except OSError:
        return False
    finally:
        if p.poll() is None:
            p.kill()   # the engine's own client, still held by its bound
            p.wait()
        p.stdout.close()


def run_env(prog, name, work, cmd, envs=(), mounts=(), cwd=None, timeout=None,
            cap=LOG_CAP, check=True, work_mount=True, abort=None, work_caps=None, run_dir=None,
            attempt=None):
    """One run in a signed environment. `work` is the caller's directory, writable
    at /work. `mounts` are (src, dst, mode) binds for a contract row's export and
    its read-only overlays. `abort` is an Event: set, it ends the run (rc 125).
    `work_caps` is the fingerprint's budget (files, bytes); None is the module's.
    `run_dir` is the run the ruling's base comes from (ruled_base), when the
    caller belongs to one, and `attempt` the attempt a worker's door serves: both
    ride the run's labels (run_labels). Returns (rc, out, meta)."""
    spec = environment(prog, name)
    if abort is not None and abort.is_set():
        raise Refused("the turn that asked for this run is over")
    if check:
        require_signed(prog, run_dir=run_dir)
    if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) and "\x00" not in c for c in cmd):
        raise Refused("a command is required: -- <cmd...>")
    if not isinstance(work, str) or not os.path.isabs(work) or not os.path.isdir(work):
        raise Refused(f"the work directory must be an existing absolute path, not {work!r}")
    if ":" in work or "," in work:
        raise Refused("the work directory's path has a ':' or a ',': the runtime's "
                      "mount syntax can't name it")
    if any(not _binds_ok(*m) for m in mounts):
        raise Void(f"a bind of the door is malformed: {[m for m in mounts if not _binds_ok(*m)]}")
    cli = runtime_cli(spec)
    require_image(cli, spec)
    require_user(spec)
    for m in spec["mounts"]:
        host = m.rsplit(":", 1)[0]
        real = os.path.realpath(host)
        # the law (mount_refusal) asks the literal and the resolved path alike, so a link
        # into a refused root or onto a safe directory refuses too; socket before existence:
        # the daemon's socket may be absent in a room and is refused either way
        why = mount_refusal(host, read_roots(prog)) or mount_refusal(real, read_roots(prog))
        if why:
            raise Refused(f"environment {name!r}: mount {host!r} resolves to {real!r}: {why}")
        if not os.path.exists(real):
            raise Refused(f"environment {name!r} mounts {host!r}, which doesn't exist on this host")
    for d in spec["devices"]:
        if d == "gpu":
            continue
        why = device_refusal(d)
        if why:
            raise Refused(f"environment {name!r}: device {why}")
        if not os.path.exists(d):
            raise Void(f"environment {name!r} names device {d}, which this host doesn't have; "
                       "run it on the host that does, or drop the device")
    if "gpu" in spec["devices"]:
        sys.path.insert(0, os.path.join(ROOT, "bin", "lib"))
        from jail import nvidia_nodes  # noqa: E402
        if not nvidia_nodes():
            raise Void(f"environment {name!r} names the gpu and this host has no nvidia devices; "
                       "run it on the GPU host, or drop the device")
    wall = spec["limits"]["wall"]
    limit = wall if timeout is None else min(timeout, wall)
    env_pairs = [("HOME", "/tmp"), ("PATH", "/usr/bin:/bin"), *envs]
    cname = "op-env-" + os.urandom(6).hex()
    argv = run_argv(cli, spec, name, cname, work, cmd, env_pairs, mounts, cwd, work_mount,
                    run_labels(prog, run_dir, attempt))
    t0, started = time.monotonic(), time.time()   # the daemon's event stream is read from here
    r = runtime_sh(argv)
    if r.returncode != 0:
        # the daemon's text names host paths (the mount source it was creating): it
        # goes to the engine's log, and a seat gets a reason it can act on (review F13)
        note(f"{spec['runtime']} refused the run {cname} of {name!r}: {(r.stderr or r.stdout).strip()[:300]}")
        raise Void(RUN_REFUSED)
    target = cname if not re.fullmatch("[0-9a-f]{64}", r.stdout.strip()) else r.stdout.strip()
    timed_out, aborted, oom, gave_up, rc, out = False, False, False, False, None, b""
    floor = int(os.environ.get("OPERATOR_DISK_FLOOR") or 512 * 1024 * 1024)
    try:
        while rc is None:
            st = runtime_sh([cli, "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}",
                             cname])
            parts = st.stdout.split()
            if st.returncode == 0 and len(parts) == 3 and parts[0] != "running":
                rc, oom = int(parts[1]), parts[2] == "true"
                break
            if abort is not None and abort.is_set() and not aborted:
                aborted = True
                runtime_sh([cli, "kill", cname])
            left = time.monotonic() - t0
            if left > limit or shutil.disk_usage(work).free < floor:
                if not timed_out:
                    timed_out = True
                    runtime_sh([cli, "kill", cname])
                if left > limit + KILL_GRACE:
                    gave_up = True
                    break
            time.sleep(POLL)
        if rc is None:
            rc = 125 if gave_up else 124
        ran = round(time.monotonic() - t0, 3)   # the run's own time; what follows is the door's
        if rc == 137 and not (timed_out or aborted):
            # a 137 the door did not cause, with the flag still false, is not yet a cause: one
            # bounded read of the daemon's event stream after the exit is the witness. With
            # none the run stays killed with its cause unknown, and the front door says so
            oom = oom or memory_kill(cli, target, started)
            if not oom:
                # the flag can be set after the exit the poll read, and the event itself can be
                # lost for a run that dies within half a second of its start (arm L4 on CI: runs
                # 46619121306, 46661867195, 46693796818 and 84b8fae's on 2026-12-02, a kill at
                # 0.39 s and no `oom` in ten seconds). Asked once more before the container
                # goes: the witness the daemon keeps on the container itself, about 20 ms
                st = runtime_sh([cli, "inspect", "--format", "{{.State.OOMKilled}}", cname])
                oom = st.returncode == 0 and st.stdout.strip() == "true"
        logs = subprocess.Popen([cli, "logs", cname], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        try:
            out = read_capped(logs.stdout, cap)
        finally:
            logs.stdout.close()   # past the cap nobody reads: the writer ends on its next write
            try:
                logs.wait(timeout=RUNTIME_CALL)
            except subprocess.TimeoutExpired:
                logs.kill()
                logs.wait()
    finally:
        runtime_sh([cli, "rm", "-f", cname])
    if timed_out:
        rc = 124
    if aborted:
        rc = 125
    work_h, work_capped = work_digest(work, *(work_caps or (None, None)))
    meta = {"env": name, "image": DIGEST_RE.fullmatch(spec["image"]).group(1)[:16],
            "argv": hashlib.sha256(b"\0".join(c.encode("utf-8") for c in cmd)).hexdigest()[:16],
            "rc": rc, "secs": ran, "runtime": spec["runtime"],
            "oom": oom, "timed_out": timed_out, "aborted": aborted,
            "work": work_h, "work_capped": work_capped}
    return rc, out, meta


# how the walk of a work directory opens what it lists (review F7): a directory
# with O_DIRECTORY | O_NOFOLLOW below its parent's descriptor, anything else
# without following a link and never blocking, so a fifo swapped into a file's
# place is opened and named, not waited on
OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
WORK_DEPTH = 256              # directory levels one walk descends at most: one descriptor each


class _Full(Exception):
    """The walk named all the entries it may (work_digest)."""


class _Walk:
    """One walk of a work directory, by descriptor: each directory is opened
    O_DIRECTORY | O_NOFOLLOW below its parent's descriptor and every child is
    opened relative to that descriptor, so a directory swapped for a link
    while the walk runs is named and never followed (review F7)."""

    def __init__(self, cap_files, cap_bytes):
        self.h, self.n, self.left, self.capped = hashlib.sha256(), 0, cap_bytes, False
        self.cap_files = cap_files
        self.entries = 2 * cap_files   # names at most twice the file budget in entries, directories and links included

    def dir(self, dfd, rel, depth=0):
        """Fingerprints the directory open at `dfd`, its entries below `rel` (bytes).
        Takes the descriptor and closes it."""
        subdirs = []
        try:
            try:
                with os.scandir(dfd) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError:
                self.capped = True
                entries = []
            for e in entries:
                if self.entries <= 0:
                    raise _Full
                self.entries -= 1
                path = (rel + b"/" if rel else b"") + os.fsencode(e.name)
                try:
                    is_dir = e.is_dir(follow_symlinks=False)
                except OSError:
                    is_dir = False
                try:
                    fd = os.open(e.name, OPEN_DIR if is_dir else OPEN_FILE, dir_fd=dfd)
                except OSError as x:
                    if x.errno == errno.ELOOP:
                        self.h.update(b"L\0" + path + b"\0")   # a link now: named, never followed
                    else:
                        self.capped = True                     # gone, or not this engine's to open
                    continue
                if is_dir:
                    if depth < WORK_DEPTH:
                        subdirs.append((fd, path))
                    else:
                        os.close(fd)
                        self.capped = True
                    continue
                st = os.fstat(fd)   # what was opened, not what was listed
                if not stat.S_ISREG(st.st_mode):
                    os.close(fd)
                    self.h.update(b"L\0" + path + b"\0")   # not a file any more (a directory, a fifo): named, not read
                    continue
                with os.fdopen(fd, "rb") as f:
                    self.n += 1
                    self.h.update(b"F\0" + path + b"\0" + str(st.st_size).encode("ascii") + b"\0")
                    if self.capped or self.n > self.cap_files or st.st_size > self.left:
                        self.capped = True
                        continue
                    while self.left > 0:
                        chunk = f.read(min(1 << 20, self.left))
                        if not chunk:
                            break
                        self.left -= len(chunk)
                        self.h.update(chunk)
                    if f.read(1):
                        self.capped = True   # the budget ended before the file did
            while subdirs:
                fd, path = subdirs.pop(0)
                self.dir(fd, path, depth + 1)
        except _Full:
            raise
        except OSError:
            # what was opened could not be read as a file: the rest of this directory
            # is not named, and the receipt says the fingerprint is partial
            self.capped = True
        finally:
            os.close(dfd)
            for fd, _ in subdirs:   # what an unwind left un-walked
                os.close(fd)


def work_digest(work, cap_files=None, cap_bytes=None):
    """A fingerprint of what a run left in its work directory: the relative
    path and the bytes of every regular file, within a budget of files and of
    bytes (WORK_FILES, WORK_BYTES). A link is named and never read, a linked
    directory is not walked, and a file is opened O_NOFOLLOW, so nothing
    outside the directory is read, under a race too: the tree is walked by
    descriptor (_Walk), each directory opened O_DIRECTORY | O_NOFOLLOW below
    its parent's descriptor and each child opened relative to it (review F7).
    Past a budget the rest of the tree is fingerprinted by name and size only.
    The walk itself names at most twice the file budget in entries, directories
    and links included, and descends at most WORK_DEPTH levels; past either the
    rest is not named, and the receipt says so. An entry that cannot be opened or
    read says the same: nothing after it in its directory is named, and nothing
    raises past the top directory's open.
    Returns (16 hex, capped)."""
    cap_files = WORK_FILES if cap_files is None else cap_files
    cap_bytes = WORK_BYTES if cap_bytes is None else cap_bytes
    walk = _Walk(cap_files, cap_bytes)
    try:
        top = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return walk.h.hexdigest()[:16], walk.capped   # no directory to walk reads as an empty tree, as os.walk read it
    try:
        walk.dir(top, b"")
    except _Full:
        walk.capped = True
    return walk.h.hexdigest()[:16], walk.capped


def read_capped(stream, cap):
    """The first `cap` bytes of a stream, read as a stream: at most one chunk
    past the cap is ever held, whatever the stream's size (review F17: the
    runtime's log was read whole first). The caller closes the stream, which
    ends the writer."""
    out = bytearray()
    while len(out) <= cap:
        chunk = stream.read(65536)
        if not chunk:
            break
        out += chunk
    return bytes(out[:cap])


def receipt(name, meta, runfile):
    """The run's receipt: a hash-chained row in the log that holds every check."""
    argv = [os.path.join(ROOT, "bin", "call-log.sh"), "record", f"env:{name}",
            "--key", f"env={name}", "--key", f"image={meta['image']}",
            "--key", f"argv={meta['argv']}", "--key", f"rc={meta['rc']}",
            "--key", f"secs={int(meta['secs'])}", "--key", f"runtime={meta['runtime']}",
            "--key", f"work={meta['work']}"]
    if meta.get("work_capped"):
        argv += ["--key", "workcap=1"]
    argv += ["--", "cat", runfile]
    r = sh(argv)
    call_id = r.stdout.strip()
    if call_id:
        return call_id
    if r.returncode == 3:
        raise Locked("the call log is locked")
    note(f"the call log refused the receipt of a run of {name!r}: {r.stderr.strip()[:300]}")
    raise Void(LOG_REFUSED)


def run_recorded(prog, name, work, cmd, envs=(), mounts=(), cwd=None, timeout=None,
                 cap=LOG_CAP, abort=None, work_caps=None, run_dir=None, attempt=None):
    """run_env plus its receipt. Returns (rc, out, meta, call_id)."""
    rc, out, meta = run_env(prog, name, work, cmd, envs, mounts, cwd, timeout, cap, True, True, abort,
                            work_caps=work_caps, run_dir=run_dir, attempt=attempt)
    fd, runfile = tempfile.mkstemp(prefix="envrun.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(out)
        return rc, out, meta, receipt(name, meta, runfile)
    finally:
        os.unlink(runfile)


def overlays_of(binds):
    """The jail's flat bind list (--ro-bind SRC DST, --bind SRC DST) as (src, dst, mode)."""
    out = []
    for i in range(0, len(binds) - 2, 3):
        if binds[i] in ("--ro-bind", "--bind") and os.path.isabs(binds[i + 1]) \
                and binds[i + 2].startswith("/"):
            out.append((binds[i + 1], binds[i + 2], "ro" if binds[i] == "--ro-bind" else "rw"))
    return out


def run_check_env(prog, name, export, overlays, cmd, envs, timeout, cap=LOG_CAP):
    """A contract row's check in its environment: the export writable at /w/export,
    every read-only bind the jail would have (the pinned oracle, the runner
    configs, pytest-guard's files) mounted the same way at the same paths, an
    empty writable /w/out, the program read-only at /prog."""
    out = tempfile.mkdtemp(prefix="envout.")
    try:
        mounts = [(export, "/w/export", "rw"), *overlays, (out, "/w/out", "rw"),
                  (os.path.realpath(prog), "/prog", "ro")]
        return run_env(prog, name, out, cmd, envs, mounts, "/w/export", timeout, cap,
                       work_mount=False)
    finally:
        shutil.rmtree(out, ignore_errors=True)


# --- what a dead engine leaves behind (review F6) -----------------------------------------


def _proc_start(pid):
    """Field 22 of /proc/<pid>/stat: when the pid started, so a recycled pid is another
    process (bin/spawn.py pins its workers by it). No such pid raises; None when
    /proc can't say."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            return f.read().rsplit(")", 1)[1].split()[19]
    except OSError as e:
        if e.errno == errno.ENOENT:
            raise
        return None
    except IndexError:
        return None


def boot_id():
    """This boot of this host, as proc's own random id names it; '' where there is none."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
            return f.read().strip()
    except OSError:
        return ""


def engine_id(pid=None):
    """An engine process as a later engine can tell it is gone: this boot's id, the
    pid, and the time the pid started. None where /proc can't say: then nothing
    the engine launches is reapable, which is the safe side."""
    try:
        started = _proc_start(os.getpid() if pid is None else pid)
    except OSError:
        return None
    return f"{boot_id()}:{os.getpid() if pid is None else pid}:{started}"


def program_id(prog):
    """A program's identity on a label: 16 hex of its directory's real path. No host
    path rides the daemon's metadata, and a call-log key takes no slash."""
    return hashlib.sha256(os.path.realpath(prog).encode("utf-8", "surrogateescape")).hexdigest()[:16]


def run_labels(prog, run_dir=None, attempt=None):
    """What a run is, for the daemon to hold: the program, the run and the attempt it
    belongs to ('-' where there is none: the front door without --run, a contract
    row's check), and the engine that launched it."""
    return [f"{L_PROGRAM}={program_id(prog)}",
            f"{L_RUN}={os.path.basename(os.path.normpath(run_dir)) if run_dir else '-'}",
            f"{L_ATTEMPT}={attempt or '-'}", f"{L_LAUNCH}={engine_id() or '-'}"]


def stale(labels, mine, boot=None, start_of=None):
    """Whether the container behind these labels is provably this engine's to remove:
    its program is this program, and the engine that launched it is gone -- no such
    pid, or a pid that started at another time. Everything else is not: another
    program's (several share one daemon, and a live sibling's run is never
    stopped), a run of an older engine that names no program or no launcher, a
    launcher of another boot (not this engine's to judge), and one /proc can't read."""
    if not isinstance(labels, dict) or labels.get(L_PROGRAM) != mine:
        return False
    launch = labels.get(L_LAUNCH)
    m = LAUNCH_RE.fullmatch(launch) if isinstance(launch, str) else None
    if not m:
        return False
    lboot, pid, started = m.group(1), int(m.group(2)), m.group(3)
    if lboot != (boot_id() if boot is None else boot):
        return False
    start_of = start_of or _proc_start
    try:
        now = start_of(pid)
    except FileNotFoundError:
        return True       # no such process
    except OSError:
        return False      # /proc can't say: alive, as far as this engine knows
    return now is not None and now != started


def reap_row(labels, mine, cid, name, state):
    """One row in the call log for one reap: what was removed, and why it was this
    engine's to remove. The text is the engine's own; a seat never reads it.
    Returns the call id. Locked and Void say no row was written."""
    def key(k, v):
        return f"{k}={KEY_RE.sub('', '' if v is None else str(v))[:199] or '-'}"
    env = KEY_RE.sub("", str(labels.get(L_ENV) or "-"))[:64] or "-"
    fd, runfile = tempfile.mkstemp(prefix="envreap.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(f"removed {name} ({cid}), {state}: labels {json.dumps(labels, sort_keys=True)}; "
                    f"its launcher is gone, and program {mine} is this engine's\n")
        argv = [os.path.join(ROOT, "bin", "call-log.sh"), "record", f"env-reap:{env}",
                "--key", key("env", env), "--key", key("program", mine),
                "--key", key("run", labels.get(L_RUN)), "--key", key("attempt", labels.get(L_ATTEMPT)),
                "--key", key("container", name), "--key", key("state", state), "--", "cat", runfile]
        r = sh(argv)
    finally:
        os.unlink(runfile)
    call_id = r.stdout.strip()
    if call_id:
        return call_id
    if r.returncode == 3:
        raise Locked("the call log is locked")
    raise Void(f"the call log refused the reap's row: {r.stderr.strip()}")


def reap(prog):
    """What a dead engine of this program left in the daemon: every container
    labelled with this program whose launcher is gone is removed by id, one
    call-log row each, the row before the removal (nothing is removed without
    it). The listing is the daemon's own, by the program's label, and every
    candidate is judged again here (stale): what is not provably this engine's
    is never touched. Housekeeping: a daemon that can't be asked, a charter that
    doesn't load or a log that won't take a row leaves everything where it is and
    says so on the engine's stderr. Returns the names removed."""
    if not prog:
        return []
    try:
        envs = specs(prog)
        if not envs:
            return []
        cli = runtime_cli(next(iter(envs.values())))
        mine = program_id(prog)
        ids = runtime_sh([cli, "ps", "-aq", "--filter", f"label={L_PROGRAM}={mine}"])
    except (OSError, Refused, Finding, Void) as e:
        note(f"what a dead engine left behind can't be asked of the runtime: {e}")
        return []
    if ids.returncode != 0:
        note(f"the runtime wouldn't list this program's containers: {(ids.stderr or ids.stdout).strip()[:160]}")
        return []
    gone = []
    if not ids.stdout.strip():
        return gone
    try:
        rows = runtime_sh([cli, "inspect", "--format", REAP_FORMAT, *ids.stdout.split()])
    except Void as e:
        note(f"the runtime wouldn't say what it listed: {e}")
        return gone
    if rows.returncode != 0:
        note(f"the runtime wouldn't say what it listed: {(rows.stderr or rows.stdout).strip()[:160]}")
        return gone
    for line in rows.stdout.splitlines():
        cid, name, state, raw = (line.split(" ", 3) + [""] * 4)[:4]
        try:
            labels = json.loads(raw)
        except ValueError:
            labels = None
        if not stale(labels, mine):
            continue
        try:
            reap_row(labels, mine, cid, name.lstrip("/"), state)
        except (Locked, Void) as e:
            note(f"a dead engine's {name} stays: no row, no removal ({e})")
            continue
        try:
            r = runtime_sh([cli, "rm", "-f", cid])
        except Void as e:
            note(f"a dead engine's {name} stays: {e}")
            continue
        if r.returncode != 0:
            note(f"a dead engine's {name} stays: the runtime wouldn't remove it: "
                 f"{(r.stderr or r.stdout).strip()[:160]}")
            continue
        name = name.lstrip("/")
        gone.append(name)
        note(f"removed {name}, {state}: its launcher {labels.get(L_LAUNCH)} is gone "
             f"(run {labels.get(L_RUN) or '-'}, attempt {labels.get(L_ATTEMPT) or '-'})")
    return gone


# --- the worker's door: the environment socket a jail may carry --------------------------


class Door:
    """The engine's side of a worker's environment socket. One thread, one
    request at a time: a jailed seat asks with an environment name, a command
    and an optional timeout; everything else stays the door's. The arm ruling
    is verified on every run, the seat's grants and budget bound it, and the
    turn's end is the door's end: a run in flight is killed, nothing new runs."""

    def __init__(self, attempt, prog, grants, budget_secs=None, clock=time.monotonic):
        self.dir = os.path.join(attempt, "envd")
        self.work = os.path.join(self.dir, "work")
        self.record = os.path.join(self.dir, "sock")   # where the socket is, for the jail's binds
        self.run_dir = os.path.dirname(os.path.dirname(attempt))   # <run>/attempts/<id>
        self.attempt = os.path.basename(os.path.abspath(attempt))
        self.sock = None
        self._room = None
        self.prog = prog
        self.grants = sorted(set(grants or ()))
        self.budget_secs = budget_secs
        self.clock = clock   # the read's one deadline is measured on it (the selftest brings a faster one)
        self.abort = threading.Event()
        self.used = 0.0
        self._srv = None
        self._thread = None

    def start(self):
        reap(self.prog)   # what an engine of this program that died left running goes before the door
        os.makedirs(self.work, mode=0o700, exist_ok=True)
        # an AF_UNIX path is capped at 108 bytes and an attempt's path is not
        # the engine's to shorten: the socket lives in a short private directory
        self._room = tempfile.mkdtemp(prefix="op-envd-", dir=short_dir())
        self.sock = os.path.join(self._room, "s.sock")
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.sock)
        os.chmod(self.sock, 0o600)
        with open(self.record, "w", encoding="utf-8") as f:
            f.write(self.sock + "\n")
        self._srv.listen(8)
        self._thread = threading.Thread(target=self._serve, args=(self._srv,), daemon=True,
                                        name="environment-door")
        self._thread.start()
        return self

    def close(self):
        """The turn is over: no new request is served and a run in flight is killed."""
        self.abort.set()
        srv, self._srv = self._srv, None
        # closing the socket from here does not wake a thread blocked in accept():
        # one connection of our own brings it back, and the abort ends its loop
        if self.sock:
            wake = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            wake.settimeout(2)
            try:
                wake.connect(self.sock)
            except OSError:
                pass
            wake.close()
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=KILL_GRACE + 15)
        if self._room is not None:
            shutil.rmtree(self._room, ignore_errors=True)

    def _serve(self, srv):
        while not self.abort.is_set():
            try:
                conn, _ = srv.accept()
                conn.settimeout(DOOR_READ)   # a request arrives whole, or the connection is cut
            except OSError:
                break
            with conn:
                data = b""
                # one deadline for the whole read (the door's review, P3): the
                # timeout is per recv, so a connection that dribbled a byte at a
                # time held the one serving slot for as long as it liked. Every
                # recv after the first waits for what is left of the bound, and
                # at the bound it no longer waits: the request is cut
                end = self.clock() + DOOR_READ
                try:
                    while len(data) <= DOOR_IN:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                        conn.settimeout(max(end - self.clock(), 0))
                except OSError:
                    data = b""
                conn.settimeout(DOOR_READ)   # the answer leaves under the whole bound, as it did
                try:
                    req = json.loads(data.decode("utf-8") or b"null")
                except (ValueError, UnicodeDecodeError):
                    req = None
                try:
                    reply = json.dumps(self._handle(req), sort_keys=True).encode("utf-8") + b"\n"
                except Exception as e:   # one request never kills the seat's door for the turn
                    reply = json.dumps({"rc": None, "void": f"the door could not answer this request: "
                                            f"{type(e).__name__}"}, sort_keys=True).encode("utf-8") + b"\n"
                try:
                    conn.sendall(reply)
                except OSError:
                    pass

    @staticmethod
    def _refuse(why, fix):
        return {"rc": None, "refused": f"{why}. {fix}"}

    def _handle(self, req):
        if self.abort.is_set():
            return self._refuse("the turn is over", "the door closes with its turn")
        if not isinstance(req, dict):
            return self._refuse("a request is one JSON object: env, argv and an optional timeout",
                                "python3 -I /engine/op-env.py --env NAME -- <cmd...>")
        name = req.get("env")
        if not isinstance(name, str) or name not in self.grants:
            return self._refuse(f"environment {name!r} isn't granted to this seat",
                                f"granted here: {', '.join(self.grants) or 'none'}; a grant is the "
                                "seat's env in team.toml, which the owner signs")
        cmd = req.get("argv")
        if not isinstance(cmd, list) or not cmd or len(cmd) > MAX_ARGS \
                or not all(isinstance(c, str) and c and "\x00" not in c and len(c) <= MAX_ARG
                           for c in cmd):
            return self._refuse("argv must be a non-empty list of strings",
                                f"at most {MAX_ARGS} arguments of {MAX_ARG} bytes each")
        if not all(_utf8_ok(c) for c in cmd):
            # a lone surrogate passes every check above and raises out of the
            # runtime call, before anything is launched (review F11)
            return self._refuse("argv must be UTF-8 text",
                                "an argument that doesn't encode can't reach the runtime")
        t = req.get("timeout")
        if t is not None and not (_number(t) and 0 < t <= 86400):
            return self._refuse("timeout is a number of seconds, at most a day",
                                "drop it to run for the environment's wall")
        if self.budget_secs is not None:
            left = self.budget_secs - self.used
            if left <= 0:
                return self._refuse("this seat's environment budget is spent",
                                    f"{self.budget_secs / 60:g} minutes were granted (env_minutes in "
                                    "team.toml); the owner raises it")
            t = left if t is None else min(t, left)
        try:
            rc, out, meta, cid = run_recorded(self.prog, name, self.work, cmd, timeout=t, attempt=self.attempt,
                                              cap=DOOR_OUT, abort=self.abort, run_dir=self.run_dir)
        except Locked as e:
            return {"rc": None, "void": str(e)}
        except (Refused, Finding) as e:
            return {"rc": None, "refused": str(e)}
        except Void as e:
            return {"rc": None, "void": str(e)}
        self.used += float(meta["secs"])
        return {"rc": rc, "out": out.decode("utf-8", "replace"), "secs": meta["secs"],
                "env": name, "image": meta["image"], "receipt": cid,
                "aborted": meta.get("aborted", False)}


def door_binds(attempt):
    """The jail's binds for a seat's environment socket. The socket exists only
    once Door.start() has run, so a jail is built only after its door."""
    envd = os.path.join(attempt, "envd")
    with open(os.path.join(envd, "sock"), encoding="utf-8") as f:
        sock = f.read().strip()
    return ["--bind", os.path.join(envd, "work"), ENV_WORK,
            "--bind", sock, ENV_SOCK,
            "--ro-bind", os.path.join(ROOT, "bin", "lib", "op-env.py"), ENV_CLIENT]


# --- the front door ---------------------------------------------------------------------


def flag(argv, name, default=None):
    if name in argv and argv.index(name) + 1 < len(argv):
        return argv[argv.index(name) + 1]
    return default


def cmd_validate(prog, as_json=False):
    doc = charter(prog)
    if doc is None:
        names, bad = [], []
    else:
        bad = charter_findings(doc, prog, walk=True)
        names = [] if bad else sorted(specs(prog))
    if as_json:
        print(json.dumps({"ok": not bad, "charter": doc is not None, "environments": names,
                          "findings": bad}, sort_keys=True))
    else:
        for b in bad:
            print(f"validate: {b}", file=sys.stderr)
        if bad:
            print(f"validate: {len(bad)} finding{'s' if len(bad) > 1 else ''}; fix {CHARTER} "
                  "(docs/charter.md)", file=sys.stderr)
        else:
            print(f"validate: OK ({len(names)} environments: "
                  f"{' '.join(names) or 'none declared, the degenerate charter'})")
    return 1 if bad else 0


def cmd_run(argv):
    prog = argv[0]
    name = flag(argv, "--env")
    run_name = flag(argv, "--run")
    as_json = "--json" in argv
    if not name or "--" not in argv:
        print("usage: environment.py run <program-dir> --env NAME [--work DIR] [--timeout S] "
              "[--run NAME] [--json] -- <cmd...>", file=sys.stderr)
        return 2
    cmd = argv[argv.index("--") + 1:]
    try:
        timeout = float(flag(argv, "--timeout") or 0)
    except ValueError:
        print("environment: --timeout is seconds", file=sys.stderr)
        return 2
    if timeout < 0:
        print("environment: --timeout is a non-negative number of seconds", file=sys.stderr)
        return 2
    work = flag(argv, "--work") or os.getcwd()
    run_dir = None
    if run_name:
        # the run whose base the ruling closed over (docs/quickstart.md signs
        # with CONTRACT_REPO exported): the parent clone and run.json hold it
        import spawn as spawn_mod
        try:
            run_dir = spawn_mod.run_dir_of(run_name)
        except spawn_mod.Void as e:
            die(str(e), 2)
    rc, out, meta, cid = run_recorded(prog, name, work, cmd, timeout=timeout or None, run_dir=run_dir)
    if as_json:
        print(json.dumps({**meta, "call_id": cid,
                          "out": out[:4096].decode("utf-8", "replace")}, sort_keys=True))
    else:
        sys.stdout.buffer.write(out)
        if out and not out.endswith(b"\n"):
            sys.stdout.buffer.write(b"\n")
        note = ("killed by its memory limit" if meta["oom"] else
                "killed at its wall clock" if meta["timed_out"] else
                "killed, cause unknown" if rc == 137 and not meta["aborted"] else "")
        print(f"environment: {name} rc={rc} secs={meta['secs']} receipt={cid}"
              + (f" ({note})" if note else ""), file=sys.stderr)
    return rc


def main(argv):
    if argv[1:] == ["--selftest"]:
        return selftest()
    if argv[1:] == ["--first-level"]:
        return first_level()
    if len(argv) >= 3 and argv[1] == "validate":
        return cmd_validate(argv[2], "--json" in argv[3:])
    if len(argv) >= 3 and argv[1] == "run":
        return cmd_run(argv[2:])
    print("usage: environment.py validate <program-dir> [--json]\n"
          "       environment.py run <program-dir> --env NAME [--work DIR] [--timeout S] "
          "[--run NAME] [--json] -- <cmd...>\n"
          "       environment.py --selftest | --first-level", file=sys.stderr)
    return 2


# --- fixtures of both suites -------------------------------------------------------------


IMAGE = "sha256:" + "a" * 64          # the fake runtime accepts any digest but the all-zero one
ABSENT = "sha256:" + "0" * 64
LIMITS = 'memory = "64m"\n  cpus = 1\n  pids = 16\n  wall = 300'
ROW = 'schema = 2\n[[row]]\nid = "e1"\nstage = "s"\ndesc = "d"\nkind = "run"\nseat = "w"\n' \
      'reviewer = "r"\ncmd = "true"\ntimeout = 120\n'
TEAM = 'schema = 1\nname = "t"\nmax_parallel = 1\n[seat.w]\nrole = "roles/w.md"\n' \
       'adapter = "stub"\nwrite = ["src/**"]\n[seat.r]\nrole = "roles/w.md"\nadapter = "stub"\n'


def charter_text(env="t", **over):
    """A one-environment charter; `over` replaces or adds keys of its block."""
    base = {"image": f'"{IMAGE}"', "runtime": '"docker"',
            "user": f'"{os.getuid()}:{os.getgid()}"', "writable": '["/scratch:8m"]'}
    base.update(over)
    limits = base.pop("limits", LIMITS)
    lines = [f"[[environment.{env}]]"] + [f"{k} = {v}" for k, v in base.items()] \
        + [f"  [environment.{env}.limits]", "  " + limits.replace("\n", "\n  ")]
    return "schema = 1\nname = \"st\"\n\n" + "\n".join(lines) + "\n"


def write(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def _git_env():
    return {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_EMAIL": "t@x"}


def _signed_world(base):
    """A home with a signer, a committed core, and a program dir with contract and
    team. Returns (home, key, prog). The caller sets the env and signs."""
    home = os.path.join(base, "home")
    os.makedirs(os.path.join(home, "signers"))
    core = os.path.join(base, "core")
    os.makedirs(core)
    write(os.path.join(core, "VERSION"), "0.1\n")
    import spawn as _spawn
    for a in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "core"]):
        subprocess.run(["git", "-C", core, *a], capture_output=True,
                       env=_spawn.engine_env(commit=True))
    key = os.path.join(base, "k")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "env", "-f", key],
                   check=True, capture_output=True)
    sf = write(os.path.join(home, "signers", "allowed_signers"),
               f'owner@fixture namespaces="operator-ruling" {open(key + ".pub").read().strip()}\n')
    os.chmod(sf, 0o600)
    prog = os.path.join(base, "prog")
    os.makedirs(prog)
    write(os.path.join(prog, "contract.toml"), ROW)
    write(os.path.join(prog, "team.toml"), TEAM)
    os.makedirs(os.path.join(prog, "roles"))
    write(os.path.join(prog, "roles", "w.md"), "You are the fixture seat.\n")
    return home, key, prog, core


# the twin of an engine that dies mid-run (review F6): a process of the suite's own
# that launches one run on the runtime and polls it, as the door does, until the
# suite kills it by its pid. The suite's program, environment and work directory.
DEAD_ENGINE = ("import sys\n"
               "sys.path.insert(0, sys.argv[4] + '/bin')\n"
               "import environment\n"
               "environment.selftest_mode()   # the suite's own process, on the runtime it names\n"
               "environment.run_env(sys.argv[1], sys.argv[2], sys.argv[3], "
               "['/bin/sh', '-c', 'sleep 300'], check=False)\n")


# the twin of jailed code that controls the tree while the engine walks it (review
# F7): a process of the suite's own that swaps a directory and a file of the raced
# tree between what they are and links to the outside, until the stop file exists
SWAPPER = ("import os, sys\n"
           "race, away, stop = sys.argv[1:4]\n"
           "while not os.path.exists(stop):\n"
           "    try:\n"
           "        for name, parked, outside in (('d', 'stage-d', 'outside'), ('g', 'stage-g', 'outside-file')):\n"
           "            os.rename(race + '/' + name, away + '/' + parked)\n"
           "            os.symlink(away + '/' + outside, race + '/' + name)\n"
           "            os.unlink(race + '/' + name)\n"
           "            os.rename(away + '/' + parked, race + '/' + name)\n"
           "    except OSError:\n"
           "        pass\n")


def running(pid):
    """Whether a process of the suite's own is alive (a signal nothing can see)."""
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


ENV_KEYS_OF_SUITES = ("OPERATOR_HOME", "RULING_CORE_GIT", "CALL_LOG_FILE",
                      "OPERATOR_CONTAINER_CLI", "FAKE_CONTAINER_DIR", "OPERATOR_DISK_FLOOR",
                      "CONTRACT_REPO", "CONTRACT_PIN")


# --- selftest: the room -----------------------------------------------------------------


def selftest():
    """The room suite: the charter's laws, the contract row's laws, and the argv the
    door builds, all against test/lib/fake-container.py. The real daemon is the
    first-level suite's."""
    selftest_mode()
    import ruling as ruling_mod
    ok, bad = [0], [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    def sign():
        with contextlib.redirect_stdout(sys.stderr):   # sign() names the record it wrote
            ruling_mod.sign(prog, "arm", None, key)

    def refused(fn, needle, label, void=False):
        want, other = (Void, (Refused, Finding)) if void else ((Refused, Finding), Void)
        try:
            fn()
        except want as e:
            check(needle in str(e), f"{label}: {e}")
        except other as e:
            check(False, f"{label} {'VOIDed' if not void else 'refused'} instead: {e}")
        else:
            check(False, f"{label} was accepted")

    old = {k: os.environ.get(k) for k in ENV_KEYS_OF_SUITES}
    base = tempfile.mkdtemp(prefix="environment-st.")
    try:
        home, key, prog, core = _signed_world(base)
        rec = os.path.join(base, "records")
        os.makedirs(rec)
        os.environ.update({"OPERATOR_HOME": home, "RULING_CORE_GIT": core,
                           "FAKE_CONTAINER_DIR": rec, "OPERATOR_CONTAINER_CLI": FAKE,
                           "OPERATOR_DISK_FLOOR": "0",
                           "CALL_LOG_FILE": os.path.join(home, "call-log.tsv")})
        os.environ.pop("CONTRACT_REPO", None)
        os.environ.pop("CONTRACT_PIN", None)
        cpath = os.path.join(prog, CHARTER)
        work = os.path.join(base, "work")
        os.makedirs(work)

        def validates(needle, label, text=None):
            write(cpath, text if text is not None else charter_text())
            # with the program named, as every door names it: the program and
            # the configured engine directories are roots a mount meets too
            # (M2-F6), and a mount of them is a finding with its own wording
            got = charter_findings(charter(prog), prog)
            check(any(needle in g for g in got), f"{label}: {got}")

        def clean(text, label):
            write(cpath, text)
            check(not charter_findings(charter(prog)), f"{label}: {charter_findings(charter(prog))}")

        # V the charter's laws (the program starts without one)
        check(charter(prog) is None and specs(prog) == {}, "V0 no charter is the degenerate charter")
        clean(charter_text(), "V1 a digest-pinned environment validates")
        # V0b the charter is a regular file: a link in its place is never read
        os.rename(cpath, cpath + ".real")
        os.symlink(cpath + ".real", cpath)
        try:
            specs(prog)
            check(False, "V0b a linked charter was read")
        except Finding as e:
            check("regular file" in str(e), f"V0b a linked charter refuses: {e}")
        finally:
            os.unlink(cpath)
            os.rename(cpath + ".real", cpath)
        validates("pinned by digest", "V2 a tag is refused", charter_text(image='"tests:latest"'))
        validates("never the host", "V3 the host root is refused", charter_text(mounts='["/:ro"]'))
        validates("container socket", "V4 a container socket is refused",
                  charter_text(mounts='["/var/run/docker.sock:ro"]'))
        validates("system path", "V5 /proc is refused", charter_text(mounts='["/proc/x:ro"]'))
        validates("engine's own tree", "V6 the engine's tree is refused",
                  charter_text(mounts=f'["{ROOT}/bin:ro"]'))
        validates("names an ancestor", "V6b an ancestor of the engine's tree is refused",
                  charter_text(mounts=f'["{os.path.dirname(ROOT)}:rw"]'))
        validates("engine's own tree", "V7 the engine's state is refused",
                  charter_text(mounts=f'["{home}/signers:ro"]'))
        validates("names an ancestor", "V7b an ancestor of the engine's state is refused",
                  charter_text(mounts=f'["{os.path.dirname(home)}:rw"]'))
        # V7c with OPERATOR_HOME unset the state is where bin/team.py puts it
        # (XDG_STATE_HOME, else ~/.local/state): inside it and across it refuse too
        xdg = os.path.join(base, "xdg-state")
        old_xdg = os.environ.get("XDG_STATE_HOME")
        os.environ.pop("OPERATOR_HOME", None)
        os.environ["XDG_STATE_HOME"] = xdg
        try:
            validates("engine's own tree", "V7c with OPERATOR_HOME unset the default state is refused",
                      charter_text(mounts=f'["{xdg}/operator/sub:rw"]'))
            validates("names an ancestor", "V7d and so is an ancestor of it",
                      charter_text(mounts=f'["{xdg}:rw"]'))
        finally:
            os.environ["OPERATOR_HOME"] = home
            if old_xdg is None:
                os.environ.pop("XDG_STATE_HOME", None)
            else:
                os.environ["XDG_STATE_HOME"] = old_xdg
        # V7e the engine's own files by configuration are engine roots too
        # (M2-F6): the work repository (with its .git), the signers file's
        # directory, the call log's, the adapters' and the CLI directory, and
        # every OPERATOR_BROKER* socket's -- a read of one is a read of the
        # engine's list of trust, its log, or the door it talks through
        ext = os.path.join(base, "ext-roots")
        _dirs = {k: os.path.join(ext, k) for k in
                 ("workrepo", "signers", "logs", "adapters", "cli", "broker")}
        for _d in _dirs.values():
            os.makedirs(_d, exist_ok=True)
        saved_ext = {k: os.environ.get(k) for k in
                     ("CONTRACT_REPO", "OPERATOR_SIGNERS", "CALL_LOG_FILE", "OPERATOR_ADAPTERS",
                      "OPERATOR_CLI_DIR", "OPERATOR_BROKER")}
        try:
            os.environ["CONTRACT_REPO"] = _dirs["workrepo"]
            os.environ["OPERATOR_SIGNERS"] = os.path.join(_dirs["signers"], "allowed_signers")
            os.environ["CALL_LOG_FILE"] = os.path.join(_dirs["logs"], "call-log.tsv")
            os.environ["OPERATOR_ADAPTERS"] = _dirs["adapters"]
            os.environ["OPERATOR_CLI_DIR"] = _dirs["cli"]
            os.environ["OPERATOR_BROKER"] = os.path.join(_dirs["broker"], "b.sock")
            for _label, _d in _dirs.items():
                got = read_refusal(_d, read_roots(prog))
                check(got is not None and "engine's own tree or state" in got,
                      f"V7e the {_label} directory is an engine root, refused as a read: {got}")
            got = read_refusal(_dirs["workrepo"], read_roots(prog))
            check(got is not None, "V7e the work repository itself (with its .git) is refused")
            for _k, _v in saved_ext.items():
                if _v is None:
                    os.environ.pop(_k, None)
                else:
                    os.environ[_k] = _v
        except Exception:
            for _k, _v in saved_ext.items():
                if _v is None:
                    os.environ.pop(_k, None)
                else:
                    os.environ[_k] = _v
            raise
        # V20 a mount is one clean absolute path: no `..`, no doubled slash (the
        # runtime binds the literal, so the validate-time literal is what counts)
        validates("one clean absolute path", "V20 a mount path with `..` is refused",
                  charter_text(mounts='["/data/../x:rw"]'))
        validates("one clean absolute path", "V20b a mount path with a doubled slash is refused",
                  charter_text(mounts='["//data/x:ro"]'))
        # V21 nothing the door uses inside the environment is a mount target
        for m in ("/w/export:ro", "/prog:ro", "/engine:rw"):
            validates("path the door uses", f"V21 a mount onto the door's own {m} is refused",
                      charter_text(mounts=f'["{m}"]'))
        # V21b a mount meets the SAME roots a read does, the program among them
        # (M2-F6): mounts = ["<prog>:rw"] let a container overwrite the program's
        # signed files on the host; the program's parent is an ancestor of it
        validates("engine's own tree", "V21b a mount of the program itself is refused",
                  charter_text(mounts=f'["{prog}:rw"]'))
        validates("engine's own tree", "V21b and so is a mount of the program's parent",
                  charter_text(mounts=f'["{os.path.dirname(prog)}:rw"]'))
        validates("never root", "V8 root is refused", charter_text(user='"0:0"'))
        validates("limits names memory", "V9 a missing memory limit is refused",
                  charter_text(limits="cpus = 1\n  pids = 16\n  wall = 30"))
        validates("network is 'none'", "V10 a network is refused", charter_text(network='"dev"'))
        validates("rootfs is 'ro'", "V11 a writable rootfs is refused", charter_text(rootfs='"rw"'))
        validates("the door uses", "V12 a writable path of the door's own is refused",
                  charter_text(writable='["/w/out:8m"]'))
        validates("unknown key", "V13 an unknown key is refused", charter_text(shell="true"))
        validates("runtime is docker", "V14 an unbuilt runtime is refused", charter_text(runtime='"podman"'))
        validates("devices are", "V15 a path that isn't a /dev device is refused",
                  charter_text(devices='["/etc/passwd"]'))
        # V15b a device that is the host itself is refused by name, on every
        # host (the review's open question 1): memory, the kernel's log and
        # console, the network stack's nodes; and whatever exists must be a
        # character device. `gpu` stays: it is the owner's signed trust in the
        # device, the NVIDIA runtime being no security boundary
        for dev in ("/dev/mem", "/dev/kmem", "/dev/kmsg", "/dev/console", "/dev/net", "/dev/net/tun"):
            validates("is the host itself" if not dev.startswith("/dev/net") else "network stack",
                      f"V15b {dev} is refused", charter_text(devices=f'["{dev}"]'))
        for dev in ("/dev/./null", "/dev//null"):
            validates("normalized device path", "V15b device names must be normalized",
                      charter_text(devices=f'["{dev}"]'))
        dev_alias = os.path.join(base, "dev-alias")
        os.symlink("/dev/console", dev_alias)
        check("host itself" in (device_refusal(dev_alias) or ""),
              "V15b the device rule also checks the resolved name")
        validates("not a character device", "V15c a directory under /dev is refused",
                  charter_text(devices='["/dev/shm"]'))
        notdev = os.path.join(base, "not-a-device")
        write(notdev, "")
        check("not a character device" in (device_refusal(notdev) or ""),
              f"V15d whatever exists and isn't a character device is refused: {device_refusal(notdev)}")
        check(device_refusal("/dev/null") is None and device_refusal("/dev/no-such-node-here") is None,
              "V15e a character device binds, and one this host lacks is the run's Void, not a finding")
        if os.path.exists("/dev/sda"):   # the host's disk, where there is one
            check("not a character device" in (device_refusal("/dev/sda") or ""), "V15f a block device is refused")
        validates("declared twice", "V16 an environment declared twice is refused",
                  charter_text() + "[[environment.t]]\nimage = \"" + IMAGE + "\"\nruntime = \"docker\"\n"
                  "user = \"1000:1000\"\n[environment.t.limits]\n" + LIMITS + "\n")
        write(cpath, "schema = 1\nname = \"x\"\n[[environment")
        try:
            specs(prog)
            check(False, "V17 an unparsable charter was accepted")
        except Finding as e:
            check("doesn't parse" in str(e), f"V17 an unparsable charter refuses: {e}")
        validates("declare it as", "V17b a plain [environment] table is refused",
                  "schema = 1\nname = \"x\"\n[environment]\nt = {}\n")
        validates("is required", "V17c a spec without a user is refused",
                  "schema = 1\nname = \"x\"\n[[environment.t]]\nimage = \"" + IMAGE
                  + "\"\nruntime = \"docker\"\n[environment.t.limits]\n" + LIMITS + "\n")
        # V18 the later milestones' sections are shape-checked and nothing more
        clean(charter_text() + "\n[standing]\nnot_after = \"2030-01-01T00:00:00Z\"\n"
              "[purse]\nusd = 10.0\nconcurrency = 2\n[reach]\nprofile = \"dev\"\n"
              "declared_max = 10\ndeclared_ttl = 3600\n[evidence]\nmin_mutation_kill = 0.3\n"
              "[reserved]\nextra = [\"ship\"]\n",
              "V18 the later milestones' sections hold their shape")
        validates("takes not_after", "V18b an unknown standing key is refused",
                  charter_text() + "\n[standing]\nuntil = \"x\"\n")
        validates("not_after has passed: the charter stood until 2000-01-01T00:00:00Z",
                  "V18e a charter past its not_after refuses at validate and names the date",
                  charter_text() + '\n[standing]\nnot_after = "2000-01-01T00:00:00Z"\n')
        validates("profile is closed, dev or research", "V18c an unknown reach profile is refused",
                  charter_text() + "\n[reach]\nprofile = \"open\"\n")
        validates("must be a non-negative number", "V18d a negative purse is refused",
                  charter_text() + "\n[purse]\nusd = -1\n")
        for badpin in ("a.example=999.1.1.1:1", "a.example=192.0.2.1:99999", "a.example", "a=b:1"):
            validates("pins is a list", f"V19 a reach pin that isn't host=address:port refuses ({badpin})",
                      charter_text() + f'\n[reach]\npins = ["{badpin}"]\n')
        clean(charter_text() + '\n[reach]\npins = ["a.example=192.0.2.1:8443"]\n',
              "V19 a well-formed reach pin validates")
        # V19b a reach host may carry the proxy's leading dot (every subdomain)
        clean(charter_text() + '\n[reach]\nallow = [".corp.example"]\ndeny = [".evil.example"]\n',
              "V19b a leading-dot host validates on allow and on deny")
        validates("must be a list of hosts", "V19c a dot alone, or a dot with no name after it, is refused",
                  charter_text() + '\n[reach]\ndeny = [".", "."]\n')
        # V20 the read class (M2): [reach].read lists host directories, and each
        # one meets the stricter path law -- the environment's mount law, which
        # refuses what is at, inside or above an engine root (the program is one
        # here), then: never a credential directory, never a home, no link
        # anywhere on the path
        def rd(text, needle, label):
            write(cpath, charter_text() + "\n[reach]\nread = " + text + "\n")
            got = charter_findings(charter(prog), prog)
            check(any(needle in g and g.startswith("[reach] read") for g in got), f"{label}: {got}")

        clean(charter_text() + f'\n[reach]\nread = ["{base}/datasets"]\n',
              "V20 a data directory validates as a read path")
        for text, needle, label in [
            ('"/x"', "is a list of", "V20 read takes a list"),
            ('["data"]', "not an absolute host path", "V20 a relative read path refuses"),
            ('["/"]', "is the host's own", "V20 the host root refuses"),
            ('["/proc/x"]', "is a system path", "V20 a system prefix refuses"),
            ('["/var/run/docker.sock"]', "container socket", "V20 a container socket refuses"),
            (f'["{base}/datasets/../datasets"]', "one clean absolute path", "V20 `..` refuses"),
            (f'["{ROOT}/bin"]', "engine's own tree", "V20 the engine's own tree refuses"),
            (f'["{prog}/roles"]', "engine's own tree", "V20 the program refuses"),
            (f'["{base}"]', "engine's own tree", "V20 a directory above the state or the program refuses"),
            (f'["{base}/.ssh"]', "credential or SSH directory", "V20 a credential directory refuses"),
            (f'["{base}/.config/gh"]', "credential or SSH directory", "V20 a nested credential directory refuses"),
        ]:
            rd(text, needle, label)
        own_home = pwd.getpwuid(os.getuid()).pw_dir
        if own_home.startswith("/") and "is a home directory" in (mount_refusal(own_home, read_roots(prog)) or ""):
            rd(f'["{own_home}"]', "is a home directory", "V20 a home directory refuses")
            validates("is a home directory", "V20o a home directory mount refuses",
                      charter_text(mounts=f'["{own_home}:ro"]'))
        # V20o one path law for every host mount (question 3): an environment's
        # mounts ask _credential_home_link_refusal too (credential/SSH dirs, home
        # and home ancestors, another user's home, and any link on the mount path),
        # while a dedicated data directory inside own home or on the host validates;
        # and 1-arg mount_refusal(host) asks extra_roots() by default
        mnt_real = os.path.join(base, "mnt-real", "sub")
        os.makedirs(mnt_real, exist_ok=True)
        mnt_link = os.path.join(base, "mnt-link")
        os.symlink(os.path.join(base, "mnt-real"), mnt_link)
        for bad_mnt, needle, label in [
            (f'["{base}/.ssh:ro"]', "credential or SSH directory", "V20o a credential directory mount refuses"),
            (f'["{base}/.config/gh:rw"]', "credential or SSH directory",
             "V20o a nested credential directory mount refuses"),
            (f'["{mnt_link}:ro"]', "has a link on its path", "V20o a symlinked mount path refuses"),
            (f'["{mnt_link}/sub:rw"]', "has a link on its path",
             "V20o an intermediate symlink on a mount path refuses"),
        ]:
            validates(needle, label, charter_text(mounts=bad_mnt))
        clean(charter_text(mounts=f'["{mnt_real}:ro"]'), "V20o a plain real host directory mount validates")
        fake_mnt_homes = [(os.getuid(), "/xhomes/me"), (os.getuid() + 1, "/xhomes/other")]
        check("is a home directory" in (mount_refusal("/xhomes/me", (), fake_mnt_homes) or "")
              and "holds one" in (mount_refusal("/xhomes", (), fake_mnt_homes) or "")
              and "inside another user's home" in (mount_refusal("/xhomes/other/ds", (), fake_mnt_homes) or "")
              and mount_refusal("/xhomes/me/ds", (), fake_mnt_homes) is None,
              "V20o mount_refusal refuses own home, home ancestors and other users' homes, "
              "and allows a dedicated directory inside own home")
        check("engine's own tree or state" in (mount_refusal(os.path.join(home, "signers")) or ""),
              "V20o 1-arg mount_refusal asks extra_roots() by default")
        fake_homes = [(os.getuid(), "/xhomes/me"), (os.getuid() + 1, "/xhomes/other")]
        r_other = read_refusal("/xhomes/other/ds", (), fake_homes)
        r_hold = read_refusal("/xhomes", (), fake_homes)
        check(r_other is not None and "inside another user's home" in r_other,
              f"V20 another user's home refuses: {r_other}")
        check(r_hold is not None and "holds one" in r_hold
              and read_refusal("/xhomes/me", (), fake_homes) is not None,
              f"V20 a home directory, and anything above one, refuse: {r_hold}")
        check(read_refusal("/xhomes/me/ds", (), fake_homes) is None,
              "V20 a data path under the engine's own home passes the law")
        # V20i each home is taken normalised and resolved, and both are asked in
        # both directions (M2-F3): where /home is a link (Silverblue, CoreOS,
        # ostree) the real ancestor of every home passed, and with it every
        # .ssh, .aws, .gnupg, .claude, .codex and .config/gh inside them; a
        # pw_dir with a trailing slash escaped the "inside another user's" test
        hm = os.path.join(base, "homes-real")
        os.makedirs(os.path.join(hm, "alice", "docs"), exist_ok=True)
        os.makedirs(os.path.join(hm, "bob"), exist_ok=True)
        os.symlink("homes-real", os.path.join(base, "homes-link"))
        pw_link = os.path.join(base, "homes-link", "alice")
        r_anc = read_refusal(hm, (), [(os.getuid() + 1, pw_link)])
        r_in = read_refusal(os.path.join(hm, "alice", "docs"), (), [(os.getuid() + 1, pw_link)])
        r_sib = read_refusal(os.path.join(hm, "bob"), (), [(os.getuid() + 1, pw_link)])
        check(r_anc is not None and "holds one" in r_anc,
              f"V20i a symlinked pw_dir: the real ancestor of every home refuses: {r_anc}")
        check(r_in is not None and "inside another user's home" in r_in,
              f"V20i a symlinked pw_dir: the real home's own subtree refuses: {r_in}")
        check(r_sib is None,
              f"V20i a symlinked pw_dir does not refuse its sibling: {r_sib}")
        ts = os.path.join(base, "homes-ts")
        os.makedirs(os.path.join(ts, "carol", "docs"), exist_ok=True)
        r_ts = read_refusal(os.path.join(ts, "carol", "docs"), (), [(os.getuid() + 1,
                                                                    os.path.join(ts, "carol") + "/")])
        r_own = read_refusal(os.path.join(ts, "carol", "docs"), (), [(os.getuid(),
                                                                     os.path.join(ts, "carol") + "/")])
        check(r_ts is not None and "inside another user's home" in r_ts,
              f"V20i a trailing-slash pw_dir: another user's home refuses: {r_ts}")
        check(r_own is None, f"V20i the engine's own home, however spelled, passes: {r_own}")
        # V20j /home is above every home and refuses; a read root INSIDE the
        # engine's own user's home is the owner's to name, and only another
        # user's home's inside refuses (the charter's sentence, and what a CI
        # runner's whole world needs: its CLIs and its scratch live under
        # /home/runner). The mount law has no homes loop, so /home exact is
        # what tells it apart from a home
        hr = os.path.join(base, "realhome")
        os.makedirs(os.path.join(hr, "mine", "datasets"), exist_ok=True)
        os.makedirs(os.path.join(hr, "other", "datasets"), exist_ok=True)
        own_homes = [(os.getuid(), os.path.join(hr, "mine")),
                     (os.getuid() + 1, os.path.join(hr, "other"))]
        got_home = mount_refusal("/home", read_roots(prog))
        got_mine = read_refusal(os.path.join(hr, "mine", "datasets"), read_roots(prog), own_homes)
        got_other = read_refusal(os.path.join(hr, "other", "datasets"), read_roots(prog), own_homes)
        check(got_home is not None and "host's own /home" in got_home,
              f"V20j the host's own /home is above every home and refuses: {got_home}")
        check(got_mine is None,
              f"V20j a read root inside the engine's own user's home is the owner's: {got_mine}")
        check(got_other is not None and "inside another user's home" in got_other,
              f"V20j and inside another user's home refuses: {got_other}")
        os.symlink(base, os.path.join(base, "rdlink"))
        r_link = read_refusal(os.path.join(base, "rdlink", "datasets"), read_roots(prog))
        check(r_link is not None and "has a link on its path" in r_link,
              f"V20 a link anywhere on the path refuses: {r_link}")
        check(read_refusal(os.path.join(base, "datasets"), read_roots(prog)) is None
              and read_refusal("datasets", read_roots(prog)) is not None,
              "V20 a plain data directory passes the law; a relative path never does")
        # V20k what a read root HOLDS (M2-F4, M2-F5): the bind is recursive, and
        # MS_RDONLY, MS_NODEV, --unshare-net and --unshare-ipc stop neither a
        # FIFO nor a pathname socket, so the root is walked by descriptor,
        # lstat only, and a FIFO or a socket of any name refuses it; a tree past
        # the budget refuses too, because a root the engine cannot see whole is
        # not bound half
        holds = os.path.join(base, "holds")
        os.makedirs(os.path.join(holds, "clean", "sub"), exist_ok=True)
        write(os.path.join(holds, "clean", "sub", "data.txt"), "D\n")
        check(read_root_refusal(os.path.join(holds, "clean")) is None,
              "V20k a clean dataset passes the walk")
        os.makedirs(os.path.join(holds, "fifo"))
        os.mkfifo(os.path.join(holds, "fifo", "pipe"))
        got_f = read_root_refusal(os.path.join(holds, "fifo"))
        check(got_f is not None and "holds a FIFO" in got_f,
              f"V20k a FIFO inside a read root refuses it: {got_f}")
        os.makedirs(os.path.join(holds, "deepfifo", "a", "b"))
        os.mkfifo(os.path.join(holds, "deepfifo", "a", "b", "p"))
        got_df = read_root_refusal(os.path.join(holds, "deepfifo"))
        check(got_df is not None and "holds a FIFO" in got_df
              and os.path.join(holds, "deepfifo", "a", "b", "p") in got_df,
              f"V20k a FIFO below a subdirectory refuses it and names the nested path: {got_df}")
        os.makedirs(os.path.join(holds, "sock"))
        _s_ok = True
        try:
            import socket as _socket
            _socks = []
            for _n in (".s.PGSQL.5432", "agent.sock"):
                _sk = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
                _sk.bind(os.path.join(holds, "sock", _n))
                _socks.append(_sk)
        except OSError:
            _s_ok = False
        try:
            if _s_ok:
                got_sk = read_root_refusal(os.path.join(holds, "sock"))
                check(got_sk is not None and "holds a socket" in got_sk,
                      f"V20k a socket of any name refuses the root: {got_sk}")
        finally:
            for _sk in (_socks if _s_ok else []):
                _sk.close()
        os.makedirs(os.path.join(holds, "big"))
        for _i in range(8):
            write(os.path.join(holds, "big", f"f{_i}"), "x")
        _real_budget = READ_ENTRIES
        globals()["READ_ENTRIES"] = 4
        try:
            got_big = read_root_refusal(os.path.join(holds, "big"))
            check(got_big is not None and "can't see all of it" in got_big,
                  f"V20k a root past the walk's budget refuses, and names the budget: {got_big}")
        finally:
            globals()["READ_ENTRIES"] = _real_budget
        check(read_root_refusal(os.path.join(holds, "big")) is None,
              "V20k the same root passes under the real budget")
        # a root WIDER than the descriptor limit keeps no more than READ_DEPTH
        # open at once (the recursion is depth-first, one subdirectory at a time)
        wide = os.path.join(holds, "wide")
        for _w in range(120):
            os.makedirs(os.path.join(wide, f"d{_w}"), exist_ok=True)
            write(os.path.join(wide, f"d{_w}", "f"), "x")
        got_wide = read_root_refusal(wide)
        check(got_wide is None, f"V20k a root wider than the descriptor limit walks whole: {got_wide}")
        # a subdirectory the engine cannot read gets its OWN sentence: the fix
        # is the directory's permissions, never a smaller dataset
        dark = os.path.join(holds, "dark")
        os.makedirs(os.path.join(dark, "closed"), exist_ok=True)
        os.chmod(os.path.join(dark, "closed"), 0)
        try:
            got_dark = read_root_refusal(dark)
            check(got_dark is not None and "can't read" in got_dark
                  and "permissions" in got_dark and "smaller dataset" not in got_dark,
                  f"V20k an unreadable subdirectory refuses with the read-error sentence: {got_dark}")
        finally:
            os.chmod(os.path.join(dark, "closed"), 0o755)
        # V20l the mountinfo law the room cannot mount, through its `path` seam
        # (as `clock` and `homes` are seams elsewhere): a mount point below the
        # root, a root that IS a bind of another tree, and the octal escapes a
        # space, a tab and a backslash are written as
        mi = os.path.join(base, "mountinfo")
        write(mi, "20 1 253:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n"
                  f"21 20 253:1 {base}/datasets {base}/datasets/sub rw - ext4 /dev/root rw\n")
        got_below = _mountinfo_refusal(os.path.join(base, "datasets"), path=mi)
        check(got_below is not None and "mount of another tree" in got_below,
              f"V20l a mount point below the root refuses it: {got_below}")
        write(mi, "20 1 253:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n"
                  f"22 20 253:1 {base}/elsewhere {base}/datasets rw - ext4 /dev/root rw\n")
        got_at = _mountinfo_refusal(os.path.join(base, "datasets"), path=mi)
        check(got_at is not None and "is itself a bind" in got_at,
              f"V20l a root whose covering mount is a bind of another tree refuses: {got_at}")
        write(mi, "20 1 253:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n")
        check(_mountinfo_refusal(os.path.join(base, "datasets"), path=mi) is None,
              "V20l a root under the plain / mount passes")
        write(mi, "23 20 253:1 /real/a\\040b /tmp/a\\040b rw - ext4 /dev/root rw\n")
        got_esc = _mountinfo_refusal("/tmp/a b", path=mi)
        check(got_esc is not None and "is itself a bind" in got_esc and "/real/a b" in got_esc,
              f"V20l an octal-escaped mount point is decoded before comparing: {got_esc}")
        # V20m M2-F22: the covering mount is the longest prefix (ancestor binds
        # included), and a covering mount whose root is / still refuses when it
        # sits on a pseudo filesystem or binds a root already mounted elsewhere
        write(mi, "20 1 253:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n"
                  f"24 20 253:9 {base}/elsewhere {base}/mnt rw - ext4 /dev/vdb rw\n")
        got_anc = _mountinfo_refusal(os.path.join(base, "mnt", "runs"), path=mi)
        check(got_anc is not None and "is itself a bind" in got_anc,
              f"V20m a bind mount on an ancestor of the listed root refuses: {got_anc}")
        check(_mountinfo_refusal(os.path.join(base, "mnt2", "runs"), path=mi) is None,
              "V20m a sibling sharing a prefix with the mount point passes")
        write(mi, "20 1 253:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n"
                  f"25 20 0:71 / {base}/mnt rw - tmpfs tmpfs rw\n")
        check(_mountinfo_refusal(os.path.join(base, "mnt", "runs"), path=mi) is None,
              "V20m a dedicated non-system data mount covering an ancestor passes")
        write(mi, "20 1 253:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n"
                  f"25 20 0:71 / {base}/mnt rw - tmpfs tmpfs rw\n"
                  f"26 25 253:9 {base}/elsewhere {base}/mnt rw - ext4 /dev/vdb rw\n")
        got_over = _mountinfo_refusal(os.path.join(base, "mnt", "runs"), path=mi)
        check(got_over is not None and "is itself a bind" in got_over,
              f"V20m an overmount at the same ancestor wins and refuses: {got_over}")
        write(mi, "20 1 253:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n"
                  f"27 20 0:5 / {base}/datasets rw - proc proc rw\n")
        got_proc = _mountinfo_refusal(os.path.join(base, "datasets"), path=mi)
        got_proc_sub = _mountinfo_refusal(os.path.join(base, "datasets", "1"), path=mi)
        check(got_proc is not None and "kernel or pseudo filesystem" in got_proc
              and got_proc_sub is not None and "kernel or pseudo filesystem" in got_proc_sub,
              f"V20m procfs mounted at or above the root refuses: {got_proc} / {got_proc_sub}")
        write(mi, "20 1 253:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n"
                  f"28 20 253:1 / {base}/datasets rw - ext4 /dev/root rw\n")
        got_slash = _mountinfo_refusal(os.path.join(base, "datasets"), path=mi)
        got_slash_sub = _mountinfo_refusal(os.path.join(base, "datasets", "sub"), path=mi)
        check(got_slash is not None and "is itself a bind" in got_slash
              and got_slash_sub is not None and "is itself a bind" in got_slash_sub,
              f"V20m a bind of / at or above the root refuses: {got_slash} / {got_slash_sub}")
        # and the read law reaches it: a grant over a root holding a FIFO refuses
        got_rf = read_refusal(os.path.join(holds, "fifo"), read_roots(prog))
        check(got_rf is not None and "holds a FIFO" in got_rf,
              f"V20k the read law asks what the root holds: {got_rf}")
        check(read_refusal(os.path.join(holds, "fifo"), read_roots(prog), walk=False) is None,
              "V20k walk=False asks the path alone, for the callers that need that")
        # V20n M2-F27: READ_ENTRIES is 100,000, runtime charter_findings / specs /
        # reach_of do not walk (so a large or FIFO-bearing [reach].read root never
        # blocks the whole program at load), and cmd_validate walks with walk=True
        import reach as reach_mod
        _real_rw = _read_walk
        _seen_start = []

        def _spy_rw(dfd, h, depth, budget, links=False):
            if depth == 0:
                _seen_start.append(budget[0])
            return _real_rw(dfd, h, depth, budget, links=links)

        globals()["_read_walk"] = _spy_rw
        try:
            check(read_root_refusal(os.path.join(holds, "clean")) is None
                  and _seen_start == [100000] and READ_ENTRIES == 100000,
                  f"V20n READ_ENTRIES seeds _read_walk at 100,000: {_seen_start}")
        finally:
            globals()["_read_walk"] = _real_rw
        _real_rrr = read_root_refusal
        _rrr_calls = []

        def _spy_rrr(h, fd=None, links=False):
            _rrr_calls.append(h)
            return _real_rrr(h, fd=fd, links=links)

        globals()["read_root_refusal"] = _spy_rrr
        try:
            write(cpath, charter_text() + f'\n[reach]\nread = ["{holds}/fifo"]\n')
            _rrr_calls.clear()
            got_rt = charter_findings(charter(prog), prog)
            got_sp = specs(prog)
            got_rc = reach_mod.reach_of(prog)
            check(not got_rt and "t" in got_sp and got_rc["read"] == [f"{holds}/fifo"]
                  and len(_rrr_calls) == 0,
                  f"V20n runtime charter_findings/specs/reach_of do not walk: calls={_rrr_calls} got={got_rt}")
            _rrr_calls.clear()
            _vout = io.StringIO()
            with contextlib.redirect_stdout(_vout):
                v_rc = cmd_validate(prog, as_json=True)
            v_doc = json.loads(_vout.getvalue())
            check(v_rc == 1 and len(_rrr_calls) == 1
                  and any("holds a FIFO" in f for f in v_doc.get("findings", [])),
                  f"V20n cmd_validate walks [reach].read and catches a FIFO: rc={v_rc} calls={_rrr_calls} {v_doc}")
            _keep_b = READ_ENTRIES
            globals()["READ_ENTRIES"] = 4
            try:
                write(cpath, charter_text() + f'\n[reach]\nread = ["{holds}/big"]\n')
                _rrr_calls.clear()
                check(not charter_findings(charter(prog), prog)
                      and reach_mod.reach_of(prog)["read"] == [f"{holds}/big"]
                      and len(_rrr_calls) == 0,
                      f"V20n a [reach].read root past READ_ENTRIES never blocks runtime loaders: {_rrr_calls}")
                _vout2 = io.StringIO()
                with contextlib.redirect_stdout(_vout2):
                    v_rc2 = cmd_validate(prog, as_json=True)
                check(v_rc2 == 1 and "smaller dataset" in _vout2.getvalue(),
                      f"V20n cmd_validate reports an over-budget root with its fix: {_vout2.getvalue()}")
            finally:
                globals()["READ_ENTRIES"] = _keep_b
        finally:
            globals()["read_root_refusal"] = _real_rrr
            write(cpath, charter_text())
        # V20c the fence of bin/team.py (crosses_engine) is what refuses a read
        # path at or above an engine root, the program a root here: the mount
        # law answers first, with its own wording, for a mount and a read alike
        for above, label in ((os.path.dirname(home), "above the state"),
                             (os.path.dirname(prog), "above the program")):
            r_fence = read_refusal(above, read_roots(prog))
            check(r_fence is not None and "names an ancestor of it" in r_fence,
                  f"V20c a read path {label} refuses on the fence, with its wording: {r_fence}")
        # V20d with OPERATOR_HOME unset the state root a read path must avoid is
        # the one bin/team.py computes (engine_roots, reached through extra_roots)
        xdg_read = os.path.join(base, "xdg-read")
        old_xdg_read = os.environ.get("XDG_STATE_HOME")
        os.environ.pop("OPERATOR_HOME", None)
        os.environ["XDG_STATE_HOME"] = xdg_read
        try:
            r_default = read_refusal(os.path.join(xdg_read, "operator", "sub"), read_roots(prog))
            check(r_default is not None and "engine's own tree" in r_default,
                  f"V20d with OPERATOR_HOME unset a read path inside the default state refuses: {r_default}")
        finally:
            os.environ["OPERATOR_HOME"] = home
            if old_xdg_read is None:
                os.environ.pop("XDG_STATE_HOME", None)
            else:
                os.environ["XDG_STATE_HOME"] = old_xdg_read
        # V20e a device is a system path to the read class: the mount law refuses
        # it before any device rule, which is an environment's `devices` law
        rd('["/dev/null"]', "is a system path", "V20e a read path on a device refuses as a system path")
        # V20f an entry of [reach].read that is not one clean absolute host
        # directory refuses by name (M2-F1 part 3): the empty entry made
        # `p.startswith(r + "/")` true for every absolute path in
        # bin/reach.py's check_read, so every absolute path read covered
        for text, needle, label in (
                ('[""]', "is not an absolute host path", "V20f the empty entry"),
                ('["relative/dir"]', "is not an absolute host path", "V20f a relative entry"),
                (f'["{base}/datasets/"]', "one clean absolute path", "V20f a trailing slash"),
                (f'["{base}//datasets"]', "one clean absolute path", "V20f a doubled slash"),
                (f'["{base}/x/../datasets"]', "one clean absolute path", "V20f a `..` segment")):
            rd(text, needle, f"{label} is no clean absolute host directory")
        # V20g one path law (M2-F2): the host's own roots are subtrees by whole
        # path segments, on the literal and on the resolved path, for a mount
        # and a read alike; a path that only shares a prefix with one passes;
        # /opt is the adapters' CLI tree's (OPERATOR_CLI_DIR binds there)
        for p, needle, label in (
                ("/etc/ssl", "is a system path", "V20g /etc/ssl"),
                ("/boot/grub", "is a system path", "V20g /boot/grub"),
                ("/usr/local/etc", "is a system path", "V20g /usr/local/etc"),
                ("/snap/core", "is a system path", "V20g /snap/core"),
                ("/var/log", "is a system path", "V20g /var/log"),
                ("/var/lib/docker/x", "is a system path", "V20g the daemon's state"),
                ("/run/docker/x", "is a system path", "V20g the runtime's socket tree"),
                ("/engine/bin", "path the door uses", "V20g /engine/bin"),
                ("/work/sub", "path the door uses", "V20g /work/sub"),
                ("/prog/sub", "path the door uses", "V20g /prog/sub"),
                ("/env/sub", "path the door uses", "V20g /env/sub"),
                ("/opt/cli", "path the door uses", "V20g the adapters' CLI tree"),
                ("/w/x", "path the door uses", "V20g /w/x")):
            got_m = mount_refusal(p, read_roots(prog))
            got_r = read_refusal(p, read_roots(prog))
            check(got_m is not None and needle in got_m and got_r is not None and needle in got_r,
                  f"{label} is refused, as a mount and as a read: {got_m} / {got_r}")
        for p in ("/developer/corpus", "/etcetera", "/devdata", "/procdata", "/sysdata"):
            got_m = mount_refusal(p, read_roots(prog))
            check(got_m is None and read_refusal(p, read_roots(prog)) is None,
                  f"V20g {p} merely shares a prefix with a host root, and passes: {got_m}")
        # V20h the literal and the resolved path are both asked, for a mount:
        # a link into a system tree or onto a daemon's socket is a bind of it,
        # and a link whose own path is refused (inside engine state, or a .sock
        # name) refuses even when its target is an allowed data directory
        lk_sys = os.path.join(base, "lk-sys")
        lk_sock = os.path.join(base, "lk-sock")
        if not os.path.lexists(lk_sys):
            os.symlink("/proc", lk_sys)
        if not os.path.lexists(lk_sock):
            os.symlink("/var/run/docker.sock", lk_sock)
        got_sys = mount_refusal(lk_sys, read_roots(prog))
        got_sock = mount_refusal(lk_sock, read_roots(prog))
        check(got_sys is not None and got_sock is not None and "container socket" in got_sock,
              f"V20h a link into a system tree and onto a daemon's socket are refused for a "
              f"mount, literal and resolved: {got_sys} / {got_sock}")
        ds_lit = os.path.join(base, "datasets")
        lk_lit_state = os.path.join(home, "lk-datasets")
        lk_lit_sock = os.path.join(base, "lit.sock")
        os.symlink(ds_lit, lk_lit_state)
        os.symlink(ds_lit, lk_lit_sock)
        try:
            got_lit_eng = mount_refusal(lk_lit_state, read_roots(prog))
            got_lit_sock = mount_refusal(lk_lit_sock, read_roots(prog))
            check(mount_refusal(ds_lit, read_roots(prog)) is None
                  and got_lit_eng is not None and "engine's own tree or state" in got_lit_eng
                  and got_lit_sock is not None and "container socket" in got_lit_sock,
                  f"V20h a link whose own path is refused and whose target is allowed refuses on "
                  f"its literal path: {got_lit_eng} / {got_lit_sock}")
            validates("engine's own tree or state",
                      "V20h a charter mount whose literal link path sits in engine state refuses",
                      charter_text(mounts=f'["{lk_lit_state}:ro"]'))
        finally:
            os.unlink(lk_lit_state)
            os.unlink(lk_lit_sock)
        # V18f a charter past its not_after that also lists read directories:
        # the date is the first finding, so the list neither hides nor delays it
        write(cpath, charter_text() + '\n[standing]\nnot_after = "2000-01-01T00:00:00Z"\n'
              f'[reach]\nread = ["{base}/datasets"]\n')
        got = charter_findings(charter(prog), prog)
        check(got[:1] == ["[standing] not_after has passed: the charter stood until "
                          "2000-01-01T00:00:00Z; the owner signs a new date"],
              f"V18f a charter past its not_after with a read list refuses at validate, the date first: {got}")
        # V22 the engine's own rooms (the door's review, question 4): each
        # directory the doors' socket rooms may live in (room_roots: /tmp and
        # the temp dir) is the engine's own, whole, on any host -- nothing
        # mounts it and nothing reads it, because every room inside it is the
        # engine's uid's, as a jailed seat is; a directory below it is the
        # program's to name. /tmp is a path the door uses inside the
        # environment too, and hears that law first (V21). The roots are
        # rebound to a directory of the suite's own, so the arm fires wherever
        # the tree lives
        rr, rlink = os.path.join(base, "rooms"), os.path.join(base, "rooms-link")
        os.makedirs(os.path.join(rr, "mine"))
        os.symlink(rr, rlink)
        real_roots = room_roots
        fix = "is the engine's own rooms, where its doors' sockets live: name a directory of yours below it"
        globals()["room_roots"] = lambda: (rr,)
        try:
            got = mount_refusal(rr, read_roots(prog))
            check(got is not None and fix in got, f"V22 a room root is refused, naming the fix: {got}")
            validates("is the engine's own rooms", "V22 a mount of a room root is refused",
                      charter_text(mounts=f'["{rr}:rw"]'))
            rd(f'["{rr}"]', "is the engine's own rooms", "V22 a read of a room root is refused")
            got = mount_refusal(rlink, read_roots(prog))
            check(got is not None and "is the engine's own rooms" in got,
                  f"V22b a link to a room root is refused: {got}")
            globals()["room_roots"] = lambda: (rlink,)
            got = mount_refusal(rr, read_roots(prog))
            check(got is not None and "is the engine's own rooms" in got,
                  f"V22b a room root named through a link is refused: {got}")
            globals()["room_roots"] = lambda: (rr,)
            check(mount_refusal(os.path.join(rr, "mine"), read_roots(prog)) is None
                  and read_refusal(os.path.join(rr, "mine"), read_roots(prog)) is None,
                  "V22c a directory below a room root is the program's to name")
            clean(charter_text(mounts=f'["{rr}/mine:ro"]') + f'\n[reach]\nread = ["{rr}/mine"]\n',
                  "V22c a mount and a read below a room root validate")
        finally:
            globals()["room_roots"] = real_roots
            os.unlink(rlink)
        # V22d the roots are /tmp and the temp dir, once each, and never /
        real_tempdir = tempfile.tempdir
        try:
            check("/tmp" in real_roots() and tempfile.gettempdir() in real_roots()
                  and len(set(real_roots())) == len(real_roots()) and os.sep not in real_roots(),
                  f"V22d room_roots holds /tmp and the temp dir, once each: {real_roots()}")
            tempfile.tempdir = os.sep
            check(real_roots() == ("/tmp",), f"V22d a temp dir of / is no room root: {real_roots()}")
        finally:
            tempfile.tempdir = real_tempdir
        # V22e a room root's ANCESTOR is refused too (the M2 verification's F34): a
        # recursive bind of the directory holding a root carries the rooms with it,
        # while a directory beside it is the program's to name. Every caller that
        # asks room_refusal meets the law: the mount and read laws, the seat's ro
        # path, and spawn's CLI prefix. The temp dir is scripted outside the
        # system trees, as the verifier's probe does, so the ancestor exists only
        # in the law and nothing walks it
        room_roots_real = room_roots
        globals()["room_roots"] = lambda: ("/data/op-tmp",)
        tempfile.tempdir = "/data/op-tmp"
        try:
            fix_anc = "is above the engine's own rooms"
            for anc in ("/data", "/"):
                got = room_refusal(anc)
                check(got is not None and fix_anc in got,
                      f"V22e an ancestor of a room root is refused: {anc} {got}")
            got = room_refusal("/data/op-tmp/")
            check(got is not None and "is the engine's own rooms" in got,
                  f"V22e a room root written with a trailing slash is still the root: {got}")
            got = room_refusal("/data/op-tmp")
            check(got is not None and "is the engine's own rooms" in got,
                  f"V22e the room root itself keeps its own sentence: {got}")
            got = room_refusal("/data")
            check(got is not None and fix_anc in got and "/data/op-tmp" in got,
                  f"V22e an ancestor names the root it holds: {got}")
            got = mount_refusal("/data", read_roots(prog))
            check(got is not None and fix_anc in got, f"V22e a mount above a room root refuses: {got}")
            got = read_refusal("/data", read_roots(prog), walk=False)
            check(got is not None and fix_anc in got, f"V22e a read above a room root refuses: {got}")
            import team as team_mod
            got = team_mod.ro_refusal("/data")
            check(got is not None and fix_anc in got, f"V22e a seat's ro above a room root refuses: {got}")
            import spawn as spawn_mod
            got = spawn_mod.cli_prefix_refusal("/data", prog, walk=False)
            check(got is not None and fix_anc in got, f"V22e a CLI prefix above a room root refuses: {got}")
            check(room_refusal("/data/op-tmp/mine") is None
                  and mount_refusal("/data/op-tmp/mine", read_roots(prog)) is None,
                  "V22e a directory below a room root stays the program's to name")
        finally:
            tempfile.tempdir = real_tempdir
            globals()["room_roots"] = room_roots_real

        # C a contract row's laws
        import contract as contract_mod
        write(cpath, charter_text())

        def row_finding(row_text, needle, label):
            write(os.path.join(prog, "contract.toml"), row_text)
            try:
                contract_mod.load(prog)
                check(False, f"{label} was accepted")
            except contract_mod.Finding as e:
                check(needle in str(e), f"{label}: {e}")
            except contract_mod.Void as e:
                check(False, f"{label} VOIDed instead of refusing: {e}")

        row_finding(ROW + 'env = "nope"\n', "names no environment",
                    "C1 a row naming an undeclared environment")
        row_finding(ROW + 'env = "t"\ngpu = true\n', "devices twice", "C2 env and gpu together")
        row_finding(ROW + 'env = "t"\ndriver = "external"\n', "cmd takes env",
                    "C5 an external row takes no env")
        row_finding(ROW.replace("timeout = 120", "timeout = 600") + 'env = "t"\n', "exceeds",
                    "C4 a row timeout over the environment's wall")
        row_finding('schema = 2\n[[row]]\nid = "h1"\nstage = "s"\ndesc = "d"\nkind = "ruling"\n'
                    'seat = "o"\nreviewer = "r"\nenv = "t"\n', "run row", "C3 a ruling row takes no env")
        row_finding(ROW + 'env = "T"\n', "must be an environment name",
                    "C6 an environment name keeps its shape (and so is exact)")
        write(os.path.join(prog, "contract.toml"), ROW + 'env = "t"\n')
        try:
            check(contract_mod.load(prog)["by_id"]["e1"]["env"] == "t", "C7 a row naming a declared environment loads")
        except (contract_mod.Finding, contract_mod.Void) as e:
            check(False, f"C7 a declared environment refused the row: {e}")
        write(os.path.join(prog, "contract.toml"), ROW)

        def run(cmd, **kw):
            return run_recorded(prog, "t", work, cmd, **kw)

        def recorded(cmd, **kw):
            """Runs and returns (result, what the fake runtime was given for it)."""
            for n in os.listdir(rec):
                os.unlink(os.path.join(rec, n))
            os.environ["FAKE_NO_RM"] = "1"   # the fake keeps its argv record across `rm`
            try:
                res = run(cmd, **kw)
                names = [n for n in os.listdir(rec) if n.endswith(".argv.json")]
                return res, (json.load(open(os.path.join(rec, names[0]))) if names else {})
            finally:
                os.environ.pop("FAKE_NO_RM", None)

        # D the door
        refused(lambda: run(["true"]), "no arm ruling", "D0 an unsigned program refuses")
        sign()
        rc, out, meta, cid = run(["sh", "-c", "echo hello; pwd; echo $HOME $PATH"])
        check(rc == 0 and out.startswith(b"hello\n") and out.rstrip().endswith(b"/tmp /usr/bin:/bin"),
              f"D1 a signed environment runs: rc={rc} out={out!r}")
        # D1b the front door's own laws, each before anything is launched: a
        # command is a non-empty list of NUL-free strings, the work directory's
        # path carries no ':' or ',' (the runtime's mount syntax), and every
        # bind the door adds is absolute, free of both, ro or rw
        for bad_cmd in ([], "true", ["true", 7], ["true\x00x"]):
            refused(lambda c=bad_cmd: run_env(prog, "t", work, c, check=False), "a command is required",
                    f"D1b a command that isn't a non-empty list of NUL-free strings refuses: {bad_cmd!r}")
        os.makedirs(os.path.join(base, "wo:rk"))
        refused(lambda: run_env(prog, "t", os.path.join(base, "wo:rk"), ["true"], check=False),
                "':' or a ','", "D1c a work directory whose path has a ':' refuses")
        for bad_bind in (("rel", "/w/a", "ro"), (work, "w/a", "ro"),
                         (work, "/w/a", "rw,ro"), (work, "/w/a:b", "ro"), (work + ",", "/w/a", "ro")):
            refused(lambda b=bad_bind: run_env(prog, "t", work, ["true"], mounts=[b], check=False),
                    "malformed", f"D1d a bind of the door that isn't absolute, ':'- and ','-free, "
                    f"ro or rw VOIDs: {bad_bind}", void=True)
        (rc, out, meta, cid), d = recorded(["sh", "-c", "exit 0"])
        for k, v in (("--network", "none"), ("--read-only", True), ("--cap-drop", "ALL"),
                     ("--security-opt", "no-new-privileges"), ("--user", f"{os.getuid()}:{os.getgid()}"),
                     ("--memory", "64m"), ("--memory-swap", "64m"), ("--cpus", "1"),
                     ("--pids-limit", "16"),
                     ("--log-driver", "json-file"), ("image", IMAGE)):
            check(d.get(k) == v, f"D2 the argv carries {k}={v}: got {d.get(k)!r}")
        check(d.get("labels") == [f"{L_ENV}=t", f"{L_PROGRAM}={program_id(prog)}", f"{L_RUN}=-",
                                  f"{L_ATTEMPT}=-", f"{L_LAUNCH}={engine_id() or '-'}"],
              f"G0 a run is labelled with what it is, its environment, program, run, attempt and "
              f"launching engine: {d.get('labels')}")
        check(d.get("tmpfs") == ["/tmp:size=64m,mode=1777", "/scratch:size=8m,mode=1777"],
              f"D2b scratch space is size-capped tmpfs: {d.get('tmpfs')}")
        check(d.get("log_opt") == ["max-size=4m", "max-file=1"],
              f"D2c the daemon's log is capped: {d.get('log_opt')}")
        check(d.get("ulimit") == [f"fsize={FSIZE}", "core=0"],
              f"D2f2 the jail's own limits on disk ride every run: {d.get('ulimit')}")
        check(d.get("env") == {"HOME": "/tmp", "PATH": "/usr/bin:/bin"},
              f"D2d only the door's env reaches the command: {d.get('env')}")
        check(d.get("mounts") == [[work, "/work", "rw"]], f"D2e the work directory is /work: {d.get('mounts')}")
        check(d.get("cmd") == ["sh", "-c", "exit 0"] and d.get("detach") is True,
              f"D2f the command rides whole and detached: {d.get('cmd')}")
        (rc, out, meta, cid), d = recorded(["sh", "-c", "exit 7"])
        check(rc == 7, f"D3 the command's own exit code comes back: {rc}")
        (rc, out, meta, cid), d = recorded(["sh", "-c", "echo __fake_oom__; exit 137"])
        check(rc == 137 and meta["oom"] is True, f"D3b a run killed by its memory limit says so: {meta}")
        # D3c a 137 is not yet a cause (CI run 46429382758: arm L4 flaked with `exited 137
        # false`): the daemon can publish the exit before it sets OOMKilled. The witness is
        # the daemon's event stream, read once after the exit. Here the flag is late and the
        # stream says oom: a memory kill. D3d a 137 with no witness (the run exits 137
        # itself) is killed with its cause unknown, and the front door's note says so
        os.environ.update({"FAKE_OOM_LATE": "1", "FAKE_FAST": "1"})   # the fixture answers at once
        try:
            (rc, out, meta, cid), d = recorded(["sh", "-c", "echo __fake_oom__; exit 137"])
        finally:
            os.environ.pop("FAKE_OOM_LATE", None)
        check(rc == 137 and meta["oom"] is True,
              f"D3c a 137 whose flag is late is a memory kill when the daemon's event stream says oom: {meta}")
        with contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO(), write_through=True)), \
                contextlib.redirect_stderr(io.StringIO()) as said:
            fr = cmd_run([prog, "--env", "t", "--work", work, "--", "sh", "-c", "exit 137"])
        os.environ.pop("FAKE_FAST", None)
        check(fr == 137 and "killed, cause unknown" in said.getvalue()
              and "memory limit" not in said.getvalue() and "wall clock" not in said.getvalue(),
              f"D3d a 137 with no witness is killed with its cause unknown, and the note says so: "
              f"{said.getvalue()[-120:]!r}")
        # D3f the event can be lost for a run that dies within half a second of its start (arm
        # L4 on CI, five times): the daemon's flag, set after the exit was read once and read
        # again before the container goes, is the witness then. Here the stream shows no `oom`
        # and the first read after the exit says false: the second read says true, and the front
        # door says "killed by its memory limit". D3g the unwitnessed twin (a runaway killed
        # before the daemon's OOM watcher is attached): stream blind, flag false on both reads;
        # reported as rc=137 with meta["oom"] false and "(killed, cause unknown)", never red
        os.environ.update({"FAKE_OOM_EVENTLESS": "1", "FAKE_FAST": "1"})
        try:
            (rc, out, meta, cid), d = recorded(["sh", "-c", "echo __fake_oom__; exit 137"])
            with contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO(), write_through=True)), \
                    contextlib.redirect_stderr(io.StringIO()) as said_f:
                fr_f = cmd_run([prog, "--env", "t", "--work", work, "--", "sh", "-c",
                                "echo __fake_oom__; exit 137"])
        finally:
            os.environ.pop("FAKE_OOM_EVENTLESS", None)
            os.environ.pop("FAKE_FAST", None)
        check(rc == 137 and meta["oom"] is True and fr_f == 137
              and "killed by its memory limit" in said_f.getvalue()
              and "cause unknown" not in said_f.getvalue(),
              f"D3f a 137 whose event was lost is a memory kill when the daemon's flag says so on "
              f"the second read: {meta} {said_f.getvalue()[-120:]!r}")
        os.environ.update({"FAKE_OOM_EVENTLESS": "blind", "FAKE_FAST": "1"})
        try:
            (rc_g, _out_g, meta_g, _cid_g), _dg = recorded(["sh", "-c", "echo __fake_oom__; exit 137"])
            with contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO(), write_through=True)), \
                    contextlib.redirect_stderr(io.StringIO()) as said_g:
                fr_g = cmd_run([prog, "--env", "t", "--work", work, "--", "sh", "-c",
                                "echo __fake_oom__; exit 137"])
        finally:
            os.environ.pop("FAKE_OOM_EVENTLESS", None)
            os.environ.pop("FAKE_FAST", None)
        check(rc_g == 137 and meta_g["oom"] is False and fr_g == 137
              and "killed, cause unknown" in said_g.getvalue()
              and "memory limit" not in said_g.getvalue() and "wall clock" not in said_g.getvalue(),
              f"D3g a runaway killed before the watcher exists (stream blind, flag false on both "
              f"reads) is reported 137 unwitnessed: {meta_g} {said_g.getvalue()[-120:]!r}")
        # D3e the witness read never loses the witness to its own bound (the CI flake
        # of arm L4, run 46509955089): the bound began before the client was started,
        # and on a loaded host the client took most of it to connect. Two clients of
        # the suite's own, in the runtime's shape: one connects slowly and then shows
        # `oom`, which is a witness; one shows a stream that says no `oom` and ends
        # when `--until` passes, as the daemon does, and the read ends by its own
        # bound, which begins at the stream's first byte and is the witness's alone.
        # The constants are the suite's own here, small
        slow_cli = write(os.path.join(base, "slow-client"), f'#!/bin/sh\nsleep 0.2\nexec "{FAKE}" "$@"\n')
        quiet_cli = write(os.path.join(base, "quiet-client"),
                          '#!/bin/sh\nuntil_=$(expr "$*" : ".*--until \\([0-9]*\\).*")\nprintf "create\\nstart\\n"\n'
                          'while [ "$(date +%s)" -lt "$until_" ]; do sleep 0.5; done\n')
        for c in (slow_cli, quiet_cli):
            os.chmod(c, 0o755)
        real_wait, small_wait = WITNESS_WAIT, 0.1
        globals()["WITNESS_WAIT"] = small_wait
        try:
            write(os.path.join(rec, "slowbox.oom"), "")
            t0 = time.monotonic()
            slow = memory_kill(slow_cli, "slowbox", time.time())
            t_slow = time.monotonic() - t0
            t0 = time.monotonic()
            quiet = memory_kill(quiet_cli, "anybox", time.time())
            t_quiet = time.monotonic() - t0
        finally:
            globals()["WITNESS_WAIT"] = real_wait
            os.unlink(os.path.join(rec, "slowbox.oom"))
        check(slow is True, f"D3e a client that connects slowly and then shows oom is a witness: {slow} "
                            f"after {t_slow:.2f}s")
        check(quiet is False and small_wait <= t_quiet < WITNESS_CONNECT,
              f"D3e a stream that says no oom is read for the witness bound from its first byte, and no "
              f"longer: {quiet} after {t_quiet:.2f}s")
        t0 = time.monotonic()
        (rc, out, meta, cid), d = recorded(["sh", "-c", "sleep 20"], timeout=0.01)
        check(rc == 124 and meta["timed_out"] is True and time.monotonic() - t0 < 12,
              f"D4 the wall clock kills a runaway: rc={rc} meta={meta}")
        # D4b the disk floor: a run is killed the moment the work directory's
        # filesystem has less than OPERATOR_DISK_FLOOR free (the seam stands in
        # for a full disk here), and its receipt says the run was cut
        os.environ["OPERATOR_DISK_FLOOR"] = str(2 ** 62)
        try:
            rc4b, _o4b, meta4b, _c4b = run(["sh", "-c", "sleep 20"], timeout=60)
        finally:
            os.environ["OPERATOR_DISK_FLOOR"] = "0"
        check(rc4b == 124 and meta4b["timed_out"] is True,
              f"D4b a run is killed when the disk floor is crossed: rc={rc4b} meta={meta4b}")
        rc5, out5, _meta5 = run_env(prog, "t", work, ["sh", "-c", "head -c 2000000 /dev/zero | tr '\\0' x"], cap=100)
        check(rc5 == 0 and out5 == b"x" * 100,
              f"D5 the output keeps its first bytes only, read as a stream (2 MiB printed, 100 kept): {len(out5)}")

        class Counted:
            """A stream of `total` bytes that counts how much was asked of it."""

            def __init__(self, total):
                self.left, self.asked = total, 0

            def read(self, n):
                n = min(n, self.left)
                self.asked, self.left = self.asked + n, self.left - n
                return b"x" * n
        big = Counted(256 * 1024 * 1024)
        check(read_capped(big, 100) == b"x" * 100 and big.asked <= 100 + 65536,
              f"D5b the log is read as a stream: {big.asked} bytes asked of 256 MiB for a cap of 100")
        log = os.environ["CALL_LOG_FILE"]
        erows = [[kv.split("=", 1) for kv in ln.split("\t")[3].split(",")]
                 for ln in (open(log, encoding="utf-8").read().splitlines() if os.path.exists(log) else [])
                 if len(ln.split("\t")) == 10 and ln.split("\t")[2] == "env:t"]
        as_keys = [dict(r) for r in erows]
        keys = next((k for k in as_keys if k.get("rc") == "0"), {})
        check(len(as_keys) >= 4 and keys.get("env") == "t" and keys.get("image") == "a" * 16
              and keys.get("runtime") == "docker" and len(keys.get("argv", "")) == 16
              and keys.get("secs", "").isdigit()
              and re.fullmatch("[0-9a-f]{16}", keys.get("work", ""))
              and {k.get("rc") for k in as_keys} >= {"0", "7", "137", "124"},
              f"D6 every run leaves a receipt: {as_keys[-1] if as_keys else None}")
        v = sh([os.path.join(ROOT, "bin", "call-log.sh"), "verify"])
        check(v.returncode == 0, f"D6b the receipts sit in a verifying chain: {v.stderr}")
        refused(lambda: run_recorded(prog, "nope", work, ["true"]), "no environment 'nope'",
                "D6c an undeclared environment refuses")
        # the fingerprint a receipt carries: what the run left in its work directory
        wdir, tgt = os.path.join(base, "wdir"), os.path.join(base, "target")
        os.makedirs(wdir)
        write(tgt, "first target\n")
        write(os.path.join(wdir, "a.txt"), "one\n")
        os.symlink(tgt, os.path.join(wdir, "link"))
        os.symlink(base, os.path.join(wdir, "ldir"))
        d1 = work_digest(wdir)
        check(re.fullmatch("[0-9a-f]{16}", d1[0]) and d1[1] is False,
              f"D6d an honest tree is fingerprinted whole: {d1}")
        write(os.path.join(wdir, "a.txt"), "two\n")
        d2 = work_digest(wdir)
        check(d2[0] != d1[0] and d2[1] is False, "D6e a file's bytes move the fingerprint")
        write(os.path.join(wdir, "a.txt"), "one\n")
        check(work_digest(wdir)[0] == d1[0], "D6f an unchanged tree keeps its fingerprint")
        write(tgt, "another target, other bytes\n")
        d3 = work_digest(wdir)
        check(d3[0] == d1[0] and d3[1] is False,
              f"D6g a link is named and its target never read: {d3} vs {d1}")
        os.rename(os.path.join(wdir, "a.txt"), os.path.join(wdir, "b.txt"))
        check(work_digest(wdir)[0] != d1[0], "D6h a renamed file moves the fingerprint")
        os.rename(os.path.join(wdir, "b.txt"), os.path.join(wdir, "a.txt"))
        d4, d5 = work_digest(wdir, cap_files=0), work_digest(wdir, cap_bytes=1)
        check(d4[1] is True and d5[1] is True and d4[0] != d1[0] and d5[0] != d1[0],
              f"D6i past a budget the fingerprint changes and says so: {d4} {d5}")
        rc6, _out6, m6, _cid6 = run_recorded(prog, "t", wdir, ["true"], work_caps=(1, 1))
        d4j = work_digest(wdir, 1, 1)
        rows6 = [[kv.split("=", 1) for kv in ln.split("\t")[3].split(",")]
                 for ln in (open(log, encoding="utf-8").read().splitlines() if os.path.exists(log) else [])
                 if len(ln.split("\t")) == 10 and ln.split("\t")[2] == "env:t"]
        last6 = dict(rows6[-1]) if rows6 else {}
        check(rc6 == 0 and m6["work_capped"] is True and last6.get("work") == m6["work"] == d4j[0]
              and last6.get("workcap") == "1",
              f"D6j a run past the budget files a receipt that says so: {m6} {last6}")

        def expect(*records):
            return hashlib.sha256(b"".join(records)).hexdigest()[:16]

        # D6k the budgets as a digest written by hand reads them: at a file budget of
        # one the first file is hashed, the second named by header only, the third
        # never reached (the walk names at most twice the file budget in entries)
        capx = os.path.join(base, "capx")
        os.makedirs(capx)
        for nm, body in (("a", "aaaa"), ("b", "bbbb"), ("c", "cccc")):
            write(os.path.join(capx, nm), body)
        d6k = work_digest(capx, cap_files=1, cap_bytes=100)
        check(d6k == (expect(b"F\0a\0" + b"4\0" + b"aaaa", b"F\0b\0" + b"4\0"), True),
              f"D6k at a file budget of one the first file is hashed, the second named, the third "
              f"not reached: {d6k}")
        # D6l what is opened and is not a regular file any more is named and never
        # read, nor waited on: a fifo in the tree costs one line, not the turn
        fdir = os.path.join(base, "fifodir")
        os.makedirs(fdir)
        os.mkfifo(os.path.join(fdir, "fifo"))
        box = {}
        walker = threading.Thread(target=lambda: box.update(d=work_digest(fdir)), daemon=True)
        walker.start()
        walker.join(timeout=5)
        hung = walker.is_alive()
        if hung:   # a walk that waits on the fifo: open it for writing, so it ends and the suite goes on
            os.close(os.open(os.path.join(fdir, "fifo"), os.O_WRONLY | os.O_NONBLOCK))
            walker.join(timeout=5)
        check(not hung and box.get("d") == (expect(b"L\0fifo\0"), False),
              f"D6l a fifo is named and never read, nor waited on: {box.get('d')} hung={hung}")
        # H the walk under a race (review F7): jailed code controls the tree while the
        # engine walks it. H0 the arm can tell the outside bytes. H1 a directory and a
        # file of the tree are swapped, by a process of the suite's own, between what
        # they are and links to the outside, through hundreds of walks: every digest
        # is one a quiet tree gives (real, link or absent, for each of the two), and
        # none holds the outside bytes. H2 the walk is bounded: it names at most twice
        # the file budget in entries, so a tree of thousands of files, or of empty
        # directories, is fingerprinted as its first so many and says capped. H3 it
        # descends at most WORK_DEPTH levels
        race, away = os.path.join(base, "race"), os.path.join(base, "away")
        os.makedirs(os.path.join(race, "d", "sub"))
        os.makedirs(os.path.join(away, "outside", "sub"))
        for i in range(20):   # hashed before d and g are opened: the window the swaps land in
            write(os.path.join(race, f"a{i:03d}"), "x" * 20000)
        write(os.path.join(race, "d", "sub", "f"), "the inside file\n")
        write(os.path.join(away, "outside", "sub", "f"), "THE OUTSIDE FILE\n")
        write(os.path.join(race, "g"), "the inside file\n")
        write(os.path.join(away, "outside-file"), "THE OUTSIDE FILE\n")

        def place(path, state, parked, link_to):
            """The entry at `path` as a real one, a link, or absent (parked under away)."""
            if os.path.islink(path):
                os.unlink(path)
            elif os.path.lexists(path):
                os.rename(path, parked)
            if state == "real":
                os.rename(parked, path)
            elif state == "link":
                os.symlink(link_to, path)

        d_p, g_p = os.path.join(race, "d"), os.path.join(race, "g")
        park_d = (os.path.join(away, "stage-d"), os.path.join(away, "outside"))
        park_g = (os.path.join(away, "stage-g"), os.path.join(away, "outside-file"))
        quiet = {}
        for ds in ("real", "link", "gone"):
            place(d_p, ds, *park_d)
            for gs in ("real", "link", "gone"):
                place(g_p, gs, *park_g)
                quiet[ds, gs] = work_digest(race)[0]
        place(d_p, "real", *park_d)
        place(g_p, "real", *park_g)
        must = {quiet[k] for k in (("real", "real"), ("link", "real"), ("real", "link"), ("link", "link"))}
        # an entry listed and gone by the time it is opened says capped, and every
        # file after it is named by header only: two more digests a quiet tree gives
        a_recs = b"".join(b"F\0" + f"a{i:03d}".encode("ascii") + b"\0" + b"20000\0" + b"x" * 20000 for i in range(20))
        legit = set(quiet.values()) | {expect(a_recs, b"F\0g\0" + b"16\0"), expect(a_recs, b"F\0d/sub/f\0" + b"16\0")}
        write(os.path.join(d_p, "sub", "f"), "THE OUTSIDE FILE\n")
        stray_d = work_digest(race)[0]
        write(os.path.join(d_p, "sub", "f"), "the inside file\n")
        write(g_p, "THE OUTSIDE FILE\n")
        stray_g = work_digest(race)[0]
        write(g_p, "the inside file\n")
        check(stray_d not in quiet.values() and stray_g not in quiet.values() and stray_d != stray_g
              and work_digest(race)[0] == quiet["real", "real"],
              "H0 the outside bytes would move the fingerprint: the arm can tell them")
        stop = os.path.join(base, "stop-swap")
        seen, walks, deadline = {}, 0, time.monotonic() + 6   # a bound on failure only
        swapper = subprocess.Popen([sys.executable, "-I", "-c", SWAPPER, race, away, stop],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        try:
            while time.monotonic() < deadline:
                dg = work_digest(race)[0]
                seen[dg] = seen.get(dg, 0) + 1
                walks += 1
                if walks >= 400 and must <= set(seen):
                    break
        finally:
            write(stop, "")
            try:
                swapper.wait(timeout=10)
            except subprocess.TimeoutExpired:
                swapper.kill()   # the suite's own child, by its pid
                swapper.wait()
            place(d_p, "real", *park_d)
            place(g_p, "real", *park_g)
        check(walks >= 400 and must <= set(seen) and set(seen) <= legit,
              f"H1 under a race that swaps a directory and a file for links to the outside, through "
              f"{walks} walks, every digest is one a quiet tree gives: {len(set(seen) - legit)} "
              f"stray of {len(seen)} digests, the four states both ways seen {len(must & set(seen))} of 4")
        manyf, fewf, manyd, fewd = (os.path.join(base, n) for n in ("manyf", "fewf", "manyd", "fewd"))
        for tree_ in (manyf, fewf, manyd, fewd):
            os.makedirs(tree_)
        for i in range(4000):
            write(os.path.join(manyf, f"f{i:04d}"), "")
            if i < 200:
                write(os.path.join(fewf, f"f{i:04d}"), "")
        for i in range(2000):
            os.makedirs(os.path.join(manyd, f"d{i:04d}"))
            if i < 200:
                os.makedirs(os.path.join(fewd, f"d{i:04d}"))
        h2f, h2d = work_digest(manyf, cap_files=100), work_digest(manyd, cap_files=100)
        check(h2f[0] == work_digest(fewf, cap_files=100)[0] and h2f[1] is True
              and h2d[0] == work_digest(fewd, cap_files=100)[0] and h2d[1] is True,
              f"H2 the walk names at most twice the file budget in entries: 4,000 files and 2,000 empty "
              f"directories fingerprint as their first 200 and say capped: {h2f} {h2d}")
        deep = {}
        for levels in (200, WORK_DEPTH + 40):
            p_ = os.path.join(base, f"chain{levels}")
            os.makedirs(p_)
            for _ in range(levels):
                p_ = os.path.join(p_, "n")
                os.mkdir(p_)
            write(os.path.join(p_, "leaf"), "deep\n")
            deep[levels] = work_digest(os.path.join(base, f"chain{levels}"))
        check(deep[200] == (expect(b"F\0" + b"n/" * 200 + b"leaf\0" + b"5\0" + b"deep\n"), False)
              and deep[WORK_DEPTH + 40] == (expect(b""), True),
              f"H3 the walk descends at most WORK_DEPTH={WORK_DEPTH} levels and says so past them: "
              f"{deep[WORK_DEPTH + 40]}")
        good = open(cpath, encoding="utf-8").read()

        def swap(text):
            write(cpath, text)
            sign()

        swap(charter_text(image=f'"{ABSENT}"'))
        refused(lambda: run(["true"]), "never pulls", "D7 an absent digest refuses without a pull")
        swap(charter_text(user=f'"{os.getuid() + 1}:{os.getgid()}"'))
        refused(lambda: run(["true"]), "the engine is uid", "D8 another uid refuses")
        swap(charter_text(mounts='["/definitely/absent/dir:ro"]'))
        refused(lambda: run(["true"]), "doesn't exist on this host", "D9 a mount that isn't there refuses")
        link = os.path.join(base, "link")
        os.symlink("/run/docker.sock", link)
        swap(charter_text(mounts=f'["{link}:ro"]'))
        refused(lambda: run(["true"]), "container socket",
                "D10 a symlink to a container socket refuses at run")
        swap(good)
        os.environ["OPERATOR_CONTAINER_CLI"] = "/bin/echo"
        refused(lambda: run(["true"], timeout=1), "test seam",
                "D11 the runtime seam stays under test/")
        os.environ["OPERATOR_CONTAINER_CLI"] = FAKE
        # D11b no host-level switch turns the door into "run it on the host"
        # (the review's open question 8): the override is read inside a
        # selftest only, a marker the suite sets in its own process
        globals()["_SELFTEST"] = False
        try:
            refused(lambda: run(["true"], timeout=1), "selftest only",
                    "D11b outside a selftest the override refuses, the fixture or not")
        finally:
            selftest_mode()
        write(cpath, charter_text(limits=LIMITS.replace('"64m"', '"32m"')))
        refused(lambda: run(["true"]), "no longer closes as it did when signed",
                "D12 an edited environment is an unsigned program")
        sign()
        (rc, out, meta, cid), d = recorded(["sh", "-c", "exit 0"])
        check(d.get("--memory") == "32m", "D13 the re-signed spec is the one that runs")
        sys.path.insert(0, os.path.join(ROOT, "bin", "lib"))
        from jail import nvidia_nodes  # noqa: E402
        swap(charter_text(devices='["gpu", "/dev/null"]'))
        # The resolved name can change between loading a spec and launching it.
        original_user_check, original_realpath = require_user, os.path.realpath

        def _changed_after_load(spec):
            original_user_check(spec)
            os.path.realpath = lambda p, **kw: notdev if p == "/dev/null" else original_realpath(p, **kw)

        globals()["require_user"] = _changed_after_load
        try:
            refused(lambda: run(["true"]), "resolves outside /dev",
                    "D14 recheck the device at launch after the spec was read")
        finally:
            globals()["require_user"] = original_user_check
            os.path.realpath = original_realpath
        if nvidia_nodes():
            (rc, out, meta, cid), d = recorded(["true"])
            check(d.get("gpus") == "all" and d.get("devices") == ["/dev/null:/dev/null"],
                  f"D14 devices ride from the signed spec: {d.get('gpus')} {d.get('devices')}")
        else:
            refused(lambda: run(["true"]), "no nvidia devices",
                    "D14 a gpu environment on a GPU-less host", void=True)
        swap(charter_text(mounts=f'["{base}/work:ro"]'))
        (rc, out, meta, cid), d = recorded(["true"])
        check([f"{base}/work", f"{base}/work", "ro"] in d.get("mounts", []),
              f"D15 a signed host mount lands at its own path, read-only: {d.get('mounts')}")
        # E a contract row's check: the export writable, every jail overlay read-only at its path
        swap(charter_text())
        export = os.path.join(base, "export")
        os.makedirs(os.path.join(export, "oracle"), exist_ok=True)
        pinned = os.path.join(base, "pin", "oracle")
        os.makedirs(pinned, exist_ok=True)
        for n in os.listdir(rec):
            os.unlink(os.path.join(rec, n))
        os.environ["FAKE_NO_RM"] = "1"
        try:
            rc, out, meta = run_check_env(prog, "t", export, overlays_of(
                ["--ro-bind", pinned, "/w/export/oracle", "--bind", base, "/w/.op-key"]),
                ["sh", "-c", "pwd"], (("PROG", "/prog"),), 30)
            names = [n for n in os.listdir(rec) if n.endswith(".argv.json")]
            rd = json.load(open(os.path.join(rec, names[0]))) if names else {}
        finally:
            os.environ.pop("FAKE_NO_RM", None)
        mounts = [tuple(m) for m in rd.get("mounts", [])]
        check((export, "/w/export", "rw") in mounts and (pinned, "/w/export/oracle", "ro") in mounts
              and (base, "/w/.op-key", "rw") in mounts
              and sum(1 for m in mounts if m[1:] == ("/w/out", "rw")) == 1
              and (os.path.realpath(prog), "/prog", "ro") in mounts
              and not any(m[1] == "/work" for m in mounts) and rd.get("-w") == "/w/export",
              f"E1 a row's check mounts the export and its overlays the way the jail does: {mounts}")
        check(rc == 0 and out.strip().endswith(b"/export") and rd.get("env", {}).get("PROG") == "/prog",
              f"E1b the check runs in the export with the door's env: rc={rc} out={out!r}")
        v = sh([os.path.join(ROOT, "bin", "call-log.sh"), "verify"])
        check(v.returncode == 0, f"E1c the chain still verifies: {v.stderr}")
        # E2 the whole way: a contract row's check leaves the jail only for its
        # environment, and its receipt says so
        import spawn as spawn_mod
        os.makedirs(os.path.join(prog, "env"), exist_ok=True)   # the program's installed tree
        write(os.path.join(prog, "contract.toml"),
              ROW.replace('cmd = "true"', 'cmd = "echo ran-in-export"') + 'env = "t"\n')
        sign()
        e_rd, e_parent, e_sha = spawn_mod._world(home, "w1", {"src/a.py": "v=1\n"})
        for n in os.listdir(rec):
            os.unlink(os.path.join(rec, n))
        os.environ["FAKE_NO_RM"] = "1"   # the fixture keeps its argv record for this arm to read
        try:
            e_row = contract_mod.load(prog)["by_id"]["e1"]
            e_rc, e_file, e_cid, _ = contract_mod.run_check(e_row, prog, e_parent, e_sha, "arm-st", {}, "prog-st")
            e_out = open(e_file, "rb").read() if e_file else b""
        except (contract_mod.Finding, contract_mod.Void, OSError) as e:
            e_rc, e_out = None, repr(e).encode()
        finally:
            os.environ.pop("FAKE_NO_RM", None)
        check(e_rc == 0 and e_out.strip() == b"ran-in-export",
              f"E2 a row's check runs in its environment: rc={e_rc} out={e_out!r}")
        e_names = [n for n in os.listdir(rec) if n.endswith(".argv.json")]
        e_mounts = [tuple(m) for m in (json.load(open(os.path.join(rec, e_names[0]))).get("mounts", [])
                                       if e_names else [])]
        check(any(m[1:] == ("/env", "ro") and m[0] == os.path.join(prog, "env") for m in e_mounts)
              and all(sum(1 for m in e_mounts if m[1] == f"/etc/{f}" and m[2] == "ro"
                          and os.path.basename(m[0]) == f) == 1
                      for f in ("passwd", "hosts", "machine-id", "hostname")),
              f"E2c the check's container carries the jail's overlays: the installed tree at /env and the "
              f"generated /etc identifiers, read-only: {e_mounts}")
        krows = [dict(kv.split("=", 1) for kv in ln.split("\t")[3].split(","))
                 for ln in (open(log, encoding="utf-8").read().splitlines() if os.path.exists(log) else [])
                 if len(ln.split("\t")) == 10 and ln.split("\t")[2] == "check:e1"]
        check(krows and krows[-1].get("env") == "t" and krows[-1].get("image") == "a" * 16
              and re.fullmatch("[0-9a-f]{16}", krows[-1].get("work", "")),
              f"E2b the check's receipt names its environment, image and fingerprint: {krows[-1] if krows else None}")
        # F the worker's door: the socket a jail carries. bin/lib/op-env.py is
        # the client, run here as a process against the served socket
        adir_f = spawn_mod.build_attempt(e_rd, "w", ["src/**"], "integration/R", "a-door", "t1",
                                         prog, ["w"])
        client = os.path.join(ROOT, "bin", "lib", "op-env.py")

        def ask(sock_path, *args, timeout=240):
            return subprocess.run([sys.executable, "-I", client, *args], capture_output=True,
                                  text=True, stdin=subprocess.DEVNULL, timeout=timeout,
                                  env={**os.environ, "OPERATOR_ENV_SOCKET": sock_path})

        # the documented signing flow (docs/quickstart.md; review F3): CONTRACT_REPO
        # exported and no pin, so the ruling closes over a base. The engine's own
        # environment holds neither, as in a tick; the door takes both from the
        # run (its parent clone and run.json's base_commit) to verify it
        write(os.path.join(e_rd, "run.json"), json.dumps({"base_commit": e_sha}))
        os.environ["CONTRACT_REPO"] = e_parent
        sign()
        os.environ.pop("CONTRACT_REPO", None)
        # G what a dead engine leaves behind (review F6). G1 the twin of the review's
        # reproduction: an engine SIGKILLed mid-run, its run's process alive afterwards,
        # and the next door of the program removes it, with one row in the call log. G2
        # the ruling: a labelled container of another program, its launcher just as
        # dead, stays alive through that reap. G3 the decision on a table: what is not
        # provably this engine's is never its to remove. G4 the listing the daemon is
        # asked for is scoped by the program's label before any candidate reaches G3
        mine, boot = program_id(prog), boot_id()

        def gone(_pid):
            raise FileNotFoundError(2, "No such file or directory")

        def denied(_pid):
            raise PermissionError(13, "Permission denied")

        table = [   # (labels, how /proc answers for the launcher's pid, reapable)
            ({L_PROGRAM: mine, L_LAUNCH: f"{boot}:77:5"}, gone, True),
            ({L_PROGRAM: mine, L_LAUNCH: f"{boot}:77:5"}, lambda pid: "6", True),
            ({L_PROGRAM: mine, L_LAUNCH: f"{boot}:77:5"}, lambda pid: "5", False),
            ({L_PROGRAM: mine, L_LAUNCH: f"{boot}:77:5"}, denied, False),
            ({L_PROGRAM: mine, L_LAUNCH: f"{boot}:77:5"}, lambda pid: None, False),
            ({L_PROGRAM: "0" * 16, L_LAUNCH: f"{boot}:77:5"}, gone, False),
            ({L_PROGRAM: mine}, gone, False),
            ({L_PROGRAM: mine, L_LAUNCH: "pid 77"}, gone, False),
            ({L_PROGRAM: mine, L_LAUNCH: f"{'f' * 36}:77:5"}, gone, False),
            (None, gone, False), (["x"], gone, False),
        ]
        check(all(stale(lab, mine, boot=boot, start_of=how) is want for lab, how, want in table)
              and (engine_id() is None or stale({L_PROGRAM: mine, L_LAUNCH: engine_id()}, mine) is False),
              f"G3 only this program's container whose launcher is provably gone is reapable: "
              f"{[stale(lab, mine, boot=boot, start_of=how) for lab, how, _ in table]}")
        for n in os.listdir(rec):
            os.unlink(os.path.join(rec, n))
        os.environ["FAKE_FAST"] = "1"   # the twin and the other program's run pay no start-up time
        helper = subprocess.Popen([sys.executable, "-I", "-c", DEAD_ENGINE, prog, "t", work, ROOT],
                                  env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), cwd=ROOT,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        foreign, stale_name, stale_pid, foreign_pid = "op-env-" + os.urandom(6).hex(), None, 0, 0
        try:
            deadline = time.monotonic() + 60   # a bound on failure only
            while stale_name is None and time.monotonic() < deadline:
                pids = sorted(n for n in os.listdir(rec) if n.startswith("op-env-") and n.endswith(".pid"))
                if pids:
                    stale_name = pids[0][:-4]
                    with open(os.path.join(rec, pids[0])) as f:
                        stale_pid = int(f.read())
                else:
                    time.sleep(0.01)
            helper.kill()   # the engine dies mid-run: its own pid, and nothing else
            helper.wait()
            check(stale_name and running(stale_pid),
                  f"G1 an engine killed mid-run leaves its run's process alive: {stale_name} {stale_pid}")
            # another program's, alive, its launcher as dead as the twin's: through the
            # fixture itself, with the labels the door writes
            sh([FAKE, "run", "-d", "--name", foreign, "--label", f"{L_ENV}=t", "--label",
                f"{L_PROGRAM}={'0' * 16}", "--label", f"{L_LAUNCH}={boot}:77:5", "--", IMAGE,
                "/bin/sh", "-c", "sleep 300"])
            with open(os.path.join(rec, foreign + ".pid")) as f:
                foreign_pid = int(f.read())
            with contextlib.redirect_stderr(io.StringIO()) as said:
                door = Door(adir_f, prog, ["t"]).start()
            check(stale_name and not running(stale_pid) and not os.path.exists(os.path.join(rec, stale_name + ".argv.json")),
                  f"G1b the next door of the program removes what the dead engine left: {stale_name}")
            rrows = [dict(kv.split("=", 1) for kv in ln.split("\t")[3].split(","))
                     for ln in (open(log, encoding="utf-8").read().splitlines() if os.path.exists(log) else [])
                     if len(ln.split("\t")) == 10 and ln.split("\t")[2] == "env-reap:t"]
            check(rrows and rrows[-1].get("container") == stale_name and rrows[-1].get("program") == mine
                  and rrows[-1].get("run") == "-" and f"removed {stale_name}" in said.getvalue(),
                  f"G1c each reap is one row in the call log, and a line in the engine's own log: "
                  f"{rrows[-1] if rrows else None} {said.getvalue()[-120:]!r}")
            check(running(foreign_pid) and os.path.exists(os.path.join(rec, foreign + ".argv.json")),
                  f"G2 a labelled container of another program, alive, stays alive through the reap: {foreign}")
            asked = os.path.join(rec, "ps.argv.log")
            check(os.path.exists(asked) and json.loads(open(asked).read().splitlines()[-1])
                  == [FAKE, "ps", "-aq", "--filter", f"label={L_PROGRAM}={mine}"],
                  f"G4 the listing is the daemon's own, by the program's label: "
                  f"{open(asked).read().splitlines()[-1:] if os.path.exists(asked) else None}")
        finally:
            if helper.poll() is None:
                helper.kill()
                helper.wait()
            os.environ.pop("FAKE_FAST", None)
            sh([FAKE, "rm", "-f", foreign])
            if stale_name:
                sh([FAKE, "rm", "-f", stale_name])
        check(os.path.exists(door.sock) and os.path.isdir(door.work),
              "F0 the door starts with its socket and the seat's staged directory")
        flat_c = door_binds(adir_f)
        check(flat_c.count(ENV_CLIENT) == 1 and flat_c[flat_c.index(ENV_CLIENT) - 2] == "--ro-bind",
              f"F0b the jailed client is bound read-only: {flat_c[-3:]}")
        a = ask(door.sock, "--env", "t", "--", "sh", "-c", "echo from-door; pwd")
        check(a.returncode == 0 and a.stdout.startswith("from-door\n")
              and a.stdout.strip().endswith("/work") and "receipt=" in a.stderr,
              f"F1 a jailed client runs a command through the door, under a ruling signed "
              f"over a base: rc={a.returncode} out={a.stdout!r} err={a.stderr[-160:]!r}")
        check(os.environ.get("CONTRACT_REPO") is None and os.environ.get("CONTRACT_PIN") is None,
              "F1b the engine's environment holds neither value after the door verified it")
        # the front door: the same base from the same run when the run is named
        # (--run); the ruling passes and the ask stops at the work directory,
        # which isn't there. Without the run, the refusal names the base and the fix
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                fr_rc = cmd_run([prog, "--env", "t", "--run", "w1", "--work",
                                 os.path.join(base, "no-such-work"), "--", "true"])
            fr_err = ""
        except Refused as e:
            fr_rc, fr_err = 1, str(e)
        check(fr_rc == 1 and "work directory must be an existing absolute path" in fr_err,
              f"F1c the front door verifies a ruling over a base when the run is named: "
              f"rc={fr_rc} {fr_err[-160:]!r}")
        refused(lambda: run_recorded(prog, "t", work, ["true"]), f"closes over base {e_sha[:12]}",
                "F1d with neither the values nor the run, the refusal names the ruled base and the fix")
        # F1e require_signed passes run_name (and derives it from run_dir when
        # given) to ruling.verify_one (M2-F29): an arm ruling signed for another
        # run refuses both on require_signed(run_name=...) and on run_dir=...
        os.environ["CONTRACT_REPO"] = e_parent
        with contextlib.redirect_stdout(sys.stderr):
            ruling_mod.sign(prog, "arm", None, key, run="other-run")
        os.environ.pop("CONTRACT_REPO", None)
        try:
            refused(lambda: require_signed(prog, run_name="w1", run_dir=e_rd),
                    "binds run 'other-run', not 'w1'",
                    "F1e require_signed enforces run_name against the arm ruling's run")
            refused(lambda: require_signed(prog, run_dir=e_rd),
                    "binds run 'other-run', not 'w1'",
                    "F1e require_signed derives the run name from run_dir too")
            require_signed(prog, run_name="other-run", run_dir=e_rd)
        finally:
            os.environ["CONTRACT_REPO"] = e_parent
            sign()
            os.environ.pop("CONTRACT_REPO", None)
        check(not hasattr(sys.modules[__name__], "SYSTEM_PREFIXES")
              and not hasattr(sys.modules[__name__], "SYSTEM_SUBTREES"),
              "F29 dead SYSTEM_PREFIXES and SYSTEM_SUBTREES constants stay gone")
        write(os.path.join(door.work, "note.txt"), "staged\n")
        a = ask(door.sock, "--env", "t", "--", "sh", "-c", "cat note.txt")
        check(a.returncode == 0 and a.stdout == "staged\n",
              f"F2 what the seat stages under /w/envwork is /work inside: {a.stdout!r}")
        a = ask(door.sock, "--env", "nope", "--", "true")
        check(a.returncode == 1 and "isn't granted to this seat" in a.stderr,
              f"F3 an environment not granted to the seat refuses by name: {a.stderr[-120:]!r}")
        a = ask(door.sock, "--env", "t", "--")
        check(a.returncode == 2, "F3b an empty command is a bad ask")

        def raw(sock_path, obj, as_text=False, timeout=120):
            """Asks the door without the client, so the door's own laws are what answer."""
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect(sock_path)
            s.sendall(json.dumps(obj).encode("utf-8"))
            s.shutdown(socket.SHUT_WR)
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
            s.close()
            return data.decode("utf-8", "replace") if as_text else json.loads(data.decode("utf-8"))
        a = ask(door.sock, "--env", "t", "--timeout", "x", "--", "true")
        check(a.returncode == 2, "F3c a timeout that isn't seconds is a bad ask")
        r1 = raw(door.sock, {"env": "t", "argv": []})
        r2 = raw(door.sock, {"env": "t", "argv": ["true", 7]})
        r3 = raw(door.sock, {"env": "t", "argv": ["true"] * (MAX_ARGS + 1)})
        check(all("refused" in r and "argv must be" in r["refused"] for r in (r1, r2, r3)),
              f"F3e the door refuses an empty, mixed or overlong argv by name: {[r.get('refused', r)[:40] if isinstance(r.get('refused', r), str) else r for r in (r1, r2, r3)]}")
        # F3f the door's own timeout law, asked without the client: seconds, above
        # zero, at most a day. A bad one reaches no run and kills no thread
        for t_bad in ("x", True, 0, -1, 86401, float("nan")):
            r = raw(door.sock, {"env": "t", "argv": ["true"], "timeout": t_bad})
            check("timeout is a number of seconds" in r.get("refused", ""),
                  f"F3f the door refuses a timeout that isn't seconds up to a day ({t_bad!r}): {r}")
        # F3g the door reads a bounded request: past DOOR_IN it stops reading and
        # refuses, without waiting for the client's end of stream. The read
        # deadline is set past this arm's own wait for the answer, so that only
        # the cap can give it (with the deadline inside the wait, a door that
        # read for ever would answer too, ten seconds on, and the row survive)
        real_read_g = DOOR_READ
        globals()["DOOR_READ"] = 60
        held = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        held.settimeout(20)   # a bound on failure only: the answer comes at once
        held.connect(door.sock)
        try:
            held.sendall(b"{" + b" " * (DOOR_IN + 100))
            reply_g = b""
            try:
                while True:
                    chunk = held.recv(65536)
                    if not chunk:
                        break
                    reply_g += chunk
            except OSError:
                reply_g = b""
        finally:
            held.close()
            globals()["DOOR_READ"] = real_read_g
        check(b"a request is one JSON object" in reply_g,
              f"F3g a request past the door's cap is cut off and refused: {reply_g[:80]!r}")
        check(door._thread.is_alive(), "F3g the door's thread survived both")
        # F3h one request never kills the seat's door for the rest of the turn
        # (review F11: an argument holding a lone surrogate raised out of the
        # runtime call and took the thread with it). It is refused by name now;
        # and whatever the handler raises is answered as void
        r = raw(door.sock, {"env": "t", "argv": ["echo", "\ud800"]})
        check("refused" in r and "UTF-8" in r["refused"],
              f"F3h an argument that doesn't encode as UTF-8 is refused by name: {r}")
        door._handle = lambda req: 1 / 0      # a handler that raises, for one request
        try:
            r = raw(door.sock, {"env": "t", "argv": ["true"]}, as_text=True)
        finally:
            del door._handle
        # the next ask waits ten seconds, not the client's own timeout: a door whose
        # thread died takes the connection into its backlog and never answers, and
        # the arm has to see that in seconds (the row of this arm used to sit out
        # 240 s here, a minute under the ratchet's own ceiling)
        try:
            a = ask(door.sock, "--env", "nope", "--", "true", timeout=10)
        except subprocess.TimeoutExpired:
            a = None
        check('"void"' in r and "ZeroDivisionError" in r and "could not answer" in r
              and getattr(a, "returncode", None) == 1 and "isn't granted to this seat" in getattr(a, "stderr", "")
              and door._thread.is_alive(),
              f"F3h a request the door can't answer is void, and the door still serves: {r[:120]!r} "
              f"rc={getattr(a, 'returncode', None)}")
        if a is None:
            # nothing after this arm can be asked of a door whose thread is gone: end the
            # suite here, a failure, rather than let the next asks wait out their timeouts
            die("the door's thread is gone: an ask went unanswered for ten seconds (F3h)", 1)
        # F3i the door's waits have deadlines (review F12): a connection that
        # sends nothing is cut after DOOR_READ seconds, so it holds neither the
        # door nor the turn's end. The second ask's answer is what this waits on
        real_read, real_call = DOOR_READ, RUNTIME_CALL
        globals()["DOOR_READ"] = 0.2
        held = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        held.connect(door.sock)
        try:
            try:
                r = raw(door.sock, {"env": "nope", "argv": ["true"]}, timeout=5)
                cut = "refused" in r and "isn't granted to this seat" in r["refused"]
            except OSError:
                cut, r = False, "no answer in 5 s"
            check(cut, f"F3i a connection that sends nothing doesn't hold the door: the next ask is served: {r}")
        finally:
            held.close()
            globals()["DOOR_READ"] = real_read
        # F3n one deadline for the whole read (the door's review, P3): the
        # timeout is per recv, so a connection that dribbled a byte at a time
        # kept the one serving slot for as long as it liked. This door's clock
        # runs twenty times as fast, so the bound costs a twentieth of the
        # time: a byte every few milliseconds, for longer than any bound, and
        # the well-formed ask behind it is answered inside the bound and a
        # margin. The dribbler
        # is a thread of the suite's own: it stops on an event the arm sets in
        # its finally, before the door is closed
        globals()["DOOR_READ"] = 1.0
        real_mono = time.monotonic
        door_n = Door(adir_f, prog, ["t"], clock=lambda: real_mono() * 20).start()
        drip_stop = threading.Event()
        drip = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        drip.settimeout(10)   # a bound on failure only
        drip.connect(door_n.sock)

        def dribble():
            while not drip_stop.wait(0.005):
                try:
                    drip.send(b" ")
                except OSError:
                    return

        dripper = threading.Thread(target=dribble, daemon=True)
        dripper.start()
        try:
            t0 = real_mono()
            try:
                r = raw(door_n.sock, {"env": "nope", "argv": ["true"]}, timeout=5)
                answered = "refused" in r and "isn't granted to this seat" in r["refused"]
            except OSError:
                answered, r = False, "no answer in 5 s"
            took = real_mono() - t0
            check(answered and took < 2, f"F3n a connection that dribbles a byte at a time doesn't hold the "
                  f"door: the ask behind it is answered inside the bound and a margin ({took:.2f}s): {r}")
        finally:
            drip_stop.set()
            dripper.join(timeout=5)
            drip.close()
            door_n.close()
            globals()["DOOR_READ"] = real_read
        # F3j every call to the runtime has one too: a daemon that hangs is VOID
        globals()["RUNTIME_CALL"] = 0.3
        try:
            refused(lambda: runtime_sh(["sh", "-c", "exec sleep 60"]), "didn't answer",
                    "F3j a runtime call that doesn't answer in time is VOID, not a thread held", void=True)
        finally:
            globals()["RUNTIME_CALL"] = real_call
        # F3k a refusal whose daemon text names a host path reaches the seat without
        # it (review F13): the fixture refuses as a daemon does, naming the seat's own
        # staged directory on the host; the seat's answer is the fixed reason, and the
        # daemon's text is in the engine's own log. The call log's refusal is the same
        # channel: its stderr can name the log's path
        os.environ.update({"FAKE_RUN_REFUSAL": "Error response from daemon: error while creating mount "
                                               f"source path '{door.work}': mkdir /tmp: read-only file system",
                          "FAKE_FAST": "1"})
        try:
            with contextlib.redirect_stderr(io.StringIO()) as said:
                r = raw(door.sock, {"env": "t", "argv": ["true"]})
                a = ask(door.sock, "--env", "t", "--", "true")
                fr = "the front door ran"
                try:
                    cmd_run([prog, "--env", "t", "--run", "w1", "--work", work, "--", "true"])
                except Void as e:
                    fr = str(e)
        finally:
            os.environ.pop("FAKE_RUN_REFUSAL", None)
            os.environ.pop("FAKE_FAST", None)
        check("void" in r and r["void"] == RUN_REFUSED and door.work not in r["void"]
              and a.returncode == 2 and "op-env: VOID: the runtime refused to start the run" in a.stderr
              and door.work not in a.stderr and f"path '{door.work}'" in said.getvalue(),
              f"F3k a refusal that names a host path in its daemon text reaches the seat without it: "
              f"{r} err={a.stderr[-120:]!r} log={said.getvalue()[-160:]!r}")
        check(fr == RUN_REFUSED, f"F3m the front door answers the same fixed reason: {fr}")
        os.environ["CALL_LOG_FILE"] = os.path.join(write(os.path.join(base, "blocked-log"), ""), "call-log.tsv")
        os.environ["FAKE_FAST"] = "1"
        try:
            with contextlib.redirect_stderr(io.StringIO()) as said:
                r = raw(door.sock, {"env": "t", "argv": ["true"]})
        finally:
            os.environ["CALL_LOG_FILE"] = log
            os.environ.pop("FAKE_FAST", None)
        check("void" in r and r["void"] == LOG_REFUSED and "blocked-log" not in r["void"]
              and "blocked-log" in said.getvalue(),
              f"F3l the call log's own refusal reaches the seat without the log's path: {r} "
              f"log={said.getvalue()[-160:]!r}")
        a = ask(os.path.join(adir_f, "no.sock"), "--env", "t", "--", "true")
        check(a.returncode == 2 and "no environment socket" in a.stderr,
              "F3d a jail without the socket says so")
        door.close()
        a = ask(door.sock, "--env", "t", "--", "true")
        check(a.returncode == 2, "F4 the door's socket goes with the turn")
        # F5 the seat's budget: spent is refused, and a run is cut to what is left
        door_b = Door(adir_f, prog, ["t"], budget_secs=0.000001).start()
        a = ask(door_b.sock, "--env", "t", "--", "sh", "-c", "sleep 30")
        check(a.returncode == 124, f"F5 a run is cut to the budget that is left: rc={a.returncode}")
        a = ask(door_b.sock, "--env", "t", "--", "true")
        check(a.returncode == 1 and "environment budget is spent" in a.stderr,
              f"F5b a spent budget refuses by name: {a.stderr[-120:]!r}")
        t0b = time.monotonic()
        door_b.close()
        check(time.monotonic() - t0b < 10 and not door_b._thread.is_alive(),
              f"F5c the turn's end is prompt and its thread is gone: {time.monotonic() - t0b:.1f}s")
        # F6 the turn's end is a run's end: an in-flight run is killed. The
        # thread that ends the turn is woken by the event, not by a clock: the
        # runtime has just launched the run when its `run` call returns
        door_c = Door(adir_f, prog, ["t"]).start()
        box = {}
        launched = threading.Event()
        real_sh = sh

        def watch_sh(argv, **kw):
            r = real_sh(argv, **kw)
            if argv[1:2] == ["run"]:
                launched.set()
            return r

        def slow():
            box["r"] = ask(door_c.sock, "--env", "t", "--", "sh", "-c", "sleep 40; echo late")

        globals()["sh"] = watch_sh
        try:
            th = threading.Thread(target=slow)
            th.start()
            launched.wait(20)   # a bound on failure only
            t0c = time.monotonic()
            door_c.abort.set()
            th.join(timeout=40)
            a = box.get("r")
            check(launched.is_set() and a is not None and a.returncode == 125 and "aborted" in a.stderr
                  and time.monotonic() - t0c < 25,
                  f"F6 a run in flight dies with the turn: rc={getattr(a, 'returncode', None)} "
                  f"err={getattr(a, 'stderr', '')[-120:]!r}")
        finally:
            globals()["sh"] = real_sh
            door_c.close()
        # F7 the door verifies the ruling on every run: an edited environment is
        # an unsigned program, whichever way it is asked for
        write(cpath, charter_text(limits=LIMITS.replace('"64m"', '"32m"')))
        door_d = Door(adir_f, prog, ["t"]).start()
        a = ask(door_d.sock, "--env", "t", "--", "true")
        check(a.returncode == 1 and "not signed" in a.stderr,
              f"F7 an edited environment refuses at the door: {a.stderr[-160:]!r}")
        door_d.close()
        sign()
        # S the live arms never skip silently (review F1: CI printed `skipped`
        # and passed on every commit). A host that can't run them says so; with
        # OPERATOR_REQUIRE_LIVE=1 (CI's battery job) that is exit 2, at both
        # places the first-level suite can skip; and a build that fails is never
        # reported as a missing busybox
        real_which, real_scratch = shutil.which, globals()["scratch_image"]
        old_live = os.environ.pop("OPERATOR_REQUIRE_LIVE", None)
        try:
            shutil.which = lambda name, *a, **k: real_which(name, *a, **k) if name != "docker" else None
            with contextlib.redirect_stdout(io.StringIO()) as said:
                check(first_level() == 0 and "skipped: no container runtime" in said.getvalue(),
                      f"S1 no runtime on PATH: the suite says it skipped: {said.getvalue()!r}")
            os.environ["OPERATOR_REQUIRE_LIVE"] = "1"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as said:
                check(first_level() == 2 and "VOID" in said.getvalue()
                      and "OPERATOR_REQUIRE_LIVE" in said.getvalue(),
                      f"S1b no runtime where the live arms are required: {said.getvalue()!r}")
            shutil.which = lambda name, *a, **k: "/nowhere/docker" if name == "docker" else real_which(name, *a, **k)
            globals()["scratch_image"] = lambda _cli, bb=None: (None, "no static busybox to build a scratch image from")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as said:
                check(first_level() == 2 and "no static busybox" in said.getvalue(),
                      f"S1c no static busybox where the live arms are required: {said.getvalue()!r}")
            globals()["scratch_image"] = real_scratch
            _img, why = real_scratch(FAKE, bb=sys.executable)   # a runtime that refuses the build
            check(_img is None and why.startswith("the scratch image didn't build: "),
                  f"S1d a build that fails says so, never 'no static busybox': {why!r}")
        finally:
            shutil.which, globals()["scratch_image"] = real_which, real_scratch
            if old_live is None:
                os.environ.pop("OPERATOR_REQUIRE_LIVE", None)
            else:
                os.environ["OPERATOR_REQUIRE_LIVE"] = old_live
        # R1/R2 call-log record discriminator (hygiene H2b part B): stdout's call id
        # comes first in receipt() and reap_row(); rc 3 is Locked and any other non-id
        # exit is Void only when no id came. A recorded command exiting 3 writes its row
        # and returns its id
        r_log = os.path.join(base, "r-rec.tsv")
        orig_sh_r = globals()["sh"]
        prev_cl_r = os.environ.get("CALL_LOG_FILE")
        r_meta = {"image": "a" * 16, "argv": "b" * 16, "rc": 0, "secs": 1,
                  "runtime": "docker", "work": "c" * 16}
        r_lab = {L_ENV: "t", L_RUN: "-", L_ATTEMPT: "-"}
        try:
            os.environ["CALL_LOG_FILE"] = r_log

            def _sh_cmd_rc3(argv, **kw):
                cut = argv.index("--")
                return orig_sh_r(argv[:cut + 1] + ["/bin/sh", "-c", "exit 3"], **kw)

            globals()["sh"] = _sh_cmd_rc3
            try:
                cid_r1 = receipt("t", r_meta, "/dev/null")
            except (Locked, Void) as e:
                cid_r1 = ""
                check(False, f"R1 receipt raised on recorded command rc=3: {e!r}")
            try:
                cid_r2 = reap_row(r_lab, "0" * 16, "cid1", "c1", "running")
            except (Locked, Void) as e:
                cid_r2 = ""
                check(False, f"R2 reap_row raised on recorded command rc=3: {e!r}")
            globals()["sh"] = orig_sh_r
            r_rows = open(r_log, encoding="utf-8").read().splitlines() if os.path.exists(r_log) else []
            check(bool(cid_r1) and len(r_rows) == 2 and cid_r1 in r_rows[0],
                  f"R1 receipt keeps the id when the recorded command exits 3: {cid_r1!r} rows={len(r_rows)}")
            check(bool(cid_r2) and len(r_rows) == 2 and cid_r2 in r_rows[1],
                  f"R2 reap_row keeps the id when the recorded command exits 3: {cid_r2!r} rows={len(r_rows)}")
            r_baddir = os.path.join(base, "r-unwritable-dir")
            os.mkdir(r_baddir)
            os.environ["CALL_LOG_FILE"] = r_baddir
            with contextlib.redirect_stderr(io.StringIO()):
                try:
                    receipt("t", r_meta, "/dev/null")
                    check(False, "R1 receipt refused with no id raises Void")
                except Void as e:
                    check(str(e) == LOG_REFUSED, f"R1 receipt refused with no id raises LOG_REFUSED: {e}")
                try:
                    reap_row(r_lab, "0" * 16, "cid1", "c1", "running")
                    check(False, "R2 reap_row refused with no id raises Void")
                except Void as e:
                    check("refused" in str(e), f"R2 reap_row refused with no id names refusal: {e}")
            globals()["sh"] = lambda argv, **kw: subprocess.CompletedProcess(
                argv, 3, "", "call-log: the log is locked after 30 s, command rc=0\n")
            try:
                receipt("t", r_meta, "/dev/null")
                check(False, "R1 receipt locked with no id raises Locked")
            except Locked as e:
                check("locked" in str(e), f"R1 receipt locked with no id raises Locked: {e}")
            try:
                reap_row(r_lab, "0" * 16, "cid1", "c1", "running")
                check(False, "R2 reap_row locked with no id raises Locked")
            except Locked as e:
                check("locked" in str(e), f"R2 reap_row locked with no id raises Locked: {e}")
        finally:
            globals()["sh"] = orig_sh_r
            if prev_cl_r is None:
                os.environ.pop("CALL_LOG_FILE", None)
            else:
                os.environ["CALL_LOG_FILE"] = prev_cl_r
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(base, ignore_errors=True)
    print(f"selftest: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "selftest: FAIL")
    return 0 if ok[0] and not bad[0] else 1


# --- first level: the real daemon -------------------------------------------------------


def static_busybox():
    """/bin/busybox when it is a static executable (ldd says so), else None."""
    bb = "/bin/busybox"
    ldd = shutil.which("ldd")
    if not (os.path.isfile(bb) and os.access(bb, os.X_OK) and ldd):
        return None
    ldd_out = subprocess.run([ldd, bb], capture_output=True)   # says so on either stream
    if b"not a dynamic executable" not in ldd_out.stdout + ldd_out.stderr:
        return None
    return bb


def scratch_image(cli, bb=None):
    """A local image from the host's static busybox: no registry, no pull.
    Returns (image, why): the image's id, or None and why it wasn't built. No
    static busybox is the host's fact; a build that fails says it failed."""
    bb = bb or static_busybox()
    if not bb:
        return None, "no static busybox to build a scratch image from"
    ctx = tempfile.mkdtemp(prefix="envimg.")
    try:
        os.makedirs(os.path.join(ctx, "bin"))
        shutil.copy2(bb, os.path.join(ctx, "bin", "busybox"))
        os.symlink("busybox", os.path.join(ctx, "bin", "sh"))
        with open(os.path.join(ctx, "Dockerfile"), "w") as f:
            f.write("FROM scratch\nCOPY bin /bin\n")
        r = sh([cli, "build", "-q", "-t", "op-env-selftest:local", ctx])
        image = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
        if r.returncode != 0 or not DIGEST_RE.fullmatch(image):
            return None, "the scratch image didn't build: " + " ".join((r.stderr or r.stdout).split())[:160]
        return image, None
    finally:
        shutil.rmtree(ctx, ignore_errors=True)


def live_skip(why):
    """The live arms didn't run, and the suite says so. Where OPERATOR_REQUIRE_LIVE
    is 1 (CI's battery job) that is exit 2, never a green line: a suite that
    skipped is not a suite that passed."""
    if os.environ.get("OPERATOR_REQUIRE_LIVE") == "1":
        print(f"first-level: VOID (live container arms skipped: {why}. "
              "OPERATOR_REQUIRE_LIVE=1 says this host runs them: a container "
              "runtime on PATH, a static /bin/busybox and ldd)", file=sys.stderr)
        return 2
    print(f"first-level: OK (live container arms skipped: {why})")
    return 0


def first_level():
    """The real daemon: the flags hold, the limits kill, the sealed overlay is the
    pin's, a worker's jail sees no container socket, and what a dead engine left
    behind is reaped by id and never another program's. A host that can't run
    them skips and says so; with OPERATOR_REQUIRE_LIVE=1 that skip is VOID."""
    selftest_mode()
    import ruling as ruling_mod
    ok, bad = [0], [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    # L10 the device fence on this host's own block device, where it has one
    # (a disk is the reviewer's example): refused; a character device binds
    blocks = [n for n in sorted(os.listdir("/dev"))
              if stat.S_ISBLK(os.lstat(os.path.join("/dev", n)).st_mode)]
    if blocks:
        check("not a character device" in (device_refusal(os.path.join("/dev", blocks[0])) or ""),
              f"L10 the host's block device /dev/{blocks[0]} is refused")
    check(device_refusal("/dev/null") is None, "L10b a character device binds")
    # L11 what a read root HOLDS, by mount (M2-F4): /proc/self/mountinfo is per
    # namespace, so this arm makes its own bind mount under a scratch directory
    # of its own and removes it in a finally. A mount point below the root
    # refuses the root (the bind is recursive); so does a root that IS a bind of
    # another tree. The arm owns both mounts; `sudo -n` is the VM's and CI's
    # runner's own privilege, and with neither the arm skips and says so
    mi_base = tempfile.mkdtemp(prefix="environment-mi.")
    try:
        mi_root = os.path.join(mi_base, "ds")
        os.makedirs(os.path.join(mi_root, "below"))
        mi_src = os.path.join(mi_base, "src")
        os.makedirs(mi_src)
        with open(os.path.join(mi_src, "t"), "w") as f:
            f.write("t\n")
        check(read_root_refusal(mi_root) is None,
              "L11 a clean root with no mount reads whole")
        can_mount = shutil.which("sudo") is not None and \
            subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
        if can_mount:
            r_b = subprocess.run(["sudo", "-n", "mount", "--bind", mi_src,
                                  os.path.join(mi_root, "below")], capture_output=True)
            try:
                got_b = read_root_refusal(mi_root) if r_b.returncode == 0 else None
                check(r_b.returncode != 0 or (got_b is not None and "mount of another tree" in got_b),
                      f"L11 a mount below a read root refuses it: {got_b}")
            finally:
                if r_b.returncode == 0:
                    subprocess.run(["sudo", "-n", "umount", os.path.join(mi_root, "below")],
                                   capture_output=True)
            mi_at = os.path.join(mi_base, "at")
            os.makedirs(mi_at)
            r_a = subprocess.run(["sudo", "-n", "mount", "--bind", mi_src, mi_at],
                                 capture_output=True)
            try:
                got_a = read_root_refusal(mi_at) if r_a.returncode == 0 else None
                check(r_a.returncode != 0 or (got_a is not None and "is itself a bind" in got_a),
                      f"L11 a root that is itself a bind of another tree refuses: {got_a}")
            finally:
                if r_a.returncode == 0:
                    subprocess.run(["sudo", "-n", "umount", mi_at], capture_output=True)
            check(read_root_refusal(mi_root) is None,
                  "L11 after the arm's own umount the root reads whole again")
        else:
            print("skipped: L11's mount arms (no non-interactive sudo on this host)")
    finally:
        shutil.rmtree(mi_base, ignore_errors=True)
    real_fsize = FSIZE
    cli = shutil.which("docker")
    if not cli:
        return live_skip("no container runtime on this host")
    image, why = scratch_image(cli)
    if not image:
        return live_skip(why)
    BB = "/bin/busybox"
    old = {k: os.environ.get(k) for k in ENV_KEYS_OF_SUITES}
    base = tempfile.mkdtemp(prefix="environment-fl.")
    try:
        home, key, prog, core = _signed_world(base)
        os.environ.update({"OPERATOR_HOME": home, "RULING_CORE_GIT": core,
                           "OPERATOR_DISK_FLOOR": "0",
                           "CALL_LOG_FILE": os.path.join(home, "call-log.tsv")})
        os.environ.pop("OPERATOR_CONTAINER_CLI", None)
        os.environ.pop("CONTRACT_REPO", None)
        os.environ.pop("CONTRACT_PIN", None)
        work = os.path.join(base, "work")
        os.makedirs(work)
        cpath = os.path.join(prog, CHARTER)

        def sign():
            with contextlib.redirect_stdout(sys.stderr):   # sign() names the record it wrote
                ruling_mod.sign(prog, "arm", None, key)

        def charter_of(ref, **over):
            write(cpath, charter_text(limits='memory = "64m"\n  cpus = 1\n  pids = 32\n  wall = 60',
                                      **over).replace(IMAGE, ref))

        def bb(*steps):
            """busybox applets, each spelled out: a scratch image has no PATH to search."""
            return [BB, "sh", "-c", "; ".join(f"{BB} {s}" for s in steps)]

        charter_of(image)
        try:
            run_env(prog, "t", work, [BB, "true"])
            check(False, "L0 an unsigned program ran")
        except Refused as e:
            check("no arm ruling" in str(e), f"L0 an unsigned program refuses: {e}")
        sign()
        rc, out, meta = run_env(prog, "t", work, bb("id -u > /work/uid", "cat /proc/net/dev > /work/dev",
                                                    "echo hello-from-container"))
        check(rc == 0 and b"hello-from-container" in out, f"L1 the real daemon ran it: rc={rc} out={out!r}")
        check(os.path.exists(os.path.join(work, "uid"))
              and open(os.path.join(work, "uid")).read().strip() == str(os.getuid()),
              "L1b it ran as the spec's user, the engine's own uid, and wrote into the work dir")
        check(meta["work"] == work_digest(work)[0] and meta["work_capped"] is False,
              f"L1c a real run's fingerprint is its work directory's: {meta['work']}")
        rc, _o, meta_b, _cid = run_recorded(prog, "t", work, bb("echo second > /work/second.txt"))
        check(rc == 0 and meta_b["work"] != meta["work"]
              and open(os.path.join(work, "second.txt")).read() == "second\n",
              "L1d what a real run writes into its work directory moves the fingerprint")
        rc, _o, meta_c, _cid = run_recorded(prog, "t", work, [BB, "true"], work_caps=(0, 0))
        log_c = os.environ["CALL_LOG_FILE"]
        rows_c = [dict(kv.split("=", 1) for kv in ln.split("\t")[3].split(","))
                  for ln in (open(log_c, encoding="utf-8").read().splitlines() if os.path.exists(log_c) else [])
                  if len(ln.split("\t")) == 10 and ln.split("\t")[2] == "env:t"]
        check(rc == 0 and len(rows_c) >= 2 and rows_c[-2].get("work") == meta_b["work"]
              and "workcap" not in rows_c[-2] and meta_c["work_capped"] is True
              and rows_c[-1].get("workcap") == "1" and rows_c[-1].get("work") == meta_c["work"],
              f"L1e the real receipts carry the fingerprint, and say when it is capped: {rows_c[-2:]}")
        ifs = [ln for ln in open(os.path.join(work, "dev")) if ":" in ln] if os.path.exists(os.path.join(work, "dev")) else []
        check(len(ifs) == 1 and ifs[0].strip().startswith("lo:"), f"L2 no network but loopback: {ifs}")
        rc, out, _ = run_env(prog, "t", work, bb("touch /x 2>/dev/null && echo WRITABLE || echo ro"))
        check(rc == 0 and out.strip() == b"ro", f"L3 the rootfs is read-only: {out!r}")
        # the runaway sleeps a second every fourth doubling and dies about five seconds in: the
        # daemon's OOM watcher is attached asynchronously, and a run that dies within half a
        # second of its start can exit before its own event exists (five lost witnesses on CI)
        rc, out, meta = run_env(prog, "t", work, [BB, "sh", "-c",
                                                  f'x=aaaaaaaaaa; i=0; while :; do x="$x$x"; i=$((i+1)); '
                                                  f'[ $((i % 4)) = 0 ] && {BB} sleep 1; done; echo alive'])
        check(rc == 137 and meta["oom"] is True,
              f"L4 the memory limit kills a runaway: rc={rc} secs={meta.get('secs')} oom={meta.get('oom')}")
        # L12 the jail's own limits on disk (review F8): a file the run writes stops at
        # FSIZE (SIGXFSZ: 153), and no core file may be written. The limit is set to
        # one MiB for the arm, at a size it can write past in a moment
        globals()["FSIZE"] = 1 << 20
        try:
            rc, out, meta = run_env(prog, "t", work, bb("head -c 2097153 /dev/zero > /work/big",
                                                        "echo head=$?", "grep 'file size' /proc/self/limits"))
        finally:
            globals()["FSIZE"] = real_fsize
        check(rc == 0 and b"head=153" in out and b"1048576" in out
              and os.path.getsize(os.path.join(work, "big")) == 1 << 20
              and re.search(rb"Max core file size\s+0\s+0", out),
              f"L12 a write past the file-size limit fails, and no core is written: rc={rc} out={out!r}")
        os.unlink(os.path.join(work, "big"))
        t0 = time.monotonic()
        rc, out, meta = run_env(prog, "t", work, [BB, "sleep", "60"], timeout=2)
        check(rc == 124 and meta["timed_out"] is True and time.monotonic() - t0 < 20,
              f"L5 the wall clock kills a long run: rc={rc} secs={time.monotonic() - t0:.0f}")
        # L4b the same kill's witness on the real daemon, read as the door reads it: the daemon's
        # event stream says oom for that container (memory_kill) or its own flag does, and for a 137
        # with no witness (the run exits 137 itself: a container's init, pid 1, cannot SIGKILL itself
        # from inside) neither says anything, the event read within its bound.
        # Both containers are this suite's own, launched here and removed by id
        ran_id, plain_id = None, None
        try:
            since = time.time()
            # the runaway sleeps a second every fourth doubling, as L4's does: the daemon's OOM
            # watcher is attached asynchronously, and a run that dies within half a second of its
            # start can exit before its own event exists (CI run of 8372160: this arm's stream
            # showed no oom for a kill the daemon had made)
            ran_id = sh([cli, "run", "-d", "--label", f"{L_LAUNCH}={engine_id()}", "--memory", "64m",
                         "--memory-swap", "64m", "--pids-limit", "32", "--network", "none", "--read-only",
                         "--cap-drop", "ALL",
                         "--security-opt", "no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
                         "--", image, BB, "sh", "-c",
                         f'x=aaaaaaaaaa; i=0; while :; do x="$x$x"; i=$((i+1)); '
                         f'[ $((i % 4)) = 0 ] && {BB} sleep 1; done']).stdout.strip()
            plain_since = time.time()
            plain_id = sh([cli, "run", "-d", "--label", f"{L_LAUNCH}={engine_id()}", "--memory", "64m",
                           "--memory-swap", "64m", "--pids-limit", "32", "--network", "none", "--read-only",
                           "--cap-drop", "ALL",
                           "--security-opt", "no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
                           "--", image, BB, "sh", "-c", "exit 137"]).stdout.strip()
            for cid_ in (ran_id, plain_id):   # the exits, as the door waits for them: on the daemon's word
                deadline = time.monotonic() + 30
                while sh([cli, "inspect", "--format", "{{.State.Status}}", cid_]).stdout.strip() == "running"                         and time.monotonic() < deadline:
                    time.sleep(POLL)
            t0b = time.monotonic()
            event = memory_kill(cli, ran_id, since)
            t_wit = time.monotonic() - t0b
            # the witness as the door reads it (run_env): the event, or the daemon's own flag
            # asked once more before the container goes. The event alone is the daemon's timing,
            # not the door's: on a loaded runner it came late or never for a kill the daemon had
            # made (CI runs 46949134084 and 46975357414: no `oom` in ten seconds, the flag true)
            flag = sh([cli, "inspect", "--format", "{{.State.OOMKilled}}", ran_id]).stdout.strip() == "true"
            witnessed = event or flag
            by = "event" if event else ("flag" if flag else "none")
            t0b = time.monotonic()
            unwitnessed = memory_kill(cli, plain_id, plain_since)
            t_un = time.monotonic() - t0b
            plain_state = sh([cli, "inspect", "--format", "{{.State.ExitCode}} {{.State.OOMKilled}}", plain_id])
            check(witnessed is True and unwitnessed is False and WITNESS_WAIT <= t_un < WITNESS_CONNECT + WITNESS_WAIT + 5
                  and plain_state.returncode == 0 and plain_state.stdout.strip() == "137 false",
                  f"L4b the witness on the real daemon: a memory kill is witnessed by its `oom` event or by "
                  f"the daemon's own flag, and a 137 with no witness by neither, read for its whole bound and "
                  f"no longer (the event read took {t_wit:.1f}s and the unwitnessed {t_un:.1f}s, the bound "
                  f"{WITNESS_WAIT} to {WITNESS_CONNECT + WITNESS_WAIT + 5}s; the kill was witnessed by: {by}): "
                  f"{witnessed} {unwitnessed}, the unwitnessed run reads {plain_state.stdout.strip()!r}")
        finally:
            for cid_ in (ran_id, plain_id):
                if cid_:
                    sh([cli, "rm", "-f", cid_])
        # L11 what a dead engine leaves behind, on the real daemon (review F6): the
        # twin of the review's reproduction, with the daemon's own containers. While
        # its engine lives, a run is never another engine's to remove; the engine
        # killed mid-run, its container outlives it, with no wall clock and no disk
        # floor left; the next reap of the program removes it by id, one row in the
        # call log; and a labelled container of another program, alive, stays alive
        # through that reap. Everything here is launched by this suite and removed
        # by its id, whatever the arms find
        mine = program_id(prog)

        def state_of(cid):
            r = sh([cli, "inspect", "--format", "{{.State.Status}}", cid])
            return r.stdout.strip() if r.returncode == 0 else f"gone ({(r.stderr or r.stdout).strip()[:60]})"

        dead = subprocess.Popen([sys.executable, "-I", "-c", DEAD_ENGINE, prog, "t", work, ROOT],
                                env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), cwd=ROOT,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        stale_id, foreign_id, stale_name = None, None, "-"
        try:
            launch, deadline = engine_id(dead.pid), time.monotonic() + 60   # a bound on failure only
            while not stale_id and dead.poll() is None and time.monotonic() < deadline:
                q = sh([cli, "ps", "-aq", "--filter", f"label={L_LAUNCH}={launch}"])
                stale_id = q.stdout.split()[0] if q.returncode == 0 and q.stdout.split() else None
                if not stale_id:
                    time.sleep(0.05)
            before = state_of(stale_id)
            kept = reap(prog)
            check(stale_id and before == "running" and state_of(stale_id) == "running" and not kept,
                  f"L11 a live engine's run is never another engine's to remove: {stale_id} {before} {kept}")
            dead.kill()   # the engine dies mid-run: its own pid, and nothing else
            dead.wait()
            check(state_of(stale_id) == "running",
                  f"L11b an engine killed mid-run leaves its container running, past every limit of the door: {stale_id}")
            reaped = reap(prog)
            stale_name = reaped[0] if reaped else "-"
            rrows = [dict(kv.split("=", 1) for kv in ln.split("\t")[3].split(","))
                     for ln in (open(log_c, encoding="utf-8").read().splitlines() if os.path.exists(log_c) else [])
                     if len(ln.split("\t")) == 10 and ln.split("\t")[2] == "env-reap:t"]
            check(reaped == [stale_name] and stale_name.startswith("op-env-") and "no such object" in state_of(stale_id).lower()
                  and rrows and rrows[-1].get("container") == stale_name and rrows[-1].get("program") == mine,
                  f"L11c the next reap of the program removes it by id, with one row in the call log: "
                  f"{reaped} {state_of(stale_id)} {rrows[-1] if rrows else None}")
            # another program's, alive, its launcher as dead as the twin's: launched here
            # with the labels the door writes and the door's own hardening
            foreign_name = "op-env-" + os.urandom(6).hex()
            foreign_id = sh([cli, "run", "-d", "--name", foreign_name, "--label", f"{L_ENV}=t", "--label",
                             f"{L_PROGRAM}={'0' * 16}", "--label", f"{L_LAUNCH}={boot_id()}:1:1",
                             "--network", "none", "--read-only", "--cap-drop", "ALL",
                             "--security-opt", "no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
                             "--memory", "64m", "--memory-swap", "64m", "--pids-limit", "16",
                             "--", image, BB, "sleep", "300"]).stdout.strip()
            check(foreign_id and state_of(foreign_id) == "running" and reap(prog) == []
                  and state_of(foreign_id) == "running",
                  f"L11d a labelled container of another program, alive, stays alive through the reap: {foreign_id}")
        finally:
            if dead.poll() is None:
                dead.kill()
                dead.wait()
            for cid in (stale_id, foreign_id):
                if cid:
                    sh([cli, "rm", "-f", cid])
        charter_of(ABSENT)
        sign()
        try:
            run_env(prog, "t", work, [BB, "true"])
            check(False, "L6 an absent digest ran")
        except Refused as e:
            check("never pulls" in str(e), f"L6 an absent digest refuses without a pull: {e}")
        # L7 a sealed row's overlay is the pin's, read-only, inside the container
        charter_of(image)
        import contract as contract_mod
        import spawn as spawn_mod
        cmd = (f"{BB} cat /w/export/oracle/f; {BB} touch /w/export/oracle/x 2>/dev/null && echo WRITABLE || echo ro; "
               f"{BB} cat /etc/machine-id /etc/hostname /etc/passwd /env/f")
        write(os.path.join(prog, "contract.toml"),
              "schema = 2\n[[row]]\nid = \"e1\"\nstage = \"s\"\ndesc = \"d\"\nkind = \"run\"\n"
              "seat = \"w\"\nreviewer = \"r\"\ncmd = '" + cmd + "'\noracle = [\"oracle\"]\n"
              "env = \"t\"\nrunner = \"raw\"\ntimeout = 60\n")
        os.makedirs(os.path.join(prog, "env"))   # the program's installed tree, bound at /env in the jail
        write(os.path.join(prog, "env", "f"), "ENVFILE\n")
        rd, parent, base_sha = spawn_mod._world(home, "w1", {"src/a.py": "v=1\n", "oracle/f": "PIN\n"})
        write(os.path.join(parent, "oracle", "f"), "CANDIDATE\n")
        subprocess.run(["git", "-C", parent, "add", "-A"], capture_output=True, env=_git_env())
        subprocess.run(["git", "-C", parent, "commit", "-qm", "cand"], capture_output=True, env=_git_env())
        cand = subprocess.run(["git", "-C", parent, "rev-parse", "HEAD"], capture_output=True,
                              text=True).stdout.strip()
        os.environ.update({"CONTRACT_REPO": parent, "CONTRACT_PIN": base_sha})
        sign()   # as a run's own arm ruling is signed
        try:
            row = contract_mod.load(prog)["by_id"]["e1"]
            r_rc, r_file, _cid, _ = contract_mod.run_check(row, prog, parent, cand, "arm-fl", {}, "prog-fl")
        finally:
            os.environ.pop("CONTRACT_REPO", None)
            os.environ.pop("CONTRACT_PIN", None)
        tail = open(r_file, "rb").read() if r_file and os.path.exists(r_file) else b""
        check(r_rc == 0 and tail.split()[:2] == [b"PIN", b"ro"],
              f"L7 the sealed overlay is the pin's and read-only: rc={r_rc} out={tail!r}")
        check(r_rc == 0 and tail.split()[2:7] == [b"engine-jail", b"engine-jail", b"root:x:0:0:root:/root:/bin/sh",
                                                   b"nobody:x:65534:65534:nobody:/:/bin/false", b"ENVFILE"],
              f"L7c the check's container carries the jail's overlays, the generated /etc identifiers and the "
              f"installed tree at /env, as far as a run can show: {tail!r}")
        with open(os.environ["CALL_LOG_FILE"], encoding="utf-8") as f:
            krows = [dict(kv.split("=", 1) for kv in ln.split("\t")[3].split(","))
                     for ln in f.read().splitlines() if ln.split("\t")[2] == "check:e1"]
        check(krows and krows[-1].get("env") == "t" and krows[-1].get("image") == image.rsplit(":", 1)[-1][:16]
              and re.fullmatch("[0-9a-f]{16}", krows[-1].get("work", "")),
              f"L7b the check's receipt names its environment, image and fingerprint: {krows[-1] if krows else None}")
        # L8 a worker's jail sees no container socket
        sys.path.insert(0, os.path.join(ROOT, "bin", "lib"))
        from jail import bwrap_args  # noqa: E402
        probe = ('for p in /var/run/docker.sock /run/docker.sock /run/podman/podman.sock; '
                 'do [ -e "$p" ] && exit 3; done; exit 0')
        r8 = subprocess.run(bwrap_args(chdir="/", etc=False) + ["/bin/sh", "-c", probe],
                            capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
        check(r8.returncode == 0,
              f"L8 a worker-shaped jail sees no container socket: rc={r8.returncode} {r8.stderr[-200:]!r}")
        # L8b live mountinfo ancestor-bind and bind-of-/ proof in a real mount
        # namespace (M2-F22): the reviewer's HOST_SECRET_VIA_ANCESTOR_BIND probe
        anc_script = (
            "import os, subprocess, sys\n"
            f"sys.path.insert(0, {os.path.join(ROOT, 'bin')!r})\n"
            "import environment as env\n"
            "b = sys.argv[1]\n"
            "sec = os.path.join(b, 'real-oph-like')\n"
            "os.makedirs(os.path.join(sec, 'runs'), exist_ok=True)\n"
            "open(os.path.join(sec, 'runs', 'secret.txt'), 'w').write('HOST_SECRET_VIA_ANCESTOR_BIND\\n')\n"
            "mnt = os.path.join(b, 'mntpoint'); os.makedirs(mnt, exist_ok=True)\n"
            "subprocess.run(['mount', '--bind', sec, mnt], check=True)\n"
            "r1 = env.read_refusal(os.path.join(mnt, 'runs'), roots=(sec,))\n"
            "mnt_e = os.path.join(b, 'mntetc'); os.makedirs(mnt_e, exist_ok=True)\n"
            "subprocess.run(['mount', '--bind', '/etc', mnt_e], check=True)\n"
            "sub_e = next(d for d in os.listdir('/etc') if os.path.isdir(os.path.join('/etc', d))\n"
            "             and not os.path.islink(os.path.join('/etc', d)))\n"
            "r2 = env.read_refusal(os.path.join(mnt_e, sub_e), roots=())\n"
            "mnt_s = os.path.join(b, 'mntslash'); os.makedirs(mnt_s, exist_ok=True)\n"
            "subprocess.run(['mount', '--rbind', '/', mnt_s], check=True)\n"
            "r3 = env._mountinfo_refusal(os.path.join(mnt_s, 'home'))\n"
            "assert r1 and 'is itself a bind' in r1, r1\n"
            "assert r2 and 'is itself a bind' in r2, r2\n"
            "assert r3 and 'is itself a bind' in r3, r3\n"
            "print('ANCESTOR-BIND-REFUSED')\n"
        )
        anc_dir = os.path.join(base, "anc-probe")
        os.makedirs(anc_dir, exist_ok=True)
        r8b = subprocess.run(["unshare", "-Ur", "-m", sys.executable, "-I", "-c", anc_script, anc_dir],
                             capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
        check(r8b.returncode == 0 and "ANCESTOR-BIND-REFUSED" in r8b.stdout,
              f"L8b a real ancestor bind mount or bind of / refuses: rc={r8b.returncode} "
              f"out={r8b.stdout!r} err={r8b.stderr[-200:]!r}")
        # L8c M2-F27: a real >20,000-entry directory passes under READ_ENTRIES = 100,000
        ds_20k = os.path.join(base, "ds-20005")
        os.makedirs(ds_20k, exist_ok=True)
        try:
            for _d20 in range(200):
                _sd20 = os.path.join(ds_20k, f"d{_d20:03d}")
                os.makedirs(_sd20, exist_ok=True)
                for _f20 in range(99):
                    os.close(os.open(os.path.join(_sd20, f"f{_f20:02d}"),
                                     os.O_CREAT | os.O_WRONLY, 0o644))
            for _e20 in range(5):
                os.close(os.open(os.path.join(ds_20k, f"extra{_e20}"),
                                 os.O_CREAT | os.O_WRONLY, 0o644))
            got_20k = read_root_refusal(ds_20k)
            check(got_20k is None, f"L8c a 20,005-entry directory passes under READ_ENTRIES=100000: {got_20k}")
        finally:
            shutil.rmtree(ds_20k, ignore_errors=True)
        # L9 the whole way: a jailed seat's client -> the door -> the real daemon.
        # Signed the documented way (docs/quickstart.md): CONTRACT_REPO exported
        # and no pin, so the ruling closes over a base the engine's environment
        # does not hold, and the door takes it from the run (review F3)
        write(os.path.join(prog, "team.toml"),
              TEAM.replace('write = ["src/**"]\n', 'write = ["src/**"]\nenv = ["t"]\n', 1))
        rd9, _p9, _sha9 = spawn_mod._world(home, "w9", {"src/a.py": "v=1\n"})
        write(os.path.join(rd9, "run.json"), json.dumps({"base_commit": _sha9}))
        os.environ["CONTRACT_REPO"] = _p9
        sign()
        os.environ.pop("CONTRACT_REPO", None)
        adir9 = spawn_mod.build_attempt(rd9, "w", ["src/**"], "integration/R", "a9", "t1", prog, ["w"])
        write(os.path.join(adir9, "repo", "ask.py"),
              "import subprocess, sys\n"
              "r = subprocess.run([sys.executable, '-I', '/engine/op-env.py', '--env', 't', '--', "
              "'/bin/busybox', 'echo', 'from-a-jailed-seat'])\n"
              "open('/w/envwork/staged.txt', 'w').write('staged by the worker\\n')\n"
              "r2 = subprocess.run([sys.executable, '-I', '/engine/op-env.py', '--env', 't', '--', "
              "'/bin/busybox', 'cat', '/work/staged.txt'])\n"
              "r3 = subprocess.run([sys.executable, '-I', '/engine/op-env.py', '--env', 'nope', '--', "
              "'/bin/busybox', 'true'], capture_output=True, text=True)\n"
              "print('GRANT-REFUSED' if r3.returncode == 1 and \"isn't granted\" in r3.stderr\n"
              "      else 'GRANT-LEAK rc=%s %r' % (r3.returncode, r3.stderr[-120:]))\n"
              "sys.exit(max(r.returncode, r2.returncode))\n")
        with contextlib.redirect_stdout(sys.stderr):
            spawn_mod.compose_brief(adir9)
            spawn_mod.cmd_worker(adir9, 240, ["python3", "-I", "/w/repo/ask.py"])
        t9 = open(os.path.join(adir9, "transcript.out"), encoding="utf-8", errors="replace").read()
        check("from-a-jailed-seat" in t9 and "staged by the worker" in t9 and "GRANT-REFUSED" in t9,
              f"L9 a jailed seat reached its environment through the door, under a ruling signed "
              f"over a base: {t9[-300:]!r}")
        check(not os.path.exists(open(os.path.join(adir9, "envd", "sock")).read().strip()),
              "L9b the turn's end closed the door")
        # L11e a run that ends normally leaves no container: the door removes it when
        # it ends (its rm in the finally, measured here on the daemon: M1), so --rm
        # is not wanted, and would take the exit code away from the poll besides
        left = sh([cli, "ps", "-aq", "--filter", f"label={L_LAUNCH}={engine_id()}"])
        check(left.returncode == 0 and not left.stdout.strip(),
              f"L11e a run that ends normally leaves no container behind: {left.stdout.split()}")
    finally:
        sh([cli, "rmi", "-f", "op-env-selftest:local"])
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(base, ignore_errors=True)
    print(f"first-level: OK ({ok[0]} checks, live container arms)" if ok[0] and not bad[0]
          else "first-level: FAIL")
    return 0 if ok[0] and not bad[0] else 1


if __name__ == "__main__":
    # one module, however it is entered: another tool's `import environment`
    # and this script must share the suite's marker (_SELFTEST)
    sys.modules.setdefault("environment", sys.modules[__name__])
    try:
        sys.exit(main(sys.argv))
    except (Finding, Refused) as e:
        die(str(e), 1)
    except Locked as e:
        die(str(e), 3)
    except Void as e:
        die(str(e), 2)
    except OSError as e:
        print(f"environment: VOID: {e}", file=sys.stderr)
        sys.exit(2)
