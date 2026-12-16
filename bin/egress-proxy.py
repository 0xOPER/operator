#!/usr/bin/env python3
"""egress-proxy -- the only door out of a jail, and the relay that reaches it.

`serve` binds a Unix socket (basename bound after chdir: a socket path lives or
dies by AF_UNIX's 107 bytes) and answers one request per connection, the P box
proxy's law intact: CONNECT is for port 443 and the TLS ClientHello must name
the host it asked for (it is read whole, over as many handshake records as the
message takes under HEAD_MAX, no record or flight past its own bound and the
whole flight inside one deadline, and every bound inside it is checked); plain
HTTP is setup-only on port 80; the host must be on the boundary's list and never
an address form (an address is a pin, which the owner signs), and an allow rule
must be a host name; resolution happens
here, proxy-side, and every address the host resolves to must be global
(ipaddress decides -- no range literals in this tree) and not one this machine
holds. A deny rule beats any allow, a rule with ` until <UTC>` stops matching
the moment it passes, and each connection writes exactly one log row, its
reason stripped of control characters. A full log refuses everything. `relay`
is the in-jail leg: CLIs speak HTTP(S)_PROXY over TCP to a lonely loopback, and
the relay pumps each connection to the socket.

usage: egress-proxy.py serve <sock-dir> <policy> <log> [--name NAME]   default name proxy.sock
       egress-proxy.py relay <sock-path> [--port N]                    default port 3128
       egress-proxy.py --selftest
policy: one rule per line, case-blind. `host`, `.domain` for subdomains, `*`,
        `!` before any of those denies it (deny beats allow), `setup` allows
        plain HTTP on port 80, ` until 2006-01-02T15:04:05Z` expires a rule,
        and `pin <host> <addr> <port>` is the operator vouching for an address:
        that host connects exactly there, no DNS, the log row says pinned, and
        every other law (port, SNI, deny, expiry) still applies. An allow rule
        in an address form is VOID: an address is a pin's own.
exit: 0 served until killed / relayed, 1 a connection was refused (never), 2 usage or VOID
"""
import fcntl
import ipaddress
import os
import re
import select
import socket
import sys
import threading
import time

sys.dont_write_bytecode = True

HEAD_MAX = 16384
WAIT = 30            # one wait, and one whole flight's or head's clock
RECORDS_MAX = 64                 # a 16 KiB message in 256-byte records takes 64
RECORD_MAX = HEAD_MAX            # a TLS record's own length (RFC 8446 5.1)
WIRE_MAX = HEAD_MAX + 5 * RECORDS_MAX   # the message, plus a header per record
IDLE = 600
DRAIN = 30
SLOTS = 64
LOG_MAX = 200 * 1024 * 1024  # a full log refuses everything; rotate by hand
LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
NAME = re.compile(rf"{LABEL}(\.{LABEL})*")
# An IPv4 address, however a resolver spells it: one to four parts, each
# decimal, octal (a leading zero) or hex (`0x`). A structural test of the
# string, so it answers the same on every host; an address is a pin, which
# the owner signs, never a host name.
ADDR_PART = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)")
HEADER = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:")
DROP = (b"host:", b"connection:", b"proxy-connection:", b"keep-alive:",
        b"proxy-authorization:", b"upgrade:", b"te:")
STAMP = "%Y-%m-%dT%H:%M:%SZ"
# A credential shape in a request head (the request line, the headers): no
# seat holds a usable key, so one riding a request is harvested or forged,
# and it is refused before anything is resolved or connected. The shapes are
# the release lint's `secret-shape` rule's (test/lint/tier-a.tsv): every one of
# its alternatives is here, a Telegram bot token and a JWT among them, and the
# private key's as a prefix. The selftest reads that rule, splits it into its
# alternatives and refuses one missing here, so the two stay in step. The reason
# never carries the bytes.
SECRET_SHAPE = re.compile(
    rb"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    rb"|A(?:KIA|SIA)[0-9A-Z]{16}|\bsk-[A-Za-z0-9_-]{20,}"
    rb"|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY"
    rb"|\b\d{8,10}:[A-Za-z0-9_-]{35}"
    rb"|eyJ[A-Za-z0-9_-]{20,}\.eyJ)")


class Refused(Exception):
    pass


class Void(Exception):
    pass


def parse_until(text):
    """The epoch of an RFC3339-UTC stamp, or None when it won't parse."""
    import calendar
    try:
        return calendar.timegm(time.strptime(text, STAMP))
    except (ValueError, OverflowError):
        return None


def is_address_form(host):
    """True when a resolver reads this string as an IPv4 address rather than a
    name: one to four parts, each decimal, octal (a leading zero) or hex
    (`0x`). Structural, so it answers the same on a Mac, the VM and CI -- the
    platform's own parser is not asked."""
    parts = host.split(".")
    return 1 <= len(parts) <= 4 and all(ADDR_PART.fullmatch(p) for p in parts)


def load_policy(path):
    """(rules with optional expiry, pins, setup). Re-read per connection."""
    rules, pins, setup = [], {}, False
    try:
        with open(path, encoding="ascii") as f:
            body = f.read()
    except OSError as e:
        raise Void(f"the boundary won't read: {e}")
    for line in body.splitlines():
        line = line.strip().lower()
        if line == "setup":
            setup = True
        elif line.startswith("pin "):
            parts = line.split()
            if len(parts) != 4 or not NAME.fullmatch(parts[1]) \
                    or not parts[3].isdigit():
                raise Void(f"a pin line won't parse: {line!r}")
            try:
                ipaddress.ip_address(parts[2])
            except ValueError:
                raise Void(f"a pin names something that isn't an address: {line!r}")
            pins[parts[1]] = (parts[2], int(parts[3]))
        elif line and not line.startswith("#"):
            until = None
            if " until " in line:
                line, _, stamp = line.partition(" until ")
                until = parse_until(stamp.strip())
                if until is None:
                    raise Void(f"a rule carries a stamp that won't parse: {stamp!r}")
            line = line.strip()
            if not line.startswith("!") and line != "*":
                # an allow rule is a name (`name`, or `.domain` for subdomains):
                # an address (however spelled: dotted, octal, hex, or an IPv6
                # literal), a stray space or a trailing dot is a pin's business,
                # which the owner signs. A deny rule is left as it is
                line = line.rstrip(".")
                bare = line[1:] if line.startswith(".") else line
                if is_address_form(bare):
                    raise Void(f"an allow rule is an address form, and an address is a "
                               f"pin which the owner signs: {line!r}")
                if not NAME.fullmatch(bare) or len(bare) > 253:
                    raise Void(f"an allow rule isn't a host name: {line!r}")
            rules.append((line, until))
    return rules, pins, setup


def rule_matches(host, rule):
    """`*`, exact, or a leading-dot subdomain rule (subdomains only)."""
    return rule == "*" or host == rule or (rule.startswith(".") and host.endswith(rule))


def allowed(host, rules, now=None):
    """Deny beats allow; an expired allow rule matches nothing and says why."""
    now = now if now is not None else time.time()
    for rule, until in rules:
        if rule.startswith("!") and rule_matches(host, rule[1:]):
            if until is None or now <= until:
                return False, "deny"
    for rule, until in rules:
        if rule.startswith("!"):
            continue
        if rule_matches(host, rule):
            if until is not None and now > until:
                return False, "the rule for this host expired"
            return True, ""
    return False, "not on the boundary"


def resolve(host, port):
    return socket.getaddrinfo(host, port, family=socket.AF_INET,
                              type=socket.SOCK_STREAM)


def is_local(addr):
    """True if this host holds addr: only a local address can be bound."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((addr, 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


def public_addrs(host, port, resolve_fn, local):
    try:
        addrs = list(dict.fromkeys(i[4][0] for i in resolve_fn(host, port)))
    except (OSError, UnicodeError):
        raise Refused("doesn't resolve")
    if not addrs:
        raise Refused("doesn't resolve")
    for a in addrs:
        ip = ipaddress.ip_address(a)
        if not ip.is_global or ip.is_multicast or local(a):
            raise Refused("resolves to an address that isn't public")
    return addrs


def connect(addrs, port):
    err = OSError("no address")
    for a in addrs:
        try:
            s = socket.create_connection((a, port), timeout=15)
            s.settimeout(IDLE)
            return s
        except OSError as e:
            err = e
    raise err


def read_hello(conn):
    """The client's first flight to the end of its ClientHello: every byte of
    every TLS record read, unchanged and in order, and the handshake message
    alone.

    A ClientHello may be split over several handshake records (RFC 8446
    section 4.1.2). The first record is read as it always was; when it opens a
    ClientHello, records are read on until the message is as long as it says,
    and not one further: a one-record ClientHello waits for nothing more. A
    record of another type, a message past HEAD_MAX and a client that closes
    first are refused by name before the upstream is reached.

    Every bound is checked before the bytes for it are buffered: a record's own
    length is at most HEAD_MAX, the whole flight at most WIRE_MAX, and the
    records in it at most RECORDS_MAX, so a ClientHello cannot be padded with
    record headers or spread over records without end. One deadline covers the
    whole flight; every read waits only the time left of it, so a client
    dripping a byte at a time starts no fresh clock with each byte."""
    deadline = conn.clock() + WAIT

    def need(n, why):
        out = conn.read_exact(n, deadline)
        if out is None:
            if conn.clock() >= deadline:
                raise Refused(f"the client stalled before its ClientHello was "
                              f"complete: {WAIT} seconds is the whole flight")
            raise Refused(why)
        return out

    hdr = need(5, "no TLS record")
    n = int.from_bytes(hdr[3:5], "big")
    if n > RECORD_MAX:
        raise Refused(f"a TLS record is longer than HEAD_MAX ({n} bytes)")
    if 5 + n > WIRE_MAX:
        raise Refused(f"the client's first flight is longer than {WIRE_MAX} bytes, "
                      "record headers and all")
    body = need(n, "short TLS record")
    wire, hs, records = hdr + body, body, 1
    if hdr[0] == 0x16 and not body:
        raise Refused("the client stalled before its ClientHello was complete: "
                      "a handshake record carried nothing")
    if hdr[0] != 0x16 or not body or body[0] != 0x01:
        return wire, None
    while True:
        if len(hs) >= 4:
            want = 4 + int.from_bytes(hs[1:4], "big")
            if want > HEAD_MAX:
                raise Refused(f"the ClientHello is longer than HEAD_MAX ({want} bytes)")
            if len(hs) >= want:
                return wire, hs
        records += 1
        if records > RECORDS_MAX:
            raise Refused(f"the client split its ClientHello over more than "
                          f"{RECORDS_MAX} records")
        nxt = need(5, "the client closed before its ClientHello was complete")
        if nxt[0] != 0x16:
            raise Refused("a record that is not a handshake record arrives "
                          "before the ClientHello is complete")
        n = int.from_bytes(nxt[3:5], "big")
        if n > RECORD_MAX:
            raise Refused(f"a TLS record is longer than HEAD_MAX ({n} bytes)")
        if len(wire) + 5 + n > WIRE_MAX:
            raise Refused(f"the client's first flight is longer than {WIRE_MAX} "
                          "bytes, record headers and all")
        more = need(n, "short TLS record")
        # a record that carries no handshake byte moves the message nowhere:
        # a client sending them has stalled, and the loop ends rather than turn
        if not more:
            raise Refused("the client stalled before its ClientHello was complete: "
                          "a handshake record carried nothing")
        wire += nxt + more
        hs += more


def sni(msg):
    """The host name in a TLS ClientHello handshake message, or None. The
    whole extension list is read first: a ClientHello carrying the ECH
    extension (0xfe0d) is refused by name wherever it sits, because it would
    hide the real name behind an allowed front (review, open question 10).
    Every bound inside the message is checked; one that fails is refused by
    name (a ClientHello that says more than it carries), never walked past."""
    name = None
    try:
        if msg is None or msg[0] != 0x01:
            return None
        end_of_message = 4 + int.from_bytes(msg[1:4], "big")
        if end_of_message > len(msg):
            raise Refused("a ClientHello that says more than it carries: "
                          "its length runs past the message")
        body = msg[4:end_of_message]
        p = 2 + 32
        if p + 1 > len(body):
            raise Refused("a ClientHello that says more than it carries: "
                          "no room for a session id")
        p += 1 + body[p]
        if p + 2 > len(body):
            raise Refused("a ClientHello that says more than it carries: "
                          "no room for its cipher suites")
        p += 2 + int.from_bytes(body[p:p + 2], "big")
        if p + 1 > len(body):
            raise Refused("a ClientHello that says more than it carries: "
                          "no room for its compression methods")
        p += 1 + body[p]
        if p + 2 > len(body):
            raise Refused("a ClientHello that says more than it carries: "
                          "no room for its extensions length")
        end = p + 2 + int.from_bytes(body[p:p + 2], "big")
        p += 2
        if end != len(body):
            raise Refused("a ClientHello that says more than it carries: "
                          "its extensions do not end where its body does")
        while p + 4 <= end:
            etype = int.from_bytes(body[p:p + 2], "big")
            elen = int.from_bytes(body[p + 2:p + 4], "big")
            if p + 4 + elen > end:
                raise Refused("a ClientHello that says more than it carries: "
                              "an extension runs past the extension list")
            if etype == 0xfe0d:
                raise Refused("the ClientHello carries encrypted ClientHello (ECH): "
                              "the name it shows is not the name it reaches")
            if etype == 0:
                if name is not None:
                    raise Refused("a ClientHello that says more than it carries: "
                                  "it carries more than one server name")
                ext = body[p + 4:p + 4 + elen]
                if len(ext) < 5:
                    raise Refused("a ClientHello that says more than it carries: "
                                  "its server name extension is too short")
                list_len = int.from_bytes(ext[0:2], "big")
                if 2 + list_len != len(ext):
                    raise Refused("a ClientHello that says more than it carries: "
                                  "its server name list does not fill its extension")
                if ext[2] != 0:
                    return None
                n = int.from_bytes(ext[3:5], "big")
                if list_len != 3 + n:
                    raise Refused("a ClientHello that says more than it carries: "
                                  "its server name list holds more than one entry")
                name = ext[5:5 + n].decode("ascii")
            p += 4 + elen
        if p != end:
            raise Refused("a ClientHello that says more than it carries: "
                          "its extension list has trailing bytes")
    except (IndexError, UnicodeDecodeError):
        return None
    return name


def hello(name, before=b"", after=b""):
    """A TLS ClientHello record naming `name` (or no SNI when None), with
    `before` and `after` as extensions around the SNI one."""
    ext = b""
    if name is not None:
        n = name.encode()
        entry = b"\x00" + len(n).to_bytes(2, "big") + n
        sni_body = len(entry).to_bytes(2, "big") + entry
        ext = before + b"\x00\x00" + len(sni_body).to_bytes(2, "big") + sni_body + after
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01"
            + b"\x01\x00" + len(ext).to_bytes(2, "big") + ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def flight(record, *cuts):
    """`hello`'s record fragmented into TLS records at the given offsets of its
    handshake bytes: what a client may legally send when the ClientHello is
    split over several records (RFC 8446 section 4.1.2)."""
    hs = record[5:]
    out, at = b"", 0
    for cut in (*cuts, len(hs)):
        part = hs[at:cut]
        if part:
            out += b"\x16\x03\x01" + len(part).to_bytes(2, "big") + part
        at = cut
    return out


def safe(s):
    return "".join(c if c.isalnum() or c in ".:-_" else "?" for c in str(s))[:120]


class Conn:
    """One client connection over a socket (the relay's TCP side, or serve's).

    `deadline` is an absolute `time.monotonic()` instant: each read waits only
    the time left, so a client dripping a byte every few seconds cannot start a
    fresh clock with every byte and hold a slot for days. None keeps the
    per-wait clock the readers had. `clock` is the reader of that instant; an
    arm may set its own, so a drip is measured without sleeping."""

    def __init__(self, sock):
        self.sock, self.buf = sock, b""
        self.host, self.port, self.tunnel = "-", 0, False
        self.deadline = None
        self.clock = time.monotonic

    def wait(self):
        """Seconds left before the deadline (WAIT when there is none), or 0."""
        if self.deadline is None:
            return WAIT
        return max(0.0, self.deadline - self.clock())

    def read_until(self, mark, limit, deadline=None):
        self.deadline = deadline
        while mark not in self.buf:
            if len(self.buf) > limit:
                return None
            left = self.wait()
            if left <= 0:
                return None
            if not select.select([self.sock], [], [], left)[0]:
                return None
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self.buf += chunk
        head, _, self.buf = self.buf.partition(mark)
        return head

    def read_exact(self, n, deadline=None):
        self.deadline = deadline
        while len(self.buf) < n:
            left = self.wait()
            if left <= 0:
                return None
            if not select.select([self.sock], [], [], left)[0]:
                return None
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def write(self, data):
        self.sock.sendall(data)


def relay_bytes(conn, up, first):
    """Pump bytes both ways. The client closing half-closes upstream so a reply
    still in flight arrives."""
    pending, conn.buf = first + conn.buf, b""
    up.sendall(pending)
    sent, recv = len(pending), 0
    watch = [conn.sock, up]
    while True:
        r, _, _ = select.select(watch, [], [], IDLE if conn.sock in watch else DRAIN)
        if not r:
            break
        if conn.sock in r:
            data = conn.sock.recv(65536)
            if data:
                up.sendall(data)
                sent += len(data)
            else:
                watch.remove(conn.sock)
                try:
                    up.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        if up in r:
            data = up.recv(65536)
            if not data:
                break
            conn.write(data)
            recv += len(data)
    return sent, recv


def handle(conn, policy, resolve_fn, connect_fn, local):
    """One client connection. Returns (sent, received), or raises Refused."""
    rules, pins, setup = policy
    # the request head is one door and one drip too: WAIT covers the whole head
    head = conn.read_until(b"\r\n\r\n", HEAD_MAX, conn.clock() + WAIT)
    if head is None:
        raise Refused("no request head")
    lines = head.split(b"\r\n")
    if any(b"\r" in ln or b"\n" in ln for ln in lines):
        raise Refused("bare CR or LF in the request head")
    try:
        method, target, version = lines[0].decode("ascii").split(" ")
    except (UnicodeDecodeError, ValueError):
        raise Refused("bad request line")
    if version not in ("HTTP/1.0", "HTTP/1.1"):
        raise Refused("bad request line")
    if method == "CONNECT":
        host, _, port = target.rpartition(":")
        if port != "443":
            raise Refused("CONNECT is for port 443 only")
    elif method in ("GET", "HEAD") and target.startswith("http://"):
        if not setup:
            raise Refused("plain HTTP is for setup only")
        hostport, _, path = target[len("http://"):].partition("/")
        host, _, port = hostport.partition(":")
        if port not in ("", "80"):
            raise Refused("plain HTTP is for port 80 only")
        if not all(HEADER.match(ln) for ln in lines[1:]):
            raise Refused("bad header line")
        if any(ln.lower().startswith((b"content-length:", b"transfer-encoding:"))
               for ln in lines[1:]):
            raise Refused("plain HTTP GET/HEAD may not carry a request body")
    else:
        raise Refused(f"method {safe(method)} isn't allowed")
    conn.host, conn.port = host.lower().rstrip("."), 443 if method == "CONNECT" else 80
    host = conn.host
    if len(host) > 253 or not NAME.fullmatch(host):
        raise Refused("bad host name")
    # an address a resolver reads is never a name: it would slip past a deny
    # rule for the name it stands for (an address is a pin in [reach].pins,
    # which the owner signs). Asked before the resolver, so it is never resolved
    if is_address_form(host):
        raise Refused("bad host name: an address form is a pin in [reach].pins, "
                      "which the owner signs")
    # after the host is known (the log row names it), before anything is
    # resolved or connected
    if SECRET_SHAPE.search(head):
        raise Refused("a credential shape rides the request")
    ok, why = allowed(host, rules)
    if not ok:
        raise Refused(why)
    pinned = pins.get(host)
    conn.pinned = pinned[0] if pinned else None
    addrs = [pinned[0]] if pinned else public_addrs(host, conn.port, resolve_fn,
                                                    local)
    if method == "CONNECT":
        conn.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        conn.tunnel = True
        first, msg = read_hello(conn)
        name = sni(msg)
        if name is None or name.lower().rstrip(".") != host:
            raise Refused(f"TLS names {safe(name or 'nothing')}")
        up = connect_fn([addrs[0]], pinned[1] if pinned else conn.port)
        try:
            return relay_bytes(conn, up, first)
        finally:
            up.close()
    else:
        kept = [ln for ln in lines[1:] if not ln.lower().startswith(DROP)]
        first = b"\r\n".join([f"{method} /{path} {version}".encode(),
                              f"Host: {host}".encode(), *kept,
                              b"Connection: close", b"", b""])
        up = connect_fn([addrs[0]], pinned[1] if pinned else conn.port)
        try:
            # Plain HTTP GET/HEAD sends rewritten headers ONLY and never forwards
            # client body or pipelined bytes upstream (defeating exfil/smuggling).
            up.sendall(first)
            sent = len(first)
            try:
                up.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            recv = 0
            while True:
                data = up.recv(65536)
                if not data:
                    break
                conn.write(data)
                recv += len(data)
            return sent, recv
        finally:
            up.close()


def take_slot(dirpath):
    os.makedirs(dirpath, mode=0o700, exist_ok=True)
    for i in range(SLOTS):
        fd = os.open(os.path.join(dirpath, str(i)), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            os.close(fd)
    return None


def reply(conn, code, reason):
    if conn.tunnel:
        return
    body = (reason + "\n").encode("ascii", "replace")
    try:
        conn.write(b"HTTP/1.1 %s\r\nContent-Type: text/plain\r\nContent-Length: %d"
                   b"\r\nConnection: close\r\n\r\n%s" % (code, len(body), body))
    except OSError:
        pass


def one_connection(sock, policy_path, log_path, resolve_fn, connect_fn, local):
    """Serve one client: verdict, reply, exactly one log row."""
    conn, t0 = Conn(sock), time.time()
    conn.pinned = None
    verdict, reason, sent, recv = "allowed", "", 0, 0
    log_full = False
    slot = take_slot(os.path.join(os.path.dirname(os.path.abspath(log_path)),
                                  "proxy-slots"))
    try:
        if os.path.exists(log_path) and os.path.getsize(log_path) > LOG_MAX:
            log_full = True
            raise Refused("the proxy log is full")
        try:  # an unwritable log would serve traffic no row remembers: refuse
            probe = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            os.close(probe)
        except OSError as e:
            raise Refused(f"the log can't be written: {e.strerror}")
        if slot is None:
            raise Refused("too many connections")
        sent, recv = handle(conn, load_policy(policy_path), resolve_fn, connect_fn,
                            local)
    except Refused as e:
        verdict, reason = "refused", str(e)
        reply(conn, b"403 Forbidden", reason)
    except Void as e:
        # the cause can name a host path (the policy file): the log row keeps it, and
        # a jailed client reads the fixed reason (review F13)
        verdict, reason = "refused", f"the boundary won't load: {e}"
        reply(conn, b"403 Forbidden", "the boundary won't load; the operator's proxy log says why")
    except Exception as e:  # every connection gets its log row, whatever broke
        verdict, reason = "error", type(e).__name__
        reply(conn, b"502 Bad Gateway", reason)
    finally:
        if slot is not None:
            os.close(slot)
        # the row lands BEFORE the socket closes: a client that saw EOF must
        # never be able to outrun the record of its own connection (except when
        # the log is already past LOG_MAX, so a looping client cannot fill disk)
        pin_tag = f" pinned={safe(conn.pinned)}" if conn.pinned else ""
        line = (f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {verdict} "
                f"{safe(conn.host)}:{conn.port} sent={sent} recv={recv} "
                f"secs={time.time() - t0:.1f}{pin_tag} {safe(reason).replace('?', ' ')}\n")
        try:
            if not log_full:
                fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                os.write(fd, line.encode("ascii"))
                os.close(fd)
        finally:
            try:
                sock.close()
            except OSError:
                pass


def serve(sock_dir, policy_path, log_path, name="proxy.sock"):
    if len(name) + 1 > 107:
        raise Void("the socket name is longer than AF_UNIX's 107 bytes")
    os.makedirs(sock_dir, mode=0o700, exist_ok=True)
    here = os.getcwd()
    os.chdir(sock_dir)  # bind the basename: the path law of AF_UNIX
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(name)
        os.chmod(name, 0o600)
    finally:
        os.chdir(here)
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=one_connection, args=(c, policy_path, log_path,
                                                      resolve, connect, is_local),
                         daemon=True).start()


def pump(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def relay(sock_path, port):
    """The in-jail leg: TCP on the lonely loopback, every connection pumped to
    the one Unix socket bound into the jail."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    print(srv.getsockname()[1], flush=True)

    def one(c):
        try:
            u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            u.connect(sock_path)
        except OSError:
            c.close()
            return
        t = threading.Thread(target=pump, args=(u, c), daemon=True)
        t.start()
        pump(c, u)
        t.join(timeout=DRAIN)
        c.close()
        u.close()

    while True:
        c, _ = srv.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()


def main(argv):
    if len(argv) >= 5 and argv[1] == "serve":
        name = "proxy.sock"
        if "--name" in argv:
            i = argv.index("--name")
            if i + 1 >= len(argv):
                return 2
            name = argv[i + 1]
        try:
            serve(argv[2], argv[3], argv[4], name)
        except Void as e:
            print(f"egress-proxy: VOID, {e}", file=sys.stderr)
            return 2
        except OSError as e:
            print(f"egress-proxy: VOID, can't serve: {e}", file=sys.stderr)
            return 2
    if len(argv) >= 3 and argv[1] == "relay":
        port = 3128
        if "--port" in argv:
            i = argv.index("--port")
            if i + 1 >= len(argv):
                return 2
            port = int(argv[i + 1])
        try:
            relay(argv[2], port)
        except OSError as e:
            print(f"egress-proxy: VOID, can't relay: {e}", file=sys.stderr)
            return 2
    print("usage: egress-proxy.py serve <sock-dir> <policy> <log> [--name NAME] | "
          "relay <sock-path> [--port N] | --selftest", file=sys.stderr)
    return 2


def selftest():
    """Room-safe, no network: the boundary's law against a fake resolver --
    private, multicast and local addresses refused; the port rules; deny over
    allow; expiry; exactly one log row per CONNECT with control characters
    stripped; serve over a Unix socket and the relay's TCP leg, refused end to
    end. Addresses are spelled as hex ints: this tree carries no literals."""
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, (1 << 30)))
    import shutil as _sh
    import subprocess
    import tempfile
    import threading
    ok, bad = [0], [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    # hex-spelled: a global unicast, a private 10/8, a private 192.168/16, multicast
    PUB, PRV10, PRV192, MCAST = (str(ipaddress.ip_address(h)) for h in
                                 (0x08080808, 0x0A000001, 0xC0A80101, 0xE0000001))

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    got = []

    def serve_upstream():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            data = b""
            while True:
                chunk = c.recv(65536)
                if not chunk:
                    break
                data += chunk
            got.append(data)
            c.sendall(b"PONG")
            c.close()
    threading.Thread(target=serve_upstream, daemon=True).start()
    up_port = srv.getsockname()[1]

    def lport_of(_srv):
        return up_port

    hosts = {"ok.test": PUB, "sub.ok.test": PUB, "loop.test": "127.0.0.1",
             "lan.test": PRV10, "lan2.test": PRV192, "multi.test": MCAST,
             "mixed.test": (PUB, PRV10)}

    def fake_resolve(host, p):
        if host not in hosts:
            raise OSError("no such host")
        addrs = hosts[host] if isinstance(hosts[host], tuple) else (hosts[host],)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, p)) for a in addrs]

    def fake_connect(_addrs, _port):
        return socket.create_connection(("127.0.0.1", up_port), timeout=5)

    def run(request, rules=("ok.test",), setup=False, local=lambda a: False,
            resolve_fn=fake_resolve, conn_factory=Conn):
        rules = [(r, None) if isinstance(r, str) else r for r in rules]
        a, b = socket.socketpair()
        conn = conn_factory(a)
        b.sendall(request)
        b.shutdown(socket.SHUT_WR)
        try:
            out = ("allowed",) + tuple(handle(conn, (list(rules), {}, setup),
                                              resolve_fn, fake_connect, local))
        except Refused as e:
            out = ("refused", str(e))
            reply(conn, b"403 Forbidden", str(e))
        finally:
            try:
                conn.sock.close()
            except OSError:
                pass
        data = b""
        b.settimeout(10)
        try:
            while True:
                chunk = b.recv(65536)
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass
        b.close()
        return out, data

    # the tunnel: allowed CONNECT relays ClientHello-first, reply survives EOF
    v, rep = run(b"CONNECT ok.test:443 HTTP/1.1\r\nHost: ok.test:443\r\n\r\n"
                 + hello("ok.test") + b"MORE")
    check(v[0] == "allowed" and rep.endswith(b"PONG") and got
          and got[-1].startswith(b"\x16\x03") and got[-1].endswith(b"MORE"),
          f"A an allowed CONNECT relays: {v}")
    v, rep = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + hello("localhost"))
    check(v[0] == "refused" and "TLS names" in v[1],
          f"A a ClientHello naming another host: {v}")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + hello(None))
    check(v[0] == "refused", f"A a ClientHello naming nothing: {v}")

    # K encrypted ClientHello is refused (the review's open question 10): it
    # would hide the real name behind an allowed front. Wherever the extension
    # sits, and before anything reaches the upstream
    ech = b"\xfe\x0d\x00\x02\x00\x00"
    upstream_before = len(got)
    v, rep = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + hello("ok.test", after=ech))
    check(v[0] == "refused" and "encrypted ClientHello" in v[1] and not rep.endswith(b"PONG"),
          f"K a ClientHello carrying ECH after its SNI: {v}")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + hello("ok.test", before=ech))
    check(v[0] == "refused" and "encrypted ClientHello" in v[1],
          f"K a ClientHello carrying ECH before its SNI: {v}")
    check(len(got) == upstream_before, "K neither reached the upstream")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n"
               + hello("ok.test", before=b"\x00\x17\x00\x02\x00\x00"))   # an ordinary extension
    check(v[0] == "allowed", f"K an ordinary extension before the SNI changes nothing: {v}")

    # K2 the ClientHello is read whole (review M2-F17): a first flight split
    # over several handshake records (RFC 8446 section 4.1.2). The parser reads
    # the handshake message alone, every byte of every record read goes
    # upstream unchanged, and a one-record ClientHello is never asked to wait
    # for a record that may not come.
    body_at = 5 + 4          # the record's handshake type and length, then the body
    extlen_at = body_at + 41  # version, random, session id, cipher suites, compression

    def sni_span(record):
        """Where hello()'s SNI extension sits in the record: (start, end)."""
        at = extlen_at + 2
        while at + 4 <= len(record):
            etype = int.from_bytes(record[at:at + 2], "big")
            elen = int.from_bytes(record[at + 2:at + 4], "big")
            if etype == 0:
                return at, at + 4 + elen
            at += 4 + elen
        raise AssertionError("hello() carries no SNI extension")

    class Scripted:
        """Bytes as a Conn hands them over, how many reads it took, and a clock
        of the arm's own: no sleeping, no wall clock. `drip` is the seconds the
        fake client takes to send each byte, so a read that waits first moves
        the clock and finds less time left of the deadline."""
        def __init__(self, data, drip=0.0):
            self.data, self.calls, self.at = data, 0, 0
            self.drip, self.now, self.waits, self.clock_calls = drip, 0.0, [], 0

        def clock(self):
            self.clock_calls += 1
            return self.now

        def read_exact(self, n, deadline=None):
            self.calls += 1
            self.waits.append(None if deadline is None else deadline - self.now)
            if deadline is not None and self.now >= deadline:
                return None
            out = self.data[self.at:self.at + n]
            self.at += len(out)
            self.now += self.drip * len(out)
            if deadline is not None and self.now > deadline:
                # the bytes arrived, but the client took longer than the flight
                return None
            return out if len(out) == n else None

    one = hello("ok.test")
    lo, hi = (x - 5 for x in sni_span(one))   # the same span in handshake bytes
    v, rep = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + flight(one, lo + 6))
    check(v[0] == "allowed" and rep.endswith(b"PONG"),
          f"K2 a split inside the SNI extension is allowed: {v}")
    check(got and got[-1] == flight(one, lo + 6),
          "K2 the upstream receives every record read, unchanged and in order")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + flight(one, 2))
    check(v[0] == "allowed", f"K2 a split inside the handshake header is allowed: {v}")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + flight(one, 1, 3, hi))
    check(v[0] == "allowed", f"K2 a ClientHello split over four records is allowed: {v}")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n"
               + flight(one, *(n for n in range(4, len(one) - 5, 4))))
    check(v[0] == "allowed", f"K2 a ClientHello split over forty records is allowed: {v}")

    # the reviewer's shape: SNI in record one, ECH in record two. Neither the
    # records nor the name may reach the upstream
    upstream_before = len(got)
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n"
               + flight(hello("ok.test", after=ech), hi))
    check(v[0] == "refused" and "encrypted ClientHello" in v[1],
          f"K2 ECH in the second record is refused by name: {v}")
    check(len(got) == upstream_before, "K2 the split ClientHello never reached the upstream")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n"
               + flight(hello("ok.test", after=ech), hi + 3))
    check(v[0] == "refused" and "encrypted ClientHello" in v[1],
          f"K2 an ECH extension cut in two is refused by name: {v}")

    # the three stops, each refused by name
    cut = hi - 10   # a first record that ends inside the extension list
    partial = b"\x16\x03\x01" + cut.to_bytes(2, "big") + one[5:5 + cut]
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + partial
               + b"\x17\x03\x03\x00\x01\x00")
    check(v[0] == "refused" and "not a handshake record" in v[1],
          f"K2 a record of another type mid-flight is refused: {v}")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + partial)
    check(v[0] == "refused" and "before its ClientHello was complete" in v[1],
          f"K2 a client that closes before the message is complete: {v}")
    try:
        read_hello(Scripted(partial))
        check(False, "K2 read_hello refuses a client that closes mid-flight")
    except Refused as e:
        check("before its ClientHello was complete" in str(e),
              f"K2 read_hello refuses a client that closes mid-flight: {e}")
    long_msg = b"\x16\x03\x01\x00\x04\x01" + HEAD_MAX.to_bytes(3, "big")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + long_msg)
    check(v[0] == "refused" and "HEAD_MAX" in v[1],
          f"K2 a ClientHello over HEAD_MAX is refused: {v}")
    def oversized_hello(want):
        name = b"ok.test"
        sni_e = (b"\x00\x00" + (5 + len(name)).to_bytes(2, "big")
                 + (3 + len(name)).to_bytes(2, "big") + b"\x00"
                 + len(name).to_bytes(2, "big") + name)
        # body: ver(2)+rand(32)+sid(1)+suites(4)+comp(2)+extlen(2)+ext
        fixed = 2 + 32 + 1 + 4 + 2 + 2
        pad = want - 4 - fixed - len(sni_e)
        pad_e = b"\x00\x17" + (pad - 4).to_bytes(2, "big") + b"\x00" * (pad - 4)
        ext = sni_e + pad_e
        body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01"
                + b"\x01\x00" + len(ext).to_bytes(2, "big") + ext)
        msg = b"\x01" + len(body).to_bytes(3, "big") + body
        cut = RECORD_MAX
        return (b"\x16\x03\x01" + cut.to_bytes(2, "big") + msg[:cut]
                + b"\x16\x03\x01" + (len(msg) - cut).to_bytes(2, "big") + msg[cut:])
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n"
               + oversized_hello(HEAD_MAX + 16))
    check(v[0] == "refused",
          f"K2 a complete ClientHello past HEAD_MAX is refused: {v}")

    # L1 the flight's own bounds (M2-F22): a record's 16-bit length is refused at
    # its five-byte header, before its body is read; the whole wire and the
    # number of records are bounded, so record headers cannot pad a message
    def chunked(record, size):
        """`record` fragmented into handshake records of `size` handshake bytes."""
        hs = record[5:]
        return b"".join(b"\x16\x03\x01" + len(hs[i:i + size]).to_bytes(2, "big")
                        + hs[i:i + size] for i in range(0, len(hs), size))

    # the reviewer's C5: a 1-byte record then a 65,535-byte record two
    big = Scripted(chunked(one, 1)[:6] + b"\x16\x03\x01" + (0xFFFF).to_bytes(2, "big")
                   + one[1:] + b"\x00" * (0xFFFF - len(one) + 1))
    try:
        read_hello(big)
        check(False, "L1 a record of 65,535 bytes is refused at its header")
    except Refused as e:
        check("longer than HEAD_MAX" in str(e) and big.at == 11,
              f"L1 a record of 65,535 bytes is refused at its header, its body unread: "
              f"{e} at={big.at}")
    # the reviewer's C10: a 20,000-byte first record, truncated
    huge = Scripted(b"\x16\x03\x01" + (20000).to_bytes(2, "big") + b"\x00" * 500)
    try:
        read_hello(huge)
        check(False, "L1 a first record of 20,000 bytes is refused at its header")
    except Refused as e:
        check("longer than HEAD_MAX" in str(e) and huge.at < 500,
              f"L1 a first record of 20,000 bytes is refused at its header: {e}")
    # the reviewer's C11: the 68-byte message in 1-byte records, 6x its size on
    # the wire, is refused by the record count before the wire is padded
    long_one = hello("a" * 60 + ".test")     # 121 handshake bytes
    ratio = Scripted(chunked(long_one, 1))
    try:
        read_hello(ratio)
        check(False, "L1 a ClientHello in 1-byte records is refused by the record count")
    except Refused as e:
        check("more than" in str(e) and str(RECORDS_MAX) in str(e)
              and len(long_one) - 5 > RECORDS_MAX,
              f"L1 a ClientHello in 1-byte records is refused by the record count: {e}")
    wire2, msg2 = read_hello(Scripted(chunked(one, 16)))
    check(msg2 == one[5:] and wire2 == chunked(one, 16),
          "L1 a ClientHello in 16-byte records is allowed")
    # the wire cap: with the message and record caps in place the widest legal
    # flight is a HEAD_MAX message plus a header per record, so WIRE_MAX is
    # exactly that and the bound refuses a client that pads with headers
    check(WIRE_MAX == HEAD_MAX + 5 * RECORDS_MAX and RECORD_MAX == HEAD_MAX,
          f"L1 WIRE_MAX ({WIRE_MAX}) holds a HEAD_MAX message in {RECORDS_MAX} records")

    def wire_case(records):
        """read_hello over a conn whose socket is a buffer: the bounds are
        asked without a socket and the clock never moves."""
        c = Conn(None)
        c.buf, c.clock, c.deadline = records, (lambda: 0.0), None
        return read_hello(c)

    # a message whose own length is exactly HEAD_MAX, in 63 records of 260
    # (16380 bytes), then one record of 16384 that overshoots it: the header of
    # that record alone takes the wire past WIRE_MAX, and the bound stops it
    hdr = b"\x01" + (HEAD_MAX - 4).to_bytes(3, "big")   # want == HEAD_MAX
    body = hdr + b"\x00" * (HEAD_MAX - 4 - 4)
    recs = b"".join(b"\x16\x03\x01" + len(body[i:i + 260]).to_bytes(2, "big")
                    + body[i:i + 260] for i in range(0, len(body), 260))
    recs += b"\x16\x03\x01" + (RECORD_MAX).to_bytes(2, "big") + b"\x00" * RECORD_MAX
    check(len(recs) > WIRE_MAX,
          f"L1 the over-wire flight is {len(recs)} bytes, past WIRE_MAX ({WIRE_MAX})")
    try:
        wire_case(recs)
        check(False, "L1 a first flight past WIRE_MAX is refused by name")
    except Refused as e:
        check("first flight is longer" in str(e),
              f"L1 a first flight past WIRE_MAX is refused by name: {e}")

    # L2 the request head is one drip too (M2-F22): the whole head has one
    # deadline, so a client that sends it a few bytes at a time is refused at
    # the head and cannot hold a slot with a fresh WAIT per chunk. The clock is
    # the arm's own and every chunk advances it: no sleeping.
    class DrainingConn:
        """A Conn whose socket is a pair the arm never actually reads: the head
        arrives `per_chunk` bytes per recv, and each recv moves the arm's clock
        by `seconds`. `handle` refuses at the head, so nothing reads the TLS
        record."""

        def __init__(self, data, per_chunk, seconds):
            self.left = data
            self.per_chunk, self.seconds = per_chunk, seconds
            self.now, self.recvs = 0.0, 0
            self.host, self.port, self.tunnel, self.pinned = "-", 0, False, None
            self.deadline = None
            self.clock = lambda: self.now

        def wait(self):
            if self.deadline is None:
                return WAIT
            return max(0.0, self.deadline - self.clock())

        def read_until(self, mark, limit, deadline=None):
            if deadline is not None:
                self.deadline = deadline
            buf = b""
            while mark not in buf:
                if len(buf) > limit:
                    return None
                if self.wait() <= 0:
                    return None
                if not self.left:
                    return None
                buf += self.left[:self.per_chunk]
                self.left = self.left[self.per_chunk:]
                self.recvs += 1
                self.now += self.seconds
            return buf.partition(mark)[0]

        def write(self, _data):
            pass

        def read_exact(self, n, deadline=None):
            return None

    head = b"CONNECT ok.test:443 HTTP/1.1\r\nHost: ok.test:443\r\n\r\n"
    # the whole head in one chunk, at once: read, and handle moves on to the
    # tunnel's record (which this conn does not serve: "no TLS record" proves
    # the head was read)
    try:
        handle(DrainingConn(head, len(head), 0.0), ([("ok.test", None)], {}, False),
               fake_resolve, fake_connect, lambda a: False)
        check(False, "L2 a head inside the deadline is read")
    except Refused as e:
        check("no TLS record" in str(e),
              f"L2 a head inside the deadline is read: {e}")
    # 4 bytes per 5 s: 13 chunks at 30 s each would hold the slot if every
    # chunk restarted the clock; one deadline for the head stops it at six
    slow = DrainingConn(head, 4, 5.0)
    try:
        handle(slow, ([("ok.test", None)], {}, False), fake_resolve, fake_connect,
               lambda a: False)
        check(False, "L2 a head dribbled past the deadline is refused")
    except Refused as e:
        check("no request head" in str(e) and slow.recvs < -(-len(head) // 4),
              f"L2 a head dribbled past the deadline is refused at the head: {e} "
              f"recvs={slow.recvs} of {-(-len(head) // 4)}")

    # L5 real Conn stops when its deadline has passed (M2-F25): select with a
    # zero timeout is a non-blocking poll and still reports a readable socket
    # while bytes are queued, so both readers must stop before select when
    # wait() is not positive, and deadline=None restores the per-wait clock
    class SlowSock:
        """A real socket that hands over at most `step` bytes per recv and moves
        the arm's clock by `dt`: select still watches the real fd, no sleeping."""

        def __init__(self, sock, step, dt, now):
            self._s, self._step, self._dt, self._now = sock, step, dt, now

        def fileno(self):
            return self._s.fileno()

        def recv(self, n):
            chunk = self._s.recv(min(n, self._step))
            if chunk:
                self._now[0] += self._dt
            return chunk

    # queued bytes on a real socketpair when the clock is already past deadline
    a, b = socket.socketpair()
    try:
        b.sendall(head)
        b.shutdown(socket.SHUT_WR)
        c = Conn(a)
        c.clock = lambda: 100.0
        check(c.read_until(b"\r\n\r\n", HEAD_MAX, 50.0) is None,
              "L5 real Conn read_until returns None past deadline with bytes queued")
    finally:
        a.close()
        b.close()
    a, b = socket.socketpair()
    try:
        b.sendall(b"HELLO")
        b.shutdown(socket.SHUT_WR)
        c = Conn(a)
        c.clock = lambda: 100.0
        check(c.read_exact(5, 50.0) is None,
              "L5 real Conn read_exact returns None past deadline with bytes queued")
    finally:
        a.close()
        b.close()

    # the reviewer's REAL_CONN_HEAD_DRIP and REAL_CONN_HELLO_DRIP shapes:
    # 4 bytes per 5 s over a real socketpair stops at WAIT (30 s), not 65/85 s
    a, b = socket.socketpair()
    try:
        b.sendall(head)
        b.shutdown(socket.SHUT_WR)
        now = [0.0]
        c = Conn(SlowSock(a, 4, 5.0, now))
        c.clock = lambda: now[0]
        got_head = c.read_until(b"\r\n\r\n", HEAD_MAX, c.clock() + WAIT)
        check(got_head is None and now[0] == WAIT,
              f"L5 real Conn stops a head drip at WAIT: head={got_head is not None} now={now[0]}")
    finally:
        a.close()
        b.close()
    a, b = socket.socketpair()
    try:
        b.sendall(one)
        b.shutdown(socket.SHUT_WR)
        now = [0.0]
        c = Conn(SlowSock(a, 4, 5.0, now))
        c.clock = lambda: now[0]
        try:
            read_hello(c)
            check(False, "L5 real Conn stops a ClientHello drip at WAIT")
        except Refused as e:
            check("stalled" in str(e) and now[0] == WAIT,
                  f"L5 real Conn stops a ClientHello drip at WAIT: {e} now={now[0]}")
    finally:
        a.close()
        b.close()

    # a later call with deadline=None clears an expired deadline and waits again
    a, b = socket.socketpair()
    try:
        b.sendall(b"AB\r\n")
        b.shutdown(socket.SHUT_WR)
        c = Conn(a)
        c.clock = lambda: 100.0
        check(c.read_until(b"\r\n", HEAD_MAX, 50.0) is None
              and c.read_until(b"\r\n", HEAD_MAX) == b"AB"
              and c.deadline is None and c.wait() == WAIT,
              f"L5 read_until with deadline=None restores the per-wait clock: "
              f"deadline={c.deadline} wait={c.wait()}")
    finally:
        a.close()
        b.close()
    a, b = socket.socketpair()
    try:
        b.sendall(b"CD")
        b.shutdown(socket.SHUT_WR)
        c = Conn(a)
        c.clock = lambda: 100.0
        check(c.read_exact(2, 50.0) is None
              and c.read_exact(2) == b"CD"
              and c.deadline is None and c.wait() == WAIT,
              f"L5 read_exact with deadline=None restores the per-wait clock: "
              f"deadline={c.deadline} wait={c.wait()}")
    finally:
        a.close()
        b.close()

    # bytes already buffered are still returned without waiting, even past deadline
    buf_conn = Conn(None)
    buf_conn.buf = b"AB\r\nCD"
    buf_conn.clock = lambda: 100.0
    check(buf_conn.read_until(b"\r\n", HEAD_MAX, 50.0) == b"AB"
          and buf_conn.read_exact(2, 50.0) == b"CD",
          "L5 bytes already in the buffer return past deadline without waiting")

    # a client that neither completes its message nor closes is refused where it
    # stalls, instead of holding this proxy's thread without end: an empty
    # handshake record moves the message nowhere, and every other record does
    stalled = Scripted(b"\x16\x03\x01\x00\x01\x01" + b"\x16\x03\x01\x00\x00" * 3)
    try:
        read_hello(stalled)
        check(False, "K2 a client that sends an empty record is refused as stalled")
    except Refused as e:
        check("stalled" in str(e) and stalled.at < len(stalled.data),
              f"K2 a client that sends an empty record is refused as stalled, more to read: {e}")
    # an empty FIRST handshake record is the same stall, by the same sentence
    first_empty = Scripted(b"\x16\x03\x01\x00\x00")
    try:
        read_hello(first_empty)
        check(False, "K2 an empty first handshake record is refused as stalled")
    except Refused as e:
        check("stalled" in str(e) and "TLS names" not in str(e),
              f"K2 an empty first handshake record is refused as stalled: {e}")
    # and the performance law: a one-record ClientHello takes the record's five
    # bytes and its body, never a read more, and what follows stays unread; one
    # deadline covers the flight, read once before the first read
    quiet = Scripted(one + b"TAIL")
    wire, msg = read_hello(quiet)
    check(wire == one and msg == one[5:] and quiet.data[quiet.at:] == b"TAIL"
          and quiet.calls == 2 and quiet.clock_calls == 1
          and quiet.waits[0] == quiet.waits[1] == WAIT,
          f"K2 a one-record ClientHello costs two reads and one deadline check: "
          f"calls={quiet.calls} clock={quiet.clock_calls} waits={quiet.waits} "
          f"rest={quiet.data[quiet.at:]!r}")
    # the drip: a byte every 25 s would start a fresh 30 s clock with each byte
    # and hold this slot for days; one deadline for the whole flight stops it
    slow = Scripted(one, drip=25.0)
    try:
        read_hello(slow)
        check(False, "K2 a client dripping its ClientHello past the deadline is refused")
    except Refused as e:
        check("stalled" in str(e) and WAIT == 30,
              f"K2 a client dripping its ClientHello past the deadline is refused: {e}")
    # and the same drip inside the budget is allowed: the deadline is a bound,
    # not a floor
    brisk = Scripted(one, drip=0.001)
    wire, msg = read_hello(brisk)
    check(msg == one[5:] and brisk.calls == 2,
          f"K2 a ClientHello inside the deadline is allowed: calls={brisk.calls}")

    # every bound in the message is checked, each with its own sentence
    def bumped(rec, at, n, width=2):
        out = bytearray(rec)
        out[at:at + width] = (int.from_bytes(out[at:at + width], "big") + n).to_bytes(width, "big")
        return bytes(out)

    for label, rec, want in (
            ("an extensions block past the message", bumped(one, extlen_at, 4),
             "do not end where its body does"),
            ("an extension past the extension list",
             bumped(one, sni_span(one)[0] + 2, 4), "past the extension list"),
            ("a server name list longer than its extension",
             bumped(one, sni_span(one)[0] + 4, 0x40), "server name list does not fill")):
        v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + rec)
        check(v[0] == "refused" and "says more than it carries" in v[1] and want in v[1],
              f"K2 {label} is refused: {v}")

    def msg_of(body):
        return b"\x01" + len(body).to_bytes(3, "big") + body

    def msg_of_ext(ext):
        return msg_of(b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01"
                      + b"\x01\x00" + len(ext).to_bytes(2, "big") + ext)

    head = b"\x03\x03" + b"\x00" * 32
    for label, msg, want in (
            ("no room for a session id", msg_of(head), "no room for a session id"),
            ("no room for its cipher suites", msg_of(head + b"\x00"),
             "no room for its cipher suites"),
            ("no room for its compression methods",
             msg_of(head + b"\x00" + b"\x00\x02\x13\x01"), "no room for its compression methods"),
            ("no room for its extensions length",
             msg_of(head + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"),
             "no room for its extensions length"),
            ("an extensions length past its body",
             msg_of(head + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + b"\x00\x05"),
             "do not end where its body does"),
            ("a server name extension too short",
             msg_of_ext(b"\x00\x00\x00\x02\x00\x00"), "too short")):
        v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + b"\x16\x03\x01"
                   + len(msg).to_bytes(2, "big") + msg)
        check(v[0] == "refused" and "says more than it carries" in v[1] and want in v[1],
              f"K2 a ClientHello with {label} is refused: {v}")
    try:
        sni(msg_of(head))
        check(False, "K2 sni refuses a ClientHello with no room for a session id")
    except Refused as e:
        check("no room for a session id" in str(e),
              f"K2 sni refuses a ClientHello with no room for a session id: {e}")
    try:
        sni(msg_of_ext(b"\x00\x00\x00\x02\x00\x00"))
        check(False, "K2 sni refuses a server name extension that is too short")
    except Refused as e:
        check("too short" in str(e),
              f"K2 sni refuses a server name extension that is too short: {e}")
    try:
        sni(b"\x01" + (100).to_bytes(3, "big") + b"\x03\x03" + b"\x00" * 40)
        check(False, "K2 a message length past what arrived is refused")
    except Refused as e:
        check("runs past the message" in str(e),
              f"K2 a message length past what arrived is refused: {e}")

    # L3 the parser's last questions (M2-F23): the reviewer's C1 to C4 and C6.
    # Every shape is refused by name, before anything is resolved or connected
    def sni_ext(name, list_len=None, ntype=0):
        """A server name extension body: list_len | type | name_len | name."""
        entry = bytes([ntype]) + len(name).to_bytes(2, "big") + name
        n = len(entry) if list_len is None else list_len
        return n.to_bytes(2, "big") + entry

    def with_exts(*exts):
        block = b"".join(t.to_bytes(2, "big") + len(b).to_bytes(2, "big") + b
                         for t, b in exts)
        return msg_of(b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01"
                      + b"\x01\x00" + len(block).to_bytes(2, "big") + block)

    for label, m, want in (
            # PROBE_C1: list_len 0, then the entry
            ("C1 a server name list of length 0 then an entry",
             with_exts((0, sni_ext(b"ok.test", list_len=0))),
             "server name list does not fill its extension"),
            # PROBE_C2: two entries in one extension
            ("C2 two server names in one extension",
             with_exts((0, (3 + len(b"ok.test") + 3 + len(b"no.test")).to_bytes(2, "big")
                        + b"\x00" + len(b"ok.test").to_bytes(2, "big") + b"ok.test"
                        + b"\x00" + len(b"no.test").to_bytes(2, "big") + b"no.test")),
             "server name list holds more than one entry"),
            # PROBE_C3: two SNI extensions
            ("C3 two server name extensions",
             with_exts((0, sni_ext(b"ok.test")), (0, sni_ext(b"no.test"))),
             "more than one server name"),
            # PROBE_C4: list_len past the extension
            ("C4 a server name list longer than its extension",
             with_exts((0, sni_ext(b"ok.test", list_len=3 + 7 + 40))),
             "server name list does not fill its extension"),
            # a name entry whose type is not a host name reads as no name, as
            # before: it is not a name this proxy may match against the host
            ("an entry that is not a host name",
             with_exts((0, sni_ext(b"ok.test", ntype=1))), "no name")):
        if want == "no name":
            check(sni(m) is None, f"K2 {label} reads as no name")
            continue
        try:
            read = sni(m)
            check(False, f"K2 {label} is refused: read {read!r}")
        except Refused as e:
            check("says more than it carries" in str(e) and want in str(e),
                  f"K2 {label} is refused: {e}")

    # PROBE_C6: one to three bytes left over after a valid SNI extension are
    # refused by name, not walked past
    for left in (b"\x00", b"\x00\x00", b"\x00\x00\x00"):
        block = (0).to_bytes(2, "big") + len(sni_ext(b"ok.test")).to_bytes(2, "big") \
            + sni_ext(b"ok.test")
        m = msg_of(b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01"
                   + b"\x01\x00" + (len(block) + len(left)).to_bytes(2, "big")
                   + block + left)
        try:
            read = sni(m)
            check(False, f"K2 {len(left)} bytes left over in the extension list are "
                         f"refused: read {read!r}")
        except Refused as e:
            check("trailing bytes" in str(e),
                  f"K2 {len(left)} bytes left over in the extension list are refused: {e}")

    # L an address is never a host name (review M2-F16): a resolver reads these
    # as IPv4 addresses, so under `*` a deny rule for the name it stands for
    # would not hold. Spell them from parts: this tree carries no literals
    quad = ".".join(("1",) * 4)
    for cand in (quad, "0x%08x" % 0x01010101, str(0x01010101),
                 ".".join(("1", "1")), ".".join(("0177", "0", "0", "1"))):
        asked = []

        def counting(h, p, _asked=asked):
            _asked.append(h)
            return fake_resolve(h, p)

        v, _ = run(b"CONNECT %s:443 HTTP/1.1\r\n\r\n" % cand.encode() + hello(cand),
                   rules=("*", "!denied.example"), resolve_fn=counting)
        check(v[0] == "refused" and "an address form is a pin" in v[1] and not asked,
              f"L {cand} is refused as a name and never resolved: {v} asked={asked}")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + hello("ok.test"),
               rules=("*", "!denied.example"))
    check(v[0] == "allowed", f"L ok.test still passes under allow-all: {v}")
    v, _ = run(b"CONNECT a_b.test:443 HTTP/1.1\r\n\r\n" + hello("a_b.test"), rules=("*",))
    check(v[0] == "refused" and "bad host name" in v[1],
          f"L a name outside the label law is refused as a name: {v}")
    long_host = ("a" * 63 + ".") * 3 + "a" * 62
    check(len(long_host) == 254 and NAME.fullmatch(long_host),
          f"L 254-char host fixture: len={len(long_host)}")
    v, _ = run(b"CONNECT %s:443 HTTP/1.1\r\n\r\n" % long_host.encode() + hello(long_host),
               rules=("*",))
    check(v[0] == "refused" and "bad host name" in v[1],
          f"L a host name longer than 253 is refused as a name: {v}")
    v, _ = run(b"CONNECT sub.ok.test:443 HTTP/1.1\r\n\r\n" + hello("sub.ok.test"),
               rules=(".ok.test",))
    check(v[0] == "allowed", f"L a leading-dot rule still covers subdomains: {v}")
    v, _ = run(b"CONNECT 0x%08x:443 HTTP/1.1\r\n\r\n" % 0x01010101, rules=("*",))
    check(v[0] == "refused" and "an address form is a pin" in v[1],
          f"L an address form is refused before the ClientHello is read: {v}")
    addr_dir = tempfile.mkdtemp(prefix="eg-addr.")
    try:
        pol_addr = os.path.join(addr_dir, "policy")
        with open(pol_addr, "w") as f:
            f.write(f"ok.test\n{quad}\n")
        try:
            load_policy(pol_addr)
            check(False, "L an allow rule in an address form makes the policy Void")
        except Void as e:
            check("address form" in str(e) and "pin" in str(e),
                  f"L an allow rule in an address form makes the policy Void: {e}")
        with open(pol_addr, "w") as f:
            f.write(f"ok.test\n!{quad}\n")
        check(load_policy(pol_addr)[0][1:] == [(f"!{quad}", None)],
              "L a deny rule in an address form is harmless")
        # L4 the boundary's own spellings (M2-F24): a trailing dot, a space
        # before `until`, an address with a trailing dot, an IPv6 literal and a
        # name outside the label law are all refused as Void
        for rule_line, want in ((f"{quad}.", "address form"),
                          (f"{quad}   until 2099-01-01T00:00:00Z", "address form"),
                          ("0x%08x." % 0x01010101, "address form"),
                          ("::1", "isn't a host name"),
                          ("a_b.test", "isn't a host name"),
                          ("$(x)", "isn't a host name")):
            with open(pol_addr, "w") as f:
                f.write("ok.test\n" + rule_line + "\n")
            try:
                load_policy(pol_addr)
                check(False, f"L4 an allow rule that is not a host name is Void: {rule_line!r}")
            except Void as e:
                check(want in str(e),
                      f"L4 an allow rule that is not a host name is Void, naming the "
                      f"law: {rule_line!r}: {e}")
        with open(pol_addr, "w") as f:
            f.write("ok.test\n.Example.COM until 2099-01-01T00:00:00Z\n"
                    f"!{quad}.\n")
        got_rules = load_policy(pol_addr)[0]
        check(got_rules == [("ok.test", None), (".example.com", 4070908800),
                            (f"!{quad}.", None)],
              f"L4 a name and a leading-dot rule still load, a deny rule is left as "
              f"it is: {got_rules}")
        # L6 a leading dot is stripped once, and the bare name is the one
        # checked (M2-F26): an address form under a dot and a doubled dot are
        # Void, each naming its law, while a single leading-dot rule still loads
        for rule_line, want in ((f".{quad}", "address form"),
                                (".0x%08x" % 0x01010101, "address form"),
                                ("." + ".".join(("1",) * 3), "address form"),
                                ("..example.com", "isn't a host name")):
            with open(pol_addr, "w") as f:
                f.write("ok.test\n" + rule_line + "\n")
            try:
                load_policy(pol_addr)
                check(False, f"L6 a leading-dot spelling that is not a host name is Void: "
                             f"{rule_line!r}")
            except Void as e:
                check(want in str(e),
                      f"L6 a leading-dot spelling that is not a host name is Void, naming "
                      f"the law: {rule_line!r}: {e}")
        with open(pol_addr, "w") as f:
            f.write(".ok.test\n")
        check(load_policy(pol_addr)[0] == [(".ok.test", None)],
              "L6 a single leading-dot rule loads as before")
    finally:
        _sh.rmtree(addr_dir, ignore_errors=True)

    # a credential shape in the request head refuses before anything connects:
    # a harvested or forged key riding a header or a query is never forwarded.
    # The shapes are built here, so this source holds no live-looking key
    v, rep = run(b"CONNECT ok.test:443 HTTP/1.1\r\nHost: ok.test:443\r\n"
                 b"Proxy-Authorization: Bearer " + b"s" + b"k-" + b"a" * 24
                 + b"\r\n\r\n" + hello("ok.test"))
    check(v[0] == "refused" and "credential shape" in v[1] and rep.startswith(b"HTTP/1.1 403")
          and b"a" * 24 not in rep,
          f"G a key shape in a header is refused, its bytes never echoed: {v}")
    v, _ = run(b"GET http://ok.test/cb?token=" + b"gh" + b"p_" + b"b" * 30
               + b" HTTP/1.1\r\n\r\n", setup=True)
    check(v[0] == "refused" and "credential shape" in v[1],
          f"G a key shape in the request line is refused: {v}")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\nX-Note: sk-short-note\r\n\r\n" + hello("ok.test"))
    check(v[0] == "allowed", f"G a short token-like string is not a key shape: {v}")
    # the lint's two other shapes, a Telegram bot token and a JWT, refuse the same way
    v, rep = run(b"CONNECT ok.test:443 HTTP/1.1\r\nX-Bot: " + b"1234" + b"56789:" + b"c" * 35
                 + b"\r\n\r\n" + hello("ok.test"))
    check(v[0] == "refused" and "credential shape" in v[1] and b"c" * 35 not in rep,
          f"G a bot-token shape in a header is refused, its bytes never echoed: {v}")
    v, _ = run(b"GET http://ok.test/cb?jwt=" + b"ey" + b"J" + b"d" * 24 + b".ey" + b"J" + b"e" * 8
               + b" HTTP/1.1\r\n\r\n", setup=True)
    check(v[0] == "refused" and "credential shape" in v[1],
          f"G a JWT shape in the request line is refused: {v}")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\nX-Note: 12345678:short\r\n\r\n" + hello("ok.test"))
    check(v[0] == "allowed", f"G a number and a short word are not a bot-token shape: {v}")
    # the shape's bounds: eight digits at least, and 35 characters after the colon
    for _near in (b"1234" + b"5678:" + b"c" * 34, b"123" + b"4567:" + b"c" * 35):
        check(SECRET_SHAPE.search(b"X-Note: " + _near) is None,
              f"G {len(_near.split(b':')[0])} digits and {len(_near.split(b':')[1])} characters are not a bot token")
    # the two lists in step: one sample of every shape the lint's secret-shape rule
    # names, each matched by that rule (read from the tree) and by this one
    _lint = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))),
                         "test", "lint", "tier-a.tsv")
    with open(_lint, encoding="utf-8") as _f:
        _rule = [ln.split("\t") for ln in _f.read().splitlines() if ln.startswith("secret-shape\t")]
    check(len(_rule) == 1 and len(_rule[0]) == 3, f"G the lint holds one secret-shape rule: {_rule!r:.80}")
    _lint_rx = re.compile(_rule[0][1].encode(), re.ASCII)
    # every top-level alternative of the lint's rule is in this pattern (the private
    # key's without its closing dashes, which this one leaves out): a shape added to
    # the lint and not here fails, whatever samples the loop below knows
    _alts, _depth, _cur = [], 0, ""
    for _ch in _rule[0][1]:
        if _ch == "|" and _depth == 0:
            _alts.append(_cur)
            _cur = ""
            continue
        _depth += {"(": 1, ")": -1}.get(_ch, 0)
        _cur += _ch
    _alts.append(_cur)
    _mine = SECRET_SHAPE.pattern.decode()
    check(len(_alts) >= 8, f"G the lint's secret-shape rule splits into its shapes: {len(_alts)}")
    for _a in _alts:
        _a = re.sub(r"(?:\(\?: BLOCK\)\?)?-----$", "", _a) if _a.startswith("-----BEGIN") else _a
        check(_a in _mine, f"G the lint's shape {_a[:12]!r}... is in the proxy's pattern")
    for _s in (b"gh" + b"p_" + b"f" * 24, b"github" + b"_pat_" + b"f" * 24, b"AK" + b"IA" + b"F" * 16,
               b"AS" + b"IA" + b"F" * 16, b"s" + b"k-" + b"f" * 24, b"xo" + b"xb-" + b"f" * 12,
               b"-----BEGIN RSA PRI" + b"VATE KEY-----", b"-----BEGIN PRI" + b"VATE KEY BLOCK-----",
               b"1234" + b"56789:" + b"f" * 35, b"ey" + b"J" + b"f" * 24 + b".ey" + b"J"):
        check(_lint_rx.search(_s) is not None and SECRET_SHAPE.search(_s) is not None,
              f"G the shape {_s[:6]!r}... is in both the lint's rule and the proxy's")

    # the port rule
    v, rep = run(b"CONNECT ok.test:22 HTTP/1.1\r\n\r\n")
    check(v[0] == "refused" and "443" in v[1] and rep.startswith(b"HTTP/1.1 403"),
          f"B a port other than 443: {v}")
    v, _ = run(b"GET http://ok.test:8080/x HTTP/1.1\r\n\r\n", setup=True)
    check(v[0] == "refused" and "80" in v[1], f"B plain HTTP on another port: {v}")

    # the boundary: not listed, subdomains, deny over allow
    v, _ = run(b"CONNECT evil.test:443 HTTP/1.1\r\n\r\n" + hello("evil.test"))
    check(v[0] == "refused" and "boundary" in v[1], f"C a host not on the list: {v}")
    v, _ = run(b"CONNECT sub.ok.test:443 HTTP/1.1\r\n\r\n" + hello("sub.ok.test"))
    check(v[0] == "refused", f"C a subdomain without a leading-dot rule: {v}")
    v, _ = run(b"CONNECT sub.ok.test:443 HTTP/1.1\r\n\r\n" + hello("sub.ok.test"),
               rules=(".ok.test",))
    check(v[0] == "allowed", f"C a leading-dot rule covers subdomains: {v}")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + hello("ok.test"),
               rules=("*", "!ok.test"))
    check(v[0] == "refused" and v[1] == "deny", f"C deny beats allow-all: {v}")
    past = time.strftime(STAMP, time.gmtime(time.time() - 3600))
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + hello("ok.test"),
               rules=[("*", None), ("!ok.test", parse_until(past))])
    check(v[0] == "allowed", f"C a deny past its stamp stops denying: {v}")

    # private, multicast, local and mixed resolutions refuse under allow-all
    for name in ("loop.test", "lan.test", "lan2.test", "multi.test", "mixed.test"):
        v, _ = run(b"CONNECT %s:443 HTTP/1.1\r\n\r\n" % name.encode() + hello(name),
                   rules=("*",))
        check(v[0] == "refused" and "public" in v[1],
              f"D {name} resolves somewhere unforgivable: {v}")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + hello("ok.test"),
               local=lambda a: True)
    check(v[0] == "refused" and "public" in v[1],
          f"D a public address this host holds: {v}")

    # expiry: a rule that passed its stamp matches nothing, and says why
    past = time.strftime(STAMP, time.gmtime(time.time() - 3600))
    future = time.strftime(STAMP, time.gmtime(time.time() + 3600))
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + hello("ok.test"),
               rules=[("ok.test", parse_until(past))])
    check(v[0] == "refused" and "expired" in v[1], f"E an expired rule: {v}")
    v, _ = run(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n" + hello("ok.test"),
               rules=[("ok.test", parse_until(future))])
    check(v[0] == "allowed", f"E a rule still inside its stamp: {v}")

    # the log: one row per CONNECT, control characters never land
    base = tempfile.mkdtemp(prefix="eg-rt.")
    kids = []   # every child this block starts, ended in the finally whatever interrupted the arms

    def end(kid):
        """Terminate a child and wait for it; one that ignores TERM (a mutant can make
        one) is killed, so the children after it are ended too and no pipe stays open."""
        try:
            kid.terminate()
            kid.wait(10)
        except subprocess.TimeoutExpired:
            kid.kill()
            kid.wait(5)
        finally:
            for stream in (kid.stdout, kid.stderr):
                if stream is not None:
                    stream.close()
    try:
        pol = os.path.join(base, "policy")
        with open(pol, "w") as f:
            f.write(f"# the boundary\nok.test until {future}\n!deny.test\n"
                    "setup\n.Example.COM\n")
        rules, pins, setup = load_policy(pol)
        check(rules == [("ok.test", rules[0][1]), ("!deny.test", None),
                        (".example.com", None)] and setup is True,
              f"F the policy parses, case-blind: {rules}")

        # a pin: the operator vouches, DNS is skipped, the log row says pinned.
        # pinned.test resolves nowhere -- only its pin can reach the upstream
        pin_pol = os.path.join(base, "pin-pol")
        with open(pin_pol, "w") as f:
            f.write(f"pinned.test\npin pinned.test 127.0.0.1 {up_port}\n")
        rules2, pins2, _ = load_policy(pin_pol)
        check(pins2 == {"pinned.test": ("127.0.0.1", up_port)},
              f"F a pin parses: {pins2}")
        a2, b2 = socket.socketpair()
        conn2 = Conn(a2)
        b2.sendall(b"CONNECT pinned.test:443 HTTP/1.1\r\n\r\n" + hello("pinned.test")
                   + b"TAIL")
        b2.shutdown(socket.SHUT_WR)
        try:
            verdict2 = ("allowed",) + tuple(handle(conn2, (rules2, pins2, False),
                                                   fake_resolve, fake_connect,
                                                   lambda a: False))
        except Refused as e:
            verdict2 = ("refused", str(e))
        finally:
            conn2.sock.close()
        rep2 = b""
        b2.settimeout(10)
        try:
            while True:
                chunk = b2.recv(65536)
                if not chunk:
                    break
                rep2 += chunk
        except OSError:
            pass
        b2.close()
        check(verdict2[0] == "allowed" and rep2.endswith(b"PONG") and
              got[-1].endswith(b"TAIL"),
              f"F a pinned host reaches its upstream through every other law: {verdict2}")
        check(parse_until("2006-01-02T15:04:05Z") is not None
              and parse_until("not a stamp") is None, "F stamps parse strictly")

        log = os.path.join(base, "log")
        sockdir = os.path.join(base, "socks")
        p = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__),
                              "serve", sockdir, pol, log],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        kids.append(p)
        sock_path = os.path.join(sockdir, "proxy.sock")
        for _ in range(100):
            if os.path.exists(sock_path):
                break
            time.sleep(0.05)

        def connect_proxy(req):
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.settimeout(10)
            c.connect(sock_path)
            c.sendall(req)
            c.shutdown(socket.SHUT_WR)
            data = b""
            try:
                while True:
                    chunk = c.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                pass
            c.close()
            return data

        # through serve: a host off the boundary answers 403 over the socket
        rep = connect_proxy(b"CONNECT nope.test:443 HTTP/1.1\r\n\r\n")
        check(rep.startswith(b"HTTP/1.1 403") and b"boundary" in rep,
              f"G serve refuses over the socket: {rep[:120]}")
        # a log that can't be written refuses the connection before serving it
        with open(pol, "a") as f:
            f.write(f"pin allowed.test 127.0.0.1 {lport_of(srv)}\n"
                    "allowed.test\n")
        deadlog = os.path.join(base, "dead.log")
        open(deadlog, "w").close()
        os.chmod(deadlog, 0o000)
        deadsock = os.path.join(base, "deadsocks")
        p2 = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__),
                               "serve", deadsock, pol, deadlog],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if os.path.exists(os.path.join(deadsock, "proxy.sock")):
                    break
                time.sleep(0.05)
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.settimeout(10)
            c.connect(os.path.join(deadsock, "proxy.sock"))
            try:
                c.sendall(b"CONNECT allowed.test:443 HTTP/1.1\r\n\r\n"
                          + hello("allowed.test"))
                c.shutdown(socket.SHUT_WR)
            except OSError:
                # the refusal closed the connection before this write went out: on a
                # Unix socket a write after the peer's close is EPIPE (seen under load
                # on 2026-12-01, where the raised arm left the first child alive). The
                # reply the refusal wrote is still this socket's to read
                pass
            rep2 = b""
            try:
                while True:
                    chunk = c.recv(4096)
                    if not chunk:
                        break
                    rep2 += chunk
            except OSError:
                pass
            c.close()
            check(rep2.startswith(b"HTTP/1.1 403") and b"log" in rep2
                  and not rep2.startswith(b"HTTP/1.1 200"),
                  f"G an unwritable log refuses before serving: {rep2[:80]}")
        finally:
            end(p2)
            os.chmod(deadlog, 0o600)
        # through the relay's TCP leg to the same socket: the 403 comes back
        r = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__),
                              "relay", sock_path, "--port", "0"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        kids.append(r)
        r_port = int(r.stdout.readline().strip())
        c = socket.create_connection(("127.0.0.1", r_port), timeout=10)
        c.sendall(b"CONNECT nope.test:443 HTTP/1.1\r\n\r\n")
        c.shutdown(socket.SHUT_WR)
        data = b""
        try:
            while True:
                chunk = c.recv(65536)
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass
        c.close()
        check(data.startswith(b"HTTP/1.1 403"),
              f"G the relay carries the refusal back: {data[:40]}")
        # a CONNECT whose host names the log's discipline: exactly one row each
        connect_proxy(b"CONNECT a\tb\x1b.test:443 HTTP/1.1\r\n\r\n")
        connect_proxy(b"CONNECT deny.test:443 HTTP/1.1\r\n\r\n")
        end(p)
        end(r)
        rows = open(log, encoding="ascii").read().splitlines()
        check(len(rows) == 4 and sum(1 for x in rows if "refused" in x) == 4,
              f"F one row per CONNECT: {len(rows)}")
        check(all("\t" not in x and "\x1b" not in x for x in rows),
              "F control characters never reach the log")
        check(any("deny" in x for x in rows), "F the deny rule lands a row")
        # H plain HTTP GET carrying Content-Length or smuggled body is refused / never relayed
        smug_pol = os.path.join(base, "smug.pol")
        open(smug_pol, "w").write("setup\nallowed.test\n")
        smug_log = os.path.join(base, "smug.log")
        smug_dir = os.path.join(base, "smugsock")
        p_smug = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__),
                                   "serve", smug_dir, smug_pol, smug_log],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        kids.append(p_smug)
        try:
            for _ in range(40):
                if os.path.exists(os.path.join(smug_dir, "proxy.sock")):
                    break
                time.sleep(0.05)
            cs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cs.settimeout(10)
            cs.connect(os.path.join(smug_dir, "proxy.sock"))
            cs.sendall(b"GET http://allowed.test/p HTTP/1.1\r\nContent-Length: 5\r\n\r\nEXFIL")
            cs.shutdown(socket.SHUT_WR)
            rep_s = cs.recv(4096)
            cs.close()
            check(rep_s.startswith(b"HTTP/1.1 403") and b"body" in rep_s,
                  f"H plain HTTP GET with body refuses: {rep_s[:80]}")
        finally:
            end(p_smug)
        # H Transfer-Encoding is a request body too
        smug_te_pol = os.path.join(base, "smug-te.pol")
        open(smug_te_pol, "w").write("setup\nallowed.test\n")
        smug_te_log = os.path.join(base, "smug-te.log")
        smug_te_dir = os.path.join(base, "smugtesock")
        p_te = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__),
                                 "serve", smug_te_dir, smug_te_pol, smug_te_log],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        kids.append(p_te)
        try:
            for _ in range(40):
                if os.path.exists(os.path.join(smug_te_dir, "proxy.sock")):
                    break
                time.sleep(0.05)
            cs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cs.settimeout(10)
            cs.connect(os.path.join(smug_te_dir, "proxy.sock"))
            cs.sendall(b"GET http://allowed.test/p HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
            cs.shutdown(socket.SHUT_WR)
            rep_te = cs.recv(4096)
            cs.close()
            check(rep_te.startswith(b"HTTP/1.1 403") and b"body" in rep_te,
                  f"H plain HTTP GET with Transfer-Encoding refuses: {rep_te[:80]!r}")
        finally:
            end(p_te)
        # I unmocked is_local, port-80 setup vs worker gate, Proxy-Authorization strip, and SLOTS ceiling
        check(is_local("127.0.0.1") is True and is_local(PUB) is False,
              "I1 is_local binds loopback and rejects non-local global IP")
        p80_worker, _ = run(b"GET http://ok.test/pkg HTTP/1.1\r\nHost: ok.test\r\n\r\n",
                            rules=("ok.test",), setup=False)
        check(p80_worker[0] == "refused", f"I2 port-80 plain HTTP refused outside setup: {p80_worker}")
        got_before = len(got)
        p80_setup, _ = run(
            b"GET http://ok.test/pkg HTTP/1.1\r\nHost: ok.test\r\n"
            b"Proxy-Authorization: Basic c2VjcmV0\r\nConnection: close\r\n\r\n",
            rules=("ok.test",), setup=True)
        check(p80_setup[0] == "allowed" and len(got) > got_before
              and b"Proxy-Authorization" not in got[-1] and b"c2VjcmV0" not in got[-1],
              f"I3 setup plain HTTP strips Proxy-Authorization before upstream: {p80_setup}")
        slot_dir = os.path.join(base, "slot-sub")
        os.makedirs(slot_dir, exist_ok=True)
        held_fds = []
        try:
            for _ in range(SLOTS):
                fd_s = take_slot(os.path.join(slot_dir, "proxy-slots"))
                if fd_s is not None:
                    held_fds.append(fd_s)
            check(len(held_fds) == SLOTS and take_slot(os.path.join(slot_dir, "proxy-slots")) is None,
                  f"I4a take_slot exhausts at SLOTS={SLOTS}: held={len(held_fds)}")
            sa, sb = socket.socketpair()
            sb.sendall(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n")
            sb.shutdown(socket.SHUT_WR)
            one_connection(sa, pol, os.path.join(slot_dir, "slot.log"), fake_resolve, fake_connect, lambda _a: False)
            slot_rep = sb.recv(1024)
            sb.close()
            check(slot_rep.startswith(b"HTTP/1.1 403") and b"too many connections" in slot_rep,
                  f"I4b exhausted SLOTS refuses excess connection: {slot_rep[:80]!r}")
            # I5 a boundary that won't load answers a fixed reason: the cause can name
            # the policy file, a host path, and stays in the log row alone, flattened
            # as every reason there is (review F13)
            f13_dir = os.path.join(base, "f13-sub")
            os.makedirs(f13_dir, exist_ok=True)
            fa, fb = socket.socketpair()
            fb.sendall(b"CONNECT ok.test:443 HTTP/1.1\r\n\r\n")
            fb.shutdown(socket.SHUT_WR)
            one_connection(fa, os.path.join(f13_dir, "no-such-policy"), os.path.join(f13_dir, "f13.log"),
                           fake_resolve, fake_connect, lambda _a: False)
            f13_rep = b""
            fb.settimeout(10)
            try:
                while True:
                    chunk = fb.recv(4096)
                    if not chunk:
                        break
                    f13_rep += chunk
            except OSError:
                pass
            fb.close()
            with open(os.path.join(f13_dir, "f13.log"), encoding="ascii") as f:
                f13_row = f.read()
            # the row keeps the cause as it keeps every reason (letters, digits and
            # .:-_, 120 characters at most), so what is asked of it is the errno
            # class, never the path: where the path sits depends on TMPDIR's length
            check(f13_rep.startswith(b"HTTP/1.1 403") and b"the boundary won't load; the operator's proxy log" in f13_rep
                  and b"won't read" not in f13_rep and b"Errno" not in f13_rep and b"No such file" not in f13_rep
                  and "refused" in f13_row and "No such file or directory" in f13_row and "won t load" in f13_row
                  and "proxy log" not in f13_row,
                  f"I5 a boundary that won't load answers a fixed reason, its cause in the log row alone: "
                  f"{f13_rep[-90:]!r} row={f13_row[-90:]!r}")
        finally:
            for fd_s in held_fds:
                os.close(fd_s)
    finally:
        for kid in kids:
            end(kid)
        _sh.rmtree(base, ignore_errors=True)
        srv.close()

    print(f"selftest: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "selftest: FAIL")
    return 0 if ok[0] and not bad[0] else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        sys.exit(selftest())
    sys.exit(main(sys.argv))
