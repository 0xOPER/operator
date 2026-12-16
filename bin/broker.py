#!/usr/bin/env python3
"""broker -- the engine's own wire to a real provider endpoint.

The worker jails have no network. The CLIs inside them speak to THIS broker
through the relay: the broker's Unix socket is bound into the jail, the relay
gives it a loopback TCP face, and every request the CLI sends is re-originated
here -- the broker parses the request line, enforces the route and the body
cap, strips whatever authorization the client carried, adds the engine's own
credential, and streams the provider's SSE answer straight back. The jail never
holds a usable key and never names a host; the broker is the only thing that
does (the ruling: broker, not proxy -- control stays engine-side).

Headers cross the broker only as clean wire text -- a fold or a control byte
never rides, either way -- the origin's headers reach the jail only by an
allowlist, and the body's frame is the one the broker itself read by.

One row per completed request lands in the broker log: time, route, status,
upstream bytes, and the usage tokens the stream itself reported.

usage:
  broker.py serve <sock-path> <origin-base> <credential> <log> [--max-body N]
  broker.py --selftest
exit: 0 served until killed / ok, 1 refused, 2 usage or VOID
"""
import hashlib
import hmac
import http.client
import json
import math
import os
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

MAX_BODY = 8 << 20          # a request past 8 MiB is a broken client
MAX_CONNS = 32              # cap concurrent client threads against worker floods
CLIENT_TIMEOUT = 60         # cap slowloris client request reads
ROUTES = ("/v1/messages", "/v1/responses")
# the anthropic wire the claude adapter speaks, and the responses wire the
# codex adapter speaks (its broker_contract: response.completed.usage)
IDLE = 900                  # a streamed answer may take minutes; the wire stays

_LOG = threading.Lock()
_SLOTS = threading.Semaphore(MAX_CONNS)


def _extract_usage(d):
    """Extract token usage across Anthropic (message_start nests under
    message.usage; message_delta carries top-level usage), OpenAI Responses
    (response.completed nests under response.usage), and non-streaming JSON."""
    if not isinstance(d, dict):
        return None
    u = (d.get("usage")
         or (d.get("message") or {}).get("usage")
         or (d.get("response") or {}).get("usage"))
    return u if isinstance(u, dict) else None


def _merge_usage(cur, nxt):
    if not isinstance(nxt, dict):
        return cur
    merged = dict(cur) if isinstance(cur, dict) else {}
    merged.update(nxt)
    return merged


# a usage count the ledger adds: no honest turn reports more, and a count the origin
# spelled as 1e400 or NaN is this ceiling -- over any cap, and finite wherever it is summed
USAGE_CEILING = 1 << 62


def _count(v):
    """A usage count as the ledger adds it. A finite number is itself, clamped to the
    ceiling (a larger one raised inside the cost, and killed the handler before its
    row); a non-finite one is the ceiling; anything that is not a number is 0."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return 0
    if isinstance(v, int):        # always finite, and isfinite() of a big one overflows
        return min(v, USAGE_CEILING)
    return min(int(v), USAGE_CEILING) if math.isfinite(v) else USAGE_CEILING


def _input_tokens_of(usage):
    if not isinstance(usage, dict):
        return 0
    return sum(_count(usage.get(k)) for k in (
        "input_tokens",
        "cache_read_input_tokens",
        "cache_creation_input_tokens"))


def _output_tokens_of(usage):
    if not isinstance(usage, dict):
        return 0
    return _count(usage.get("output_tokens"))


# Deterministic conservative per-1M-token USD table: (uncached_in, cache_read, cache_write, out)
MODEL_PRICING_PER_MTOK = (
    ("opus-4-5", (5.0, 0.50, 6.25, 25.0)),
    ("opus-4-6", (5.0, 0.50, 6.25, 25.0)),
    ("opus-4.5", (5.0, 0.50, 6.25, 25.0)),
    ("opus-4.6", (5.0, 0.50, 6.25, 25.0)),
    ("opus", (15.0, 1.50, 18.75, 75.0)),
    ("haiku", (1.0, 0.10, 1.25, 5.0)),
    ("sonnet", (3.0, 0.30, 3.75, 15.0)),
    ("claude", (3.0, 0.30, 3.75, 15.0)),
    ("gpt-5-mini", (1.10, 0.275, 1.10, 4.40)),
    ("gpt-4o-mini", (0.60, 0.15, 0.60, 2.40)),
    ("o4-mini", (1.10, 0.275, 1.10, 4.40)),
    ("o3-mini", (1.10, 0.275, 1.10, 4.40)),
    ("gpt-5", (2.50, 0.625, 2.50, 10.0)),
    ("codex", (2.50, 0.625, 2.50, 10.0)),
    ("o3", (2.50, 0.625, 2.50, 10.0)),
    ("o1", (15.0, 7.50, 15.0, 60.0)),
    ("glm-5.3-flash", (0.10, 0.025, 0.10, 0.40)),
    ("flash", (0.30, 0.075, 0.30, 1.20)),
    ("glm", (1.00, 0.25, 1.00, 4.00)),
)
FALLBACK_PRICING_PER_MTOK = (5.0, 0.50, 6.25, 25.0)


def _compute_cost_usd(model_name, usage):
    if not isinstance(usage, dict):
        return None
    m = str(model_name or "").lower()
    rates = FALLBACK_PRICING_PER_MTOK
    for needle, r_tuple in MODEL_PRICING_PER_MTOK:
        if needle in m:
            rates = r_tuple
            break
    p_in, p_cr, p_cw, p_out = rates
    raw_in = _count(usage.get("input_tokens"))
    cr = _count(usage.get("cache_read_input_tokens"))
    cw = _count(usage.get("cache_creation_input_tokens"))
    details = usage.get("input_tokens_details")
    if isinstance(details, dict) and isinstance(details.get("cached_tokens"), (int, float)):
        oai_cached = _count(details.get("cached_tokens"))
        cr = max(cr, oai_cached)
        uncached_in = max(0, raw_in - oai_cached)
    else:
        uncached_in = max(0, raw_in)
    out_tok = _output_tokens_of(usage)
    usd = (uncached_in * p_in + cr * p_cr + cw * p_cw + out_tok * p_out) / 1_000_000.0
    return round(max(0.0, usd), 6)


SEAT_TOKEN_3_RE = re.compile(r"^op-seat:([a-z0-9][a-z0-9._-]{0,63}):([0-9a-f]{16})$")
SEAT_TOKEN_4_RE = re.compile(r"^op-seat:([a-z0-9][a-z0-9._-]{0,63}):([a-z0-9][a-z0-9._-]{0,63}):([0-9a-f]{16})$")


def _verify_client_token(headers, seat_key):
    """Verify `op-seat:<seat>:<aid>:<mac>` or legacy `op-seat:<seat>:<mac>`.
    Returns (ok_bool, seat_or_none, attempt_or_none)."""
    if not seat_key:
        return True, None, None
    raw = headers.get("x-api-key") or ""
    if not raw:
        auth = headers.get("Authorization") or ""
        if auth.lower().startswith("bearer "):
            raw = auth[7:].strip()
    tok = raw.strip()
    m4 = SEAT_TOKEN_4_RE.fullmatch(tok)
    if m4:
        seat, aid, mac = m4.group(1), m4.group(2), m4.group(3)
        msg = f"{seat}:{aid}".encode("utf-8")
    else:
        m3 = SEAT_TOKEN_3_RE.fullmatch(tok)
        if not m3:
            return False, None, None
        seat, aid, mac = m3.group(1), None, m3.group(2)
        msg = seat.encode("utf-8")
    want = hmac.new(seat_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:16]
    if not hmac.compare_digest(want, mac):
        return False, None, None
    return True, seat, aid


def _verify_client_seat(headers, seat_key):
    ok_s, seat_s, _ = _verify_client_token(headers, seat_key)
    return ok_s, seat_s


# The wire's law for a header, both ways: clean text is a token name (RFC 9110
# tchar) and a value of HTAB and printable ASCII. http.client hands a folded value
# over with its CR or LF inside ("one\r\n two") and a NUL or any other control byte
# as-is, so "parsed" is not "clean".
HEADER_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
HEADER_VALUE_RE = re.compile(r"[\x20-\x7e\t]*")
# ...and the origin's headers reach the jail only by this allowlist: what a CLI
# reads back (the content type, its retry and rate-limit hints, a request id to
# quote). A second Server, Set-Cookie, Location and the framing headers the broker
# sets itself all stop here.
FORWARDED_HEADERS = ("content-type", "retry-after", "retry-after-ms",
                     "x-should-retry", "request-id", "x-request-id")
FORWARDED_HEADER_PREFIXES = ("anthropic-ratelimit-", "x-ratelimit-", "openai-")
# ...and so is the target the broker re-originates (the route it matched and the query
# as the client wrote it): printable ASCII, no space. http.client encodes the request
# line as ASCII and its UnicodeEncodeError is no HTTPException, so a byte above 0x7E
# in a query used to kill the handler -- no status, no row.
REQUEST_TARGET_RE = re.compile(r"[\x21-\x7e]*")


def clean_header(k, v):
    """True when both halves are clean wire text: no CR, LF, NUL or any other
    control byte, and a name a client's parser reads as one token."""
    return bool(HEADER_NAME_RE.fullmatch(k) and HEADER_VALUE_RE.fullmatch(v))


def forwarded_response_header(k, v):
    """True when an origin header may cross to the jail: clean, and on the
    allowlist."""
    lk = k.lower()
    return clean_header(k, v) and (lk in FORWARDED_HEADERS
                                   or lk.startswith(FORWARDED_HEADER_PREFIXES))


def final_response(resp):
    """The origin's final answer. An informational status is not one (http.client
    itself reads past a 100): read on for the status that is. A 103 from a gateway
    used to be the whole turn -- framed with no body, a row that said the turn was
    done, and a connection then waiting on the client."""
    while 100 <= resp.status < 200:
        resp.headers = None        # begin()'s own mark for "not read yet"
        resp.begin()
    return resp


def origin_coded(resp):
    """True when the origin coded its body. The broker asks for identity and reads the
    body to meter it: a coded body would reach the jail undecodable and the ledger
    unmetered, so it is refused instead. A coding of identity is none."""
    codings = (resp.getheader("Content-Encoding") or "").split(",")
    return any(tok.strip().lower() not in ("", "identity") for tok in codings)


def _ledger_json(v):
    """The row is strict JSON: a non-finite number in what the origin reported (a
    usage count spelled 1e400 or NaN) is written as null, never as Infinity or NaN."""
    if isinstance(v, float) and not math.isfinite(v):
        return None
    if isinstance(v, dict):
        return {k: _ledger_json(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_ledger_json(x) for x in v]
    return v


def log_row(path, log, **kv):
    for opt_k in ("seat", "attempt", "model", "cost_usd", "client_gone"):
        if kv.get(opt_k) is None:
            kv.pop(opt_k, None)
    if isinstance(kv.get("usage"), dict):
        kv["usage"] = _ledger_json(kv["usage"])
    row = {"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "route": path, **kv}
    with _LOG:
        with open(log, "a", encoding="ascii", errors="replace") as f:
            f.write(json.dumps(row, ensure_ascii=True) + "\n")


def rows_of(logf):
    """The rows the broker has written to a log, a half-written last line aside."""
    rows = []
    for ln in open(logf).read().splitlines():
        try:
            rows.append(json.loads(ln))
        except ValueError:
            pass
    return rows


def rows_after(logf, n, wait=3.0):
    """The rows that landed after the n-th, as soon as they exist. A handler writes
    its row just after the client's last byte, so an arm that reads the ledger the
    moment a response arrives races it: this returns on the row, and waits the whole
    `wait` only for an arm that never gets one, which is failing anyway."""
    deadline = time.monotonic() + wait
    while True:
        rows = rows_of(logf)
        if len(rows) > n or time.monotonic() >= deadline:
            return rows[n:]
        time.sleep(0.005)


class UnixHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_UNIX

    def server_bind(self):
        sock = self.server_address
        if os.path.lexists(sock):
            os.unlink(sock)  # a stale socket from a killed run never blocks
        old = os.umask(0o177)
        try:
            super().server_bind()
        finally:
            os.umask(old)    # the socket answers only its own user


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = CLIENT_TIMEOUT
    origin = ("", "", "")   # (host, base-path, credential) set by serve()

    def log_message(self, *a):
        pass

    def handle(self):
        # Acquire concurrency slot BEFORE reading request headers so pre-header
        # slowloris connections cannot spawn unbounded threads past MAX_CONNS.
        if not _SLOTS.acquire(blocking=False):
            try:
                body = json.dumps({"error": "the broker concurrency ceiling is reached"}).encode()
                self.connection.settimeout(5)
                self.connection.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Connection: close\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode()
                    + body)
            except OSError:
                pass
            return
        try:
            super().handle()
        finally:
            _SLOTS.release()

    def _refuse(self, code, why):
        body = json.dumps({"error": why}).encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            self.close_connection = True
        return None

    def do_POST(self):
        try:
            self._handle_post()
        finally:
            try:
                self.connection.settimeout(CLIENT_TIMEOUT)
            except OSError:
                pass

    def _handle_post(self):
        self.connection.settimeout(CLIENT_TIMEOUT)
        path = self.path.split("?")[0]
        if path not in ROUTES:  # exact: a suffix trick admitted traversal shapes
            self._refuse(404, "the broker serves the engine's routes only")
            log_row(path, self.server.log, status=404)
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._refuse(400, "invalid Content-Length")
            log_row(path, self.server.log, status=400)
            return
        if n <= 0 or n > self.server.max_body:
            self._refuse(413 if n > 0 else 400, "the broker carries real turns, not dumps")
            log_row(path, self.server.log, status=413 if n > 0 else 400)
            return
        try:
            body = self.rfile.read(n)
        except OSError:
            self._refuse(408, "client body timed out")
            log_row(path, self.server.log, status=408)
            return
        # the target the origin will be asked for is clean wire text (checked once the
        # body is read, so the connection stays in step)
        if not REQUEST_TARGET_RE.fullmatch(self.path):
            self._refuse(400, "the broker carries a clean target only")
            log_row(path, self.server.log, status=400)
            return
        self.connection.settimeout(IDLE)
        seat_ok, client_seat, client_attempt = _verify_client_token(
            self.headers, getattr(self.server, "seat_key", ""))
        if not seat_ok:
            self._refuse(401, "invalid or missing broker seat token")
            log_row(path, self.server.log, status=401)
            return
        req_model = ""
        try:
            req_doc = json.loads(body.decode("utf-8", "replace"))
            if isinstance(req_doc, dict) and isinstance(req_doc.get("model"), str):
                req_model = req_doc["model"][:128]
        except ValueError:
            req_model = ""
        cap = getattr(self.server, "turn_cap", 0)
        out_cap = getattr(self.server, "turn_output_cap", 0)
        usd_cap = getattr(self.server, "turn_usd_cap", 0.0)
        cap_scope = client_attempt or client_seat
        prev_in, prev_out, prev_usd = (0, 0, 0.0)
        if cap_scope:
            prev_in, prev_out, prev_usd = self.server.get_totals(cap_scope)
            if (cap and prev_in >= cap) or (out_cap and prev_out >= out_cap) or (usd_cap > 0 and prev_usd >= usd_cap):
                self._refuse(429, "attempt cumulative ceiling exceeded")
                log_row(path, self.server.log, status=429, out_bytes=0,
                        capped=True, seat=client_seat, attempt=client_attempt,
                        model=req_model or None, cost_usd=0.0)
                return
        up_entry = self.server.select_upstream(path, req_model)
        if up_entry is None:
            self._refuse(502, "no upstream configured for route/model")
            log_row(path, self.server.log, status=502, seat=client_seat,
                    attempt=client_attempt, model=req_model or None)
            return
        host, base, cred, scheme = up_entry
        # strip the client's authorization (both Bearer and mixed-case x-api-key)
        # and Accept-Encoding (compressed upstream bodies would blind SSE/JSON
        # usage metering and turn-cap enforcement)
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("authorization", "x-api-key",
                                        "accept-encoding", "proxy-authorization",
                                        "host", "content-length",
                                        "connection", "transfer-encoding")}
        # a client header carrying a fold or a control byte is a smuggling shape,
        # not a turn: the origin never sees it
        if not all(clean_header(k, v) for k, v in headers.items()):
            self._refuse(400, "the broker carries clean headers only")
            log_row(path, self.server.log, status=400)
            return
        # BOTH spellings: the anthropic wire's own header is x-api-key (what
        # claude sends; some origins' edges REQUIRE it and 404 Bearer-only),
        # and Bearer rides along for the origins that prefer it
        headers["Authorization"] = f"Bearer {cred}"
        headers["x-api-key"] = cred
        headers["Accept-Encoding"] = "identity"
        headers["Content-Length"] = str(len(body))
        # the provider's session header is the BROKER's, never the client's: whatever
        # spelling the client sent is dropped, and the id names this conversation -- the
        # attempt when its token names one, the seat alone, else anon
        session_header = getattr(self.server, "session_header", "")
        if session_header:
            sess_id = (f"operator:{client_attempt}" if client_attempt
                       else f"operator:{client_seat}" if client_seat
                       else "operator:anon")
            headers = {k: v for k, v in headers.items()
                       if k.lower() != session_header.lower()}
            headers[session_header] = sess_id
        # ...and so is the user agent: the broker names itself, never the client
        user_agent = getattr(self.server, "user_agent", "")
        if user_agent:
            headers = {k: v for k, v in headers.items() if k.lower() != "user-agent"}
            headers["User-Agent"] = user_agent
        try:
            up = (http.client.HTTPSConnection if scheme == "https"
                  else http.client.HTTPConnection)(host, timeout=IDLE)
            up.request("POST", base + path + ("?" + self.path.split("?")[1]
                                              if "?" in self.path else ""),
                       body=body, headers=headers)
            resp = final_response(up.getresponse())
        except (OSError, http.client.HTTPException) as e:
            self._refuse(502, f"the origin refused: {type(e).__name__}")
            log_row(path, self.server.log, status=502, seat=client_seat,
                    attempt=client_attempt, model=req_model or None)
            return
        if origin_coded(resp):
            # the body the broker cannot read is not relayed: the jail would get bytes
            # it cannot decode and the ledger a turn with no usage
            up.close()
            self._refuse(502, "the origin coded its answer; the broker reads it plain")
            log_row(path, self.server.log, status=502, seat=client_seat,
                    attempt=client_attempt, model=req_model or None)
            return
        ctype = (resp.getheader("Content-Type") or "").lower()
        is_json = "application/json" in ctype and "text/event-stream" not in ctype
        sent = 0
        usage = None
        capped = False
        client_gone = False
        if is_json:
            # Non-streaming JSON response (stream: false): buffer up to max_body
            # so usage metering and turn_cap apply identically to SSE turns.
            try:
                raw = resp.read(self.server.max_body + 1)
            except (OSError, http.client.HTTPException) as e:
                up.close()
                self._refuse(502, f"origin JSON read failed: {type(e).__name__}")
                log_row(path, self.server.log, status=502, out_bytes=0,
                        seat=client_seat, attempt=client_attempt, model=req_model or None)
                return
            up.close()
            if len(raw) > self.server.max_body:
                self._refuse(502, "origin JSON response exceeds broker cap")
                log_row(path, self.server.log, status=502, out_bytes=0,
                        seat=client_seat, attempt=client_attempt, model=req_model or None)
                return
            if resp.length:  # http.client leaves what never arrived on length
                # the origin closed short of the length it announced: what arrived is
                # not the answer, though http.client hands it over without a word
                self._refuse(502, "origin JSON response cut short")
                log_row(path, self.server.log, status=502, out_bytes=0,
                        seat=client_seat, attempt=client_attempt, model=req_model or None)
                return
            try:
                jdoc = json.loads(raw.decode("utf-8", "replace"))
                if not req_model and isinstance(jdoc, dict) and isinstance(jdoc.get("model"), str):
                    req_model = jdoc["model"][:128]
                u = _extract_usage(jdoc)
                if isinstance(u, dict):
                    usage = u
            except ValueError:
                pass
            cost_usd = _compute_cost_usd(req_model, usage)
            if isinstance(usage, dict):
                cur_in = _input_tokens_of(usage)
                cur_out = _output_tokens_of(usage)
                cur_usd = cost_usd or 0.0
                if cap_scope:
                    self.server.add_totals(cap_scope, cur_in, cur_out, cur_usd)
                if (cap and (prev_in + cur_in) > cap) \
                        or (out_cap and (prev_out + cur_out) > out_cap) \
                        or (usd_cap > 0 and (prev_usd + cur_usd) > usd_cap):
                    capped = True
            if capped:
                log_row(path, self.server.log, status=429, out_bytes=0,
                        usage=usage, capped=True, seat=client_seat,
                        attempt=client_attempt, model=req_model or None,
                        cost_usd=cost_usd)
                self._refuse(429, "turn ceiling exceeded")
                return
            # Log BEFORE writing to the client so an early client disconnect
            # never drops a billed JSON turn row.
            try:
                self.send_response(resp.status)
                for k, v in resp.getheaders():
                    if forwarded_response_header(k, v):
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except OSError:
                client_gone = True
                self.close_connection = True
            log_row(path, self.server.log, status=resp.status, out_bytes=0 if client_gone else len(raw),
                    usage=usage, capped=None,
                    client_gone=True if client_gone else None,
                    seat=client_seat, attempt=client_attempt,
                    model=req_model or None, cost_usd=cost_usd)
            return
        # the frame the client gets is the frame http.client itself reads by -- its
        # chunked flag and the ONE length it honors -- never the origin's header text:
        # text forwarded as-is can differ from the bytes that follow (a second, a padded
        # or a signed Content-Length), and the surplus would stand in front of the
        # client as a response of its own
        chunked = resp.chunked
        length = resp.length
        try:
            try:
                self.send_response(resp.status)
                for k, v in resp.getheaders():
                    if forwarded_response_header(k, v):
                        self.send_header(k, v)
                if chunked:
                    self.send_header("Transfer-Encoding", "chunked")
                elif length is not None:
                    # the origin framed it with a length: the client gets the same
                    # frame, or it would wait on the wire for a body that already ended
                    self.send_header("Content-Length", str(length))
                else:
                    # the origin framed its body by closing: the client gets that frame
                    self.send_header("Connection", "close")
                self.end_headers()
            except OSError:
                client_gone = True
                self.close_connection = True
                if getattr(up, "sock", None) is not None:
                    try:
                        up.sock.settimeout(1.0)
                    except OSError:
                        pass
            tail = b""   # incomplete trailing SSE line carried across chunks (never frozen at 64 KiB)
            read_fn = getattr(resp, "read1", resp.read)
            drain_deadline = (time.monotonic() + 1.0) if client_gone else None
            origin_intact = True   # false once a read from the origin failed: what the
            # client has is not the whole answer, and must not end as if it were
            while True:
                if drain_deadline is not None and time.monotonic() >= drain_deadline:
                    break
                try:
                    data = read_fn(16384)
                except (OSError, http.client.HTTPException):
                    self.close_connection = True
                    origin_intact = False
                    break
                if not data:
                    break
                # incremental SSE line scan over the ENTIRE stream (even past 64 KiB):
                # the last usage-bearing event merges totals, while early message_start
                # cuts mid-stream the instant turn_cap is crossed.
                buf = tail + data
                lines = buf.split(b"\n")
                tail = lines.pop()
                if len(tail) > 1 << 20:
                    tail = tail[-(1 << 20):]
                if b'"usage"' in buf:
                    for ln in lines:
                        if b'"usage"' in ln and b"data:" in ln \
                                and (b"message_delta" in ln or b"message_start" in ln
                                     or b"response.completed" in ln):
                            try:
                                d = json.loads(ln.split(b"data:", 1)[1].strip())
                                if not req_model and isinstance(d, dict):
                                    rm_c = (d.get("model")
                                            or (d.get("message") or {}).get("model")
                                            or (d.get("response") or {}).get("model"))
                                    if isinstance(rm_c, str):
                                        req_model = rm_c[:128]
                                u = _extract_usage(d)
                                if isinstance(u, dict):
                                    usage = _merge_usage(usage, u)
                                    if cap and sum([
                                            prev_in,
                                            *(_count(usage.get(k)) for k in (
                                                "input_tokens",
                                                "cache_read_input_tokens",
                                                "cache_creation_input_tokens"))
                                    ]) > cap:
                                        # the turn's context crossed the
                                        # ceiling: CUT the stream here -- the
                                        # triggering chunk never reaches the
                                        # client, the turn fails, the row says
                                        # so (a clip would lie about what the
                                        # model sent)
                                        capped = True
                                        break
                                    if out_cap and (prev_out + _output_tokens_of(usage)) > out_cap:
                                        capped = True
                                        break
                                    if usd_cap > 0 and (prev_usd + (_compute_cost_usd(req_model, usage) or 0.0)) > usd_cap:
                                        capped = True
                                        break
                            except (ValueError, IndexError, AttributeError):
                                pass
                if capped:
                    break
                if not client_gone:
                    try:
                        if chunked:
                            self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
                        else:
                            self.wfile.write(data)
                        sent += len(data)
                    except OSError:
                        client_gone = True
                        self.close_connection = True
                        drain_deadline = time.monotonic() + 1.0
                        if getattr(up, "sock", None) is not None:
                            try:
                                up.sock.settimeout(1.0)
                            except OSError:
                                pass
            if not capped and tail and b'"usage"' in tail and b"data:" in tail \
                    and (b"message_delta" in tail or b"message_start" in tail
                         or b"response.completed" in tail):
                try:
                    dt = json.loads(tail.split(b"data:", 1)[1].strip())
                    if not req_model and isinstance(dt, dict):
                        rm_t = (dt.get("model")
                                or (dt.get("message") or {}).get("model")
                                or (dt.get("response") or {}).get("model"))
                        if isinstance(rm_t, str):
                            req_model = rm_t[:128]
                    u = _extract_usage(dt)
                    if isinstance(u, dict):
                        usage = _merge_usage(usage, u)
                        if cap and (prev_in + _input_tokens_of(usage)) > cap:
                            capped = True
                        if out_cap and (prev_out + _output_tokens_of(usage)) > out_cap:
                            capped = True
                        if usd_cap > 0 and (prev_usd + (_compute_cost_usd(req_model, usage) or 0.0)) > usd_cap:
                            capped = True
                except (ValueError, IndexError, AttributeError):
                    pass
            # the broker's own last chunk ends only a body the origin finished: on one
            # it cut short, a finished-looking frame would carry half an answer
            if chunked and not capped and not client_gone and origin_intact:
                try:
                    self.wfile.write(b"0\r\n\r\n")
                except OSError:
                    client_gone = True
                    self.close_connection = True
        finally:
            try:
                up.close()
            except Exception:
                pass
            cost_usd = _compute_cost_usd(req_model, usage)
            if isinstance(usage, dict) and cap_scope:
                self.server.add_totals(cap_scope, _input_tokens_of(usage),
                                       _output_tokens_of(usage), cost_usd or 0.0)
            if capped or client_gone:
                # a hard abort: the connection ends mid-body, the client's read
                # fails, and the turn reports failure -- exactly the escalation
                # the ceiling exists to force
                self.close_connection = True
            elif resp.length:
                # the origin closed short of the length the client was told: the
                # connection ends here, rather than leaving the client waiting
                self.close_connection = True
            log_row(path, self.server.log, status=resp.status, out_bytes=sent,
                    usage=usage, capped=True if capped else None,
                    client_gone=True if client_gone else None,
                    seat=client_seat, attempt=client_attempt,
                    model=req_model or None, cost_usd=cost_usd)


def _parse_origin_pair(origin_base, credential):
    parsed = urlsplit(origin_base)
    scheme = parsed.scheme if parsed.scheme in ("https", "http") else None
    if scheme is None or not parsed.netloc or not parsed.hostname:
        print("broker: VOID, the origin must name a scheme", file=sys.stderr)
        return None
    host = parsed.netloc
    if scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        print("broker: VOID, a non-loopback origin must be https", file=sys.stderr)
        return None
    base = parsed.path or ""
    if credential == "-":
        credential = os.environ.get("OPERATOR_BROKER_CREDENTIAL", "")
        if not credential:
            print("broker: VOID, credential '-' requires OPERATOR_BROKER_CREDENTIAL",
                  file=sys.stderr)
            return None
    elif credential.startswith("env:"):
        var = credential[4:]
        credential = os.environ.get(var, "")
        if not credential:
            print(f"broker: VOID, env var {var!r} is empty", file=sys.stderr)
            return None
    elif not credential:
        print("broker: VOID, upstream credential cannot be empty", file=sys.stderr)
        return None
    return (host, base, credential, scheme)


def serve(sock, origin_base, credential, log, max_body=MAX_BODY, turn_cap=0,
          turn_output_cap=0, turn_usd_cap=0.0, upstreams=None):
    """origin_base like https://api.example.com/api/anthropic (or '-' when
    --upstream entries provide the provider table). Supports cumulative per-attempt
    input/output/USD ceilings and route+model multi-provider upstream selection."""
    # the provider's session header (a name) and the broker's own user agent (one clean
    # line): both off unless set, and a value that is not clean wire text refuses here,
    # before a socket exists, in the form of the other bad arguments
    session_header = os.environ.get("OPERATOR_BROKER_SESSION_HEADER")
    user_agent = os.environ.get("OPERATOR_BROKER_USER_AGENT")
    if session_header is not None and not clean_header(session_header, ""):
        print("broker: VOID, OPERATOR_BROKER_SESSION_HEADER must be a header name",
              file=sys.stderr)
        return 2
    if user_agent is not None and (not user_agent
                                   or not clean_header("User-Agent", user_agent)):
        print("broker: VOID, OPERATOR_BROKER_USER_AGENT must be one clean line",
              file=sys.stderr)
        return 2
    default_up = None
    if origin_base != "-":
        default_up = _parse_origin_pair(origin_base, credential)
        if default_up is None:
            return 2
    up_map = {}
    for prov, (ob, cr) in (upstreams or {}).items():
        if prov not in ("anthropic", "openai", "zai"):
            print(f"broker: VOID, unknown upstream provider {prov!r}", file=sys.stderr)
            return 2
        parsed_up = _parse_origin_pair(ob, cr)
        if parsed_up is None:
            return 2
        up_map[prov] = parsed_up
    if default_up is None and not up_map:
        print("broker: VOID, specify <origin-base> or at least one --upstream", file=sys.stderr)
        return 2
    d = os.path.dirname(sock)
    if d and not os.path.isdir(d):
        print(f"broker: VOID, no dir {d} for the socket", file=sys.stderr)
        return 2
    Handler.origin = default_up or next(iter(up_map.values()))
    srv = UnixHTTPServer(sock, Handler)
    srv.log, srv.max_body, srv.turn_cap = log, max_body, int(turn_cap or 0)
    srv.turn_output_cap = int(turn_output_cap or 0)
    srv.turn_usd_cap = float(turn_usd_cap or 0.0)
    srv.seat_key = os.environ.get("OPERATOR_BROKER_SEAT_KEY", "")
    srv.session_header = session_header or ""
    srv.user_agent = user_agent or ""
    srv._totals_lock = threading.Lock()
    srv._totals = {}

    def _get_totals(scope):
        with srv._totals_lock:
            rec = srv._totals.get(scope) or (0, 0, 0.0)
            return rec

    def _add_totals(scope, d_in, d_out, d_usd):
        with srv._totals_lock:
            p_in, p_out, p_usd = srv._totals.get(scope) or (0, 0, 0.0)
            srv._totals[scope] = (p_in + int(d_in), p_out + int(d_out), p_usd + float(d_usd))

    def _select_upstream(route_path, model_s):
        ml = (model_s or "").lower()
        if route_path == "/v1/responses":
            return up_map.get("openai") or default_up
        if route_path == "/v1/messages":
            if "glm" in ml:
                return up_map.get("zai") or default_up
            return up_map.get("anthropic") or default_up
        return default_up

    srv.get_totals = _get_totals
    srv.add_totals = _add_totals
    srv.select_upstream = _select_upstream
    print(sock, flush=True)
    srv.serve_forever()
    return 0


def selftest():
    """The broker re-originates one scripted turn against a loopback origin,
    refuses the routes it doesn't serve, and never forwards the client's own
    authorization. The origin is upstream.py speaking the anthropic wire."""
    import subprocess
    import tempfile
    import shutil
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 4 << 30)
                       if resource.getrlimit(resource.RLIMIT_AS)[1] in (-1,) or
                       resource.getrlimit(resource.RLIMIT_AS)[1] >= 4 << 30
                       else resource.getrlimit(resource.RLIMIT_AS))
    ok, bad = [0], [0]

    def check(cond, label):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {label}", file=sys.stderr)

    here = os.path.dirname(os.path.abspath(__file__))
    upstream = os.path.join(here, "upstream.py")
    broker = os.path.abspath(__file__)
    T = tempfile.mkdtemp(prefix="broker-st.")
    try:
        # a loopback origin speaking the anthropic SSE wire (staging face:
        # loopback http is the one plain scheme the broker accepts)
        origin_srv = os.path.join(T, "origin.py")
        with open(origin_srv, "w") as f:
            f.write(
                "import json, ssl, sys, threading\n"
                "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
                "seen = []\n"
                "class H(BaseHTTPRequestHandler):\n"
                "    protocol_version = 'HTTP/1.1'\n"
                "    def log_message(self, *a): pass\n"
                "    def do_POST(self):\n"
                "        n = int(self.headers.get('Content-Length') or 0)\n"
                "        body = self.rfile.read(n)\n"
                "        seen.append((self.path, dict(self.headers), body))\n"
                "        auth = self.headers.get('Authorization', '')\n"
                "        xak = self.headers.get('x-api-key', '')\n"
                "        if auth != 'Bearer engine-secret' or xak != 'engine-secret':\n"
                "            self.send_response(401); self.send_header('Content-Length','0')\n"
                "            self.end_headers(); return\n"
                "        if self.path.split('?')[0].endswith('/v1/messages'):\n"
                "            data = ('data: ' + json.dumps({'type':'message_delta',"
                "'delta':{},'usage':{'input_tokens':7,'output_tokens':3}}) + chr(10) + chr(10)).encode()\n"
                "            self.send_response(200)\n"
                "            self.send_header('Content-Type','text/event-stream')\n"
                "            self.send_header('Content-Length', str(len(data)))\n"
                "            self.end_headers(); self.wfile.write(data)\n"
                "        else:\n"
                "            self.send_response(404); self.send_header('Content-Length','0')\n"
                "            self.end_headers()\n"
                "srv = HTTPServer(('127.0.0.1', 0), H)\n"
                "print(srv.server_address[1], flush=True)\n"
                "srv.serve_forever()\n")
        p_org = subprocess.Popen([sys.executable, origin_srv],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        port = int(p_org.stdout.readline().strip())
        # the origin is plain http on loopback; the broker demands https, so the
        # selftest rides the https law through a local shim: the broker's origin
        # parse takes https only -- for the test we run the REAL https shape by
        # pointing at the loopback with a scheme the broker accepts. The broker
        # is engine-side; the origin in production is a real https host. Here we
        # verify the RE-ORIGINATION, not TLS itself: run the broker's handler
        # against the loopback by overriding the connection class for the test.
        sock = os.path.join(T, "b.sock")
        logf = os.path.join(T, "b.jsonl")
        p_br = subprocess.Popen([sys.executable, broker, "serve", sock,
                                 f"http://127.0.0.1:{port}/api/anthropic",
                                 "engine-secret", logf],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        sock_out = p_br.stdout.readline().strip().decode()
        check(sock_out == sock, f"A the broker binds its socket: {sock_out!r}")
        import http.client as _hc

        class Unix(_hc.HTTPConnection):
            def __init__(self):
                super().__init__("localhost")

            def connect(self):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(sock)
                self.sock = s

        # a real turn: the client carries a WRONG token; the broker's own must win
        c = Unix()
        c.request("POST", "/v1/messages?beta=true",
                  body=json.dumps({"model": "m", "messages": []}),
                  headers={"Authorization": "Bearer client-guess",
                           "Content-Type": "application/json"})
        r = c.getresponse()
        data = r.read()
        check(r.status == 200, f"B the turn forwards: {r.status}")
        check(b"message_delta" in data, f"B the SSE streams back: {data[:60]!r}")
        import time as _t
        _t.sleep(0.3)  # the handler's log row lands just after the client's read
        rows = [json.loads(x) for x in open(logf)]
        check(rows and rows[0]["status"] == 200 and
              rows[0].get("usage") == {"input_tokens": 7, "output_tokens": 3},
              f"C the log row carries the stream's own usage: {rows}")
        # F a stream that splits the usage line across chunk boundaries still
        # logs its usage (the walk's one null row: the line straddled a read)
        import socket as _s
        origin2 = os.path.join(T, "origin2.py")
        with open(origin2, "w") as f:
            f.write(
                "import json, socket, threading\n"
                "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
                "class H(BaseHTTPRequestHandler):\n"
                "    protocol_version = 'HTTP/1.1'\n"
                "    def log_message(self, *a): pass\n"
                "    def do_POST(self):\n"
                "        n = int(self.headers.get('Content-Length') or 0)\n"
                "        self.rfile.read(n)\n"
                "        if not self.path.split('?')[0].endswith('/v1/messages'):\n"
                "            self.send_response(404); self.send_header('Content-Length','0')\n"
                "            self.end_headers(); return\n"
                "        line = (b'data: ' + json.dumps({'type':'message_delta',"
                "'delta':{},'usage':{'input_tokens':11,'output_tokens':5}}).encode()"
                " + b'\\n\\n')\n"
                "        self.send_response(200)\n"
                "        self.send_header('Content-Type','text/event-stream')\n"
                "        self.send_header('Content-Length', str(len(line)))\n"
                "        self.end_headers()\n"
                "        self.wfile.write(line[:20]); self.wfile.flush()\n"  # split mid-JSON
                "        import time as _t; _t.sleep(0.05)\n"
                "        self.wfile.write(line[20:]); self.wfile.flush()\n"
                "srv = HTTPServer(('127.0.0.1', 0), H)\n"
                "print(srv.server_address[1], flush=True)\n"
                "srv.serve_forever()\n")
        p_o2 = subprocess.Popen([sys.executable, origin2], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
        port2 = int(p_o2.stdout.readline().strip())
        sock2 = os.path.join(T, "b2.sock"); log2 = os.path.join(T, "b2.jsonl")
        p_b2 = subprocess.Popen([sys.executable, broker, "serve", sock2,
                                 f"http://127.0.0.1:{port2}/api/anthropic",
                                 "engine-secret", log2],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        p_b2.stdout.readline()

        class Unix2(_hc.HTTPConnection):
            def __init__(self):
                super().__init__("localhost")

            def connect(self):
                sk = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
                sk.connect(sock2)
                self.sock = sk
        c4 = Unix2()
        c4.request("POST", "/v1/messages", body="{}",
                   headers={"Content-Type": "application/json"})
        r4 = c4.getresponse()
        r4.read()
        time.sleep(0.3)
        rows2 = [json.loads(x) for x in open(log2)]
        check(rows2 and rows2[0].get("usage") == {"input_tokens": 11, "output_tokens": 5},
              f"F a straddled usage line still lands: {rows2}")
        p_b2.terminate(); p_o2.terminate(); p_b2.wait(timeout=10); p_o2.wait(timeout=10)
        # G the RESPONSES wire: codex speaks it; the usage rides NESTED in
        # response.completed's response object, and the route serves it
        origin3 = os.path.join(T, "origin3.py")
        with open(origin3, "w") as f:
            f.write(
                "import json\n"
                "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
                "class H(BaseHTTPRequestHandler):\n"
                "    protocol_version = 'HTTP/1.1'\n"
                "    def log_message(self, *a): pass\n"
                "    def do_POST(self):\n"
                "        n = int(self.headers.get('Content-Length') or 0)\n"
                "        self.rfile.read(n)\n"
                "        if not self.path.split('?')[0].endswith('/v1/responses'):\n"
                "            self.send_response(404); "
                "self.send_header('Content-Length','0')\n"
                "            self.end_headers(); return\n"
                "        line = (b'data: ' + json.dumps({'type':'response.completed',"
                "'response':{'usage':{'input_tokens':21,'output_tokens':9,"
                "'total_tokens':30}}}).encode() + b'\\n\\n')\n"
                "        self.send_response(200)\n"
                "        self.send_header('Content-Type','text/event-stream')\n"
                "        self.send_header('Content-Length', str(len(line)))\n"
                "        self.end_headers()\n"
                "        self.wfile.write(line)\n"
                "srv = HTTPServer(('127.0.0.1', 0), H)\n"
                "print(srv.server_address[1], flush=True)\n"
                "srv.serve_forever()\n")
        p_o3 = subprocess.Popen([sys.executable, origin3], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
        port3 = int(p_o3.stdout.readline().strip())
        sock3 = os.path.join(T, "b3.sock"); log3 = os.path.join(T, "b3.jsonl")
        p_b3 = subprocess.Popen([sys.executable, broker, "serve", sock3,
                                 f"http://127.0.0.1:{port3}", "engine-secret",
                                 log3],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        p_b3.stdout.readline()

        class Unix3(_hc.HTTPConnection):
            def __init__(self):
                super().__init__("localhost")

            def connect(self):
                sk = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
                sk.connect(sock3)
                self.sock = sk
        c5 = Unix3()
        c5.request("POST", "/v1/responses", body=json.dumps({"model": "m"}),
                   headers={"Authorization": "Bearer client-guess",
                            "Content-Type": "application/json"})
        r5 = c5.getresponse()
        data5 = r5.read()
        check(r5.status == 200 and b"response.completed" in data5,
              f"G the responses wire forwards: {r5.status} {data5[:60]!r}")
        time.sleep(0.3)
        rows3 = [json.loads(x) for x in open(log3)]
        check(rows3 and rows3[0].get("usage") ==
              {"input_tokens": 21, "output_tokens": 9, "total_tokens": 30},
              f"G the nested usage lands in the row: {rows3}")
        p_b3.terminate(); p_o3.terminate(); p_b3.wait(timeout=10); p_o3.wait(timeout=10)
        # H the turn cap: a wire that reports its usage EARLY is cut mid-stream
        # the moment the input ceiling (fresh + cache-read) is crossed -- the
        # tail never reaches the client and the row records capped; the same
        # stream under a higher cap flows whole
        origin_h = os.path.join(T, "origin_h.py")
        with open(origin_h, "w") as f:
            f.write(
                "import json\n"
                "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
                "class H(BaseHTTPRequestHandler):\n"
                "    protocol_version = 'HTTP/1.1'\n"
                "    def log_message(self, *a): pass\n"
                "    def do_POST(self):\n"
                "        n = int(self.headers.get('Content-Length') or 0)\n"
                "        self.rfile.read(n)\n"
                "        ev1 = b'data: ' + json.dumps({'type':'message_start','usage':"
                "{'input_tokens': 900, 'cache_read_input_tokens': 100}}).encode() + b'\\n\\n'\n"
                "        ev2 = b'data: ' + json.dumps({'type':'message_delta','delta':{}})"
                ".encode() + b'\\n\\n'\n"
                "        body = ev1 + ev2\n"
                "        self.send_response(200)\n"
                "        self.send_header('Content-Type', 'text/event-stream')\n"
                "        self.send_header('Content-Length', str(len(body)))\n"
                "        self.end_headers()\n"
                "        self.wfile.write(body)\n"
                "srv = HTTPServer(('127.0.0.1', 0), H)\n"
                "print(srv.server_address[1], flush=True)\n"
                "srv.serve_forever()\n")
        p_oh = subprocess.Popen([sys.executable, origin_h], stdout=subprocess.PIPE)
        port_h = int(p_oh.stdout.readline().strip())
        for cap_v, want_tail, want_capped in ((50, False, True), (5000, True, False)):
            sock_h = os.path.join(T, f"bh{cap_v}.sock")
            log_h = os.path.join(T, f"bh{cap_v}.jsonl")
            p_bh = subprocess.Popen([sys.executable, broker, "serve", sock_h,
                                     f"http://127.0.0.1:{port_h}", "engine-secret",
                                     log_h, "--turn-input-cap", str(cap_v)],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            p_bh.stdout.readline()

            class UnixH(_hc.HTTPConnection):
                def __init__(self):
                    super().__init__("localhost")

                def connect(self):
                    sk = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
                    sk.connect(sock_h)
                    self.sock = sk
            ch = UnixH()
            ch.request("POST", "/v1/messages", body="{}",
                       headers={"Content-Type": "application/json"})
            rh = ch.getresponse()
            try:
                data_h = rh.read()
            except (_hc.IncompleteRead, OSError):
                data_h = b""
            time.sleep(0.3)
            rows_h = [json.loads(x) for x in open(log_h)]
            check((b"message_delta" in data_h) == want_tail
                  and bool(rows_h[0].get("capped")) == want_capped,
                  f"H the turn cap cuts at the ceiling (cap={cap_v}): "
                  f"tail={want_tail} rows={rows_h}")
            p_bh.terminate(); p_bh.wait(timeout=10)
        p_oh.terminate(); p_oh.wait(timeout=10)
        # H2 real Anthropic nested message.usage + usage past 64 KiB + non-streaming JSON
        origin_h2 = os.path.join(T, "origin_h2.py")
        with open(origin_h2, "w") as f:
            f.write(
                "import json\n"
                "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
                "class H(BaseHTTPRequestHandler):\n"
                "    protocol_version = 'HTTP/1.1'\n"
                "    def log_message(self, *a): pass\n"
                "    def do_POST(self):\n"
                "        n = int(self.headers.get('Content-Length') or 0)\n"
                "        req = json.loads(self.rfile.read(n).decode() or '{}')\n"
                "        mode = req.get('mode', 'nested')\n"
                "        if mode == 'inf':\n"
                "            body = b'data: {\"type\":\"message_start\",\"usage\":{\"input_tokens\":1e400}}\\n\\n'"
                " + b'data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"TAIL\"}}\\n\\n'\n"
                "            self.send_response(200)\n"
                "            self.send_header('Content-Type','text/event-stream')\n"
                "            self.send_header('Content-Length', str(len(body)))\n"
                "            self.end_headers(); self.wfile.write(body); return\n"
                "        if mode == 'json':\n"
                "            body = json.dumps({'id':'m1','usage':{'input_tokens':800,'output_tokens':12}}).encode()\n"
                "            self.send_response(200)\n"
                "            self.send_header('Content-Type', 'application/json')\n"
                "            self.send_header('Content-Length', str(len(body)))\n"
                "            self.end_headers(); self.wfile.write(body); return\n"
                "        if mode == 'json_big':\n"
                "            body = b'{\"pad\":\"' + b'A' * 2048 + b'\",\"usage\":{\"input_tokens\":999}}'\n"
                "            self.send_response(200)\n"
                "            self.send_header('Content-Type', 'application/json')\n"
                "            self.send_header('Content-Length', str(len(body)))\n"
                "            self.end_headers(); self.wfile.write(body); return\n"
                "        if mode == 'big':\n"
                "            pad = b'data: ' + json.dumps({'type':'content_block_delta','text':'x'*70000}).encode() + b'\\n\\n'\n"
                "            ev = b'data: ' + json.dumps({'type':'response.completed','response':{'usage':{'input_tokens':700,'output_tokens':5}}}).encode() + b'\\n\\n'\n"
                "            body = pad + ev\n"
                "        else:\n"
                "            ev1 = b'data: ' + json.dumps({'type':'message_start','message':{'usage':{'input_tokens':600,'cache_read_input_tokens':50}}}).encode() + b'\\n\\n'\n"
                "            ev2 = b'data: ' + json.dumps({'type':'message_delta','usage':{'output_tokens':9}}).encode() + b'\\n\\n'\n"
                "            body = ev1 + ev2\n"
                "        self.send_response(200)\n"
                "        self.send_header('Content-Type', 'text/event-stream')\n"
                "        self.send_header('Content-Length', str(len(body)))\n"
                "        self.end_headers(); self.wfile.write(body)\n"
                "srv = HTTPServer(('127.0.0.1', 0), H)\n"
                "print(srv.server_address[1], flush=True)\n"
                "srv.serve_forever()\n")
        p_oh2 = subprocess.Popen([sys.executable, origin_h2], stdout=subprocess.PIPE)
        port_h2 = int(p_oh2.stdout.readline().strip())
        sock_h2 = os.path.join(T, "bh2.sock")
        log_h2 = os.path.join(T, "bh2.jsonl")
        p_bh2 = subprocess.Popen([sys.executable, broker, "serve", sock_h2,
                                  f"http://127.0.0.1:{port_h2}", "-",
                                  log_h2, "--turn-input-cap", "500", "--max-body", "1024"],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 env=dict(os.environ, OPERATOR_BROKER_CREDENTIAL="env-secret"))
        p_bh2.stdout.readline()

        class UnixH2(_hc.HTTPConnection):
            def __init__(self):
                super().__init__("localhost")

            def connect(self):
                sk = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
                sk.connect(sock_h2)
                self.sock = sk

        for mode_v in ("nested", "big", "json"):
            c_h2 = UnixH2()
            c_h2.request("POST", "/v1/messages", body=json.dumps({"mode": mode_v}),
                         headers={"Content-Type": "application/json",
                                  "X-Api-Key": "client-bogus",
                                  "Accept-Encoding": "gzip"})
            r_h2 = c_h2.getresponse()
            try:
                r_h2.read()
            except (_hc.IncompleteRead, OSError):
                pass
        time.sleep(0.3)
        rows_h2 = [json.loads(x) for x in open(log_h2)]
        check(len(rows_h2) == 3 and all(r.get("capped") for r in rows_h2),
              f"H2 nested Anthropic, >64KiB SSE, and stream:false JSON all cap: {rows_h2}")
        c_hb = UnixH2()
        c_hb.request("POST", "/v1/messages", body=json.dumps({"mode": "json_big"}),
                     headers={"Content-Type": "application/json"})
        r_hb = c_hb.getresponse()
        r_hb.read()
        check(r_hb.status == 502,
              f"H2b oversized non-streaming JSON response refuses 502: {r_hb.status}")
        # H2c ...and a stream whose usage is spelled 1e400 cuts at the ceiling like any
        # other: int() of it used to raise inside the loop and again inside the finally,
        # so the turn ended with no row and nothing charged. The four turns above have
        # their rows before this one counts from here.
        rows_after(log_h2, 3)
        c_hc = UnixH2()
        c_hc.request("POST", "/v1/messages", body=json.dumps({"mode": "inf"}),
                     headers={"Content-Type": "application/json"})
        r_hc = c_hc.getresponse()
        try:
            tail_hc = r_hc.read()
        except (_hc.IncompleteRead, OSError):
            tail_hc = b"cut"
        rows_hc = rows_after(log_h2, 4)
        check(b"TAIL" not in tail_hc and len(rows_hc) == 1 and rows_hc[0].get("capped") is True
              and rows_hc[0].get("usage", {}).get("input_tokens") is None
              and 1e13 < (rows_hc[0].get("cost_usd") or 0) < 1e14,
              f"H2c a stream whose usage is 1e400 cuts at the ceiling and gets its row: {tail_hc[:40]!r} {rows_hc}")
        p_bh2.terminate()
        p_oh2.terminate()
        p_bh2.wait(timeout=10)
        p_oh2.wait(timeout=10)
        # H3 http://localhost.evil.test must refuse as non-loopback
        bad_orig = subprocess.run([sys.executable, broker, "serve", os.path.join(T, "bad.sock"),
                                   "http://localhost.evil.test", "k", os.devnull],
                                  capture_output=True, text=True)
        check(bad_orig.returncode == 2, f"H3 prefix-spoofed http origin refuses: {bad_orig.returncode}")
        # a route the broker doesn't serve
        c2 = Unix()
        c2.request("POST", "/v1/other", body="{}",
                   headers={"Content-Type": "application/json"})
        r2 = c2.getresponse()
        r2.read()
        check(r2.status == 404, f"D unknown routes refuse: {r2.status}")
        c2t = Unix()
        c2t.request("POST", "/v1/extra/../v1/messages", body="{}",
                    headers={"Content-Type": "application/json"})
        r2t = c2t.getresponse()
        r2t.read()
        check(r2t.status == 404,
              f"D traversal-shaped routes refuse the exact law: {r2t.status}")
        # a bodyless request refuses
        c3 = Unix()
        c3.request("POST", "/v1/messages", body="",
                   headers={"Content-Type": "application/json"})
        r3 = c3.getresponse()
        r3.read()
        check(r3.status in (400, 413), f"E an empty body refuses: {r3.status}")
        # F HMAC seat authentication helper verifies valid op-seat token and rejects forgery
        sk = "test-seat-key-01"
        good_mac = hmac.new(sk.encode(), b"writer", hashlib.sha256).hexdigest()[:16]
        check(_verify_client_seat({"x-api-key": f"op-seat:writer:{good_mac}"}, sk) == (True, "writer"),
              "F valid op-seat token verifies")
        check(_verify_client_seat({"x-api-key": f"op-seat:reviewer:{good_mac}"}, sk) == (False, None),
              "F cross-seat forged token rejected")
        good_m4 = hmac.new(sk.encode(), b"writer:att-01", hashlib.sha256).hexdigest()[:16]
        check(_verify_client_token({"x-api-key": f"op-seat:writer:att-01:{good_m4}"}, sk) == (True, "writer", "att-01"),
              "F2 valid 4-part attempt-bound token verifies")
        check(_verify_client_token({"x-api-key": f"op-seat:writer:att-02:{good_m4}"}, sk) == (False, None, None),
              "F2 cross-attempt forged token rejected")
        check((_compute_cost_usd("claude-sonnet-4-6", {"input_tokens": 1000, "output_tokens": 200}) or 0) > 0,
              "F3 deterministic model USD pricing computes positive cost")
        # I cumulative per-attempt pre-flight 429 + multi-provider routing
        origin_mp = os.path.join(T, "origin_mp.py")
        with open(origin_mp, "w") as f:
            f.write(
                "import json, time\n"
                "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
                "class H(BaseHTTPRequestHandler):\n"
                "    protocol_version = 'HTTP/1.1'\n"
                "    def log_message(self, *a): pass\n"
                "    def do_POST(self):\n"
                "        n = int(self.headers.get('Content-Length') or 0)\n"
                "        raw = self.rfile.read(n)\n"
                "        auth = self.headers.get('Authorization', '')\n"
                "        if b'\"stream\": true' in raw or b'\"stream\":true' in raw:\n"
                "            ev1 = b'data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":300}}}\\n\\n'\n"
                "            pad = b': ' + (b'x' * 262144) + b'\\n\\n'\n"
                "            ev2 = b'data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":50}}\\n\\n'\n"
                "            out = ev1 + pad + ev2\n"
                "            self.send_response(200)\n"
                "            self.send_header('Content-Type','text/event-stream')\n"
                "            self.send_header('Content-Length', str(len(out)))\n"
                "            self.end_headers()\n"
                "            self.wfile.write(ev1 + pad); self.wfile.flush()\n"
                "            time.sleep(0.05)\n"
                "            self.wfile.write(ev2); self.wfile.flush()\n"
                "            return\n"
                "        body = json.dumps({'id':'x','auth':auth,'usage':{'input_tokens':300,'output_tokens':50}}).encode()\n"
                "        self.send_response(200)\n"
                "        self.send_header('Content-Type','application/json')\n"
                "        self.send_header('Content-Length', str(len(body)))\n"
                "        self.end_headers(); self.wfile.write(body)\n"
                "srv = HTTPServer(('127.0.0.1', 0), H)\n"
                "print(srv.server_address[1], flush=True)\n"
                "srv.serve_forever()\n")
        p_omp = subprocess.Popen([sys.executable, origin_mp], stdout=subprocess.PIPE)
        port_mp = int(p_omp.stdout.readline().strip())
        sock_mp = os.path.join(T, "bmp.sock")
        log_mp = os.path.join(T, "bmp.jsonl")
        p_bmp = subprocess.Popen(
            [sys.executable, broker, "serve", sock_mp, "-", "-", log_mp,
             "--turn-input-cap", "250",
             "--upstream", f"anthropic=http://127.0.0.1:{port_mp},env:TEST_ANTH_CRED",
             "--upstream", f"openai=http://127.0.0.1:{port_mp},env:TEST_OAI_CRED",
             "--upstream", f"zai=http://127.0.0.1:{port_mp},env:TEST_ZAI_CRED"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=dict(os.environ, OPERATOR_BROKER_SEAT_KEY=sk,
                     TEST_ANTH_CRED="anth-k", TEST_OAI_CRED="oai-k", TEST_ZAI_CRED="zai-k"))
        p_bmp.stdout.readline()

        class UnixMP(_hc.HTTPConnection):
            def __init__(self):
                super().__init__("localhost")

            def connect(self):
                sk_s = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
                sk_s.connect(sock_mp)
                self.sock = sk_s

        tok_a1 = f"op-seat:writer:a1:{hmac.new(sk.encode(), b'writer:a1', hashlib.sha256).hexdigest()[:16]}"
        tok_a2 = f"op-seat:writer:a2:{hmac.new(sk.encode(), b'writer:a2', hashlib.sha256).hexdigest()[:16]}"
        # Call 1 on a1 consumes 300 > 250 -> 429; pre-flight call 2 on a1 also 429 without hitting upstream
        for _ in range(2):
            cmp1 = UnixMP()
            cmp1.request("POST", "/v1/messages", body=json.dumps({"model": "claude-sonnet-4-6"}),
                         headers={"Content-Type": "application/json", "x-api-key": tok_a1})
            rmp1 = cmp1.getresponse()
            rmp1.read()
            check(rmp1.status == 429, f"I cumulative cap rejects attempt a1: {rmp1.status}")
        time.sleep(0.2)
        rows_mp1 = [json.loads(x) for x in open(log_mp)]
        check(len(rows_mp1) == 2 and "usage" in rows_mp1[0] and "usage" not in rows_mp1[1],
              f"I1b second call blocked pre-flight before hitting upstream: {rows_mp1}")
        # Separate attempt a2 with higher cap exercises multi-provider routing
        p_bmp.terminate()
        p_bmp.wait(timeout=10)
        sock_mp2 = os.path.join(T, "bmp2.sock")
        log_mp2 = os.path.join(T, "bmp2.jsonl")
        p_bmp2 = subprocess.Popen(
            [sys.executable, broker, "serve", sock_mp2, "-", "-", log_mp2,
             "--turn-input-cap", "500",
             "--upstream", f"anthropic=http://127.0.0.1:{port_mp},env:TEST_ANTH_CRED",
             "--upstream", f"openai=http://127.0.0.1:{port_mp},env:TEST_OAI_CRED",
             "--upstream", f"zai=http://127.0.0.1:{port_mp},env:TEST_ZAI_CRED"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=dict(os.environ, OPERATOR_BROKER_SEAT_KEY=sk,
                     TEST_ANTH_CRED="anth-k", TEST_OAI_CRED="oai-k", TEST_ZAI_CRED="zai-k"))
        p_bmp2.stdout.readline()

        class UnixMP2(_hc.HTTPConnection):
            def __init__(self):
                super().__init__("localhost")

            def connect(self):
                sk_s = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
                sk_s.connect(sock_mp2)
                self.sock = sk_s

        # Multi-provider routing: /v1/responses -> oai-k, /v1/messages glm -> zai-k
        c_oai = UnixMP2()
        c_oai.request("POST", "/v1/responses", body=json.dumps({"model": "gpt-5-codex"}),
                      headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok_a1}"})
        r_oai = c_oai.getresponse()
        d_oai = json.loads(r_oai.read().decode())
        # Second call on same attempt a1 (300 + 300 = 600 > 500) hits cumulative cap 429!
        c_oai2 = UnixMP2()
        c_oai2.request("POST", "/v1/responses", body=json.dumps({"model": "gpt-5-codex"}),
                       headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok_a1}"})
        r_oai2 = c_oai2.getresponse()
        r_oai2.read()
        # Separate attempt a2 with GLM model routes to zai-k cleanly!
        c_zai = UnixMP2()
        c_zai.request("POST", "/v1/messages", body=json.dumps({"model": "GLM-5.3-Flash"}),
                      headers={"Content-Type": "application/json", "x-api-key": tok_a2})
        r_zai = c_zai.getresponse()
        d_zai = json.loads(r_zai.read().decode())
        check(r_oai.status == 200 and d_oai.get("auth") == "Bearer oai-k"
              and r_oai2.status == 429
              and r_zai.status == 200 and d_zai.get("auth") == "Bearer zai-k",
              f"I2 multi-provider routing and cumulative sub-cap multi-call cap: oai={d_oai} r2={r_oai2.status} zai={d_zai}")
        # I3 (G1) early client disconnect on SSE stream still logs usage + client_gone and charges attempt cap
        tok_g1 = f"op-seat:writer:g1:{hmac.new(sk.encode(), b'writer:g1', hashlib.sha256).hexdigest()[:16]}"
        for _ in range(2):
            n_g1 = len(rows_of(log_mp2))
            cs_g1 = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
            cs_g1.connect(sock_mp2)
            req_b = json.dumps({"model": "claude-sonnet-4-6", "stream": True}).encode()
            cs_g1.sendall(
                b"POST /v1/messages HTTP/1.1\r\nHost: localhost\r\n"
                + f"x-api-key: {tok_g1}\r\nContent-Type: application/json\r\n"
                  f"Content-Length: {len(req_b)}\r\n\r\n".encode()
                + req_b
            )
            cs_g1.recv(32)
            cs_g1.close()
            # the disconnected turn's row lands once its handler is done with the
            # origin and has charged the attempt: wait for that, not for a clock
            rows_after(log_mp2, n_g1)
        n_g1 = len(rows_of(log_mp2))
        c_g1_3 = UnixMP2()
        c_g1_3.request("POST", "/v1/messages", body=json.dumps({"model": "claude-sonnet-4-6"}),
                       headers={"Content-Type": "application/json", "x-api-key": tok_g1})
        r_g1_3 = c_g1_3.getresponse()
        r_g1_3.read()
        # a refusal's row is written after its bytes: read the ledger the moment the
        # 429 arrives and the arm races the handler for its third row
        rows_after(log_mp2, n_g1)
        rows_g1 = [x for x in rows_of(log_mp2) if x.get("attempt") == "g1"]
        check(len(rows_g1) == 3
              and rows_g1[0].get("client_gone") is True
              and (rows_g1[0].get("usage") or {}).get("input_tokens") == 300
              and (rows_g1[0].get("usage") or {}).get("output_tokens") == 50
              and (rows_g1[0].get("cost_usd") or 0) > 0
              and r_g1_3.status == 429,
              f"I3 early client disconnect still logs usage/cost and enforces attempt cap: rows={rows_g1} r3={r_g1_3.status}")
        p_bmp2.terminate()
        p_bmp2.wait(timeout=10)
        # I4 cumulative output-token pre-flight cap rejects call 2 before hitting upstream
        # I5 cumulative USD pre-flight cap rejects call 2 before hitting upstream
        for cap_flag, cap_val, att_id, label_i in (
            ("--turn-output-cap", "40", "a_out", "I4 output-token pre-flight cap"),
            ("--turn-usd-cap", "0.0001", "a_usd", "I5 USD pre-flight cap"),
        ):
            sock_c = os.path.join(T, f"b_{att_id}.sock")
            log_c = os.path.join(T, f"b_{att_id}.jsonl")
            p_bc = subprocess.Popen(
                [sys.executable, broker, "serve", sock_c, "-", "-", log_c,
                 cap_flag, cap_val,
                 "--upstream", f"anthropic=http://127.0.0.1:{port_mp},env:TEST_ANTH_CRED"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env=dict(os.environ, OPERATOR_BROKER_SEAT_KEY=sk, TEST_ANTH_CRED="anth-k"))
            try:
                p_bc.stdout.readline()
                tok_c = (f"op-seat:writer:{att_id}:"
                         f"{hmac.new(sk.encode(), f'writer:{att_id}'.encode(), hashlib.sha256).hexdigest()[:16]}")

                class UnixCap(_hc.HTTPConnection):
                    def __init__(self, _sp=sock_c):
                        super().__init__("localhost")
                        self._sp = _sp

                    def connect(self):
                        sk_s = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
                        sk_s.connect(self._sp)
                        self.sock = sk_s

                st_c = []
                for _ in range(2):
                    cc = UnixCap()
                    cc.request("POST", "/v1/messages", body=json.dumps({"model": "claude-sonnet-4-6"}),
                               headers={"Content-Type": "application/json", "x-api-key": tok_c})
                    rc_c = cc.getresponse()
                    rc_c.read()
                    st_c.append(rc_c.status)
                    cc.close()
                rows_after(log_c, 1)
                rows_c = rows_of(log_c)
                check(st_c[1] == 429 and len(rows_c) == 2
                      and "usage" in rows_c[0] and "usage" not in rows_c[1]
                      and rows_c[1].get("capped") is True,
                      f"{label_i} rejects call 2 pre-flight: statuses={st_c} rows={rows_c}")
            finally:
                p_bc.terminate()
                p_bc.wait(timeout=10)
        p_omp.terminate()
        p_omp.wait(timeout=10)
        # J/K/L a raw origin answering with exact bytes: the broker meets a folded,
        # a control-bearing, a repeated and a short frame as a hostile origin sends it
        origin_raw = os.path.join(T, "origin_raw.py")
        seen_raw = os.path.join(T, "seen.jsonl")
        open(seen_raw, "wb").close()
        with open(origin_raw, "w") as f:
            f.write(
                "import json, socket, sys, threading, time\n"
                "seen = sys.argv[1]\n"
                "sse = b'data: {\"type\":\"message_delta\",\"delta\":{},"
                "\"usage\":{\"input_tokens\":7,\"output_tokens\":3}}\\n\\n'\n"
                "forged = b'HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\n"
                "Content-Length: 2\\r\\n\\r\\n{}'\n"
                "def head(ct, extra=b'', cl=None):\n"
                "    out = b'HTTP/1.1 200 OK\\r\\nContent-Type: ' + ct + b'\\r\\n' + extra\n"
                "    if cl is not None:\n"
                "        out += b'Content-Length: ' + cl + b'\\r\\n'\n"
                "    return out + b'\\r\\n'\n"
                "JSON, SSE = b'application/json', b'text/event-stream'\n"
                "gz = __import__('gzip').compress(b'{\"usage\":{\"input_tokens\":5,\"output_tokens\":6}}')\n"
                "inf_j = b'{\"usage\":{\"input_tokens\":1e400,\"output_tokens\":1}}'\n"
                "huge_j = b'{\"usage\":{\"input_tokens\":1' + b'0' * 320 + b',\"output_tokens\":1}}'\n"
                "float_j = b'{\"usage\":{\"input_tokens\":1e300,\"output_tokens\":1}}'\n"
                "REPLIES = {\n"
                "    b'/v1/messages?j=usage-inf': head(JSON, cl=str(len(inf_j)).encode()) + inf_j,\n"
                "    b'/v1/messages?j=usage-huge': head(JSON, cl=str(len(huge_j)).encode()) + huge_j,\n"
                "    b'/v1/messages?j=usage-float': head(JSON, cl=str(len(float_j)).encode()) + float_j,\n"
                "    b'/v1/messages?j=json': head(JSON, b'X-Request-Id: req-j\\r\\n"
                "retry-after: 3\\r\\nX-Ratelimit-Remaining-Requests: 9\\r\\n"
                "X-Should-Retry: one\\r\\n two\\r\\nRetry-After: 3\\x00\\r\\n"
                "Set-Cookie: sid=1\\r\\nX-Injected: yes\\r\\nServer: evil\\r\\n', b'2') + b'{}',\n"
                "    b'/v1/messages?j=sse': head(SSE, b'anthropic-ratelimit-unified-reset: "
                "2026-11-26T00:00:00Z\\r\\nx-request-id: req-sse\\r\\nX-Request-Id: a\\r\\n b\\r\\n"
                "Set-Cookie: sid=2\\r\\nX-Nul: a\\x00b\\r\\n', b'88') + sse,\n"
                "    b'/v1/messages?k=canonical': head(SSE, cl=b'88') + sse,\n"
                "    b'/v1/messages?k=padded': head(SSE, cl=b'0088') + sse,\n"
                "    b'/v1/messages?k=list': head(SSE, cl=b'88, 88') + sse,\n"
                "    b'/v1/messages?k=dup': head(SSE, b'Content-Length: 160\\r\\n', b'88') + sse + forged,\n"
                "    b'/v1/messages?k=close': head(SSE) + sse,\n"
                "    b'/v1/messages?k=short': head(SSE, cl=b'500') + sse,\n"
                "    b'/v1/messages?k=zero': head(SSE, cl=b'0'),\n"
                "    b'/v1/messages?k=chunked': head(SSE, b'Transfer-Encoding: chunked\\r\\n') + "
                "b'58\\r\\n' + sse + b'\\r\\n0\\r\\n\\r\\n',\n"
                "    b'/v1/messages?k=cut': head(SSE, b'Transfer-Encoding: chunked\\r\\n') + "
                "b'58\\r\\n' + sse[:40],\n"
                "    b'/v1/messages?j=cut': head(JSON, cl=b'50') + b'{\"usage\":{}',\n"
                "    b'/v1/messages?i=103': b'HTTP/1.1 103 Early Hints\\r\\n"
                "Link: </s.css>; rel=preload\\r\\n\\r\\n' + head(SSE, cl=b'88') + sse,\n"
                "    b'/v1/messages?i=101': b'HTTP/1.1 101 Switching Protocols\\r\\n\\r\\n"
                "\\x00\\x01\\x02not http',\n"
                "    b'/v1/messages?j=gzip': head(JSON, b'Content-Encoding: gzip\\r\\n',"
                " cl=str(len(gz)).encode()) + gz,\n"
                "    b'/v1/messages?k=identity': head(SSE, b'Content-Encoding: identity\\r\\n', cl=b'88') + sse,\n"
                "    b'/v1/messages?l=clean': head(JSON, cl=b'2') + b'{}',\n"
                "    b'/v1/messages?l=name': head(JSON, cl=b'2') + b'{}',\n"
                "    b'/v1/messages?s=session': head(JSON, cl=b'2') + b'{}',\n"
                "}\n"
                "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                "srv.bind(('127.0.0.1', 0)); srv.listen(16)\n"
                "print(srv.getsockname()[1], flush=True)\n"
                "def serve():\n"
                "    while True:\n"
                "        c, _ = srv.accept()\n"
                "        def talk(c):\n"
                "            try:\n"
                "                c.settimeout(5)\n"
                "                buf = b''\n"
                "                while b'\\r\\n\\r\\n' not in buf:\n"
                "                    d = c.recv(65536)\n"
                "                    if not d:\n"
                "                        return\n"
                "                    buf += d\n"
                "                hd, _, rest = buf.partition(b'\\r\\n\\r\\n')\n"
                "                n = 0\n"
                "                for ln in hd.split(b'\\r\\n')[1:]:\n"
                "                    k, _, v = ln.partition(b':')\n"
                "                    if k.strip().lower() == b'content-length':\n"
                "                        n = int(v.strip() or 0)\n"
                "                while len(rest) < n:\n"
                "                    d = c.recv(65536)\n"
                "                    if not d:\n"
                "                        return\n"
                "                    rest += d\n"
                "                with open(seen, 'a') as sf:\n"
                "                    sf.write(json.dumps([hd.split(b' ')[1].decode(),"
                " hd.decode('latin-1')]) + '\\n')\n"
                "                c.sendall(REPLIES[hd.split(b' ')[1]])\n"
                "            except OSError:\n"
                "                pass\n"
                "            finally:\n"
                "                c.close()\n"
                "        threading.Thread(target=talk, args=(c,), daemon=True).start()\n"
                "threading.Thread(target=serve, daemon=True).start()\n"
                "time.sleep(600)\n")
        p_raw = subprocess.Popen([sys.executable, origin_raw, seen_raw],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        port_raw = int(p_raw.stdout.readline().strip())
        sock_raw = os.path.join(T, "braw.sock")
        log_raw = os.path.join(T, "braw.jsonl")
        p_rawbr = subprocess.Popen([sys.executable, broker, "serve", sock_raw,
                                    f"http://127.0.0.1:{port_raw}", "engine-secret",
                                    log_raw],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        p_rawbr.stdout.readline()

        raw_turns = [0]   # every raw turn writes one row, once its handler is done

        def raw_turn(target, extra=b"", wait=2.0):
            """One raw request over the broker's socket: the bytes back, and whether
            the broker ended the connection. The read stops at the frame the head
            announces, so a kept-alive connection costs no wait."""
            raw_turns[0] += 1
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(wait)
            s.connect(sock_raw)
            s.sendall(b"POST " + target + b" HTTP/1.1\r\nHost: localhost\r\n"
                      b"Content-Type: application/json\r\n" + extra
                      + b"Content-Length: 2\r\n\r\n{}")
            out, closed = b"", False
            try:
                while True:
                    d = s.recv(65536)
                    if not d:
                        closed = True
                        break
                    out += d
                    hd, sep, body = out.partition(b"\r\n\r\n")
                    m = re.search(rb"(?im)^content-length:\s*(\d+)", hd) if sep else None
                    if m and len(body) >= int(m.group(1)):
                        break
                    if re.search(rb"(?im)^transfer-encoding:\s*chunked", hd) and out.endswith(b"0\r\n\r\n"):
                        break
            except OSError:
                pass
            s.close()
            return out, closed

        def raw_turn_logged(target, extra=b""):
            """A raw turn with the rows it wrote, and no other: the rows of every turn
            before it land first, and so does its own."""
            rows_after(log_raw, raw_turns[0] - 1)
            out, closed = raw_turn(target, extra)
            return out, closed, rows_after(log_raw, raw_turns[0] - 1)

        def halves(out):
            """The response's header lines (the request line first), lowercased and
            whole, and its body: a check names an entire header, never a fragment."""
            hd, _, body = out.partition(b"\r\n\r\n")
            return [ln.lower() for ln in hd.split(b"\r\n")], body

        def named(lines, name):
            """The header lines carrying this name, in order."""
            pfx = name.encode() + b":"
            return [ln for ln in lines[1:] if ln.startswith(pfx)]

        def clean_wire(out):
            """True when the head is clean wire text: every byte is printable ASCII
            or TAB, CR and LF ride only as a CRLF pair, and no line is a fold."""
            hd = out.partition(b"\r\n\r\n")[0]
            return (all(b >= 0x20 or b == 0x09 for b in hd.replace(b"\r\n", b""))
                    and not any(ln[:1] in (b" ", b"\t") for ln in hd.split(b"\r\n")))

        sse_b = (b'data: {"type":"message_delta","delta":{},'
                 b'"usage":{"input_tokens":7,"output_tokens":3}}\n\n')
        forged_b = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
        # J the origin's headers reach the jail only by the law: clean wire text (a
        # fold or a control byte drops the header, never the turn) and on the
        # allowlist -- on the JSON path and on the SSE path alike
        out_j, _ = raw_turn(b"/v1/messages?j=json")
        lines_j, body_j = halves(out_j)
        check(body_j == b"{}" and named(lines_j, "content-length") == [b"content-length: 2"],
              f"J0 the JSON turn rides behind the broker's own frame: {out_j[:200]!r}")
        check(named(lines_j, "x-request-id") == [b"x-request-id: req-j"]
              and named(lines_j, "retry-after") == [b"retry-after: 3"]
              and named(lines_j, "x-ratelimit-remaining-requests")
              == [b"x-ratelimit-remaining-requests: 9"],
              f"J1 clean allowlisted headers ride (JSON): {lines_j!r}")
        check(named(lines_j, "x-should-retry") == [] and clean_wire(out_j),
              f"J2 a folded or control-bearing value drops its header (JSON): {lines_j!r}")
        check(named(lines_j, "set-cookie") == [] and named(lines_j, "x-injected") == []
              and len(named(lines_j, "server")) == 1,
              f"J3 a header off the allowlist never reaches the jail (JSON): {lines_j!r}")
        out_j, _ = raw_turn(b"/v1/messages?j=sse")
        lines_j, body_j = halves(out_j)
        check(body_j == sse_b
              and named(lines_j, "anthropic-ratelimit-unified-reset")
              == [b"anthropic-ratelimit-unified-reset: 2026-11-26t00:00:00z"]
              and named(lines_j, "x-request-id") == [b"x-request-id: req-sse"],
              f"J4 clean allowlisted headers ride (SSE): {lines_j!r}")
        check(named(lines_j, "set-cookie") == [] and named(lines_j, "x-nul") == []
              and clean_wire(out_j),
              f"J5 a fold, a control byte or an off-list name drops the header (SSE): {lines_j!r}")
        # K the frame the client gets is the frame the broker itself read by: http.client's
        # one length as plain decimal however the origin spelled or repeated it (a second
        # Content-Length used to leave the surplus standing in front of the client as a
        # response of its own), and a body the origin closed off or cut short ends the
        # connection instead of leaving the client waiting
        out_k, closed_k = raw_turn(b"/v1/messages?k=canonical")
        lines_k, body_k = halves(out_k)
        check(named(lines_k, "content-length") == [b"content-length: 88"]
              and body_k == sse_b and not closed_k,
              f"K1 a length the origin frames plainly rides as-is: {lines_k!r}")
        out_k, _ = raw_turn(b"/v1/messages?k=padded")
        lines_k, body_k = halves(out_k)
        check(named(lines_k, "content-length") == [b"content-length: 88"] and body_k == sse_b,
              f"K2 the client reads the length as plain decimal, never the origin's text: {lines_k!r}")
        out_k, closed_k = raw_turn(b"/v1/messages?k=list")
        lines_k, body_k = halves(out_k)
        check(named(lines_k, "content-length") == []
              and named(lines_k, "connection") == [b"connection: close"]
              and body_k == sse_b and closed_k,
              f"K3 a length http.client won't read by closes the frame off: {lines_k!r}")
        out_k, _ = raw_turn(b"/v1/messages?k=dup")
        lines_k, body_k = halves(out_k)
        check(named(lines_k, "content-length") == [b"content-length: 160"]
              and body_k == sse_b + forged_b,
              f"K4 a second Content-Length can't stand a forged response in front of the client: {lines_k!r}")
        out_k, closed_k = raw_turn(b"/v1/messages?k=close")
        lines_k, body_k = halves(out_k)
        check(named(lines_k, "content-length") == []
              and named(lines_k, "connection") == [b"connection: close"]
              and body_k == sse_b and closed_k,
              f"K5 a body the origin closes off is closed off to the client too: {lines_k!r}")
        out_k, closed_k = raw_turn(b"/v1/messages?k=short")
        lines_k, body_k = halves(out_k)
        check(named(lines_k, "content-length") == [b"content-length: 500"]
              and body_k == sse_b and closed_k,
              f"K6 a body cut short of its length ends the connection: {lines_k!r}")
        # K7 a frame of no bytes is announced: on a connection that stays open, a response
        # with no frame at all leaves the client waiting for a body that already ended
        out_k, closed_k = raw_turn(b"/v1/messages?k=zero")
        lines_k, body_k = halves(out_k)
        check(named(lines_k, "content-length") == [b"content-length: 0"] and body_k == b"" and not closed_k,
              f"K7 a zero-length frame is announced and the connection stays: {lines_k!r}")
        # K8 a chunked origin rides chunked: the bytes http.client decoded, framed again
        out_k, closed_k = raw_turn(b"/v1/messages?k=chunked")
        lines_k, body_k = halves(out_k)
        check(named(lines_k, "transfer-encoding") == [b"transfer-encoding: chunked"]
              and named(lines_k, "content-length") == [] and named(lines_k, "connection") == []
              and body_k == b"58\r\n" + sse_b + b"\r\n0\r\n\r\n" and not closed_k,
              f"K8 a chunked origin rides chunked: {lines_k!r} {body_k[:48]!r}")
        # L the law holds on the way out too: a client header carrying a fold or a
        # control byte is refused before the origin ever sees it; a clean one rides
        for l_extra, l_shape in ((b"X-R: a\r\n b\r\n", "a fold"),
                                 (b"X-R: a\x00b\r\n", "a NUL"),
                                 (b"X-R: a\x01b\x7f\r\n", "a control byte")):
            out_l, _ = raw_turn(b"/v1/messages?l=clean", extra=l_extra)
            check(out_l.startswith(b"HTTP/1.1 400 "),
                  f"L1 {l_shape} in a client header refuses 400: {out_l[:60]!r}")
        out_l, _ = raw_turn(b"/v1/messages?l=clean", extra=b"X-Ok: 1\r\n")
        check(out_l.startswith(b"HTTP/1.1 200 "),
              f"L2 a clean client header rides: {out_l[:60]!r}")
        with open(seen_raw, encoding="latin-1") as sf:
            seen_l = [h for p, h in (json.loads(x) for x in sf.read().splitlines())
                      if p == "/v1/messages?l=clean"]
        check(len(seen_l) == 1 and "x-ok: 1" in seen_l[0].lower()
              and "x-r:" not in seen_l[0].lower(),
              f"L3 the origin saw the clean request alone: {seen_l}")
        out_l, _ = raw_turn(b"/v1/messages?l=name", extra=b"X-R(1): v\r\n")
        check(out_l.startswith(b"HTTP/1.1 400 "),
              f"L4 a client header whose name is not a token refuses 400: {out_l[:60]!r}")
        with open(seen_raw, encoding="latin-1") as sf:
            seen_n = [h for p, h in (json.loads(x) for x in sf.read().splitlines())
                      if p == "/v1/messages?l=name"]
        check(not any("x-r(1)" in h.lower() for h in seen_n),
              f"L4 the origin never saw the name: {seen_n}")
        # S the provider's session header and the broker's own user agent: both off
        # unless set, and neither ever carries the client's value
        def last_seen(target):
            with open(seen_raw, encoding="latin-1") as sf:
                return [h for p, h in (json.loads(x) for x in sf.read().splitlines())
                        if p == target][-1]

        def seen_named(block, name):
            return named([ln.lower() for ln in block.encode("latin-1").split(b"\r\n")],
                         name)

        raw_turn(b"/v1/messages?s=session", extra=b"User-Agent: client-cli/1.0\r\n")
        lines_s0 = last_seen("/v1/messages?s=session")
        check(seen_named(lines_s0, "user-agent") == [b"user-agent: client-cli/1.0"]
              and seen_named(lines_s0, "x-example-session") == [],
              f"S0 neither variable set: the client's user agent rides and no session header is set: {lines_s0!r}")
        sock_s = os.path.join(T, "bs.sock")
        log_s = os.path.join(T, "bs.jsonl")
        p_bs = subprocess.Popen([sys.executable, broker, "serve", sock_s,
                                 f"http://127.0.0.1:{port_raw}", "engine-secret", log_s],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=dict(os.environ, OPERATOR_BROKER_SEAT_KEY=sk,
                                         OPERATOR_BROKER_SESSION_HEADER="x-example-session",
                                         OPERATOR_BROKER_USER_AGENT="operator-broker/1.0"))
        p_bs.stdout.readline()

        class UnixS(_hc.HTTPConnection):
            def __init__(self):
                super().__init__("localhost")

            def connect(self):
                sk_s = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
                sk_s.connect(sock_s)
                self.sock = sk_s

        def sess_turn(headers_s):
            cs = UnixS()
            cs.request("POST", "/v1/messages?s=session", body="{}",
                       headers={"Content-Type": "application/json", **headers_s})
            rs = cs.getresponse()
            rs.read()
            return last_seen("/v1/messages?s=session")

        tok_sa = ("op-seat:writer:s1:"
                  f"{hmac.new(sk.encode(), b'writer:s1', hashlib.sha256).hexdigest()[:16]}")
        lines_s1 = sess_turn({"x-api-key": tok_sa, "X-Example-Session": "other",
                              "user-agent": "client-cli/1.0"})
        check(seen_named(lines_s1, "x-example-session") == [b"x-example-session: operator:s1"]
              and seen_named(lines_s1, "user-agent") == [b"user-agent: operator-broker/1.0"],
              f"S1 an attempt token names the session and the broker's agent replaces the client's: {lines_s1!r}")
        tok_ss = ("op-seat:writer:"
                  f"{hmac.new(sk.encode(), b'writer', hashlib.sha256).hexdigest()[:16]}")
        lines_s2 = sess_turn({"x-api-key": tok_ss, "X-Example-Session": "other",
                              "user-agent": "client-cli/1.0"})
        check(seen_named(lines_s2, "x-example-session") == [b"x-example-session: operator:writer"]
              and seen_named(lines_s2, "user-agent") == [b"user-agent: operator-broker/1.0"],
              f"S2 a seat-only token names the seat and the client's own session value never rides: {lines_s2!r}")
        p_bs.terminate()
        p_bs.wait(timeout=10)
        # ...and a value that is not clean wire text refuses at startup, exit 2, as the
        # other bad arguments do
        for bad_var, bad_val in (
                ("OPERATOR_BROKER_SESSION_HEADER", "x bad"),
                ("OPERATOR_BROKER_SESSION_HEADER", "x\r\nInjected: 1"),
                ("OPERATOR_BROKER_USER_AGENT", "two\r\nlines"),
                ("OPERATOR_BROKER_USER_AGENT", "")):
            # bounded: a broker whose validation is broken starts serving instead of
            # refusing, and this arm must fail, not wait on it
            try:
                bv = subprocess.run([sys.executable, broker, "serve",
                                     os.path.join(T, "bad_s.sock"),
                                     f"http://127.0.0.1:{port_raw}", "k", os.devnull],
                                    capture_output=True, text=True, timeout=10,
                                    env=dict(os.environ, **{bad_var: bad_val}))
                rc_b = bv.returncode
            except subprocess.TimeoutExpired:
                rc_b = "served on"
            check(rc_b == 2,
                  f"S3 a dirty {bad_var} refuses at startup: {rc_b}")
        # M the law holds for the target too: a query byte above 0x7E used to reach
        # http.client's ASCII encoder, whose error is no HTTPException -- the handler
        # died, the client learned no status and the ledger kept no row
        out_m, _, rows_m = raw_turn_logged(b"/v1/messages?l=clean&x=\xe9")
        check(out_m.startswith(b"HTTP/1.1 400 ") and len(rows_m) == 1
              and rows_m[0].get("status") == 400,
              f"M1 a target that is not clean wire text refuses 400 and leaves its row: {out_m[:60]!r} {rows_m}")
        # J6 ...and a JSON body the origin cuts short is not the answer either:
        # http.client hands over what arrived without a word, and it used to ride as a
        # whole 200
        out_j, _, rows_j = raw_turn_logged(b"/v1/messages?j=cut")
        check(out_j.startswith(b"HTTP/1.1 502 ") and b'{"usage":{}' not in out_j
              and len(rows_j) == 1 and rows_j[0].get("status") == 502,
              f"J6 a JSON body the origin cuts short refuses 502 and leaves its row: {out_j[:60]!r} {rows_j}")
        # K9 ...nor is a chunked one: the broker's own last chunk used to end it, and
        # half an answer read as a whole one
        out_k, closed_k, _ = raw_turn_logged(b"/v1/messages?k=cut")
        check(halves(out_k)[1] == b"28\r\n" + sse_b[:40] + b"\r\n" and closed_k,
              f"K9 a chunked body the origin cuts short ends without the broker's last chunk: {halves(out_k)[1][-48:]!r} closed={closed_k}")
        # N a usage count the origin spells as 1e400, NaN or a number no turn could
        # report used to kill the handler inside int(): on the JSON path before the
        # status, on the stream inside the finally before the row -- a delivered turn
        # with nothing in the ledger. It is now a count over any ceiling, and the row
        # keeps a non-finite one as null
        bodies_n = {
            b"/v1/messages?j=usage-inf": (b'{"usage":{"input_tokens":1e400,"output_tokens":1}}',
                                          None, "N1 a JSON turn whose usage is 1e400"),
            b"/v1/messages?j=usage-huge": (b'{"usage":{"input_tokens":1' + b"0" * 320
                                          + b',"output_tokens":1}}', 10 ** 320,
                                          "N3 a JSON turn whose usage is an integer no float holds"),
            b"/v1/messages?j=usage-float": (b'{"usage":{"input_tokens":1e300,"output_tokens":1}}',
                                            1e300, "N4 a JSON turn whose usage is 1e300"),
        }
        for target_n, (body_n, count_n, label_n) in bodies_n.items():
            out_n, _, rows_n = raw_turn_logged(target_n)
            check(halves(out_n)[1] == body_n and len(rows_n) == 1 and rows_n[0].get("status") == 200
                  and rows_n[0].get("usage", {}).get("input_tokens") == count_n
                  and 1e13 < (rows_n[0].get("cost_usd") or 0) < 1e14,
                  f"{label_n} is answered and still gets its row: {out_n[:60]!r} {rows_n}")
        # P an informational status is not an answer (http.client itself reads past a
        # 100): a 103 used to reach the jail as the whole turn, framed with no body,
        # its row saying the turn was done, and the connection then waiting on the client
        out_p, _, rows_p = raw_turn_logged(b"/v1/messages?i=103")
        check(halves(out_p)[1] == sse_b and len(rows_p) == 1 and rows_p[0].get("status") == 200
              and rows_p[0].get("usage") == {"input_tokens": 7, "output_tokens": 3},
              f"P1 a 103 before the answer is read past: {out_p[:60]!r} {rows_p}")
        out_p, _, rows_p = raw_turn_logged(b"/v1/messages?i=101")
        check(out_p.startswith(b"HTTP/1.1 502 ") and len(rows_p) == 1
              and rows_p[0].get("status") == 502,
              f"P2 a 101 and whatever follows it is no answer: 502 and a row: {out_p[:60]!r} {rows_p}")
        # Q the broker asks the origin for identity and reads the body to meter it: an
        # answer that is coded anyway is refused, with a row -- it used to ride as a 200
        # the jail could not decode and the ledger could not read
        out_q, _, rows_q = raw_turn_logged(b"/v1/messages?j=gzip")
        check(out_q.startswith(b"HTTP/1.1 502 ") and len(rows_q) == 1
              and rows_q[0].get("status") == 502,
              f"Q1 a coded origin answer is refused 502 and leaves its row: {out_q[:60]!r} {rows_q}")
        out_q, _, _ = raw_turn_logged(b"/v1/messages?k=identity")
        check(halves(out_q)[1] == sse_b,
              f"Q2 an answer coded as identity rides: {out_q[:80]!r}")
        p_rawbr.terminate()
        p_raw.terminate()
        p_rawbr.wait(timeout=10)
        p_raw.wait(timeout=10)
        p_br.terminate()
        p_org.terminate()
        p_br.wait(timeout=10)
        p_org.wait(timeout=10)
    finally:
        shutil.rmtree(T, ignore_errors=True)
    print(f"selftest: OK ({ok[0]} checks)" if ok[0] and not bad[0]
          else "selftest: FAIL")
    return 0 if ok[0] and not bad[0] else 1


def main(argv):
    if argv[1:] == ["--selftest"]:
        return selftest()
    if len(argv) >= 5 and argv[1] == "serve":
        cap = 0
        out_cap = 0
        usd_cap = 0.0
        max_body = MAX_BODY
        upstreams = {}
        i = 6
        while i < len(argv):
            if argv[i] == "--turn-input-cap":
                if i + 1 >= len(argv) or not argv[i + 1].isdigit():
                    print("broker: usage: --turn-input-cap <tokens>", file=sys.stderr)
                    return 2
                cap = int(argv[i + 1])
                i += 2
            elif argv[i] == "--turn-output-cap":
                if i + 1 >= len(argv) or not argv[i + 1].isdigit():
                    print("broker: usage: --turn-output-cap <tokens>", file=sys.stderr)
                    return 2
                out_cap = int(argv[i + 1])
                i += 2
            elif argv[i] == "--turn-usd-cap":
                if i + 1 >= len(argv):
                    print("broker: usage: --turn-usd-cap <usd>", file=sys.stderr)
                    return 2
                try:
                    usd_cap = float(argv[i + 1])
                except ValueError:
                    print("broker: usage: --turn-usd-cap <usd>", file=sys.stderr)
                    return 2
                if usd_cap < 0:
                    return 2
                i += 2
            elif argv[i] == "--upstream":
                if i + 1 >= len(argv) or "=" not in argv[i + 1] or "," not in argv[i + 1].split("=", 1)[1]:
                    print("broker: usage: --upstream <anthropic|openai|zai>=<origin>,<cred>", file=sys.stderr)
                    return 2
                prov, rest = argv[i + 1].split("=", 1)
                ob, cr = rest.split(",", 1)
                upstreams[prov.strip()] = (ob.strip(), cr.strip())
                i += 2
            elif argv[i] == "--max-body":
                if i + 1 >= len(argv) or not argv[i + 1].isdigit():
                    print("broker: usage: --max-body <bytes>", file=sys.stderr)
                    return 2
                max_body = int(argv[i + 1])
                i += 2
            else:
                print(f"broker: unknown flag {argv[i]!r}", file=sys.stderr)
                return 2
        try:
            return serve(argv[2], argv[3], argv[4],
                         argv[5] if len(argv) > 5 else os.devnull,
                         max_body=max_body, turn_cap=cap,
                         turn_output_cap=out_cap, turn_usd_cap=usd_cap,
                         upstreams=upstreams)
        except KeyboardInterrupt:
            return 0
    print(__doc__.strip().splitlines()[-2] if False else
          "usage: broker.py serve <sock> <origin-base> <credential> <log> [--upstream P=URL,CRED]... | --selftest",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
