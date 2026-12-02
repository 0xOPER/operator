#!/usr/bin/env python3
"""fetch_sources -- save a copy of every URL a report cites.

Runs ONCE in [setup] with network; each cited URL is fetched into the named
sources dir as <hash>.url + <hash>.body (mode 600, size-capped). The citation
check then runs OFFLINE against these copies -- the saved bytes are the only
truth a quote is checked against.

usage: fetch_sources.py <report.md> <sources-dir> | --selftest
exit: 0 fetched (or all previously saved), 1 a citation refused, 2 usage
"""
import hashlib
import ipaddress
import os
import re
import socket
import sys
import urllib.parse
import urllib.request

CAP = 2 * 1024 * 1024      # a source past 2 MiB isn't a citable page
URL_RE = re.compile(r"https?://[^\s\)\]\"']+")
MANIFEST_SHAPE = re.compile(r"[0-9a-f]{16}")
# An IPv4 address, however a resolver spells it: one to four parts, each
# decimal, octal (a leading zero) or hex (`0x`). Structural rule copied from
# bin/egress-proxy.py so this template tool stays standalone (M2-F33).
ADDR_PART = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)")


def is_address_form(host):
    """True when a resolver reads `host` as an IPv4 address rather than a name:
    one to four dot-separated parts, each decimal, octal, or hex (`0x`)."""
    bare = host.rstrip(".").lower()
    parts = bare.split(".")
    return 1 <= len(parts) <= 4 and all(ADDR_PART.fullmatch(p) for p in parts)


def urls_of(report):
    seen = []
    for m in URL_RE.finditer(open(report, encoding="utf-8",
                                  errors="replace").read()):
        u = m.group(0).rstrip(".,;").split("#", 1)[0]   # a #fragment never goes
        if u not in seen:                               # to the wire: one page,
            seen.append(u)                              # one fetch, one saved body
    return seen


def _proxy_covers_scheme(scheme, host=""):
    """True only when an explicit HTTP(S) proxy for `scheme` is active and `host`
    is not bypassed by NO_PROXY (checked per host via urllib.request.proxy_bypass),
    meaning egress-proxy.py enforces DNS/IP checks for this host (M2-F33)."""
    if host and urllib.request.proxy_bypass(host):
        return False
    if scheme == "https":
        return bool(os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy"))
    if scheme == "http":
        return bool(os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy"))
    return False


def _validate_public_url(u):
    """Refuse non-http(s) schemes, alternate IPv4 address forms (hex/octal/short/int),
    and any literal or resolved non-global IP (loopback, RFC 1918, link-local,
    RFC 6598 CGNAT, multicast)."""
    parsed = urllib.parse.urlsplit(u)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise OSError(f"scheme {scheme!r} is not allowed")
    host = parsed.hostname or ""
    if not host:
        raise OSError("missing host")
    try:
        lit_ip = ipaddress.ip_address(host)
    except ValueError:
        lit_ip = None
    if lit_ip is not None:
        if not lit_ip.is_global or lit_ip.is_multicast:
            raise OSError(f"{host} is a non-public address")
    elif is_address_form(host):
        raise OSError(f"{host} is a non-public address (address form)")
    elif not _proxy_covers_scheme(scheme, host):
        for ai in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(ai[4][0])
            if not ip.is_global or ip.is_multicast:
                raise OSError(f"{host} resolves to a non-public address")


def _norm_host(u):
    return (urllib.parse.urlsplit(u).hostname or "").rstrip(".").lower()


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        full_new = urllib.parse.urljoin(req.full_url, newurl)
        _validate_public_url(full_new)
        src_host = _norm_host(req.full_url)
        dst_host = _norm_host(full_new)
        if dst_host != src_host:
            raise OSError(f"cross-host redirect refused: {src_host!r} -> {dst_host!r} "
                          "(a citation must name the host its bytes came from)")
        return super().redirect_request(req, fp, code, msg, headers, full_new)


def selftest():
    import io
    ok, bad = [0], [0]

    def check(cond, msg):
        if cond:
            ok[0] += 1
        else:
            bad[0] += 1
            print(f"FAIL {msg}", file=sys.stderr)

    env_keys = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")
    old = {k: os.environ.get(k) for k in env_keys}
    try:
        os.environ["HTTP_PROXY"] = "http://127.0.0.1:8080"
        os.environ["HTTPS_PROXY"] = "http://127.0.0.1:8080"
        os.environ.pop("NO_PROXY", None)
        os.environ.pop("no_proxy", None)

        # FS1 all five alternate IPv4 address forms refuse under a proxy (direct and redirect)
        h = _SafeRedirectHandler()
        req = urllib.request.Request("http://allowed.example.com/start")
        proto = "http://"
        forms = (
            ("0x7f000001", "/secret"),
            ("0xa9fea9fe", "/latest/meta-data/"),
            ("127.1", "/secret"),
            ("2130706433", "/secret"),
            ("0177.0.0.1", "/secret"),
            ("127.0.0.1", "/secret"),
        )
        for addr, path in forms:
            u = proto + addr + path
            direct_ok = redir_ok = False
            try:
                _validate_public_url(u)
            except OSError as e:
                direct_ok = "non-public address" in str(e)
            try:
                h.redirect_request(req, io.BytesIO(), 302, "Found", {}, u)
            except OSError as e:
                redir_ok = "non-public address" in str(e)
            check(direct_ok and redir_ok, f"FS1 address form refused under proxy: {u}")

        # FS2 cross-host redirect refuses by name; same-host redirect stays allowed
        cross_why = ""
        try:
            h.redirect_request(req, io.BytesIO(), 302, "Found", {}, "http://other.example.com/hijack")
        except OSError as e:
            cross_why = str(e)
        same_req = h.redirect_request(req, io.BytesIO(), 302, "Found", {}, "http://allowed.example.com/next")
        check("cross-host redirect refused" in cross_why and same_req is not None
              and same_req.full_url == "http://allowed.example.com/next",
              f"FS2 cross-host redirect refused, same-host allowed: {cross_why!r}")

        # FS3 NO_PROXY=localhost bypasses localhost only, never switching off proxy for remote hosts
        os.environ["NO_PROXY"] = "localhost"
        os.environ["no_proxy"] = "localhost"
        remote_ok = False
        try:
            _validate_public_url("https://example.com/page")
            remote_ok = True
        except OSError:
            remote_ok = False
        check(_proxy_covers_scheme("https", "example.com") is True
              and _proxy_covers_scheme("https", "localhost") is False
              and remote_ok,
              "FS3 NO_PROXY=localhost keeps proxy coverage for remote hosts and bypasses localhost")
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    print(f"selftest: OK ({ok[0]} checks)" if ok[0] and not bad[0] else "selftest: FAIL")
    return 0 if ok[0] and not bad[0] else 1


def main(argv):
    if len(argv) == 2 and argv[1] == "--selftest":
        return selftest()
    if len(argv) != 3:
        print("usage: fetch_sources.py <report.md> <sources-dir> | --selftest", file=sys.stderr)
        return 2
    report, out = argv[1], argv[2]
    if not os.path.isfile(report):
        print(f"fetch_sources: no report at {report}", file=sys.stderr)
        return 1
    os.makedirs(out, exist_ok=True)
    opener = urllib.request.build_opener(_SafeRedirectHandler)
    bad = 0
    manifest = []
    for u in urls_of(report):
        h = hashlib.sha256(u.encode()).hexdigest()[:16]
        url_p, body_p = os.path.join(out, h + ".url"), os.path.join(out, h + ".body")
        if os.path.isfile(body_p):
            continue  # already saved: the fetch is once (the manifest pins it)
        try:
            _validate_public_url(u)
        except OSError as e:
            print(f"fetch_sources: {u} refused: {e}", file=sys.stderr)
            bad += 1
            continue
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "operator-cite/1"})
            with opener.open(req, timeout=30) as r:
                body = r.read(CAP + 1)
                final = r.geturl()  # record where a redirect actually landed
            _validate_public_url(final)
            if _norm_host(final) != _norm_host(u):
                raise OSError(f"cross-host redirect refused: {_norm_host(u)!r} -> {_norm_host(final)!r}")
        except Exception as e:
            print(f"fetch_sources: {u} refused: {e}" if isinstance(e, OSError)
                  else f"fetch_sources: {u} refused: {type(e).__name__}", file=sys.stderr)
            bad += 1
            continue
        if len(body) > CAP:
            print(f"fetch_sources: {u} past {CAP} bytes", file=sys.stderr)
            bad += 1
            continue
        with open(url_p, "w", encoding="utf-8") as f:
            f.write((final if final != u else u) + "\n")
        with open(body_p, "wb") as f:
            f.write(body)
        os.chmod(url_p, 0o600)
        os.chmod(body_p, 0o600)
        manifest.append((u, hashlib.sha256(body).hexdigest()[:16]))
    # the manifest is the seal: only bodies it names are citable truth. It is a SET of
    # (body hash, URL) pairs, written one way and read the same way; a manifest whose
    # columns are not the writer's refuses rather than guessing (the second review's
    # M3-F20: the reader used to take the columns whichever way they came, and the
    # second run swapped every pair, reding every saved citation)
    mp = os.path.join(out, "sources.manifest")
    known = set()
    foreign = False
    if os.path.isfile(mp):
        for ln in open(mp, encoding="utf-8"):
            parts = ln.strip().split("\t")
            if len(parts) != 2 or not MANIFEST_SHAPE.fullmatch(parts[0]) \
                    or not parts[1].startswith(("http://", "https://")):
                print(f"fetch_sources: sources.manifest is not the fetcher's "
                      f"({ln.strip()[:60]!r} is not <body-hash>\\t<url>); delete it "
                      "and refetch", file=sys.stderr)
                foreign = True
                continue
            known.add((parts[0], parts[1]))
    if foreign:
        return 1
    for u, h in manifest:
        known.add((h, u))   # a refetch of changed bytes re-pins the manifest
    with open(mp, "w", encoding="utf-8") as f:
        for h, u in sorted(known):
            f.write(f"{h}\t{u}\n")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
