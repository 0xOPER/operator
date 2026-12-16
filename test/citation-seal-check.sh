#!/usr/bin/env bash
# The citation seal, as the ratchet's 5th-column test: an UNSEALED .body
# (no manifest entry) must leave citations rc 1; a sealed one greens.
set -uo pipefail
ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
export ROOT
T=$(mktemp -d); trap 'rm -rf "${T:?}"' EXIT
python3 -I - "$T" <<'PY' || exit 1
import hashlib, json, os, subprocess, sys
T = sys.argv[1]
body = b"<html>planted words</html>"
h = hashlib.sha256(body).hexdigest()[:16]
src = os.path.join(T, "sources"); os.makedirs(src)
open(os.path.join(src, h + ".body"), "wb").write(body)
open(os.path.join(src, h + ".url"), "w").write("https://planted.example.com/x\n")
open(os.path.join(T, "report.md"), "w").write(
    "T\n\n> planted words [1]\n\n1. https://planted.example.com/x\n")
r = subprocess.run([sys.executable, "-I",
                    os.path.join(os.environ["ROOT"],
                                 "profiles/templates/research/checks/citations.py"),
                    os.path.join(T, "report.md"), src],
                   capture_output=True, text=True)
assert r.returncode == 1, f"unsealed body verified: {r.stdout} {r.stderr}"
# sealed: same body, now in the manifest, greens
open(os.path.join(src, "sources.manifest"), "w").write(f"{h}\thttps://planted.example.com/x\n")
r2 = subprocess.run([sys.executable, "-I",
                     os.path.join(os.environ["ROOT"],
                                  "profiles/templates/research/checks/citations.py"),
                     os.path.join(T, "report.md"), src],
                    capture_output=True, text=True)
assert r2.returncode == 0, f"sealed body refused: {r2.stderr}"
print("citation-seal: OK (unsealed red, sealed green)")
# a body sealed for ONE URL does not verify a citation of another: the PAIR is
# what seals, never the body alone (the second review's M3-F20 -- a .url beside
# the body is not a manifest entry)
open(os.path.join(src, "sources.manifest"), "w").write(
    f"{h}\thttps://other.example.com/y\n")
r2b = subprocess.run([sys.executable, "-I",
                      os.path.join(os.environ["ROOT"],
                                   "profiles/templates/research/checks/citations.py"),
                      os.path.join(T, "report.md"), src],
                     capture_output=True, text=True)
assert r2b.returncode == 1 and "no saved source" in r2b.stderr, \
    "a body sealed for another URL verified: " + r2b.stdout + r2b.stderr
print("citation-cross-url: OK (a body does not verify a URL it is not sealed for)")
open(os.path.join(src, "sources.manifest"), "w").write(f"{h}\thttps://planted.example.com/x\n")
# a report with nothing to verify is red: an emptied one would otherwise be green
open(os.path.join(T, "report.md"), "w").write("T\n\n1. https://planted.example.com/x\n")
r3 = subprocess.run([sys.executable, "-I",
                     os.path.join(os.environ["ROOT"],
                                  "profiles/templates/research/checks/citations.py"),
                     os.path.join(T, "report.md"), src],
                    capture_output=True, text=True)
assert r3.returncode == 1 and "no quote to verify" in r3.stderr, \
    "a quote-less report verified: " + r3.stdout + r3.stderr
print("citation-nothing: OK (a report with no quote is red)")
# a URL in prose is not a citation target: [1] must come from the numbered closing list
open(os.path.join(T, "report.md"), "w").write(
    "T\n\nSee https://planted.example.com/x in prose.\n\n> planted words [1]\n")
r4 = subprocess.run([sys.executable, "-I",
                     os.path.join(os.environ["ROOT"],
                                  "profiles/templates/research/checks/citations.py"),
                     os.path.join(T, "report.md"), src],
                    capture_output=True, text=True)
assert r4.returncode == 1, \
    "a prose decoy URL satisfied [1]: " + r4.stdout + r4.stderr
print("citation-prose-decoy: OK (a URL in prose is not a citation target)")
# an unfetched URL refuses with rc 1 (never silently skipped)
open(os.path.join(T, "report.md"), "w").write(
    "T\n\n> planted words [1]\n\n1. https://unfetched.example.com/u\n")
r5 = subprocess.run([sys.executable, "-I",
                     os.path.join(os.environ["ROOT"],
                                  "profiles/templates/research/checks/citations.py"),
                     os.path.join(T, "report.md"), src],
                    capture_output=True, text=True)
assert r5.returncode == 1, \
    "an unfetched URL verified: " + r5.stdout + r5.stderr
print("citation-unfetched: OK (an unfetched URL refuses)")
# Adjacent quotations each name their own source. Only the second source
# contains "other words", so checking every line against it gives both a
# false rejection and a false acceptance.
second = b"<html>other words after</html>"
h2 = hashlib.sha256(second).hexdigest()[:16]
open(os.path.join(src, h2 + ".body"), "wb").write(second)
with open(os.path.join(src, "sources.manifest"), "a") as f:
    f.write(f"{h2}\thttps://second.example.com/y\n")

def cited(lines):
    report = os.path.join(T, "report.md")
    with open(report, "w") as f:
        f.write(lines + "\n\n1. https://planted.example.com/x\n2. https://second.example.com/y\n")
    return subprocess.run([sys.executable, "-I",
                           os.path.join(os.environ["ROOT"], "profiles/templates/research/checks/citations.py"),
                           report, src], capture_output=True, text=True)

valid = cited("> planted\n> words [1]\n> other words [2]\n> after")
assert valid.returncode == 0 and "4 quote line(s)" in valid.stdout, valid.stderr
wrong = cited("> other words [1]\n> after [2]")
assert wrong.returncode == 1 and "[1] quote not verbatim in https://planted.example.com/x" in wrong.stderr, \
    wrong.stdout + wrong.stderr
trailing = cited("> planted words [1]\n> other words [2]\n> planted")
assert trailing.returncode == 1 and "[2] quote not verbatim" in trailing.stderr, trailing.stdout + trailing.stderr
for empty in ("> [1]", "> [1]\n> other words [2]"):
    r_empty = cited(empty)
    assert r_empty.returncode == 1 and "empty quote" in r_empty.stderr, r_empty.stdout + r_empty.stderr
multiple = cited("> planted words [1][2]")
assert multiple.returncode == 1 and "multiple citation markers" in multiple.stderr, multiple.stdout + multiple.stderr
print("citation-groups: OK (each quote matches its own source, empty and ambiguous quotes refuse)")
PY
# an unparseable quote line (trailing text the regex can't hold) reds
T2=$(mktemp -d)
python3 -I - "$T2" <<'PY2' || { rm -rf "$T2"; exit 1; }
import hashlib, os, subprocess, sys
T = sys.argv[1]
src = os.path.join(T, "sources")
os.makedirs(src)
# an unparseable quote line beside a valid quote line (whose stripped words appear in the body)
# must refuse with rc 1 on its own, not only via "no quote to verify" or verbatim mismatch
body2 = b"<html>real words trailing</html>"
h2 = hashlib.sha256(body2).hexdigest()[:16]
open(os.path.join(src, h2 + ".body"), "wb").write(body2)
with open(os.path.join(src, "sources.manifest"), "w") as f:
    f.write(h2 + "\thttps://real.example.com/s\n")
open(os.path.join(T, "report.md"), "w").write(
    "T\n\n> real words [1]\n\n> real words [1]trailing\n\n1. https://real.example.com/s\n")
r_unp = subprocess.run([sys.executable, "-I",
                        os.path.join(os.environ["ROOT"],
                                     "profiles/templates/research/checks/citations.py"),
                        os.path.join(T, "report.md"), src],
                       capture_output=True, text=True)
assert r_unp.returncode == 1, \
    "unparseable quote beside valid quote verified: " + r_unp.stdout + r_unp.stderr
print("citation-unparseable-refuse: OK (unparseable quote beside valid quote refuses)")
body = b"<html>real words</html>"
h = hashlib.sha256(body).hexdigest()[:16]
open(os.path.join(src, h + ".body"), "wb").write(body)
with open(os.path.join(src, "sources.manifest"), "w") as f:
    f.write(h + "\thttps://real.example.com/s\n")
open(os.path.join(T, "report.md"), "w").write(
    "T\n\n> real words [1] trailing after the marker\n\n1. https://real.example.com/s\n")
r = subprocess.run([sys.executable, "-I",
                    os.path.join(os.environ["ROOT"],
                                 "profiles/templates/research/checks/citations.py"),
                    os.path.join(T, "report.md"), src],
                   capture_output=True, text=True)
assert r.returncode == 1 and "unparseable" in r.stderr, \
    "trailing quote verified: " + r.stdout + r.stderr
print("citation-trailing: OK (unparseable quote reds)")
PY2
rm -rf "$T2"

# the fetcher reads its own manifest the way it writes it: a foreign manifest
# (the columns swapped, or a line that is not <body-hash>\t<url>) refuses rather
# than guessing (the second review's M3-F20)
T4=$(mktemp -d)
python3 -I - "$T4" <<'PY4' || { rm -rf "$T4"; exit 1; }
import os, subprocess, sys
T = sys.argv[1]
os.makedirs(os.path.join(T, "sources"))
open(os.path.join(T, "report.md"), "w").write(
    "T\n\n> real words [1]\n\n1. https://real.example.com/s\n")
mp = os.path.join(T, "sources", "sources.manifest")
open(mp, "w").write("https://real.example.com/s\t0123456789abcdef\n")   # columns swapped
r = subprocess.run([sys.executable, "-I",
                    os.path.join(os.environ["ROOT"],
                                 "profiles/templates/research/checks/fetch_sources.py"),
                    os.path.join(T, "report.md"), os.path.join(T, "sources")],
                   capture_output=True, text=True)
assert r.returncode == 1 and "is not the fetcher's" in r.stderr, \
    "a hand-swapped manifest was accepted: " + r.stdout + r.stderr
print("citation-manifest: OK (a manifest that is not the fetcher's refuses)")
PY4
rm -rf "$T4"

# SSRF guard: fetch_sources refuses literal loopback/CGNAT, non-http(s), and 30x redirects to loopback
T3=$(mktemp -d)
python3 -I - "$T3" <<'PY3' || { rm -rf "$T3"; exit 1; }
import importlib.util, io, os, sys, urllib.request
spec = importlib.util.spec_from_file_location(
    "fetch_sources",
    os.path.join(os.environ["ROOT"], "profiles/templates/research/checks/fetch_sources.py"))
fs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fs)
cgnat = "http://" + "100.64" + ".0.1/cgnat"
for bad_u in ("http://127.0.0.1:8080/secret", cgnat, "ftp://example.com/f"):
    try:
        fs._validate_public_url(bad_u)
        raise AssertionError(f"accepted non-public URL {bad_u}")
    except OSError:
        pass
h = fs._SafeRedirectHandler()
req = urllib.request.Request("https://example.com/start")
try:
    h.redirect_request(req, io.BytesIO(), 302, "Found", {}, "http://127.0.0.1:8080/secret")
    raise AssertionError("accepted 302 redirect to loopback")
except OSError:
    pass
print("citation-ssrf: OK (loopback, CGNAT, non-http, and 302 redirect refused)")
PY3
rm -rf "$T3"
python3 -I "$ROOT/profiles/templates/research/checks/fetch_sources.py" --selftest || exit 1
