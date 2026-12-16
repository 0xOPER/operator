#!/usr/bin/env python3
"""citations -- verify every quote in a report against its SAVED source.

Runs OFFLINE (the check jail has no network). The report's [n] citations name
URLs in its numbered closing list. Each quoted passage must appear verbatim in
the matching *.body. A fabricated URL or quote leaves the row red with the
citation named.

Each '>' quotation ends with a single [n] marker. Adjacent quotations can
cite different sources. A marker covers all lines since the previous marker
in the block, and the final marker also covers any trailing lines. Empty
quotations and blocks with no marker are refused. An indented blockquote is
a blockquote like any other.

The manifest is the seal: only bodies it names are citable truth (a
hand-planted .url/.body pair certifies nothing -- the review planted one and
a fabricated quote verified against it). It is a set of (body hash, URL)
pairs, written one way and read the same way; a manifest whose columns are
not the writer's (<body-hash>\\t<url>) refuses rather than guessing, and a
#fragment is stripped from a URL before it is matched (two anchors of one
page are one saved source).

Claims without quotes pass unchallenged -- the row's label is
author-reachable and the matrix says so -- but a report with no quote at all
is red: nothing verified is nothing proved, and a check that any text passes
would stay green on a hollow twin.

usage: citations.py <report.md> <sources-dir>
exit: 0 all checked quotes verify, 1 a citation fails, 2 usage
"""
import os
import re
import sys

CITE_RE = re.compile(r"\[(\d+)\]")
QUOTE_RE = re.compile(r"^\s*>\s*(.+?)\s*\[(\d+)\]\s*$", re.M)
HASH_RE = re.compile(r"[0-9a-f]{16}")


def quote_blocks(lines):
    """The report's '>' lines as blocks: a block is one run of consecutive
    '>'-prefixed lines, each kept as the line's own text after the marker."""
    blocks, cur = [], []
    for ln in lines:
        if ln.lstrip().startswith(">"):
            cur.append(ln)
        elif cur:
            blocks.append(cur)
            cur = []
    if cur:
        blocks.append(cur)
    return blocks


def line_quote(ln):
    """The text a '>' line quotes, its [n] markers stripped: the quote is the
    line's words, not the marker."""
    text = ln.strip()[1:].strip()          # the '>' off
    text = CITE_RE.sub("", text).strip()   # the markers off
    return text


def quote_groups(blocks):
    """Pair each marker with its own lines, including any unmarked continuation."""
    for block in blocks:
        markers = [(i + 1, int(m.group(1))) for i, ln in enumerate(block)
                   if (m := CITE_RE.search(ln))]
        start = 0
        for end, n in markers[:-1]:
            yield n, block[start:end]
            start = end
        yield (markers[-1][1] if markers else None), block[start:]


def read_manifest(mp, bad):
    """The manifest as the fetcher writes it: <body-hash>\\t<url>, one pair per
    line. Returns the set of pairs; a manifest whose columns are not the
    writer's is a refusal, never a guess (the second review's M3-F20: the
    reader used to take the columns whichever way they came)."""
    sealed = set()
    try:
        with open(mp, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        return sealed
    for ln in lines:
        parts = ln.split("\t")
        if len(parts) != 2 or not HASH_RE.fullmatch(parts[0]) \
                or not parts[1].startswith(("http://", "https://")):
            bad.append(f"sources.manifest is not the fetcher's ({ln[:60]!r} is not "
                       "<body-hash>\\t<url>); refetch the sources, or delete the manifest")
            continue
        sealed.add((parts[0], parts[1]))
    return sealed


def main(argv):
    structure_only = (len(argv) == 3 and argv[1] == "--structure-only")
    if len(argv) != 3:
        print("usage: citations.py <report.md> <sources-dir> | citations.py --structure-only <report.md>", file=sys.stderr)
        return 2
    report = argv[2] if structure_only else argv[1]
    src = None if structure_only else argv[2]
    if not os.path.isfile(report):
        print(f"citations: no report at {report}", file=sys.stderr)
        return 1
    text = open(report, encoding="utf-8", errors="replace").read()
    bad = []
    sealed = set()
    bodies = {}
    if not structure_only:
        # the seal: the manifest's (body hash, URL) pairs, read the way the fetcher
        # writes them; only bodies a pair names are citable truth
        mp = os.path.join(src, "sources.manifest") if src else ""
        sealed = read_manifest(mp, bad) if mp else set()
        import hashlib
        for name in (os.listdir(src) if src and os.path.isdir(src) else []):
            if not name.endswith(".body"):
                continue
            body = open(os.path.join(src, name), "rb").read()
            h = hashlib.sha256(body).hexdigest()[:16]
            if any(h == p[0] for p in sealed):
                bodies[h] = body
    # the [n] -> URL map comes from the NUMBERED CLOSING LIST only (a URL in
    # prose is not a citation target -- the review made a decoy URL [1]); a
    # #fragment is stripped: two anchors of one page are one saved source
    listed = {int(m.group(1)): m.group(2).split("#", 1)[0] for m in re.finditer(
        r"^\s*(\d+)\.\s*(https?://[^\s]+)\s*$", text, re.M)}
    # a '>' quote line the grammar can't hold (trailing text after its marker)
    # is a HUMAN-VISIBLE QUOTE the machine didn't check -- refuse rather than
    # silently skipping (the review slipped one past)
    blocks = quote_blocks(text.splitlines())
    for block in blocks:
        for ln in block:
            if not QUOTE_RE.match(ln) and CITE_RE.search(ln):
                bad.append(f"an unparseable quote line: {ln.strip()[:60]!r}")
            elif len(CITE_RE.findall(ln)) > 1:
                bad.append(f"multiple citation markers on one quote line: {ln.strip()[:60]!r}")
    if structure_only:
        cites = [int(m.group(1)) for m in CITE_RE.finditer(text)]
        if not text.strip() or not cites or not listed:
            bad.append("report must carry inline [n] citations and a closing numbered URL list")
        for n in cites:
            if n not in listed:
                bad.append(f"[{n}] has no URL at that position in the numbered list")
        for b in bad:
            print(f"citations: {b}", file=sys.stderr)
        if bad:
            return 1
        print(f"citations: structure verified ({len(cites)} citation(s), {len(listed)} listed URL(s))")
        return 0
    if not QUOTE_RE.search(text):
        bad.append("no quote to verify: a report with no '>' quote line cites nothing")
    n_q = 0
    for n, block in quote_groups(blocks):
        if n is None:
            bad.append(f"a '>' quote block with no citation marker, so none of it is "
                       f"verified: {block[0].strip()[:60]!r}")
            continue
        if not any(line_quote(ln) for ln in block):
            bad.append(f"[{n}] empty quote: a marker alone quotes nothing")
            continue
        u = listed.get(n)
        if u is not None:
            hit = next((h for h in bodies if (h, u) in sealed), None)
            if hit is None:
                bad.append(f"[{n}] {u}: no saved source (fabricated URL or unfetched)")
                continue
            body = bodies[hit]
        else:
            bad.append(f"[{n}] has no URL at that position in the numbered list")
            continue
        for ln in block:
            q = line_quote(ln)
            if not q:
                continue    # a bare '>' spacer line quotes nothing
            n_q += 1
            if q.encode() not in body:
                bad.append(f"[{n}] quote not verbatim in {u}: {q[:60]!r} "
                           f"(every line of a blockquote is verified)")
    for b in bad:
        print(f"citations: {b}", file=sys.stderr)
    if bad:
        return 1
    print(f"citations: {n_q} quote line(s) verified against saved sources")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
