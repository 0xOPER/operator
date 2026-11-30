#!/usr/bin/env python3
"""docs_check -- a document that says something, not a file that exists.

The row for "document the feature under docs/" used to be `grep -q '^# ..*'`:
green on four bytes. A check that any file passes is a rubber stamp, so this
one reads the document and refuses what a hollow one looks like:

  - no file, or nothing in it;
  - no title (a first-level heading);
  - no section (a heading of the second level or deeper);
  - fewer than MIN_WORDS words of prose (headings and code blocks are not prose);
  - a placeholder left in the text (TODO, TBD, FIXME, XXX, "lorem ipsum").

It judges shape, not truth: whether the words are right is the reviewer's.
Copy this template with `bin/operator.sh init`; the check is read at $PROG,
outside every seat's grants.

usage: docs_check.py <document.md>
exit: 0 the document says something, 1 refused, 2 usage
"""
import re
import sys

MIN_WORDS = 40
PLACEHOLDERS = re.compile(r"(?i)(?<![a-z0-9])(?:todo|tbd|fixme|xxx|lorem ipsum)(?![a-z0-9])")


def read_document(text):
    """(titles, sections, prose words) of a markdown document, ignoring fenced
    code blocks: a heading or a word inside one is the code's, not the document's."""
    titles, sections, words, in_code = 0, 0, 0, False
    for ln in text.splitlines():
        stripped = ln.lstrip()
        if stripped.startswith(("```", "~~~")):
            in_code = not in_code
            continue
        if in_code:
            continue
        if re.match(r"#\s+\S", stripped):
            titles += 1
        elif re.match(r"#{2,6}\s+\S", stripped):
            sections += 1
        else:
            words += len(stripped.split())
    return titles, sections, words


def main(argv):
    if len(argv) != 2:
        print("usage: docs_check.py <document.md>", file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        print(f"docs_check: {argv[1]} can't be read: {e}", file=sys.stderr)
        return 1
    titles, sections, words = read_document(text)
    bad = []
    if not text.strip():
        bad.append("the document is empty")
    if not titles:
        bad.append("no title: a document opens with a first-level heading")
    if not sections:
        bad.append("no section: a document has at least one second-level heading")
    if words < MIN_WORDS:
        bad.append(f"{words} words of prose under the headings; {MIN_WORDS} is the floor "
                   "(headings and code blocks are not prose)")
    hit = PLACEHOLDERS.search(text)
    if hit:
        bad.append(f"a placeholder is still in the text ({hit.group(0)})")
    for b in bad:
        print(f"docs_check: {b}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
