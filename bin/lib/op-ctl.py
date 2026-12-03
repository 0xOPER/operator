#!/usr/bin/env python3
"""op-ctl -- the manager's way into the engine: `operator ctl <verb> [key=value ...]`.

The jail that holds the door carries this client at /engine/op-ctl.py, behind
`operator` (first on its PATH). It carries the ask and brings the answer back:
a verb and its arguments go to the engine's socket as one JSON object, and one
JSON object comes back -- what ran, or a refusal with its code and its fix. The
engine decides everything (bin/ctl.py); this file decides nothing, and knows no
verb and no code by itself: help and why read the table the engine rendered
into the jail (/engine/ctl-table.json) and ask nothing.

usage: operator ctl <verb> [key=value ...] [--json FILE]
       operator ctl why <code>
       operator ctl help [<verb>]
   key=value      one argument; its value is the rest of the word after the first =
   --json FILE    the arguments as one JSON object (FILE is - for stdin), beside
                  or instead of key=value
env: OPERATOR_CTL_SOCKET (the jail's door; spawn.py plants it for the seat that
     holds the operator role), OPERATOR_CTL_TABLE (the rendered table; default
     /engine/ctl-table.json)
exit: 0 the verb ran; 1 the door refused, or the code is unknown (the JSON
      names the code and the fix); 2 no door in this jail, a bad ask, or the door
      could not answer (VOID: the JSON says whether the verb ran)
"""
import json
import os
import socket
import sys

SCHEMA = 1
USAGE = ("usage: operator ctl <verb> [key=value ...] [--json FILE]\n"
         "       operator ctl why <code>\n"
         "       operator ctl help [<verb>]\n"
         "       operator ctl help lists the verbs and what each takes")
TABLE = os.environ.get("OPERATOR_CTL_TABLE") or "/engine/ctl-table.json"
WAIT = 60                       # seconds for the engine to answer one request
ANSWER_CAP = 2 * 1024 * 1024    # the door bounds its answer far below this; past it, it is not the door's


class Usage(Exception):
    """The ask itself is malformed: refused here, before anything is sent."""


class NoTable(Exception):
    """The rendered table isn't in this jail: no door was planted here."""


def _fail(code, why, fix):
    print(json.dumps({"schema": SCHEMA, "ok": False, "code": code, "why": why, "fix": fix, "rc": 2},
                     sort_keys=True))
    return 2


def _table():
    if not os.path.isfile(TABLE):
        raise NoTable(f"no table at {TABLE}: this jail holds no manager's door")
    try:
        with open(TABLE, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        raise NoTable(f"the table at {TABLE} won't read ({e})")
    if not isinstance(doc, dict) or not isinstance(doc.get("verbs"), dict) \
            or not isinstance(doc.get("codes"), dict):
        raise NoTable(f"the table at {TABLE} is not one")
    return doc


def _parse(args):
    """(verb, pairs, json file): what the command line asks. The verb comes
    first; every word after it is key=value or --json FILE."""
    verb, pairs, jfile, i = None, [], None, 0
    while i < len(args):
        a = args[i]
        if a == "--json":
            if i + 1 >= len(args):
                raise Usage("--json wants a file (or - for stdin)")
            jfile = args[i + 1]
            i += 2
            continue
        if verb is None:
            if a.startswith("-"):
                raise Usage(f"the verb comes first, not {a}")
            verb = a
            i += 1
            continue
        key, sep, value = a.partition("=")
        if not sep or not key:
            raise Usage(f"every argument after the verb is key=value: {a!r}")
        pairs.append((key, value))
        i += 1
    if verb is None:
        raise Usage("name a verb (operator ctl help lists them)")
    return verb, pairs, jfile


def _request(verb, pairs, jfile):
    """The ask as one JSON object: the verb and its arguments, nothing else."""
    req = {"verb": verb}
    for key, value in pairs:
        if key in req:
            raise Usage(f"{key} is given twice")
        req[key] = value
    if jfile is not None:
        try:
            if jfile == "-":
                text = sys.stdin.read()
            else:
                with open(jfile, encoding="utf-8") as f:
                    text = f.read()
            extra = json.loads(text)
        except (OSError, ValueError, UnicodeDecodeError) as e:
            raise Usage(f"--json {jfile} is not a readable JSON object ({e})")
        if not isinstance(extra, dict):
            raise Usage(f"--json {jfile} holds no JSON object")
        for key, value in extra.items():
            if key == "verb":
                if value != verb:
                    raise Usage(f"--json names verb {value!r}, the command line names {verb!r}")
                continue
            if key in req:
                raise Usage(f"{key} is given twice")
            req[key] = value
    return req


def _ask(req):
    """The door's answer as it came, or None and why when there is none."""
    sock_path = os.environ.get("OPERATOR_CTL_SOCKET")
    if not sock_path or not os.path.exists(sock_path):
        return None, "nosocket"
    data = b""
    sent = False
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(WAIT)
        s.connect(sock_path)
        s.sendall(json.dumps(req, ensure_ascii=True).encode("utf-8"))
        sent = True
        s.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            data = b"".join(chunks)
            if len(data) > ANSWER_CAP:
                break
    except TimeoutError:
        if sent:
            return None, "timeout"
        return None, "closed: timed out before send"
    except OSError as e:
        return None, f"closed: {e}"
    finally:
        s.close()
    return data, None


def _answer(data):
    """The client's exit code: the door's own (0 ran, 1 refused, 2 void) when
    it came whole, else 2."""
    try:
        ans = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(ans, dict):
        return None
    return ans if isinstance(ans.get("rc"), int) else {**ans, "rc": 0 if ans.get("ok") is True else 2}


def _why(code):
    try:
        table = _table()
    except NoTable as e:
        return _fail("E_TABLE", str(e), "this client belongs in the operator seat's jail, where the "
                                       "engine renders the table with the door")
    doc = table["codes"].get(code)
    if not isinstance(doc, dict):
        print(json.dumps({"schema": SCHEMA, "code": code, "known": False, "codes": sorted(table["codes"])},
                         sort_keys=True))
        return 1
    print(json.dumps({"schema": SCHEMA, "code": code, "known": True, **doc}, sort_keys=True))
    return 0


def _help(verb):
    try:
        table = _table()
    except NoTable as e:
        return _fail("E_TABLE", str(e), "this client belongs in the operator seat's jail, where the "
                                       "engine renders the table with the door")
    if verb is None:
        print(json.dumps({"schema": SCHEMA, "verbs": table["verbs"]}, sort_keys=True))
        return 0
    doc = table["verbs"].get(verb)
    if not isinstance(doc, dict):
        print(json.dumps({"schema": SCHEMA, "verb": verb, "known": False, "verbs": sorted(table["verbs"])},
                         sort_keys=True))
        return 1
    print(json.dumps({"schema": SCHEMA, "verb": verb, **doc}, sort_keys=True))
    return 0


def main(argv):
    if argv[:1] == ["ctl"]:
        argv = argv[1:]
    if not argv:
        print(USAGE, file=sys.stderr)
        return 2
    if argv[0] == "why":
        if len(argv) != 2:
            print(USAGE, file=sys.stderr)
            return 2
        return _why(argv[1])
    if argv[0] == "help":
        if len(argv) > 2:
            print(USAGE, file=sys.stderr)
            return 2
        return _help(argv[1] if len(argv) == 2 else None)
    try:
        req = _request(*_parse(argv))
    except Usage as e:
        return _fail("E_USAGE", str(e), "operator ctl help lists the verbs and what each takes")
    data, why = _ask(req)
    if data is None:
        if why == "nosocket":
            return _fail("E_NOSOCKET", "no manager's door in this jail: OPERATOR_CTL_SOCKET names no socket",
                         "only the seat that holds the operator role has one ([seat.op] with an adapter in "
                         "team.toml, docs/authoring.md)")
        if why == "timeout":
            return _fail("E_VOID", f"no answer in {WAIT:g} s; the request may still run",
                         "read the run's events before asking again")
        return _fail("E_CLOSED", "the door did not take the connection: " + why[len("closed: "):],
                     "the door is open only for the seat's turn: ask again in it")
    ans = _answer(data)
    if ans is None:
        return _fail("E_VOID", "the door answered nothing readable",
                     "ask again; if it stays silent, the run's events and the call log say why")
    sys.stdout.write(json.dumps(ans, sort_keys=True) + "\n")
    return ans["rc"]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
