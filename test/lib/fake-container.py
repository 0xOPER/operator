#!/usr/bin/env python3
"""fake-container -- the container runtime's protocol, for the room.

The cleanroom hides the container daemon and bwrap cannot nest in the room on
every host, so bin/environment.py's room selftest drives this shape of the
protocol instead: `image inspect`, `run -d`, `inspect --format`, `logs`, `kill`
`rm -f`, and the listing a reap asks for (`ps -aq --filter label=k=v`, then
`inspect` of what it named). It records the argv it was given, labels with all,
runs the command with NO isolation at all, and answers from its records. It isolates nothing and
enforces nothing: a pass here proves the engine built the right argv, never
that a container held. bin/environment.py --first-level proves the real daemon.

records: $FAKE_CONTAINER_DIR (the caller names it; without it nothing runs)
special command text: __fake_oom__ marks the run as killed by its memory limit
special env: FAKE_RUN_REFUSAL, when set, is printed by `run` as a daemon's refusal (rc 125);
  FAKE_OOM_LATE, when set, is the daemon that publishes the exit before it sets OOMKilled;
  FAKE_OOM_EVENTLESS, when set, is the daemon that lost the `oom` event of a fast kill ("blind"
  leaves OOMKilled false on every read too; any other value flips it true on the second read);
  FAKE_FAST, when set, is a daemon whose `run` answers at once (an arm that launches many
  runs pays no start-up time for them)
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

ZERO_DIGEST = "0" * 64


def rec(name, ext):
    return os.path.join(os.environ["FAKE_CONTAINER_DIR"], name + ext)


def out(*a, **kw):
    print(*a, **kw)


def parse_run(argv):
    d = {"mounts": [], "env": {}, "tmpfs": [], "devices": [], "log_opt": [], "gpus": None, "labels": [],
         "ulimit": []}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--":
            d["image"], d["cmd"] = argv[i + 1], argv[i + 2:]
            return d
        if a == "-d":
            d["detach"] = True
        elif a in ("-v",):
            src, dst, mode = argv[i + 1].rsplit(":", 2)
            d["mounts"].append([src, dst, mode])
            i += 1
        elif a.startswith("-e"):
            if a == "-e":
                k, _, v = argv[i + 1].partition("=")
                i += 1
            else:
                k, _, v = a[2:].partition("=")
            d["env"][k] = v
        elif a in ("--tmpfs",):
            d["tmpfs"].append(argv[i + 1])
            i += 1
        elif a in ("--log-opt",):
            d["log_opt"].append(argv[i + 1])
            i += 1
        elif a == "--ulimit":
            d["ulimit"].append(argv[i + 1])
            i += 1
        elif a in ("--device",):
            d["devices"].append(argv[i + 1])
            i += 1
        elif a == "--label":
            d["labels"].append(argv[i + 1])
            i += 1
        elif a in ("--name", "--network", "--user", "--memory", "--memory-swap",
                   "--cpus", "--pids-limit", "--log-driver", "--cap-drop", "--security-opt",
                   "--workdir", "-w"):
            d[a] = argv[i + 1]
            i += 1
        elif a in ("--read-only",):
            d["--read-only"] = True
        elif a == "--gpus":
            d["gpus"] = argv[i + 1]
            i += 1
        else:
            out(f"fake-container: unknown flag {a}", file=sys.stderr)
            sys.exit(125)
        i += 1
    out("fake-container: no command after --", file=sys.stderr)
    sys.exit(125)


def host_cwd(d):
    """The directory the command runs in: the source of the bind its -w names."""
    for src, dst, _ in d["mounts"]:
        if dst == d.get("-w", "/work"):
            return src
    return tempfile.gettempdir()


def main(argv):
    if len(argv) < 2 or not os.environ.get("FAKE_CONTAINER_DIR"):
        out("fake-container: FAKE_CONTAINER_DIR names where I keep my records", file=sys.stderr)
        return 2
    if argv[1] == "image" and len(argv) >= 6 and argv[2] == "inspect":
        if argv[-1].endswith(ZERO_DIGEST):
            out(f"Error response from daemon: No such image: {argv[-1]}", file=sys.stderr)
            return 1
        out("sha256:" + argv[-1].rsplit(":", 1)[-1])
        return 0
    if argv[1] == "ps":
        # the reap's listing: --filter label=k=v names the recorded runs whose labels carry every filter
        with open(os.path.join(os.environ["FAKE_CONTAINER_DIR"], "ps.argv.log"), "a") as f:
            f.write(json.dumps(argv) + "\n")   # what the reap asked, for a suite to read back
        # label=k=v names a value, label=k any value of that key: the daemon's two forms
        wanted = [a[len("label="):] for a in argv[2:] if a.startswith("label=")]
        for n in sorted(os.listdir(os.environ["FAKE_CONTAINER_DIR"])):
            if n.endswith(".argv.json"):
                with open(os.path.join(os.environ["FAKE_CONTAINER_DIR"], n)) as f:
                    labels = json.load(f)["labels"]
                if all(any(kv == w or kv.partition("=")[0] == w for kv in labels) for w in wanted):
                    out(n[:-len(".argv.json")])
        return 0
    if argv[1] == "events":
        # the witness of a 137 (bin/environment.py memory_kill): the actions of one container
        name = next((a.partition("=")[2] for a in argv if a.startswith("container=")), "")
        lost = os.environ.get("FAKE_OOM_EVENTLESS")   # the daemon that lost the event of a fast kill
        acts = ["create", "start"] + (["oom"] if os.path.exists(rec(name, ".oom")) and not lost else []) \
            + (["die"] if os.path.exists(rec(name, ".rc")) else [])
        for a in acts:
            out(a)
        return 0
    if argv[1] == "run" and os.environ.get("FAKE_RUN_REFUSAL"):
        out(os.environ["FAKE_RUN_REFUSAL"], file=sys.stderr)   # refused as a daemon does
        return 125
    if argv[1] == "run":
        d = parse_run(argv[2:])
        name = d["--name"]
        with open(rec(name, ".argv.json"), "w") as f:
            json.dump(d, f, sort_keys=True)
        env = {"PATH": "/usr/bin:/bin", "HOME": "/tmp", **d["env"]}
        rcf, oom = rec(name, ".rc"), rec(name, ".oom")
        # a shell stays behind the command to write its exit code down
        wrap = '"$@"; r=$?; echo "$r" > "$RC"; exit "$r"'
        with open(rec(name, ".out"), "wb") as of:
            p = subprocess.Popen(["/bin/sh", "-c", wrap, "fake", *d["cmd"]], cwd=host_cwd(d),
                                 env=dict(env, RC=rcf), stdin=subprocess.DEVNULL,
                                 stdout=of, stderr=subprocess.STDOUT, start_new_session=True)
        with open(rec(name, ".pid"), "w") as f:
            f.write(str(p.pid))
        if any("__fake_oom__" in c for c in d["cmd"]):
            open(oom, "w").close()
        time.sleep(0.01 if os.environ.get("FAKE_FAST") else 0.3)
        out("fake-" + name)
        return 0
    name = argv[-1]   # inspect, logs, kill and rm all end with the container's name
    if argv[1] == "inspect" and any("{{json .Config.Labels}}" in a for a in argv):
        # the reap's question, in the daemon's shape: one line per container it named
        fmt = argv[argv.index("--format") + 1]
        for n in argv[argv.index("--format") + 2:]:
            if not os.path.exists(rec(n, ".argv.json")):
                out(f"Error: No such object: {n}", file=sys.stderr)
                return 1
        for n in argv[argv.index("--format") + 2:]:
            with open(rec(n, ".argv.json")) as f:
                d = json.load(f)
            out(fmt.replace("{{.Id}}", n).replace("{{.Name}}", "/" + n)
               .replace("{{.State.Status}}", "exited" if os.path.exists(rec(n, ".rc")) else "running")
               .replace("{{json .Config.Labels}}", json.dumps(dict(kv.split("=", 1) for kv in d["labels"]),
                                                                 sort_keys=True)))
        return 0
    if argv[1] == "inspect":
        if not os.path.exists(rec(name, ".argv.json")):
            out("Error: No such object", file=sys.stderr)
            return 1
        if os.path.exists(rec(name, ".rc")):
            with open(rec(name, ".rc")) as f:
                rc, status = f.read().strip() or "0", "exited"
        else:
            rc, status = "0", "running"
        oom = "false" if os.environ.get("FAKE_OOM_LATE") else "true" if os.path.exists(rec(name, ".oom")) else "false"
        eventless = os.environ.get("FAKE_OOM_EVENTLESS")
        if eventless and os.path.exists(rec(name, ".oom")) and status == "exited":
            # "blind": killed before the watcher existed (flag stays false on every read);
            # otherwise the flag is set after the exit was read once: first false, then true
            if eventless == "blind":
                oom = "false"
            else:
                oom = "true" if os.path.exists(rec(name, ".exit_seen")) else "false"
                open(rec(name, ".exit_seen"), "w").close()
        out(argv[argv.index("--format") + 1]
            .replace("{{.State.Status}}", status)
            .replace("{{.State.ExitCode}}", rc)
            .replace("{{.State.OOMKilled}}", oom))
        return 0
    if argv[1] == "logs":
        if os.path.exists(rec(name, ".out")):
            with open(rec(name, ".out"), "rb") as f:
                sys.stdout.buffer.write(f.read())
        return 0
    if argv[1] in ("kill", "rm") and os.path.exists(rec(name, ".pid")) and not os.path.exists(rec(name, ".rc")):
        # the run's whole session, as the daemon's kill does; rm -f stops a running
        # container the same way before it removes it (a reap removes by rm alone)
        try:
            with open(rec(name, ".pid")) as f:
                os.killpg(int(f.read()), signal.SIGKILL)
        except (OSError, ValueError):
            pass
        with open(rec(name, ".rc"), "w") as f:
            f.write("137")
    if argv[1] == "kill":
        out(name)
        return 0
    if argv[1] == "rm":
        keep = (".argv.json",) if os.environ.get("FAKE_NO_RM") == "1" else ()  # a selftest reads the argv back
        for ext in (e for e in (".argv.json", ".out", ".rc", ".oom", ".pid", ".exit_seen") if e not in keep):
            try:
                os.unlink(rec(name, ext))
            except OSError:
                pass
        return 0
    out(f"fake-container: unknown verb {argv[1:]}", file=sys.stderr)
    return 125


if __name__ == "__main__":
    sys.exit(main(sys.argv))
