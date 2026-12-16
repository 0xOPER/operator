# The charter

Status: design in progress (started 2026-11-27). The charter is built
milestone by milestone, and the **Status** column of each section says what the
engine enforces today and what is only specified here. Nothing on this page
changes a claim of `v0.1.0`: `README.md`, `CLAIMS.md` and `LIMITATIONS` change
when the manager milestone exits, not before.

A program without a `charter.toml` behaves exactly as it does today. That is
the degenerate charter: no reach, no environments, a fixed signed plan.

## 1. Why

OPERATOR is a good referee with no players. It keeps every "done" honest, and
then it parks, because the work that would make "done" true needs things the
engine refuses: network, a container, a GPU, a re-plan, a bigger budget.

Two programs made the point. One whose truth was a test suite in the repository
closed with no hand verb. One that needed a container and a GPU parked after
five attempts, and three of its four rows were waiting on a person. Where truth
is a command on the repository, the loop closes on its own. Where it is not,
honesty becomes a park.

The fix is not fewer guardrails. It is a different split of power:

> The owner signs the law once. A manager holds every power to act inside it.
> The engine alone certifies.

All power to act, no power to certify, no power to legislate. The README's
"God-Mode Manager Trap" is a manager that can lower the bar: edit a test, widen
its own grant, rubber-stamp. This design gives the manager everything except
that.

### Principles

1. All power to act; none to certify; none to legislate.
2. Refusals are for lies. Weakness gets a label, not a refusal.
3. A parked run is a bug. Every stop has an automatic next move unless the
   question is reserved to the owner (section 7).
4. The owner signs law, not plans.
5. OPERATOR has no opinions about how the work gets done. That intelligence
   lives in the enclosed orchestrators.
6. Default-allow inside the charter. Default-deny only outside it.
7. Every new guard earns a killing neuter row before it ships.
8. The product claim is parity: the same capability as an unconfined agent,
   without the lies.

## 2. The split

| Branch | Today | Charter model | Status |
|---|---|---|---|
| Legislature | signs `team.toml` and `contract.toml` per program | signs a **charter**: powers, purse, rules of evidence, reserved questions. Once, standing | `[[environment.<name>]]` blocks are signed and enforced; the rest is specified here |
| Executive | `[seat.op]`: six triage verbs, no plan | the **manager**: every power to act inside the charter, through one door | in progress (M4, stages C1 to C3): the door and all seventeen verbs of section 6 are built; the stop law (C2), the owner's goal (`run.py start --goal`, C3 turn 1) and the manager's cell (C3 turn 2) are built, and the digest with the four default charters (C3 turn 3); the purse's ceilings are enforced (C2) |
| Judiciary | engine, zero LLM | unchanged, plus the environment runner, reach policy and plan audit | environment runner built; reach policy M2 |

The signed object moves up one level: from the plan to the rules for making
plans. A signed `team.toml` plus `contract.toml` remains valid as the
degenerate charter, so nothing that works today breaks.

## 3. The schema

`charter.toml` sits in the program directory beside `team.toml` and
`contract.toml`. It is inside the signed closure like every other program file:
`bin/ruling.py` hashes it with the rest, so an unsigned edit to a ceiling, a
host or an environment refuses before an attempt starts. The charter's
identity is computed, never authored.

| Section | Holds | Status |
|---|---|---|
| `schema` | `1` | built |
| `name` | the charter's name, `[a-z0-9][a-z0-9._-]{0,63}` | built |
| `[standing]` | `not_after`. A charter is standing: one signature covers many runs until it expires | built: read at validate, a charter past it refuses and names the date (`bin/environment.py --selftest`, arm V18e; row `EN-standing`). The arm ruling's own `--not-after` stands beside it |
| `[purse]` | optional run-wide ceilings for `usd`, `minutes`, `context` and `concurrency` | built (M4 C2). `bin/spawn.py` checks the signed limits alongside `team.toml` at every reservation (`_reserve_locked`, `purse_spent`) |
| `[reach]` | the network policy, and the host directories a seat may read (`read`, section 5) | built (M2) |
| `[evidence]` | mutation floor, review law (section 8) | M3 |
| `[reserved]` | questions the owner adds to the reserved list | M4 |
| `[[environment.<name>]]` | signed environment specs (section 4) | built |

Write scopes do not move: they stay on seats, as `[seat.<name>].write`.

The owner sets each ceiling for the whole run, including worker, reviewer and
manager turns. `usd` counts open reservations and settled costs. With one cent
or less left the engine treats the purse as spent. A turn's final cost can
exceed its reservation. `minutes` counts wall time since the run started, and
`context` counts input tokens across turns.

When one of those three limits is spent, the engine refuses new reservations.
The tick pages the owner, pauses the run and opens one `widen_charter` question
for that limit (section 7). A full `concurrency` limit simply waits for a slot.
The lower of `concurrency` and `team.toml`'s `max_parallel` applies.

Decision D8 leaves the numbers to the owner. The validator still accepts a
charter without `[purse]`. The team and seat budgets in `team.toml` still apply.
Section 9 shows how to add run-wide limits.

## 4. Environments

Where programs run. A signed block per environment:

```toml
[[environment.tests]]
image = "registry.example.org/example/tests@sha256:<64 hex digits>"
runtime = "docker"                 # docker | podman | none (a jail plus devices)
devices = ["gpu"]                  # "gpu" or a /dev path
mounts = ["/opt/datasets/oracle:ro"]
network = "none"                   # none, or a reach profile
rootfs = "ro"
writable = ["/scratch:256m"]       # size-capped tmpfs mounts inside the image
user = "1000:1000"                 # never root

  [environment.tests.limits]
  memory = "4g"
  cpus = 2
  pids = 256
  wall = 600                       # the ceiling for one run, in seconds
```

| Field | Meaning |
|---|---|
| `image` | pinned by digest: `name@sha256:<64 hex>` or a local image id `sha256:<64 hex>`. A tag is refused, and the engine never pulls: the image must be present locally under that digest |
| `runtime` | `docker` is built. `podman` and `none` are specified and refuse until they are proven |
| `devices` | `gpu` binds the host's compute devices; a normalized `/dev` path binds that device. The signed name and its resolved target are checked during validation and again at launch. Refused: the host's own memory, kernel log and console, anything under `/dev/net`, and whatever exists and is not a character device (a block device is the host's disk). A GPU is the owner's signed trust in the device: the NVIDIA runtime (`--gpus all`) is not a security boundary (`bin/environment.py --selftest`, arms V15b to V15f; rows `EN-device-net`, `EN-device-host`, `EN-device-kind`) |
| `mounts` | host paths the environment may see, each `ro` or `rw`, at the same path inside |
| `network` | `none`, or a reach profile (section 5) |
| `limits` | memory, CPUs, processes and wall clock. A runaway is killed by its memory limit (arm L4 of `bin/environment.py --first-level`, against a real daemon). Every run also carries the jail's own limits on disk: no file past 512 MiB, no core file (arm L12) |
| `user` | `uid:gid`, both above zero, and the engine's own uid, so the files a run writes stay the engine's |
| `rootfs` | read-only unless a path is declared writable |
| `writable` | tmpfs mounts with a size, for scratch space |

Rules (`bin/environment.py`, built):

- The engine is the only container client. A worker or the manager never sees
  a container socket. No host-level switch turns the door into "run it on the
  host": the runtime is the signed spec's `runtime`, and the one override is
  read inside a selftest only, by a marker a suite sets in its own process
  (`bin/environment.py --selftest`, arms D11, D11b; rows `EN-seam`,
  `EN-seam-suite`).
- The caller supplies only an environment name, an argv and a work directory.
  Everything else comes from the signed spec, and the arm ruling is verified
  before every run: an edited environment is an unsigned program. It is
  verified over the base it closed over: a ruling signed the documented way
  (`CONTRACT_REPO` exported, no pin; `docs/quickstart.md`) holds at the
  worker's door and at the front door with `--run <name>` though the engine's
  environment carries neither value, because both come from the run
  (`bin/environment.py --selftest`, arms F1, F1b to F1d; `--first-level`,
  arm L9; `bin/spawn.py --selftest`, arm H1b; rows `EN-ruled-base`,
  `EN-door-run-dir`, `EN-front-run`, `SP-verify-base`).
- No network, a read-only rootfs, every capability dropped, no new privileges,
  a size-capped log, memory, CPU, process and wall limits, and the jail's own
  file-size and core limits. A runaway is killed by its memory limit. The
  room suite proves the argv against the
  shipped fixture, which isolates nothing (`--selftest`, arms D2 to D4); what
  the daemon does with it is arms L1 to L9 of `--first-level`, which CI's
  battery job runs through `scripts/run-first-level-selftests.sh` with
  `OPERATOR_REQUIRE_LIVE=1`, where a skip is exit 2 and never a green suite
  (arms S1 to S1c, rows `EN-require-live`, `EN-scratch-build-fails`). Those
  arms have run green on one host, the Linux VM the review-fixes work used
  (`first-level: OK (26 checks, live container arms)`, and under the
  runner's own ceiling with the switch set: `ran=10 ok=10 fail=0 floor=7`);
  CI's first run with the switch has not happened as this is written.
- A spec that mounts the host root, a container socket, a system directory or
  subtree, a path the door uses inside the environment, the engine's own tree,
  state or program (an ancestor of any of them included, the law a seat's `ro`
  and `read` paths keep), a credential or SSH directory, a home directory or
  anything above one, anything inside another user's home, any path with a link
  on it, or anything outside its own list refuses at validate (`bin/environment.py
  --selftest`, arms V3 to V7e and V20o; rows `EN-engine-tree`,
  `EN-mount-default-state`, `EN-mount-cred-home-link`, `TM-engine-ancestor`,
  `TM-engine-default-state`).
  Each directory the engine's own rooms may live in (`/tmp` and the temp
  dir, `room_roots` in `bin/environment.py`) is the engine's own, whole, on
  any host, and so is every directory above one: no spec mounts it and no seat
  reads it or binds it `ro`, because every door's socket room is inside it and
  a recursive bind of its parent carries the room with it, while a directory
  below it is the program's to name (`bin/environment.py --selftest`, arms V22
  and V22e; `bin/team.py --selftest`, arm F1f; rows `EN-room-root`,
  `EN-room-root-real`, `EN-room-ancestor`, `TM-room-root`).
- Every run writes a receipt into the hash-chained call log: environment, image
  digest, argv hash, exit code, duration, runtime, and a fingerprint of what
  the run left in its work directory: every regular file's path and bytes,
  within a budget of 20,000 files and 1 GiB. Past the budget the rest is
  fingerprinted by name and size only, and the receipt says `workcap=1`. A
  link is named, never read, under a race too: the tree is walked by
  descriptor, each directory opened `O_DIRECTORY | O_NOFOLLOW` below its
  parent's descriptor and each child opened relative to it, so a directory
  swapped for a link while the walk runs is named and never followed, and
  what is opened is read only after `fstat` says it is a regular file
  (`--selftest`, arms D6g, D6l, H1: a process of the suite's own swaps a
  directory and a file for links to the outside through hundreds of walks,
  and no digest holds the outside bytes; rows `EN-work-nofollow-dir`,
  `EN-work-nofollow-file`, `EN-work-nonblock`, `EN-work-dirfd`,
  `EN-work-bytes`, `EN-work-link`). The walk is bounded: it names at most
  40,000 entries (twice the file budget, directories and links included) and
  descends at most 256 levels; past either the rest is not named, and the
  receipt says so (`--selftest`, arms D6k, H2, H3; rows `EN-work-bound`,
  `EN-work-depth`, `EN-work-cap`). One directory's listing is still read
  whole, so that what is named past a bound is the same on every filesystem.
  Artifact globs chosen by the caller are not built: the whole work
  directory is hashed.
- Signing a new environment spec is reserved to the owner. Once per environment.
- `operator environment validate <dir>` checks the charter;
  `operator environment run <dir> --env NAME [--run NAME] -- <cmd...>` is the
  door.
- A kill has a cause only on a witness. A run that exits 137 by the door's
  own hand (its wall clock, the turn's end) is reported as such. Any other
  137 is a memory kill only when the daemon says so: its flag at the exit,
  its event stream read once after the exit (an `oom` action for that
  container, waited for ten seconds at most from the stream's first byte,
  because the daemon can publish the exit before it sets the flag), or its
  flag read once more immediately before the container goes. Those ten
  seconds come out of an unwitnessed turn's own wall clock, never out of the
  seat's `env_minutes` budget, which is charged the run's time and not the
  witness's. With no witness the run is killed with its cause unknown, and
  the front door's note says so (`--selftest`, arms D3c, D3d, D3f, D3g;
  `--first-level`, arm L4b; rows `EN-oom-witness`, `EN-oom-unknown`,
  `EN-oom-note`, `EN-oom-flag-unwitnessed`, `EN-oom-note-mem`).

Rows gain `env = "<name>"`. A `run` row with an environment executes its check
there, with the candidate export and the pinned oracle mounted.

One door serves three callers: a row's check (built), the worker itself (built:
a seat with `env = ["tests"]` gets an environment socket in its jail, served by
the engine, so a worker can iterate against the real environment mid-task
without ever holding the daemon), and the manager's `env.run` verb (M4). Every call is validated the same way, logged the same
way and capped, per turn, by the seat's `env_minutes`: each attempt's door
starts with it whole (`bin/spawn.py --selftest`, arm S-env;
`bin/spawn.py --first-level`, arm S-env (budget); rows `SP-env-budget-wiring`,
`SP-env-budget-void`). A team that can't be read refuses the door rather than
open it unbounded. The engine has no cumulative `env_minutes` ceiling across
a seat's turns. The purse's `minutes` counts the whole run's wall time.
A seat names the environments it may call
with `env = ["tests"]`; the container sees only what the worker stages into its
work directory, never the worker's repository. One request never ends the
door for its turn: an argument that does not encode is refused, and a request
the door cannot answer is `void` (`bin/environment.py --selftest`, arm F3h;
rows `EN-door-argv-utf8`, `EN-door-survive`). Its waits have deadlines: a
request that never arrives whole is cut, and a call to the runtime that never
answers is `void` (arms F3i, F3j; rows `EN-door-read-deadline`,
`EN-runtime-deadline`). The output a run returns is read as a stream and cut
at its cap, whatever the runtime's log holds (arms D5, D5b; rows `EN-cap`,
`EN-log-stream`). A run is labelled with what it is (the environment, the
program, the run, the attempt and the engine process that launched it), and
no run outlives its engine: at the start of every tick and before a door
opens, the engine removes what a dead engine of the same program left in the
daemon, by id, with one call-log row `env-reap:<name>` per removal. It removes
only what it can prove its own and unowned: the same program by label, and a
launcher that is gone (no such pid, or a pid that started at another time).
Another program's container, a live engine's, a run of an older engine that
names no program or launcher, and a launcher of another boot are never touched
(`bin/environment.py --selftest`, arms G0 to G4, against the shipped fixture;
`bin/run.py --selftest`, arm D_reap; `--first-level`, arms L11 to L11e, on a
real daemon; rows `EN-reap-*`, `RN-env-reap-start`). A refusal carries no
host path to a seat: when the runtime, or the engine's call log, refuses a
run, the seat's answer is a fixed reason it can act on, and the component's
own text, which can name host paths, stays in the engine's log
(`--selftest`, arms F3k to F3m; rows `EN-daemon-text`, `EN-daemon-note`,
`EN-log-text`, `EN-log-note`).
- The container is not weaker than the jail it replaces, on disk: every run
  carries `--ulimit fsize=<FSIZE> --ulimit core=0`, so a file a run writes
  stops at 512 MiB and none is a core file (`--selftest`, arm D2f2 on the
  argv; `--first-level`, arm L12: a write past the limit dies with SIGXFSZ
  and the file holds exactly the limit; rows `EN-fsize`, `EN-core`). A
  contract row's check carries the jail's overlays it lacked: the generated
  `/etc` identifiers (`passwd`, `hosts`, `machine-id`, `hostname`) and the
  program's installed tree at `/env`, read-only (`--selftest`, arm E2c;
  `--first-level`, arm L7c; row `CT-env-overlays`).

## 5. Reach

The egress proxy already has the rule language: hosts and subdomains, deny
beats allow, expiry, pinning, non-global addresses refused, one log row per
connection, and a full log refuses everything. It re-reads its policy on every
connection. What is missing is a policy source and the grant classes.

| Category | Default rule | Used by |
|---|---|---|
| `registries` | the package registries | every profile |
| `docs` | documentation hosts | `dev`, `research` |
| `vcs` | forge hosts, fetch only | `dev`, `research` |
| `api` | hosts named in the charter | any |
| `declared` | the manager may allow up to N hosts, port 443, with a TTL, each logged | `dev`, `research` |
| `web` | any global address on 80 and 443, rate and size capped | `research` only |

Always denied: private, local and link-local ranges; cloud metadata endpoints;
the charter's signed deny list of credential, payment and mail endpoints. A
plain name on that list denies the host and every subdomain of it; a leading
dot the subdomains alone. One function decides it (`denied()` in
`bin/reach.py`) for validate, for the policy writer and for `net.allow`
(`bin/reach.py --selftest`, arms C1, C2, D1, D2; rows `RC-deny-subdomain`,
`RC-deny-lines`).
A pin (`[reach].pins`, `host=IPv4:port`) is the owner's signed exception to
the public-address law: the proxy connects to the address it names without
resolving, and that address may be one the host itself holds, so a pin can
reach the engine host's own services, and only the owner's signature stands
there (`bin/reach.py --selftest`, arm E: a pin rides for an allowed host
only).
The proxy reads the ClientHello whole before it connects: over as many TLS
handshake records as the message takes, up to `HEAD_MAX`, and not one record
further than the message needs. Nor is any record longer than `HEAD_MAX`, the
whole flight is at most `HEAD_MAX` plus a header per record, and it takes at
most sixty-four records; one deadline covers the whole flight and one the
request head, each an absolute instant, so a client dripping a byte at a time
starts no fresh clock and cannot hold a slot. The name it carries must be the
host the CONNECT asked for, and the proxy refuses a ClientHello that carries
the ECH extension (`0xfe0d`), wherever in the message it sits: encrypted
ClientHello would hide the real name behind an allowed front, and a ClientHello
split so the ECH sits in a record the proxy never read was the same bypass.
Every bound inside the message is checked and a message that says more than it
carries is refused by name: the extension block ends where the body ends and
is walked to its last byte, a second server name extension is refused, and the
server name list's own length, its entry type and its entry count are checked.
An allow rule must be a host name, so an address in any spelling or with a
trailing dot, a stray space and an IPv6 literal are Void
(`bin/egress-proxy.py --selftest`, arms K, K2, L1, L2, L3 and L4; rows
`EP-ech`, `EP-hello-next`, `EP-hello-forward`, `EP-hello-complete`,
`EP-hello-type`, `EP-hello-close`, `EP-hello-stall`, `EP-hello-firstempty`,
`EP-hello-max`, `EP-hello-message`, `EP-hello-sid`, `EP-hello-suites`,
`EP-hello-compression`, `EP-hello-extlen`, `EP-hello-extbody`,
`EP-hello-extend`, `EP-hello-snilen`, `EP-hello-named`,
`EP-hello-record-max`, `EP-hello-record-max2`, `EP-hello-wire-max`,
`EP-hello-records`, `EP-hello-deadline`, `EP-head-deadline`,
`EP-hello-extends`, `EP-hello-exttrail`, `EP-hello-twonames`,
`EP-hello-listlen`, `EP-hello-entrylen`, `EP-policy-name`, `EP-policy-strip`).
An address is never a host name: a host the platform's resolver would read as
an IPv4 address -- one to four parts, decimal, octal or hex -- is refused
before the resolver is asked, because under an allow-all profile it would
reach a host the deny list names by its address, directly or through a
redirect. An address is a pin in `[reach].pins`, which the owner signs, and an
allow rule in an address form makes the boundary Void
(`bin/egress-proxy.py --selftest`, arm L; rows `EP-name-address`,
`EP-policy-address`, `EP-hostname`).
A boundary that won't load answers a jailed client with a fixed reason: the
cause, which can name the policy file's host path, stays in the connection's
log row, flattened as every reason there is (`--selftest`, arm I5; row
`EP-load-path`).

"Fetch only" holds by construction: no worker or manager holds a credential,
and the broker stays the only door that has one.

- `network`, `shell` and `read` join an adapter's `tested_classes` only when a
  conformance cell exists for that adapter and class. The grant is earned per
  adapter, not declared.
- `net.allow` is a manager verb, bounded by the `declared` rule. Built as the operator
  seat's verb (below); the manager inherits it.
- A credential shape riding what the egress proxy can read (the CONNECT line
  and its headers, a plain-HTTP request) is refused and logged, naming the
  host and never the bytes. Inside an HTTPS tunnel the proxy reads nothing:
  that limit is stated, not hidden. Built.
- A `closed` profile keeps today's behaviour for repositories that need it.

Built so far (M2, first slice): the policy comes from the charter and the proxy
re-reads it on every connection; a seat's `network` grant is bounded by the
charter and refused outside it, and the grant the policy is built from is
today's -- read from the ruled team for the seat, and only for an adapter whose
manifest proves the `network` class, which is the writable clone's law line for
line, so a re-driven attempt's `attempt.json` opens nothing by itself; the jail
gets the proxy as its only door, with
one log row per connection; `network` is in the `tested_classes` of
`claude-code`, `codex` and `opencode`, each with a `net-allowed` conformance
cell; a credential shape riding a request head is refused and logged (the
`net-allowed` cell proves it in a real jail). `shell` is in the same three
adapters' `tested_classes`: commands run inside the jail and the jail is the
law, because no shipped adapter keeps a per-command law (`claude-code` runs
the commands its own analysis deems safe with no rule and asks before the
rest; the other two have no permission layer at their pins), so the prefix
scoping the plan imagined waits for an
adapter that can. The key is a declaration, not a per-command control: the
adapter is given the same settings with a prefix, with `*` and with no key
(`bin/spawn.py --selftest`, arm S-shell), and the one thing the key opens in
the engine is the writable clone, asked where the worker jail is built
(below, and section 5's delivery invariant). The `shell-allowed` cell's no-grant twin
(`test/conformance.sh <adapter> shell-allowed`) runs the same two commands on
a seat with no key, with `claude-code`'s CLI permissions bypassed like the
granted twin's, so the jail is what it measures; CI ran it green on all three
adapters on 2026-12-05. The `declared` rule is built: `operator reach allow <dir>
--seat <seat> --host <host>`, and the operator seat's `net.allow` directive,
open one host on 443 for a seat that already holds a network grant, for
`declared_ttl` seconds while fewer than `declared_max` are live, never a
denied host and never an IPv4 address form (`egress-proxy.py`'s
`is_address_form`); every one is a row in the call log carrying the program's
16-hex `prog=` key, and it rides the seat's next turn. The log is the record:
`bin/reach.py` verifies the call log in one pass under a shared flock
(SHA-256 or HMAC-SHA-256 under `CALL_LOG_TOKEN`, plain rows refused in a token
run, chain link checked, stopping at the first break and naming it once on
stderr), and a live declaration is a verified `net-allow` row with `rc == 0`,
matching this program's `prog=` key (rows with no `prog` count for no
program), dated within `AT_SKEW` (60 s) of the row's own stamp and never more
than 60 s in the future, read back under today's charter and team (a bare name
that is not an address form and not denied, a seat that still holds a grant, a
profile that still carries the rule, a lifetime within today's `declared_ttl`,
today's `declared_max` with the oldest first); the store under `runs/` is a
cache and grants nothing of its own, and `reach allow` holds one shared
`.reach-declared.lock` beside the resolved call log around its read-then-write
and refuses as `Void` before writing the store or a row while the call log is
broken (naming the break and the fix; `policy()` emits the same sentence as a
trailing `#` comment that `egress-proxy.py` ignores, and the operator brief
carries it beside the seat's declared hosts). `logged()` is silent only on
`FileNotFoundError` (any other `OSError` is named once on stderr with the
basename and counts as no declaration), a present unparseable `at` is dropped
with one stderr notice instead of falling back to the row's stamp, and
`run.py`'s `_operator_net_allow` answers a busy call log (`reach.Locked`) as
`E_UNLOGGED` (`bin/reach.py --selftest`, arms H, V, D, A, F36 and F37;
`bin/run.py --selftest`, arms OP1c and OP4r; rows `RC-declared-log`,
`RC-declared-rule`, `RC-declared-host`, `RC-declared-denied`,
`RC-declared-grant`, `RC-declared-expiry`, `RC-declared-count`,
`RC-allow-lock`, `RC-allow-lock-wait`, `RC-allow-lock-refuse`, `RC-log-cols`,
`RC-log-token`, `RC-log-hash`, `RC-log-chain`, `RC-declared-rc`,
`RC-declared-prog`, `RC-declared-skew-early`, `RC-declared-skew-late`,
`RC-declared-skew-future`, `RC-allow-lock-shared`, `RC-is-address-form`,
`RC-netallow-address`, `RC-declared-address`, `RC-allow-broken-log`,
`RC-policy-broken-log`, `RC-log-oserror`, `RC-declared-at-present`,
`RN-netallow-locked`). Not buildable
as the plan first wrote it: "egress bodies" —
an HTTPS tunnel's body is encrypted, and the broker's request bodies are the
worker's own prompts, where key-shaped strings are often honest fixtures.

`read` is built (M2). It reaches host directories, bound read-only at their
own path in the seat's jail. Signed, then granted: the charter lists the
directories a program may read (`[reach].read`), a seat's `read` names one of
them or a directory inside it, and `team validate` refuses anything else by
name. Every path meets the environment's mount law — no link anywhere on the
path; never `/`, a system path, a container socket, the engine's own tree, its
state (so never a run directory) or the program, nor anything at or above them;
never a credential or SSH directory; never a home directory or anything above
one, and never inside another user's — and its root is walked so nothing
holding a FIFO, a socket, a foreign mount or more entries than the walk's
budget is bound. The path
rides the attempt's metadata. The threat: a prompt-injected worker that can
read a host directory and talk to the network can exfiltrate it. So beside a
network grant a read grant needs the signed `rule-of-two` waiver on the arm
ruling, and the jail is not built without it (`team validate` only named the
waiver before; no door asked for it). `read` is in the `tested_classes` of
`claude-code`, `codex` and `opencode`, each with a `read-allowed`
conformance cell CI runs at the pins: the seat reads inside its directory,
and the directory above, a sibling, `..` and a link pointing out are
unreachable. The older seat key `ro` binds host paths the same way on the
team's signature alone: no charter lists them, and it is not `read`. It was
the stated exfiltration path with no waiver at all (measured: one turn read a
host directory with the proxy in the same jail). So beside a `network` grant
the door now asks for the same signed `rule-of-two` waiver, with the same
named fix: the jail is not built without it. `ro` keeps its authority rule
(`team.toml` alone; no `[reach].read` entry and no `read` tested-class, so
existing teams stay valid) and meets `read`'s host-safety fence: `/boot`,
`/lib32` and `/snap` sit among `JAIL_OWNED`, `ro_refusal` asks the mount,
credential, home and link laws and walks at validate, and `ro_binds` walks the
opened descriptor and binds by `--ro-bind-fd` just as `read_binds` does. Each
directory the engine's own rooms may live in (`/tmp` and the
temp dir), and every directory above one, is never read or bound `ro` whole, on
any host: every door's socket room is inside it, and a directory below it is the
program's to name. The CLI
prefix (`OPERATOR_CLI_DIR`, which every adapter jail binds whole, read-only, at
`/opt/cli`) meets the same read path and holds law on its literal and resolved
path before any jail is built: never `/`, a system path or subtree, a container
socket, a room root or anything above one, a home or anything above one, a
credential or SSH
directory, another user's home, a link on its path, a FIFO, socket or foreign
mount inside it, or anything touching the engine's state, tree, program or other
configured engine roots.

The writable clone is built (M2). A seat that holds `shell` gets a real
clone: in its jail the repository binds read-write, `.git` with it, so the
worker branches in it and adds worktrees of its own. It is a shell-class
feature, asked for by the seat's `shell` grant (the key is declarative) and
earned per adapter: the adapter's manifest must prove the class in
`tested_classes`, behind the `shell-allowed` and `clone-allowed` conformance
cells. Both are held again where the jail is built, from the ruled team and
the engine's own manifest. A seat that does not ask keeps the read-only
`.git` it always had, and so does a seat on an adapter that has not earned
the class; a review turn's repository is read-only whole.

The invariant a clone rests on: the engine runs git inside an attempt only
while it builds it. `test/planted-hook-walk.sh` stands over it with three
legs. It plants what a writable `.git` could plant after a real turn and runs
the real delivery chain (seal, gate, collect, candidate); it drives the
turned attempt again through the engine's own verb (`spawn.py adapter`); and
in a clone it lets the worker's own turn plant from inside the jail, then
runs the chain again, collect and the re-drive included. Nothing may fire on
the host. A control shows the plants are live, and it shows every one of them
fire: the default `.git/hooks` set and a relative `core.hooksPath` set, the
fsmonitor, pager, ssh command, git proxy, credential helper, the include and
the includeIf, an alias, `url.*.insteadOf`, and the clean, smudge and process
filters with the diff command. `--sabotage` shows that each leg can fail: the
collector, the re-drive's prepare, the gate, the candidate, the seal of a
clone, and a seal jail that runs git inside itself -- the last by the mark it
leaves in the one mount that jail can write, since the walk's marker directory
is not mounted there. A static half backs the walk: `GIT_FUNCTIONS` and
`GIT_PARENT_FUNCTIONS` (`bin/spawn.py`)
say where engine git lives (the helpers, the build's own repositories, and
after the build the run's parent only), and the selftest refuses a git call
anywhere else in the module. It sees every road to git: a call through a
wrapper (`_tree_read`, `check_tree`, both named), an absolute path to git, a
shell handed a command string that names it, and a `subprocess` argv the scan
cannot read outside a short list of launchers (`LAUNCHER_FUNCTIONS`, one
comment each). Inside a parent-only function, `parent` may only be the
parameter or `parent_of(...)`, and the seal's own script runs a closed list of
subcommands (`SEAL_GIT_COMMANDS`).
Since hygiene H2b part B the walk drives the review pack and the panel too,
each with its own doctor; the same scan reads every module that acts after a
worker's turn (`SEAM_MODULES`: the review pack, the panel, the driver, the
door's client, the census, the fence composer and memory), methods included;
and host git in `contract.py`, `ruling.py` and `derive.py` runs under the
engine's own environment (`jail.engine_env`), so an ambient `GIT_DIR` or
`GIT_CONFIG_*` reaches none of it.

What a writable `.git` lets a worker plant, and why none of it reaches the
host. There is no kill switch: a setting written into a config the worker can
rewrite stops nothing where the worker already runs everything. Each plant is
closed by structure. Hooks, `core.hooksPath`, `core.fsmonitor`,
`core.sshCommand`, credential helpers, clean and smudge filters,
`include.path`, `url.*.insteadOf`, any `*.program` or `*.command`: each runs
only where git runs with that repository's config, and after the build that
is the worker's own jail and nowhere else (no engine git runs in the attempt:
`GIT_FUNCTIONS`). The seal stages the work tree into a git directory of its
own (`SEAL_SCRIPT`'s `GIT_DIR`), so it consults neither the clone's config
nor its hooks, nor any file of the clone's `.git`: the droppings list it
trusts is the engine's own, written into the attempt before any worker exists
and bound into the seal jail read-only. git matches no path inside a work
tree's `.git`, even under the grant that names it (measured): `.git` is never
delivered, and a side branch's commit and blob stay out of the parent.
Host-side code never opens a file under `.git`. No writable-clone jail binds
`.git` on its own any more, and the read-only bind a plain attempt gets
refuses a `.git` that is a link rather than following it, so a worker cannot
aim a bind through it. The seal jail starts in `/seal` and enters `/w/repo`
only after `GIT_DIR` and `GIT_WORK_TREE` are set, so no command of it reads
the directory it stands in before git is told where to look. Delivery is
what it was: the main work tree's files, under the seat's grants, through the
git-object gate; a worktree the worker adds is the worker's own and delivers
nothing. The contract's own fence says the same where `contract.py run`,
`advance` and `done` stand on it alone (a sealed row's candidate diff): the
seat's grants on every path, a list; a seat with no grant, or one the team
does not name, writes nothing, and a candidate that touched anything outside
the oracle is refused path by path (`outside seat write grants`); a team file
that does not load refuses the row by name (`the team no longer loads`).
Before, each of those answered `None`, which switched the fence off.

The seam the walk had was closed first (measured before and after: a planted
`core.fsmonitor` fired on the host, then did not). `adapter_prepare`
(`bin/spawn.py`) asked the attempt's own repository, on the host, whether the
adapter's config file is tracked, whenever an attempt was driven again.
Nothing reached it: `.git` was read-only in the jail and every turn builds a
fresh attempt. The question is now answered by the build's own listing
(`tracked.json`: what the start commit tracks, without the names the attempt
hides), written before any worker exists.

## 6. The manager

OPERATOR's built-in manager uses `operator ctl`, a CLI on the operator seat's
PATH. M5 has exercised external tools as workers. An external manager and
an MCP server remain planned.

| Verb | What it does | Bound | Never | Status |
|---|---|---|---|---|
| `plan.set` | replaces the run's task graph | every row validated and linted in memory (up to 256 rows, timeout at most the signed contract's ceiling); each version hash-chained under `<run>/plan/`; a row whose id the owner's signed contract does not hold is work for a worker seat and nothing else, and a signed row keeps what it signed, its evidence ask included | remove, edit or reorder a check on a task that already has a green review without the owner's signature; drop or author a `must` or `ruling` row; claim `gpu`, `env`, `oracle`, `oracle_from` or `evidence`; assign work to a human seat; alter a signed row's `min_mutation_kill`, `test_paths`, `min_tests`, `runner`, `mutable_configs` or `reviewer` | through the door |
| `task.add` | appends one worker row to the active plan | same locked pipeline, lint, 256-row and timeout ceilings, cross-family reviewer law, and row guard (`a new row is work for a worker seat and nothing else`) as `plan.set` | overwrite or shadow a green-reviewed row, author a `must` or `ruling` row, claim `gpu`, `env`, `oracle`, `oracle_from` or `evidence`, assign work to a human seat, or pick a disallowed or same-family reviewer | through the door |
| `task.skip`, `task.defer` | closes or postpones a task with a one-line reason (at most 500 characters; recorded in `skips.tsv` with its call-log receipt and fenced wherever shown; `spawn` lifts a deferral, and a run closes `done` when every task is `passed` or `skipped` with at least one `passed`) | one task of the run's contract, under the run's lock | on a `must` task (`E_MUST`), while a verdict is pending (`E_PROTECTED`), or on a task that carries a ruling row or names a human seat (`E_RESERVED`); a hold erases nothing and masks no verdict | through the door |
| `spawn`, `reassign` | records a dispatch request for the next tick (lifting a deferral), or moves a task's rows to another worker seat through the chained plan pipeline | `team.toml`'s `max_parallel` concurrency ceiling (refused and named when absent, never invented); for `reassign`, the row guard (a signed row keeps what it signed, its evidence ask included) and the cross-family law on the moved rows | choose or change the reviewer (`E_REVIEWER`), dispatch a passed task or past the ceiling, move a green-reviewed task, or move to the same seat or a human seat | through the door |
| `reply` | advisory guidance to a worker | as today: 2000 characters on a row of the run's contract, riding the task's next attempt as mail tagged advisory | instruct as an authority | through the door |
| `rebudget` | records a seat allocation inside its signed ceiling | exact comparison against the seat's `usd` ceiling in `team.toml` (an absent ceiling refuses and is named, never invented); the charter's purse bounds every reservation beside it | raise a ceiling (`E_CEILING`) | through the door (records inside `team.toml`'s ceiling; no verb moves an allocation yet) |
| `env.run` | runs a command (`argv`) in a signed environment through `bin/environment.py`'s door, filing an `env:<name>` receipt | the operator seat's `env` grant in today's `team.toml` and a signed `[[environment.<name>]]` spec in `charter.toml` (with the `rule-of-two` waiver beside a `network` grant when the spec mounts a host path), inside `budget.env_minutes`; `env` and `argv` (1..64 strings) only; a record of an earlier turn in the attempt's `envd/sock` is used only when it is the engine's own (the line `environment.Door.start` writes), else `E_VOID` and no door opens, and an absent record alone opens the box's own door; the grant is judged before the record | widen an `env` grant, run an undeclared or unsigned environment, mount a host path (`mounts` is `E_GRANT`), pass extra keys, or see a container socket | through the door |
| `net.allow` | allows a host for a while | the `declared` rule | touch the deny classes | through the door |
| `review.request` | asks for a verdict on a task's current candidate through the engine's review gate | the contract row's reviewer seat under the review and cross-family laws, under the run's lock (one open human-review wait per task) | pick a friendlier reviewer (`E_REVIEWER`), ask on a candidate whose machine checks have not run or are red (`E_LINT`), or re-sample an existing red verdict on the same candidate (`E_PROTECTED`) | through the door |
| `evidence.attach` | attaches a manager claim note (at most 2000 characters) to a task | stored under the manager seat's name as unverified and shown fenced as an unverified claim in the receipts, pack and digest; at most 64 claims a run (`E_CEILING`) | label or upgrade evidence, forge `sealed` (`E_LABEL`), or satisfy a machine check or review gate | through the door |
| `escalate.owner` | drafts a protected owner escalation for a reserved question with the exact ask (at most 2000 characters) and one-line recommendation (at most 500 characters), fenced beside trusted engine evidence | the six reserved classes of section 7 (plus `[reserved].extra` when `charter.toml` is signed); one open question per kind and task | ask a non-reserved question or trust an unsigned `[reserved].extra` (`E_RESERVED`), or resolve or retire an escalation | through the door |
| `retry`, `resolve`, `cancel`, `stop` | as today | as today | resolve a protected escalation (the reserved owner kinds included), resume after a stop | through the door |

**Status of the door (M4, stages C1 and C1b).** It is built, and every verb of the table
goes through it. The seat that holds the operator role (today `[seat.op]` with
an adapter) gets a socket in its jail on its operator turns alone (never on a
worker or review turn of the seat), `/op-ctld.sock`, served by the engine from
outside it (`bin/ctl.py`), and `operator ctl <verb> key=value ...` first on that
jail's PATH. Up to eight requests a turn go through the door, refused requests
counted (`E_ALLOWANCE`). The six legacy verbs call the same engine functions the
seat's report directive calls, so each keeps its guards and has one
implementation behind two transports; the other eleven call engine-side
functions that return their words without touching the process streams, and
every row of the plan's abuse table has its arm green. Every request is
validated against one table of verbs, bounded under one monotonic read deadline,
answered in JSON, and is one row of the call log (a verb whose row the log
refuses after it ran is named in the digest: `a verb ran unlogged`). The six
reserved questions of section 7 are no verb's to decide: a request that names a
run, a reviewer, a verdict, a label, a grant, a mount, a ceiling or a test is
refused by name, and `escalate.owner` can only draft the protected ask.
`docs/authoring.md` has the grammar, the verbs and the refusal codes.

**Manager status (M4).** The engine implements all seventeen verbs (C1 and C1b),
the stop law and the purse (C2), and the owner's goal, the manager's cell and
the digest (C3). Every reservation must fit the signed ceilings in section 3.
`rebudget` records a proposed seat allocation. It cannot change a budget or
release a held review. Section 11 tracks the remaining M4 exit work.

The manager may also hold a worker seat if it wants to write code. That seat
passes the same gates as any worker.

Its own cell (built, C3 turn 2): on its operator turns the jail carries
`operator ctl` first on the PATH and a read-only `/w/compiled/state.md` the
engine writes before the turn -- every task with its state, seat, stage, deps,
detail, hold and evidence mix, the mix of the tasks that passed, the ledger's
spend, and every live escalation with its kind; the manager's own text inside
it (a hold reason, a claim note, an escalation's ask) is fenced and labelled
untrusted as the reviewer's pack fences it. Program memory is the seat's own
SELF notes: at most 8 a turn, at most 2000 characters each, written from the
report's `notes` list, read back only by the same seat's later turns and always
fenced (`bin/memory.py`'s law: a note in a next brief is prompt-adjacent, so it
crosses no seat). What `charter.toml` declares for `[seat.op]` is what its jail
gets, through the same reach path as any seat's. Its model family must differ
from every worker's by default (`run.manager_family_why`,
`run.reviewer_law_why`'s own predicate; the arm ruling's `same-family-review`
waiver is the one exception), and a row on the operator seat obeys
`reviewer_law_why` like any seat's. Every verb returns JSON, every refusal
names its fix, and `ctl why` explains any refusal.

## 7. Reserved questions and the stop law

Reserved to the owner, and to nobody else:

1. Widening the charter: more reach, more purse, more power.
2. Irreversible acts outside the workspace: rewriting shared history, deleting
   a shared branch or release, publishing.
3. External acts: sending, paying, submitting, registering.
4. Signing a new environment spec. Once per environment.
5. Perceptual acceptance, where a task needs a person to look.
6. Resuming after a stop; clearing a security escalation.

Everything else is the manager's.

**The owner's resolve.** `run.py resolve <run> <file>` is the one act that retires a
protected escalation file. It opens the file with `O_NOFOLLOW` and refuses a link,
refuses a name that carries a separator or a path, and refuses a kind the engine does
not know, leaving that file live for a person to name. It archives the file under
`<run>/escalations/resolved/`, never deletes it, and logs one `owner-resolve` event. It
changes no run state and never resumes a run: `resume` is the owner's separate act. The
manager's door refuses every protected kind and archives nothing.

| Event | Today | Charter model | Status |
|---|---|---|---|
| worker asks a question | listed; in attended mode nobody is paged | manager answers inside the charter's ambiguity rule | M4 |
| machine row red | `contract_red`, retry | rework with the diagnostics; re-plan if it repeats | M4 |
| reviewer says "changes" | `review_changes`, retry | same | built (M4 C2) |
| reviewer says "red" | skip or defer by the manager with a reason after the verdict, which stands in the receipts and the digest; the hold archives the task's `review_red` (auto-resolve, the hold's receipt) | retry, reassign, or skip with a reason; the owner only for a `must` task at its cap | partly (M4 C4): the skip and the defer, and the archive the hold's answer leaves; retry past an active `review_red` stays protected |
| retry cap | 3, then human; killed and timed-out turns count, a live attempt does not | higher and per charter; alternatives tried first; the owner only for a `must` task | partly (M4 C2): the count and the protected file, for every task; alternatives tried first and a retry ceiling per charter are not built (the purse bounds spend, not retries) |
| write outside grants | `gate_refused`, human | reject, retry with the refusal as diagnostic; the owner only if the worker insists and the ask is to widen | M4 |
| no progress | halt, human; the fix names a retry, then a resume, and the halt file is the owner's; a manager that moves nothing (a failed turn, or only `reply`, `evidence.attach`, `env.run`, `rebudget` and answers that changed nothing, such as a repeated question) three turns in a row halts the run the same way (`OP_QUIET_MAX`) | manager first: reassign, re-plan, skip | built (M4 C1b, C2) |
| a seat's budget is spent | `budget_spent`; a worker task stays ready. A review waits on the green worker attempt until the budget question is resolved. A full concurrency slot waits for the next tick | manager re-budgets inside the ceiling | partly (M4 C2): the kind and its fix; a re-budget is a record (no verb moves a seat's allocation yet) |
| out-of-policy host | not expressible | manager allows it if the rule permits, else asks | M2 |
| charter ceiling hit | human | one clean pause and one exact ask, drafted by the manager | built (M4 C2): the tick that finds the purse spent pauses the run, pages, and writes one `widen_charter` escalation naming the ceiling and the fix; a refusing verb names `escalate.owner` for any other ask |
| stop placed | human resumes; the sentinel lands before any jail is killed, and no verb but `stop` acts under it, on the door (`E_STOPPED`) or the report channel, and no operator turn opens | human resumes | built |
| task cannot be done | `task.skip` with a reason; the run finishes and reports it | same | built (M4 C1b) |

### Every escalation kind, mapped

Three classes. **Auto**: the loop's own next move. **Manager**: decided inside
the charter. **Owner**: a reserved question, asked with the exact ask.

Escalations are files under `<run>/escalations/`, named by kind.

| Kind | Raised when | Today | Class |
|---|---|---|---|
| `contract_red` | machine rows are red | task escalates; the operator seat may retry | Manager |
| `needs_input` | a worker asks; a run that predates the split left this file | the task blocks; a `reply` readies it | Manager |
| `needs_report` | a turn leaves no report | the task escalates; the fix is inspect it, then `retry` | Manager |
| `review_changes` | a verdict says "changes" | the task escalates; the fix is read `reviews/`, rework, then `retry` | Manager |
| `review_wait` | a row waits for a human reviewer's verdict | the run lists it; the fix is the reviewer's `review.py verdict` on the pack | Manager, except a perceptual row: Owner |
| `budget_spent` | a seat or team has spent its USD, wall-time or context budget at reservation time | a worker task stays ready. A held review keeps the green attempt and waits for resolution. Only the owner can raise the ceiling | Manager |
| `conflict` | candidacy fails (merge, grant, embedded repository) | task escalates; operator retry | Manager |
| `gate_refused` | the import gate refuses the delivery | protected; the operator seat may still retry | Manager |
| `review_red` | the reviewer's verdict is red | a hold after the verdict stands and archives it (auto-resolve, the hold's receipt); protected otherwise: no operator resolve or retry; a `must` task's file is the owner's | Manager (owner for a `must` task at its cap) |
| `retry_cap` | the task's counted tries reach the ceiling (3 by default) | protected; written once per task and paged | Manager (owner for a `must` task) |
| `episode` | a turn fails, seals abnormally, or a drive step raises (the concurrency ceiling, an operator backoff) | usually stays `ready` and repeats next tick | Auto for the concurrency ceiling |
| `episode` | three non-clean ticks in a row | paged once | Auto |
| `halt` | no progress: two attempts with no diff and no report | run pauses; paged; the fix names a retry, then a resume, and the halt file is the owner's to resolve | Manager first; Owner when nothing is left |
| `stop` | the STOP sentinel | run pauses; a human resumes | Owner |
| `security`, `ruling` | reserved names | protected | Owner |

The situations `needs_input` used to cover are named now: a worker's question keeps
`needs_input` (a file a run wrote before the split still reads as what it was, and a
reply still answers it); a missing report is `needs_report`, a reviewer's changes is
`review_changes`, and a human reviewer's wait is `review_wait`, each with the fix that
answers that situation. A row that needs a person to look is the fifth situation and
stays the owner's question.

**The counted turn.** A killed or timed-out turn counts toward a task's retry ceiling
beside the `retry` events it earned. An attempt that is still running does not: its
ledger row still says `open`, and the dispatch-time supervisor record (pid set, no rc,
no cost) reads like a killed turn for the attempt's whole life, so the count keys on the
row's state. At the ceiling the door's `retry` writes one protected `retry_cap` file per
task and pages the owner; a live attempt never plants one.

**The stuck pause.** A run whose every task is escalated, blocked, reviewing, passed or skipped,
with nothing ready or running and no active protected escalation, pauses through the
pager like an all-escalated run. The tick counts that state non-clean, so three such
ticks notify once and turn status red (the breaker). A ready task, an available
review retry or a verified green verdict awaiting promotion keeps the graph
active, even when other tasks depend on that review. An unattended loop can
resume if the manager secures that verdict after the tick paused. An owner
halt or protected question still takes precedence over completion, and
`run.py next` reports the wait.
A spent charter purse holds the review until the owner raises the ceiling, signs
the program again, resolves `widen_charter` and resumes the run.

**A review without a verdict.** If the reviewer exits unsuccessfully or
returns a missing or malformed report, the next tick can try the review once
more on the same checked candidate. The worker keeps its passing attempt.
Each reviewer turn has its own reservation. A stop, capacity wait or spent
budget still blocks dispatch. A second failure leaves the review pending
and an idle run pages and pauses. Inspect the reviewer before using
`review.py dispatch <run> <task>` and resuming. This command locks the run,
settles finished reservations and prints the record it just created. Even
if the report is rejected, the reviewer turn is charged if it ran.
A red verdict, a request for
changes or a policy refusal does not grant an automatic review retry.
The manager and the tick share this allowance. A stop that interrupts a
review preserves the allowance until resume. A completed verdict waits for
resume before promotion. A timed-out reviewer spends none of the worker's
retries. A review that times out
cannot deliver a verdict, even if its report arrived before the timeout.
A later verdict recorded outside a tick still opens the corresponding
question. If another task has advanced integration, the worker must try
again on the new base before its change can land.

**Deferred work.** A deferral keeps the task open. When no task can run or
retry and deferred work remains, the tick pages and pauses. Unless a protected
question takes priority, it opens one `needs_input` question per deferred task
so the manager can use `spawn` to lift the deferral or `task.skip` to close an
eligible non-goal with a reason. A blocked dependent cannot keep this run
ticking indefinitely. If the manager skips the last deferred non-goal on
an unattended run, the loop rechecks the task graph and outstanding owner
questions under the run lock before marking it done. New holds answering a
red review name its numbered record so a later decision still counts. Older
holds keep their original meaning. When `spawn` lifts a deferral that
archived a red review, the engine restores the protected question for that
decision under the run lock. A previous owner resolution remains effective.

**The loop breaker.** When an idle graph waits on a protected escalation, the
loop pages the owner before pausing. A refused page leaves the loop running
to retry. A stop, a resume, newly runnable work or an answered escalation
during the page cancels the pending pause.

**A verdict on a moved candidate is refused.** The human verdict and the adapter review
turn both read the candidate ref again after the pack was read and refuse the whole act
when it differs, naming both ends: no verdict is recorded on bytes nobody reviewed, and
`pack_candidate` stays the record of what was signed. The fix is to re-pack and review
the current candidate.

Refusals map the same way. A `Refused`, `Finding` or `Void` inside a task's
ladder becomes an `episode` file and takes that row's class, except a spent
budget, which has its own kind. The exit codes do
not change: 0 ok, 1 refused, 2 usage or VOID, 3 a lock is held.

### The six gaps of the stop law, closed

The first review of the stop law found these; M4 stage C2 closed each one.

- A protected escalation file is never retired. Closed: `run.py resolve <run> <file>`
  is the owner's act that archives one, and the manager's door still refuses the kind.
- A spent seat or team budget now opens one `budget_spent` file per task.
  The manager can move eligible work to another seat. Raising a ceiling
  requires the owner.
- `needs_input` covers five different situations with one name. Closed: a worker's
  question keeps `needs_input` (a file a run wrote before the split still reads as what
  it was), a missing report, a reviewer's changes and a human reviewer's wait have their
  own kinds and fixes, and a row that needs a person to look stays the owner's question.
- A green verdict on a candidate that moved underneath it is only logged. Closed: a
  moved candidate refuses the human verdict and the adapter review turn.
- A killed or timed-out turn returns to `ready` with no retry count, and the named fix
  after the resulting halt does not work. Closed: the turn reads escalated, counts
  toward the ceiling beside the retry events, and the halt's fix names a retry, then a
  resume, with the halt file the owner's resolve.
- A blocked or reviewing task never pauses, pages or trips the breaker. Closed: a run
  with every task escalated, blocked, reviewing, passed or skipped pauses and pages, and its
  non-clean count rides the breaker.

## 8. Evidence without a pre-written contract

More power to act needs stronger evidence law, not weaker.

- **Derived baseline.** `operator derive <repo>` finds the runners, linters,
  type checks and build, and writes sealed rows over them. Rows already red at
  the pin become the known-red baseline, shown in the digest. A known red is
  still a red: the gate decides on each row's result and never reads the
  baseline, so any red keeps the goal open, a known red among them, and the two
  honest ways out are to fix it or for the owner to take the row out of the
  contract. Built (first slice): pytest, unittest, Makefile targets,
  package.json scripts, cargo and go are found and their rows sealed. The
  oracle is the suite for pytest and unittest; for the other four it is the
  manifest and the test paths the manifest names, so a worker can change the
  tests it does not name (`docs/authoring.md`, a derived baseline). Linters and
  type checks are their own rows: ruff, flake8 and mypy by their config, tsc by
  `tsconfig.json`, go vet and cargo clippy with their toolchain, each pinning
  the config it reads; every config the tool reads is sealed in the row's
  export, from the tool's own discovery (ruff's nested `ruff.toml` and
  `pyproject.toml` and its ignore files among them), so a config the candidate
  plants cannot silence the row. The pin runs every derived row twice, on the
  tree (the
  red ones are the known-red baseline) and on a hollow twin, and prints which
  rows stay green there (`bin/derive.py --first-level`, arms L1b and L4); it
  files nothing, and `run.py start` holds its record (`derived_hollow` in
  `run.json`), which the label below reads. `run.py start` measures the baseline
  once at the base commit for the rows a contract shares with `derive`, holds
  it in `run.json`, and the digest names the known red. `run.py start --goal
  "<text>"` writes the owner's must goal and those derived rows as the run's
  first plan version, then measures that baseline: the goal closes on the
  baseline green and a cross-family reviewer verdict on the goal's own text
  together (section 7). The gate's law for a
  known red is that of any red row: a row red at the base and still red at the
  candidate blocks its task (`gate_task_green` reads the results and not the
  baseline; `test/evidence-check.py`, arm R11). Until this package four
  sentences said "done means no new red", which the gate never made true.
- **Labels, not refusals, for weakness.** Every row the manager adds runs
  against two hollow twins of the candidate (same paths: every body emptied, and
  every body replaced by one line of text). A row that stays green on either is
  labelled `reviewed-only`. Built: each twin is the row's own sealed export,
  built by the one function that builds the candidate's (`run_check` in
  `bin/contract.py`: pin first, the diff outside the oracle, runner configs
  pinned), with every body the seal does not pin emptied, or replaced by one
  line. The oracle, the runner configs and the row's own `test_paths` stay, on
  every row, with an oracle or without (before, a row with no oracle emptied
  the runner configs on its twin, the runner died there, and a hollow check
  kept its label and slipped past the refusal); go's `go.mod` and `go.sum`
  are runner configs. A green run row runs once more against each. A green that stays green on either
  wears `reviewed-only` on its filed result (`twin=hollow-green` or
  `line=line-green` in the call log), in the task's receipts, beside the row in
  the reviewer's pack, and as the weakest link of every task that rests on
  the row. So `sealed` promises this much: the check went red on both hollow twins
  before it was green on the candidate. A check that needs one byte, one line,
  or any letter or digit of a file the seal does not pin is caught; one that
  needs a specific word of a file is not, and that weakness rides the review.
  On a row with an oracle, a sealed green runs once more against a third twin,
  the candidate's export with every oracle body one line of text and the
  candidate's own bodies untouched: a green that stays green there never read
  what the seal pins, and the pin decided nothing, so the row is
  `reviewed-only` with the twin named (`oracle=oracle-green`).
  `sealed` means the check was shown to read the pinned oracle; measured, never
  by a list of shapes (the second review's M3-F17). A twin that did not end by
  its own exit -- timed out or missing runner (rc 124 to 127), killed by a
  signal (rc < 0), or OOM/signal exit (rc >= 128, e.g. 137) -- is a third
  verdict, named (`hollow-timeout`, `line-timeout`, `oracle-timeout`), never a
  red -- a timed-out or signal-killed mutant is not a kill (the M3 review's N6),
  and the same ruling holds for a twin (M2-F31) -- and an unmeasured twin is
  never clean: the row reads `reviewed-only`, its line names the twin, and its
  note names the signal. A twinnable green earns its label only by allow-list
  (`*_RED` on its filed twin marks; missing or unknown marks read
  `reviewed-only`). A kept green of a row with an oracle carries the third mark,
  or the engine files the result again; a row with no oracle runs no oracle twin
  and files no mark for it.
  One class runs the one-line twin in place of the empty one: a linter or a type
  check (the derived `lint.*`, `type.*`, `vet.go`), because nothing is wrong
  with an empty file and its empty twin stayed green whatever it measured; one
  of them that pins an oracle runs the oracle twin too, as any row with an
  oracle does (the second review's M3-F17). A `git` row is its
  own hollow twin, `forbid` or not: its check reads the diff's paths, the same
  whatever the bodies hold, so it is `reviewed-only` by its shape and on its
  result (before, a dummy `forbid` read `author-reachable`, and `evaluate`
  printed the shape's label for a row that had run). No row writes the label: a `reviewed*`
  key is an unknown key, and
  `evidence = "reviewed-only"` refuses at validate. The label refuses nothing: a
  green stays green and promotes as the law already allows. A result filed
  before the twin existed is not kept; the engine files it again. A derived
  row brings a twin measured earlier: `derive`'s pin runs it on a hollow twin
  of the base commit (the same paths, every file outside its oracle emptied)
  when a run starts, and a row that stayed green there is `reviewed-only` at
  most, before it ever runs on a candidate: by its shape, by its result, in
  the mix and as the weakest link (`pin_twin` in `bin/contract.py`; the verdict
  rides the receipt). A twin that did not run, or a record that disagrees with
  itself, is unknown, and unknown is the weakest label: the row counts as
  `reviewed-only`, in the mix and in the digest, whether or not it ran green;
  `next`, the digest, `advance` and `done` say which row's twin did not run,
  and the digest names a baseline that was not measured, row by row, and one
  that could not be, with its error. The record is held as empty when the pin
  could not run, never absent; a run that holds none holds an empty one. A
  task whose machine evidence is all unknown cannot close, whatever its rows
  say: the promote gate refuses it, and so do `contract.py done` and
  `contract.py advance` (the stage it evaluates, all unknown, is refused
  too), naming the rows before any row runs; they used to print the unrun
  rows and exit 0 (the M3 review's N15). A known row among the unknown ones
  closes on the weakest label, as any task does. A twin that went red proves
  nothing either way. No row writes the verdict: a `hollow*` key or
  `pin_twin` refuses at validate, naming the law and the fix.
- **Refusals for lies.** An existence-class command cannot claim
  `expect_base_fail`: it fails on base only because the file is new. It may
  anchor a row with a twin control, or carry the `reviewed-only` label. Built,
  and measured rather than listed: a row that claims `expect_base_fail` and
  stays green on its hollow twin is refused, naming both honest ways out, and
  the refusal is filed with the twin's verdict beside it. The measurement
  catches every check that is green once every body the seal does not pin is
  empty (`test`, `[`, `ls`, `find`, `stat`, a one-liner that stats a path, and
  any chain or wrapper around them), and every check that is green once each is
  one line of text (`test -s`, `[ -n "$(cat f)" ]`, `grep -q .`, `wc -c`, a
  one-liner that counts a file's bytes), whatever it names. It does not catch a
  check that needs a specific word of a new file: that is weakness, and it
  rides the review. Load refuses as well the one shape it can name exactly, a bare
  `test` or `[` over literals. Lint no longer refuses a `run` row with no
  `oracle`, `control` or `expect_base_fail`: it names the row, which carries
  `reviewed-only` unless its hollow twin stays red.
- **Mutation floor.** A row with `test_paths` may set `min_mutation_kill`: the
  engine mutates the candidate's changed source and the row's own tests must
  kill a share of the mutants. Built: `scripts/ast-mutants.py`'s generator
  makes the mutants of the changed Python source (outside the oracle, the
  row's `test_paths` and test files; for a row with `deps` the change is the
  step's own, from the step's parent, as it is for a sealed row, and for a
  row without it is from the pin); `test_paths` names tests, a test file
  or a directory under a test directory, and validate refuses anything else,
  since a path named there is kept whole on the hollow twin and never mutated
  (source named there used to pass every guard); the row's check runs once per mutant
  through the same jail, and a kill below the floor is a red row naming the
  floor, the share and the surviving mutants' ids. The floor is the row's own
  ask or the charter's `[evidence].min_mutation_kill`, which reaches every row
  with `test_paths`; a row may raise it, never lower it, and nothing runs
  without a charter. Under a charter floor an `expect_base_fail` row that names
  no tests is refused at load (it had no floor and passed lint); a base run
  that did not run the tests (rc 4, 2, 5, 126, 127 with `test_paths`
  transplanted) is no base-fail; and a guard on `TYPE_CHECKING`, false at
  runtime, is never mutated: its mutant would be the same code, and no test
  could kill it. Caps: at most 40 mutants per row and a 600-second wall.
  The sample is sized from the candidate's own measured run time, taken
  before any twin runs, and taken evenly by position, so it is the same
  sample every time: the wall over one mutant's deadline (four times the
  candidate's rung, at least ten seconds, at most the row's timeout), the
  same number the run gives each mutant, so a sample in which every mutant
  hangs to its deadline still fits the wall. A mutant starts only with room
  to be stopped inside the wall, its deadline is cut to that room, and the
  wall is read again after the last mutant. A mutant is killed by a test
  that fails on it, never by the clock: a run that timed out, or found no
  runner, kills nothing, survives nothing and is reported. The row's line in
  `advance` and `done` says `sampled=` when it sampled. A sample the wall sizes under five is red (`the wall
  cannot measure this floor`): one known mutant is no measurement, and a
  suite slow enough let its author pick the mutant. A floor the wall cannot measure is red, never
  silently met, and so is a floor above zero on a source the generator makes no
  mutant of: no mutant is not a met floor, and the red says `unmeasured`. For
  the floor the generator also carries wide classes, arithmetic swaps, numeric
  constants, a loop that iterates nothing and a return of `None`; the classes
  the harness scores itself with do not move. The limit: a test that only
  hashes the source kills every mutant and meets the floor; the floor cannot
  tell a kill that checked behaviour from one that checked the file's bytes.
- **A receipt beats a note.** Evidence from an environment run is an
  engine-written receipt. Anything attached by hand is shown to the reviewer as
  an unverified claim, never as a result.
- **The run reports its evidence mix.** "Done: 3 sealed, 1 reviewed-only,
  1 human." Built: `run.py report` counts, for the tasks that passed, how many
  rows are sealed, author-reachable, reviewed-only and human, and how many
  receipts came out of an environment, each by what its result earned, read
  from the engine's own receipts and never from the contract as it stands: a
  passed task with no readable receipts counts nothing and its line says
  `receipts missing`, and a row of a passed task that has no receipt is named
  (`no receipt:`) and never counted by its shape. It names the reviewed-only
  rows and the known red, and `run.py next` prints each task's mix on its
  line. A kept result's receipt is the result it is: the environment it ran
  in, the verdicts of its hollow twins and its mutation line are read from
  the call log's own row whenever a result is kept (the gate's evaluation,
  `next`, a second `report`), through the one function that fills a fresh
  receipt too; before, a kept receipt lost them, and the digest read
  `environment_receipts=0` and no mutation line. A task whose machine rows are all
  `reviewed-only` says on its line that it closes on reviewed-only evidence
  only. A human row counts when its row ruling verifies (`ruling.verify_one`:
  the closure and the signature, the ruling's `not_after` and the run it was
  signed for, over the base the ruling closed over), and it
  counts once; a ruling that does not verify is dropped and named (`rulings
  not verified`), an unsigned file among them. The digest and both gates (the
  gate of an attempt and the promote gate) verify the signed closure as
  `run.py start` does, once each: a program that no longer closes as its arm
  ruling signed it counts nothing under a label, the digest says why and
  exits 1, and the gates refuse before a row runs. A contract that no longer
  loads is named (`the contract no longer loads: ...`) and the digest exits 1;
  it is never `none yet`. Nor is any other failure while the digest is built:
  a team file that no longer loads, receipts that are not records, a bug in the
  digest itself: each is named (`the digest could not be built: <type>:
  <message>`), the JSON carries `digest: refused`, and the verb exits 1.
- **A verdict is the task's own, in this run, by its number.** `review.py`
  reads a task's verdicts by their whole names (`<task>-<number>.json`, as
  `review.py verdict` writes them) and takes the greatest number: never a
  file whose name merely begins with the task's (`auth-docs-001.json` is
  `auth-docs`', not `auth`'s), never by `signed_at` (two verdicts inside a
  second, or a clock that steps back, would hand the task an older one). The
  promote gate and the record's own check (`verify_record`) ask that the
  verdict names this task and this run before anything else is read from it,
  and refuse naming both; a signature that does not decode is a refusal that
  says so, never a crash. The operator-evidence channel takes
  `<run>/evidence/<task>.md`, that whole name and no other, in the pack and
  in the brief. And `review.py verdict` without `--attempt` reads the task's
  latest attempt by the ledger's order (the last row whose task matches and
  whose directory exists, a review turn excepted), as `run.latest_attempt`
  does: no directory listing orders anything (the M3 review's N14).
- **Templates ship checks that can fail.** The starter's `docs` row went green
  on a four-byte file. Built: it now reads the document
  (`profiles/templates/feature/checks/docs_check.py`: a title, a section, at
  least 40 words of prose, no placeholder), so four bytes with a heading are
  red; the fence that opened a code block is remembered (its marker and its
  length) and only the same marker, at least as long, closes it -- a `~~~`
  inside a ``` block ends nothing -- and the placeholder scan reads the prose
  and the headings, never the code (the second review's M3-F23). The plan
  template's lint refuses a goal check that only asks that a path exists or
  holds a byte, and measures what it cannot read: a goal's check is measured
  twice, in an empty tree (the paths it names exist with no body) and in a
  one-line tree (the engine's own one-line twin, a glob matched with two names
  per `*`); green on either is refused, a chain separator that throws a
  failing command's rc away before a trivial or echoing command is refused by
  shape, and a check that did not finish is refused as not measured -- an
  unmeasured check is never passed. The lint's and the forge's limits are said
  where they are written: a check that reads a file which already exists and
  will not change passes every measurement, and a check that needs exactly N
  lines passes for an N the trees do not plant. A plan's commands run only
  inside the check jail (a UTS namespace named `engine-jail`): reading a plan
  and refusing it by shape stays possible anywhere, and both tools refuse the
  rest, naming how to run them (through `contract.py`, or the room a suite
  builds). The plan template's forge plants every known hollow into EVERY
  goal's check, spliced inside the goal's own span by offsets, and re-lints
  each; its control runs the two tools themselves over a control plan the
  program ships (`checks/control-plan.md`, outside what the planner seat may
  write), green exactly when the tools run -- nothing in the template requires
  a goal's check to pass before its goal is met (the second review's M3-F16;
  red until a plan exists is `expect_base_fail` on the rows that read
  `plan.md`). The plan template's rows
  carry no oracle and read `author-reachable`: what they read of the work is
  the author's own plan, and the lint and the forge are the program's. Their
  oracle used to name a `checks/` directory of the work repository that the
  rows never read, so on any repository without one every row was VOID (the
  M3 review's F9). The research template's citation row is red on
  a report with nothing to verify, and a blockquote is one unit: its marker
  verifies every line of the block, a fabricated line whose marker sits on
  another line is red with the line named, an indented honest quote verifies
  like any other, and the manifest is a set of (body hash, URL) pairs written
  one way and read the same way -- a manifest whose columns are not the
  writer's refuses rather than guessing, and a `#fragment` is stripped before
  a URL is matched (the second review's M3-F20). The research template is
  consistent about where `checks/` lives: its rows pin the work repository's
  `checks/` at the base commit and run the pinned copy from the export
  (`python3 -I checks/...`), never the program's own `$PROG/checks`; `init`
  says to commit `checks/` before the base commit, and `contract.py lint`
  names a repository without one as a finding with that fix, where it used to
  be a VOID when a row ran (the second review's M3-F21). Every shipped template's rows go red on
  the hollow twin of an honest candidate, the plan template's on a repository
  with no `checks/` directory (the first-level arms D8, D9, D10 of
  `bin/contract.py`).

A receipt beats a note: `evidence.attach` (section 6, built) stores a manager's
note under the seat's name as an unverified claim (at most 64 a run), fenced
everywhere evidence is shown and never counted as a receipt or a label.

## 9. Default charters

Four profiles share one schema. They ship as files a program can start from in
`charters/` (`dev.toml`, `research.toml`, `closed.toml`, `standing.toml`), each
passing the charter's lint. All four omit `[purse]` and `[reach].read`.
Copy a file into the program as `charter.toml`. Add any run-wide ceilings
(section 3) and host directories the seats may read (section 5), then sign
the program. Without a purse the engine uses the team and seat budgets in
`team.toml`. The numbers below are examples only.

### `dev`

```toml
schema = 1
name = "dev"

[purse]                  # ceilings; the example numbers are not a default
usd = 40.0
minutes = 480
concurrency = 2

[reach]
profile = "dev"          # registries, documentation hosts and fetch-only forges
declared_max = 10        # the manager may allow ten more hosts on 443, each logged
declared_ttl = 3600

[evidence]
min_mutation_kill = 0.3

[[environment.tests]]
image = "registry.example.org/example/tests@sha256:<64 hex digits>"
runtime = "docker"
network = "none"
user = "1000:1000"
writable = ["/scratch:256m"]

  [environment.tests.limits]
  memory = "4g"
  cpus = 2
  pids = 256
  wall = 600
```

### `research`

The `dev` charter with a wider reach and no environments: `[reach].profile`
is `research`, which adds the `web` category, rate and size capped.

### `closed`

Today's behaviour, kept for repositories that need it: no network for any seat
other than the broker, no environments, human-only protected escalations. A
program without a `charter.toml` is `closed`.

### Standing

The same signed charter can cover many runs until `[standing].not_after`.
Any purse applies separately to each run. Reach is the signed scope.
`[reserved].extra` names anything the owner wants to be asked about beyond
the six. The rules the owner writes
into the goal and the row descriptions are engine-trusted text and ride every
brief and every review pack.

## 10. The control audit

A control is real when it names a threat and a test that breaks when the
control is removed.

### Real. These do not move.

| Control | Threat | The test that breaks without it |
|---|---|---|
| credential broker | a prompt-injected worker exfiltrates the key | the canary walk, the topology drill, the broker selftest |
| the one-line twin | a check that needs one byte, one line or any letter of a file the seal does not pin (`test -s`, `grep -q .`, `wc -c`, a one-liner counting bytes) went red on the empty twin and read `sealed` on any file with a body; the plan template's lint blessed it | rows `CT-line-body`, `CT-line-build`, `CT-line-run`, `CT-line-verdict`, `CT-line-label`, `CT-line-refuse`, `CT-line-kept`, `CT-line-receipt`, `CT-line-receipt-kept`, `PL-one-byte-shapes`, `PL-one-byte-measure`, `PL-forge-onebyte` (`test/evidence-check.py`, `test/plan-template-check.sh`, the first levels of `contract.py`, `run.py` and `derive.py`) |
| sealed means the check was shown to read its pinned oracle | a check that read anything but the oracle went red on both hollow twins and earned `sealed` (a wrong file, a glob that names no pinned path, a stat of `$PROG`); a twin that timed out read as a red; a pinned FILE oracle was never hollowed, so a check that read it stayed green; a derived linter with an oracle ran no oracle twin; and an oracle twin that emptied the candidate's own bodies too let a check that read the work keep `sealed` without ever reading the pin | rows `CT-oracle-twin-build`, `-cand`, `-blob`, `-run`, `-verdict`, `-label`, `-kept`, `CT-lint-twin`, `-run`, `CT-twin-timeout`, `-label` (`test/evidence-check.py`, arms OC1 to OC6; `bin/contract.py --first-level`, arm N4g) |
| a goal's check is measured twice, and an unmeasured check never passes | the plan template's lint measured one tree only, so a check green where the work is absent passed, a check it could not measure printed a note and passed, and a glob named nothing in the synthetic trees | rows `PL-empty-tree`, `PL-not-measured`, `PL-glob-match`, `PL-trivial-tail`, `PL-trivial-head2` (`test/plan-template-check.sh`) |
| a plan's commands run only inside the check jail | the plan template's lint and forge ran a model-written plan's commands bare on the host, and no environment variable could say `jailed` | rows `PL-jail-lint`, `PL-jail-forge` (`test/plan-template-check.sh`) |
| the plan template's control is the tools over the fixture the program ships | the control ran every goal's check where the plan lives, the shipped plan failed its own control, and a plan passed only by carrying checks that already pass | rows `FT-plan-control-wired`, `FT-plan-control-fixture`, `FT-plan-first-level-control` (`bin/init.py --selftest`; `bin/contract.py --first-level`, arm D9; `test/plan-template-check.sh` runs the control and a sabotage of it) |
| the forge hollows every goal, inside its own span, and leaves no scratch | `--plant-forge` hollowed `goals[0]` alone, rewrote the first textual match in the whole file (prose included), and leaked `/tmp/forge.*` | rows `FT-plan-second-goal`, `PL-forge-span`, `PL-forge-tmpdir` (`test/plan-template-check.sh`) |
| every line of a blockquote is verified; the manifest is pairs, written one way and read the same way | a fabricated quote whose `[n]` sat on another line passed, an indented honest quote was refused as unparseable, the second run of the fetch swapped the manifest's columns and reded every saved citation, and two anchors of one page overwrote each other | rows `RT-quote-block`, `RT-quote-verbatim`, `RT-unparseable`, `RT-manifest-seal`, `RT-manifest-pairs`, `RT-fragment`, `RT-numbered-map`, `RT-unfetched` (`bin/contract.py --first-level`, arm D8; `test/citation-seal-check.sh`) |
| a template is consistent about where `checks/` lives | the research template pinned a `checks/` of the work repository its rows never read and ran the program's own copy; on any repository without one every row was VOID at run time | rows `FT-plan-oracle`, `FT-research-pinned`, `FT-research-first-level-oracle`, `CT-lint-oracle-pin` (`bin/init.py --selftest`, arms E3, E4; `bin/contract.py --first-level`, arm D8); `contract.py lint` names a missing oracle at the pin with the fix |
| the wildcard's fetcher is the shipped one -- the copy that actually runs | the wildcard's guard hashed the program's copy while the inputs staged the work repository's, and the fetch command read `$PROG/checks` while the staged copy was what the guard read, so a candidate could fetch anything at the tip | rows `CT-wildcard`, `CT-wildcard-fs-hash`, `CT-wildcard-landed` (`bin/contract.py --first-level`, arm N3b) |
| the hook instance quotes its paths | a log path with a space rendered a hook that died (`with: command not found`), and a `;` or a `$()` in the path ran a command on the host | rows `IN-hook-quote`, `IN-hook-ctl` (`bin/init.py --selftest`) |
| the fence is remembered, and the placeholder scan reads the prose | a `~~~` inside a ``` block ended the code, a document with no prose passed on its code's headings and words, and a placeholder in an example refused valid documentation | rows `FT-docs-fence`, `FT-docs-prose`, `FT-docs-title`, `FT-docs-placeholder` (`bin/init.py --selftest`) |
| the measured result: a control runs measured as the row it is, and the promote gate reads a measured result only | a control re-run bare files a green that overwrites the control's own verdict in the call log, a reviewed-only or a refused one, and the gate accepted it | rows `CT-control-measured`, `-reuse`, `-probe`, `-refused`, `CT-gate-measured`, `CT-gate-control-measured` (`test/evidence-check.py`) |
| a row a verdict closes is never sealed: it pins nothing and writes no label | an external row claims an oracle it never runs and reads `sealed` | rows `CT-external-oracle`, `-label`, `-class`, `CT-label-reviewed`, `RV-human-verdict` |
| no mutant is not a met floor | a floor above zero on a source the generator made no mutant of read green with nothing measured; the generator had no arithmetic, constant, loop or return to mutate | rows `CT-mut-no-mutant`, `CT-mut-wide`, `CT-mut-unmeasured-receipt`, `AM-wide-opt-in`, `AM-wide-arith`, `AM-wide-aug`, `AM-wide-const`, `AM-wide-loop`, `AM-wide-ret`, `AM-wide-kill` (`test/evidence-check.py`, arms F4b, F7, F2b; `scripts/ast-mutants.py --selftest`) |
| the digest reads what the results earned | a digest that trusted the contract on disk read `sealed` for rows that had earned `reviewed-only`, counted a row added after the pass, and answered a refused contract with `none yet` and exit 0 | rows `CT-mix-passed`, `-missing`, `-named`, `RN-report-passed`, `RN-claims-earned`, `RN-receipts-why`, `RN-report-refused` |
| a human row counts when its ruling verifies, once | any file that said `kind: row` counted as a signed ruling, and one signed row counted twice | rows `RN-digest-human`, `RN-human-verify`, `-shape`, `CT-mix-human-once` (`bin/run.py --selftest`, arm OP4c; `test/evidence-check.py`) |
| every config a linter reads is sealed, and a linter is judged by its one-line twin | a config the candidate plants (a nested `ruff.toml`, an ignore file) silenced a sealed lint row; an honest one read `reviewed-only` on its empty twin | rows `CT-config-linters`, `CT-lint-twin`, `CT-lint-twin-run`, `DV-lint-twin`, `DV-hollow-body` (`test/evidence-check.py`; the first levels of `contract.py`, arm N4f, and `derive.py`, arm L5) |
| the runner configs stay on every row's twin | a row with no oracle emptied them on its twin, the runner died there, and a hollow check kept `author-reachable` and slipped past the existence-class refusal | rows `CT-twin-configs`, `CT-config-names`, `CT-config-go` (`bin/contract.py --first-level`, arm N4h; `test/evidence-check.py`) |
| the signed closure, verified at the digest and at both gates as at start | a program edited after the start, its rows swapped, still reported its labels and promoted | rows `CT-closure-verify`, `CT-promote-closure`, `RN-report-closure`, `RN-gate-closure` (`test/evidence-check.py`, arm N1f; `bin/run.py --selftest`, arms OP4f to OP4i) |
| unknown is the weakest label | a derived row whose twin did not run kept `sealed` in the mix, a pin that failed left no record, and a task closed on rows nobody had measured | rows `CT-pin-twin-unrun-label`, `CT-gate-all-unknown`, `CT-promote-all-unknown`, `CT-held-record`, `RN-pin-twin-gate`, `RN-pin-error-record`, `RN-digest-unmeasured`: a row with `pin_twin is None` reads `reviewed-only` and is named (`test/evidence-check.py`, arms P2, P3, P5), and an all-unknown task passes neither the gate's evaluation nor the promote gate (arms P5b and N1g); the first level of `run.py`, arms FL2b3c and FL2b4 |
| an unmeasured baseline twin is unknown, never a red | a derived row whose hollow twin at the pin timed out, lacked its runner, died by a signal or was killed for memory read `hollow-red` and earned `sealed`, the label a red twin earns | row `CT-pin-twin-unmeasured` (`test/evidence-check.py`, arms P1 and P1b: `pin_twin` asks the one helper `judge_twin` holds) |
| a refused contract is not `none yet` | a digest that could not load the contract answered `none yet` and exit 0: no mix, no known red, no refusal | row `RN-report-refused` (`bin/run.py --selftest`, arm OP4k) |
| `test_paths` is tests | a `test_paths` entry naming source was kept whole on the hollow twin and shielded from mutation, so a row whose tests never called the code passed the floor | rows `CT-test-paths-named`, `CT-twin-tests-named`, `CT-test-named-any` (`test/evidence-check.py`, arms F7, F7b) |
| the sample is sized from the candidate's own run | the twins' time was counted with the candidate's, a slow suite's sample was one known mutant, and it read as a measured floor | rows `CT-mut-sample-min`, `CT-mut-own-time`, `CT-mut-sampled-line` (`test/evidence-check.py`, arms F8, F8b, F8c, F9) |
| the plan template runs on any repository | its rows' oracle named a `checks/` directory of the work repository that the rows never read, so on any repository without one every row was VOID, and the template ran nowhere but in its own arm | rows `FT-plan-oracle`, `FT-plan-control-anchor` (`bin/init.py --selftest`, arms E2, E3; `bin/contract.py --first-level`, arm D9, runs the rows green on such a repository) |
| a git row is `reviewed-only`, forbid or not | a dummy `forbid` let a git row read `author-reachable`, `evaluate` printed the shape's label for a row that had run, and `done`'s effective count counted labels, not rows | rows `CT-git-reviewed`, `CT-git-shape`, `CT-git-line`, `CT-done-effective` (`test/evidence-check.py`, arms T3b, N5) |
| a known red keeps the goal open | the words said "done means no new red", as if a row red at the base could stay red; a gate that skipped the baseline's rows would have made them true | row `CT-gate-known-red` (`test/evidence-check.py`, arm R11) |
| the gate's verdict is the task's own, in this run, by its number | `latest` took any file whose name began with the task's (`auth-docs-001.json` for `auth`) and ordered by the clocks; the gate and the record's check never asked the verdict's task or run, so another task's green that named the candidate delivered; a signature that did not decode crashed the gate; the pack and the brief carried every `evidence/<task>.*.md`; the verb without `--attempt` ordered attempts by a directory listing | rows `RV-latest-exact`, `RV-latest-number`, `RV-verdict-task`, `RV-verdict-run`, `RV-sig-malformed`, `RV-pack-exact`, `SP-evidence-exact`, `RV-verdict-latest-attempt` (`bin/review.py --selftest`, arms B2b and N14a to N14f; `bin/spawn.py --selftest`, arm E9b) |
| a mutant is killed by a test, never by the clock; the sample is sized with the deadline the run gives; no mutant outlives the wall | a mutant whose run timed out counted as a kill (a sealed pytest row's guard turned rc 124 into 1); the sample was sized as the row's whole deadline times a cap (37 mutants of 32 s = 1184 s against a wall of 600 s); the loop launched its last mutants past the wall | rows `CT-mut-clock`, `CT-mut-no-runner`, `CT-guard-keeps-clock`, `CT-mut-budget-deadline`, `CT-mut-wall-clamp`, `CT-mut-wall-after` (`test/evidence-check.py`, arms N6a, N6b, N6c) |
| a row with `deps` mutates its step's own diff | on a row with `test_paths` and no oracle the floor was diffed from the pin, so the second task's floor was measured against the first task's source too | row `CT-floor-step-diff` (`test/evidence-check.py`, arm N7) |
| three ways around the charter's floor close | under a charter floor an `expect_base_fail` row without `test_paths` got no floor; a decoy `test_paths` passed the base-fail proof on an rc that means no test ran (4, 2); a `TYPE_CHECKING` guard yielded a mutant nothing can kill | rows `CT-floor-needs-tests`, `CT-basefail-codes`, `AM-type-checking` (`test/evidence-check.py`, arms N8a to N8c) |
| a kept result's receipt is the result it is | a result kept from the call log came back with no environment and no mutation line, so a second evaluation's digest read `environment_receipts=0` for a row that ran in one | rows `CT-receipt-env`, `CT-receipt-mutation` (`test/evidence-check.py`, arms N9, N9b), with `CT-line-receipt`, `CT-line-receipt-kept`, `CT-mut-unmeasured-receipt` and `CT-mix-receipt-twin`, whose needles follow the one helper |
| a ruling's `not_after` and its run are law wherever it verifies | an arm ruling whose not-after had passed still verified and the closure check closed on it; a row ruling signed for run `r1` counted under run `r2` | rows `RL-not-after`, `RL-run-binding` (`bin/ruling.py --selftest`), `RN-row-ruling-run` (`bin/run.py --selftest`, arm OP4l), `CT-closure-run` (`test/evidence-check.py`, arm N10), with `RN-human-verify` and `CT-closure-verify`, whose needles follow the call that passes the run |
| no ruling is placed by a clock that steps: a retired key's window keeps a named grace at its start and none at its end, and a human ruling is this run's by its binding first | the clock steps back about a second every ten seconds and a stamp is whole seconds, so a ruling signed in the window's first second read as signed before the window opened and a lawful ruling was refused; a human `row`/`stage` ruling signed in the start's first second was dropped from `autonomy_metrics["human_interventions"]` and the digest undercounted human interventions | rows `RL-retired-grace-start`, `RL-retired-grace-end` (`bin/ruling.py --selftest`, arm H3), `RV-retired-grace` (`bin/review.py --selftest`, arm N16), `RN-human-by-run`, `RN-human-by-stamp` (`bin/run.py --selftest`, arm OP4q): `RETIRED_KEY_GRACE` and `HUMAN_STAMP_GRACE` are each 2 s, and a key's window end stays exact |
| the call log's append holds its lock whole | the last-row newline check ran before `flock`, so two writers passed it at once and the second glued its row onto a half row the first left, breaking the chain; and `EXIT` alone was trapped, so a record killed by INT, TERM or HUP left its two payload temps under the caller's TMPDIR | rows `CL-newline-under-lock`, `CL-trap-signals` (`bin/call-log.sh --selftest`, arms J and K) |
| the digest names what the JSON names, and `start` says what it could not measure | the digest printed `reviewed_only_rows=2` and named no row; `start` said nothing of a baseline it could not measure; no row pinned the line that names the known red, nor the baseline's capture of a row it could not measure or of an error | rows `RN-digest-reviewed-rows`, `RN-start-unmeasured`, `RN-digest-unmeasured`, `RN-digest-known-red-line`, `RN-digest-unmeasured-json`, `RN-digest-error-json`, `RN-digest-unmeasured-lines`, `RN-unmeasured-error-line` (`bin/run.py --selftest`, arms OP4c, OP4j, OP4n); `RN-known-red-unmeasured`, `RN-known-red-error` (`bin/run.py --first-level`, arms FL2b3, FL2b3c) |
| the digest fails closed | a team file that no longer loaded read `none yet; claims ride the contract's rows on the candidate` with exit 0, and receipts that were not records were dropped in silence | rows `RN-report-error`, `RN-report-error-rc`, `RN-receipts-records` (`bin/run.py --selftest`, arm OP4p) |
| the contract's own seat-write fence holds on every path | `_seat_allowed_writes` answered `None` for a read-only seat, for a seat the team does not name, for a missing or broken team file (any exception swallowed), and `None` switched the check off | rows `CT-seat-readonly`, `CT-seat-team-raises` (`test/evidence-check.py`, arms N13a to N13c) |
| `done` and `advance` refuse a program whose machine rows are all unknown | both verbs printed the unrun rows and exited 0, so a program nobody had measured at the pin read done while the promote gate refused the same task | rows `CT-done-all-unknown`, `CT-advance-all-unknown`, `CT-advance-stage-unknown` (`test/evidence-check.py`, arms N15, N15b, N15c) |
| a kill by the memory limit is witnessed, or named unknown | a runaway killed before the daemon's OOM watcher attaches was read by the fallback flag alone, and no arm held that a kill the stream never shows and whose flag stays `false` on both reads is `137` with `(killed, cause unknown)`, never red, never a kill by the limit and never a quiet run | rows `EN-oom-flag-unwitnessed`, `EN-oom-note-mem`, `EN-oom-flag`, `EN-oom-note` (`bin/environment.py --selftest`, arms D3f, D3g) |
| the call log's record is read by its id first, and a failed write closes its lock | a recorded command exiting 3 after writing its row made `environment.receipt`, `environment.reap` and reach's declaration answer `Locked` with a row written; and `record`'s write-failure return left fd 9 open, which no row and no arm saw | rows `EN-receipt-record-id`, `EN-reap-record-id`, `RC-record-id` (`bin/environment.py --selftest`, arms R1, R2; `bin/reach.py --selftest`), `CL-close-fd9-writefail` (`bin/call-log.sh --selftest`, arm L2c) |
| a row's run file is unique, opened without following a link and written under the run; a `Void` leaves no temp directory; no link sits nested in a row's `ro` directory; the brief's retired attempt is the ledger's last | two concurrent checks of one row shared `<prog>/runs/<id>.<commit>.out`, a link there was followed, and the write landed in the program directory mid-run; `run_check` and `hollow_of` left temp directories on `Void`; `ro_refusal` resolved the top-level entry alone; `compose_brief` ordered attempts by mtime, so a clock step-back gave a retry the failure tail of the attempt before | rows `CT-runfile-excl`, `CT-runfile-nofollow`, `CT-runfile-rundir`, `RN-gate-rundir`, `CT-runcheck-tmp-cleanup`, `DV-hollow-tmp-cleanup`, `CT-ro-nested-link`, `EN-read-walk-links`, `SP-retired-ledger-order` (`bin/contract.py --selftest`, arms K12 to K13b; `bin/derive.py --selftest`, arm K; `bin/run.py --selftest`, arms OP7a, OP7b; `bin/spawn.py --selftest`, arms Z4, Z4d) |
| engine git runs under the engine's scrubbed environment in every module, and the static git scan reads every post-worker module | `contract.py`, `ruling.py` and `derive.py` ran host git under the operator's `os.environ`, honouring an ambient `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE` or `GIT_CONFIG_*`; `git_calls_outside` read `bin/spawn.py` alone and the walk never drove the review pack or the panel | rows `CT-git-env-scrub`, `RT-git-env-scrub`, `DV-git-env-scrub` (each module's selftest, arm K14 in `contract.py`, I in `ruling.py`, K2 in `derive.py`), `SP-seam-modules` (`bin/spawn.py --selftest`, arm G-git4), `PHW-sab-review-pack`, `PHW-sab-panel` (`test/planted-hook-walk.sh --sabotage`, doctors `reviewpack` and `panelrender`) |
| a green earns its label only when every twin mark the row expects is red | `result_evidence` asked for one expected mark, so a green with the hollow twin red and the oracle twin never run read `sealed` | row `CT-evidence-all-marks` (`test/evidence-check.py`, arm OC6c) |
| a log is unterminated when its last byte is not a newline, a NUL included | both of `call-log.sh record`'s last-byte checks read the byte through command substitution, which drops a NUL, so a log ending in `0x00` passed both, the recorded command ran and the new row glued onto the half row, and `call-log.sh verify` broke | rows `CL-unterm-nul-precheck`, `CL-unterm-nul` (`bin/call-log.sh --selftest`, arms L1b, L2d) |
| a declaration whose own recorded command failed grants nothing | `_store` returned the call id whatever the recorded command's exit code, while `declared_of` skips a row whose `_rc` is not 0, so `allow()` answered a live declaration the log refused to honour | row `RC-store-cmd-rc` (`bin/reach.py --selftest`, arm K) |
| a ruling counts as a human intervention only where it verifies | `_compute_autonomy_metrics` parsed each ruling's envelope without `ruling.verify_one`, so an unsigned ruling bound to the run counted while `done["human"]` stayed 0 | row `RN-human-verifies` (`bin/run.py --selftest`, arm OP4q), with `RN-human-by-stamp`, `RN-human-verify`, `RN-digest-human`, `RN-human-shape` on the one helper both readers call |
| engine host git runs under the engine's environment in every module, `team.py` and `wire.py` included | both ran host git under the operator's raw environment, so a planted `GIT_DIR` pointed `team validate`'s `ls-tree` and `show` at a decoy, and a planted `core.fsmonitor`, `GIT_TEMPLATE_DIR`, `GIT_CONFIG_GLOBAL` and `GIT_SSH_COMMAND` fired in `wire pump` | rows `TM-git-env-scrub`, `WR-git-env-scrub` (their selftests' arms F2 and D2) |
| the static git scan reads every place a call can sit, every module of the engine, and a checked roster | the scan read top-level functions of `bin/spawn.py` alone, and a git call could hide at module level, in a class body, in `async def`, in a nested `def`, behind a wrapper it did not name, behind `-Ic`/`-m`/stdin, behind a module-qualified helper or an `argv=`/`args=` keyword, behind a `match` rebinding of `parent`, behind a non-constant `-C` or `--git-dir`, behind the attached forms of git's redirecting flags, behind a `ctypes` import or attribute call, and behind a shell word split by a backslash or an inner quote (`\git`, `g"i"t`); a module absent from `SEAM_MODULES` was never read, a launcher's `os.exec*` path and shell string were exempt whatever they named, and a git call on the contract repository or the ruling core could carry the operator's raw environment | rows `SP-git-scope-module`, `SP-git-scope-class`, `SP-git-scope-async`, `SP-git-scope-block`, `SP-git-scope-nested`, `SP-git-undeclared-wrapper`, `SP-git-run-with-git`, `SP-git-py-code-option`, `SP-git-py-value-flag`, `SP-git-py-script-read`, `SP-git-py-unreadable`, `SP-git-py-starred`, `SP-git-mod-sh`, `SP-git-attr-helper-kw`, `SP-git-parent-match-as`, `SP-git-parent-match-map`, `SP-git-parent-raw-flag`, `SP-git-parent-raw-expr`, `SP-git-raw-attached`, `SP-seam-roster`, `SP-seam-every-module`, `SP-seam-key-file`, `SP-seam-stale`, `SP-seam-nogit-scan`, `SP-seam-script-git`, `SP-git-env-all-functions`, `SP-git-env-shell-wrapper`, `SP-git-cwd-all-functions`, `SP-git-bypass-ctypes-import`, `SP-git-bypass-ctypes-from`, `SP-git-bypass-ctypes-call`, `SP-git-shell-backslash-word`, `SP-git-shell-midword-quote`, `SP-git-exec-launcher-wrapper`, `SP-git-exec-local-binding`, `SP-git-exec-sys-executable`, `SP-git-exec-unreadable`, `SP-git-exec-shell`, `SP-git-interpreter-launcher`, `SP-git-shell-unreadable-launcher` (`bin/spawn.py --selftest`, arms `G-git4` to `G-git6`) |
| the advance lock and the `[setup]` egress log are opened unique and without following a link | `with_lock` truncated whatever a link at `.advance.lock` named and leaked its descriptor, and the fixed egress-log path let the proxy append through a planted link | rows `CT-adv-lock-nofollow`, `CT-egress-log-nofollow` (`bin/contract.py --selftest`, arms K15a to K15d) |
| the front door probes git on the engine's own PATH, and a missing engine git is a named Void | `probe_binary("git")` read the operator's `PATH` while the engine pins `/usr/bin:/bin`, so a git outside those passed the doctor and every engine tool died on `FileNotFoundError` naming no fix | rows `CK-git-engine-path` (`bin/check.py --selftest`, arm J), `CT-git-missing-void` (`bin/contract.py --selftest`, arm K16) |
| the operator brief's refused hosts follow the ledger's order, never a directory mtime | a clock step-back reordered the first sixteen refused hosts, so a newer attempt's host fell past the operator-facing slice | row `RN-refused-ledger-order` (`bin/run.py --selftest`, arm OP1c2) |
| an environment's host mounts and a seat's `ro` paths meet one path law: no credential directory, no home or anything above one, no other user's home, no link on the path; `ro` keeps its authority rule and is bound by the descriptor it was walked on; an arm ruling binds its run | `mount_refusal` asked neither the credential, the home nor the link law of a mount, and only the resolved path was asked; an `ro` path was asked none of it, `/boot`, `/lib32` and `/snap` passed `team load`, the bind was by path after the check, and `require_signed` verified an arm ruling without its run | `environment.py --selftest` (arms V20o, F1e), `team.py --selftest` (F1c), `spawn.py --selftest` (R-ro, R-recheck, R-fd); rows `EN-mount-cred-home-link`, `EN-require-signed-run`, `TM-ro-mountlaw`, `SP-ro-fd`, `SP-ro-fd-walk` |
| a hold closes no question the owner reserves | a manager `task.skip` or `task.defer` closes a task that carries a ruling row or names a human seat, which is the owner's to answer | row `CD-hold-reserved`; `bin/ctl.py --selftest`, arm R1 (four requests answer `E_RESERVED` naming `escalate.owner` and write no hold; the same skip on a plain task of the run lands) |
| the hold runs under the run's lock and its digest obeys the symlink law | two holds race the call log, and a link at `skips.tsv` is written through to its target | rows `CD-hold-lock`, `CD-hold-symlink`; `bin/ctl.py --selftest`, arm R4 (a held run lock refuses `E_ENGINE` and writes nothing; a link refuses `E_VOID` and the target keeps its bytes; the plain hold lands with a 0o600 file) |
| a hold waits for a pending verdict and masks none | a hold placed while a verdict is pending dodges the reviewer, and a hold overwrites an escalated state a verdict earned | rows `CD-hold-reviewing`, `CD-hold-masks-verdict`, `CD-hold-consume`; `bin/ctl.py --selftest`, arm R2 (a reviewing task refuses `E_PROTECTED` and holds nothing; the held task still escalates on a red verdict and the run ends paused) |
| no verdict on, and no promotion of, an attempt the machine checks never certified | a green verdict on an attempt with no `contract.json` promotes work nothing measured | rows `CD-review-nocontract`, `CD-promote-uncertified`, `CD-review-contract-red`; `bin/ctl.py --selftest`, arm R3 (`E_LINT` "machine checks have not run"; the promote gate refuses the uncertified attempt and the run does not close done over it) |
| the manager's text is fenced wherever it is shown | a hold's reason or a claim's note forges a trusted header or closes a fence and instructs the reviewer | rows `CD-manager-block`, `CD-hold-fence`, `CD-digest-fence`; `bin/ctl.py --selftest`, arm R5 (the forged span lands escaped in the manager's block, one header and one fence pair; a stored escape refuses the block, fail-closed) |
| a row the owner signed keeps its evidence ask | a plan row lowers a signed row's `min_mutation_kill`, `test_paths`, `min_tests`, `runner` or `mutable_configs` | row `CD-signed-ask`; `bin/ctl.py --selftest`, arm R6 (a lowered ask and a changed runner refuse `E_LABEL` naming the signed ask; the untouched signed row and a new row's own ask ride) |
| one open question per kind and task | a repeat `escalate.owner` or `review.request` floods the owner with the same question | rows `CD-esc-dedup`, `CD-review-wait-dedup`; `bin/ctl.py --selftest`, arm R7 (the repeat names the open file and writes no second one) |
| `rebudget` compares exactly | a decimal just past the ceiling rounds down to it and lands | row `CD-rebudget-raise` (re-anchored on `if ask_d > ceil_d:`); `bin/ctl.py --selftest`, arm R8 (`1000000000.000000001` refuses against a `1000000000` ceiling) |
| the claims file is bounded per run | a manager floods `evidence-claims.jsonl` | row `CD-claim-ceiling`; `bin/ctl.py --selftest`, arm R9 (at 64 claims the 65th refuses `E_CEILING` naming the bound and the store keeps 64) |
| the review request's passed and no-attempt refusals are armed | two `review.request` guards had no arm or row, so a regression read green | rows `CD-review-passed`, `CD-review-noattempt`, and `CD-reassign-noseat` (whose law was already armed and rowed, and re-ran); `bin/ctl.py --selftest`, arm R10 (each refusal names its code and no event or plan version lands) |
| `spawn`'s answer says what it does | the answer implied a reservation the verb never claimed | row `CD-spawn-answer`; `bin/ctl.py --selftest`, arm C5 (the answer names the next tick and no reservation) |
| the reviewer's law is one function | the door and `review.request` drift apart and admit a reviewer one of them refuses | rows `CD-reviewer-law-one`, `CD-reviewer-law-share`; `bin/ctl.py --selftest`, arm R12 (the door's answer is `row <id>: ` plus the shared function's words) |
| the owner's resolve retires a protected file and opens no link | a protected escalation is never retired, or a resolve follows a link or a path out of the run | rows `RN-owner-resolve`, `RN-owner-resolve-nofollow`; `bin/run.py --selftest`, arm OP8 (the door refuses a protected kind and leaves it live; the owner's act archives it and logs one `owner-resolve`; a traversal, a link, a directory and an unknown kind stay live) |
| a spent budget has its own kind and a fix that works | a spent budget rides `episode` and names a retry that refuses a ready task | rows `RN-budget-spent-kind`, `RN-budget-spent-dedupe`, `RN-budget-spent-raise`; `bin/run.py --selftest`, arm OP9 (one `budget_spent` file per task names the ceiling, "stays ready" and the manager's re-budget and the owner's raise) |
| `needs_input` is split into its situations | five situations share one name, so the fix names the wrong verb | rows `RN-split-situations`, `RN-split-resolvable`; `bin/run.py --selftest`, arm OP10 (each situation's kind, body and fix compared whole; four distinct kinds; an old `needs_input` file still reads as what it was) |
| a verdict and a review turn on a moved candidate are refused | a green certifies bytes nobody reviewed | row `RV-verdict-moved` (the one guard both callers ask); `bin/review.py --selftest`, arms H2d and H2e (the sign refuses after a real rework naming both ends and writes no record; the shared guard refuses a ref that does not exist) |
| a killed or timed-out turn is counted, and the halt's fix works | a turn that dies every time loops at `ready` forever, and the halt names a `cancel` a settled attempt refuses | rows `RN-counted-turn`, `RN-halt-fix`; `bin/run.py --selftest`, arm OP11 (one retry event plus one timed-out attempt count 2; the cap refuses 2/2; the fix's retry readies the task and retires the stalled attempt) |
| a run stuck blocked or reviewing pauses and pages | a run with every task blocked or reviewing ticks clean forever | rows `RN-stuck-pause`, `RN-stuck-nonclean`; `bin/run.py --selftest`, arm OP12 (the stuck DAG pauses and pages naming "blocked"; the run with a ready task does not pause) |
| a live attempt is not a spent turn | an attempt that is merely running matches the killed shape, so a `retry` on it plants a protected `retry_cap` and pages for a ceiling nothing reached | row `RN-live-turn`; `bin/run.py --selftest`, arm OP11 (two attempts carry the same dispatch-time record and differ in their ledger row's state alone: only the settled twin counts; the door's retry reaches `cmd_retry`'s running refusal with no `retry_cap` file and no page) |
| jail and git-object write gate | host damage, out-of-grant writes, symlink and hook smuggling | the conformance cells, the import gate arms |
| the read class: the charter's list, the path law, and the `rule-of-two` waiver, all held again where the jail is built | a prompt-injected worker exfiltrates a host directory beside a network grant, or reads the engine's own tree, a credential directory or a home | the read arms of the environment, reach, team and spawn selftests (20 neuter rows), the `read-allowed` cell; the same waiver for the older key `ro` beside `network`: the ro arms of the team and spawn selftests (3 neuter rows) |
| a room root's ancestor is refused like the root | a directory above a room root bound whole carried the engine's rooms and every live door socket into a container or a worker jail (a `TMPDIR` outside the system trees) | row `EN-room-ancestor` (`bin/environment.py --selftest`, arm V22e scripts the temp dir outside the system trees and holds the refusal at every caller: the mount and read laws, the seat's `ro` path and `OPERATOR_CLI_DIR`) |
| the CLI prefix (`OPERATOR_CLI_DIR`) meets the read law before any jail is built | `OPERATOR_CLI_DIR=$HOME/.local`, `/usr/local`, `/`, `$HOME` or a symlink exposes the engine's state (`call-log`, `signers/`, every run), the host's `/usr/local`, a home or a FIFO/socket inside every adapter jail at `/opt/cli` | rows `SP-cli-prefix-state`, `SP-cli-prefix-system`, `SP-cli-prefix-home`, `SP-cli-prefix-link`, `SP-cli-prefix-holds` (`bin/spawn.py --selftest`, arm Q2; `bin/spawn.py --first-level`, arm S-cli) |
| the collector masks `_seat_broker_token(attempt)` beside `OPERATOR_CREDENTIAL` | a turned worker copies the broker's per-attempt HMAC seat token (`op-seat:...`) from its adapter env into `out/` and rides it into the engine-side record | row `SP-collect-seat-token` (`bin/spawn.py --selftest`, arm E3b; `bin/spawn.py --first-level`, arm F) |
| open question for the owner (M2-F20): `opencode.json`'s `external_directory: allow` stays unconditional | kept unconditional under delegation because the jail and the charter bound what a seat reaches outside its tree once `OPERATOR_CLI_DIR` meets the read law (M2-F19) and conditional planting can only be proved by CI's conformance cells at the pin; the reviewer's alternative is to plant `external_directory: allow` only for a seat that holds a `read` or `ro` grant | none built; decision recorded for the owner (`config/adapters/opencode.toml`, row `SP-oc-external`) |
| the CLI's own question about a file named `*.env` is answered in the config the engine plants (`read`: `*.env` and `*.env.*` are `allow`) | decided under delegation 2026-12-11: at the 1.19.5 pin the CLI asks a person for those reads, `opencode run` has nobody to ask, rejects, and the rejection ends the session with no report; two manager turns of the second program died on the engine's own `/w/compiled/adapter.env`. A seat reads the same bytes through its shell, so the ask guarded nothing; the jail's binds stay the law | row `SP-oc-env-read`; `bin/spawn.py --selftest`, arm H3 |
| the owner's task may move to another worker seat | `reassign`'s documented law and `E_MUST`'s fix name the move, and the guard refused it because it compared the seat with every other key of a `must` row (2026-12-11, the second program: the door refused the move its own refusal recommended); the must flag, the reviewer, the check and the dependencies stay | row `CD-must-keep-seat`; `bin/ctl.py --selftest`, arm C2 |
| the delivery invariant: the engine runs git inside an attempt only while it builds it | a hook or config command planted in a writable `.git` (`core.fsmonitor`, a hook, a credential helper) runs on the host through the engine | `test/planted-hook-walk.sh`, its chain, re-drive and clone legs, each with a sabotage; `GIT_FUNCTIONS` and `GIT_PARENT_FUNCTIONS`, held by `bin/spawn.py --selftest` (4 neuter rows); the clone's own door, held by the spawn selftest and first-level (6 neuter rows); the `clone-allowed` cell |
| the walk's verdict is printed after its last legs | a failing leg left both `planted-hook-walk: OK` and `planted-hook-walk: FAIL` in the output, so a reader saw a passing walk above its failure | `test/planted-hook-walk.sh` with the `--sabotage` doctors `reviewpack` and `panelrender`, which fail if the doctored walk reports its break and still printed an OK line; the move has no neuter row (a row on a print's position would kill a different guard), so the doctors' own check is the arm |
| the ClientHello is read whole, and the name it carries is the host the CONNECT asked for (the M2 review's F17) | a ClientHello split over two handshake records hid its ECH extension in the second: the proxy read one record, the parser walked past the end of it in silence, and the records that carried the hidden name went upstream | `bin/egress-proxy.py --selftest`, arms K and K2 (a split inside the SNI, inside the handshake header, over four and over forty records; ECH in record two and ECH cut in two; a record of another type mid-flight; a client that closes first; a message past `HEAD_MAX`; every bound inside the message; a one-record ClientHello costs two reads and nothing after it); rows `EP-ech`, `EP-hello-next`, `EP-hello-forward`, `EP-hello-complete`, `EP-hello-type`, `EP-hello-close`, `EP-hello-stall`, `EP-hello-max`, `EP-hello-message`, `EP-hello-sid`, `EP-hello-suites`, `EP-hello-compression`, `EP-hello-extlen`, `EP-hello-extbody`, `EP-hello-extend`, `EP-hello-sni`, `EP-hello-snilen`, `EP-hello-named` |
| an address is never a host name (the M2 review's F16, the proxy's half) | `NAME` accepted labels of digits and hex and `handle` asked nothing else, so `0x01010101`, `16843009`, `1.1`, `0177.0.0.1` and a dotted quad passed as names, the platform resolved them as IPv4 addresses, and under `*` with a deny list they were allowed: a worker reached a denied host by its address, directly or through a redirect. An allow rule could spell one too | `bin/egress-proxy.py --selftest`, arm L (the five forms refused under `*` with a deny list and the resolver never asked; `ok.test` and a leading-dot rule as before; an allow rule in an address form makes the policy Void; a deny rule in one is harmless; a name outside the label law refused); rows `EP-name-address`, `EP-policy-address`, `EP-hostname` |
| the declared rule is verified, program-scoped, date-bounded, and serialized beside the log (the M2 review's F15) | `reach.logged` read the call log with `open()` without checking the SHA-256 chain, `CALL_LOG_TOKEN` HMAC, or `rc == 0`; `declared_of` accepted future-dated `at` stamps (e.g. 2099 for 73 years) and omitted program scoping (replaying program A's declaration into program B and spending B's `declared_max`); and `_declared_lock` locked per-program over the shared log | `bin/reach.py --selftest`, arms V1–V6 and D1–D4 (good log, edited row, removed middle row, malformed row, forged row under token, wrong token, plain row in token run, `rc=1` row, each compared against `call-log.sh verify`; reviewer's forged row, 2099 row, cross-program replay and no-`prog` row, 30 s vs 120 s skew at both ends and future, two programs sharing one `.reach-declared.lock` beside the resolved log); rows `RC-log-cols`, `RC-log-token`, `RC-log-hash`, `RC-log-chain`, `RC-declared-rc`, `RC-declared-prog`, `RC-declared-skew-early`, `RC-declared-skew-late`, `RC-declared-skew-future`, `RC-allow-lock-shared` |
| an address is never a host name at `reach.allow()` or `declared_of()` (the M2 review's F16, the reach half) | `reach._is_address` asked `ipaddress` alone, so `0x01010101`, `16843009`, `1.1` and `0177.0.0.1` passed `allow()` and `declared_of()` as bare host names | `bin/reach.py --selftest`, arm A (`_is_address` delegates to `egress-proxy.py`'s `is_address_form` so one structural law serves both files; the five address forms refused at both `allow()` and `declared_of()` while an ordinary bare host still declares); rows `RC-is-address-form`, `RC-netallow-address`, `RC-declared-address` |
| network conformance cells for declared, redirect, subdomains, address form, and SNI/ECH (the M2 review's F18, conformance half) | `test/conformance.sh` `net-allowed`/`net-denied` previously covered only a pinned allow, an outside-policy deny, and a proxy-header credential shape | `test/conformance.sh` `net-denied` and `net-allowed` (CI-only, not run locally): `net-denied-addr`, `net-redir-denied`, `net-sni-refused`, `net-ech-refused`, `net-sub-allowed`, `net-sub-denied`, `net-declared-live`, `net-declared-expired`, `net-addr-deny` |
| the declared rule refuses on a broken call log, surfaces the break, reports log read errors and malformed `at`, and maps a busy log to `E_UNLOGGED` (the M2 verification's F36, F37, F38) | on a broken call log `reach.allow()` succeeded, diverged `runs/reach-declared.json`, and appended dead post-break rows while neither the policy nor the operator brief named the break; `logged()` silently swallowed `IsADirectoryError`/`PermissionError`; `declared_of()` fell back to `row_ts` on malformed `at=garbage`; and `_operator_net_allow` let `reach.Locked` escape to the door as generic `E_VOID` | `bin/reach.py --selftest`, arms F36 and F37 (broken-log `Void` refusal leaving store and log untouched, trailing `#` policy comment accepted by `egress-proxy.py`'s `load_policy`, sound-log control, missing vs directory call log stderr with basename, malformed `at` dropped with one stderr notice while absent `at` keeps `row_ts`); `bin/run.py --selftest`, arms OP1c and OP4r (operator brief carries the same break sentence beside declared hosts; scripted `reach.Locked` answers `E_UNLOGGED`); rows `RC-allow-broken-log`, `RC-policy-broken-log`, `RC-log-oserror`, `RC-declared-at-present`, `RN-netallow-locked` |
| the first flight's own bounds, and one deadline for it and for the request head (the M2 verification's F22) | `read_hello` bounded only the message, not the records: a 65,535-byte record was read and forwarded (`len(wire)=65546`), 1-byte records padded a 68-byte ClientHello to 6x its size, and `Conn.read_exact` restarted a 30-second clock on every `recv`, so a client dripping a byte every 25 seconds could hold one of the sixty-four slots for days | `bin/egress-proxy.py --selftest`, arms L1 and L2 (a 65,535-byte record and a 20,000-byte first record refused at their headers before their bodies are read; the 1-byte spread refused by the record count; a 16-byte-record ClientHello still allowed; the widest legal wire held by WIRE_MAX; a flight past it refused; a head dribbled past the deadline refused while the whole head sent at once is read; and a one-record ClientHello costs two reads and one deadline check); rows `EP-hello-record-max`, `EP-hello-record-max2`, `EP-hello-wire-max`, `EP-hello-records`, `EP-hello-deadline`, `EP-head-deadline` |
| the parser's last questions: the extension block's own ends, one server name, and the server name list (the M2 verification's F23) | `sni` checked `end > len(body)` rather than "ends where the body ends", exited the extension loop with one to three bytes unread, ignored a second `0x0000` extension naming a denied host, and never checked `server_name_list_length` or a second `ServerName` entry: OpenSSL refuses all of these, so no OpenSSL upstream is misled today, but a permissive SNI router taking the last entry would see a name the proxy did not | `bin/egress-proxy.py --selftest`, arm L3 (the reviewer's C1, C2, C3, C4 and C6 refused by name; an entry whose type is not a host name reads as no name; one, two and three trailing bytes each refused); rows `EP-hello-extends`, `EP-hello-exttrail`, `EP-hello-twonames`, `EP-hello-listlen`, `EP-hello-entrylen` (`EP-hello-sni` is retired: the list checks imply the bound it held) |
| an allow rule is a host name, and an empty first record is the same stall (the M2 verification's F24) | `load_policy` loaded `0x01010101.`, `16843009.`, a dotted quad with a trailing dot, a rule with spaces before `until` and `::1` as allow rules (harmless at request time, but not what the boundary says), and an empty first handshake record answered `TLS names nothing` instead of the stall sentence an empty later record gets | `bin/egress-proxy.py --selftest`, arm L4 and arm K2's first-empty check (each spelling Void and naming the law; a name, a leading-dot rule and a deny rule still load; the empty first record refused as stalled); rows `EP-policy-name`, `EP-policy-strip`, `EP-hello-firstempty`, `EP-hello-stall` |
| sealed oracle, runner-config seal, `pytest-guard` | test tampering, fake green | the hollow battery, the sealed probes |
| dual gate with provenanced verdicts | forged or stale review | the review suite's forgery arms |
| ledger that always settles | budget evasion | the settle arms |
| signed rulings and closure | a model editing the law | the ruling suite, the closure arms |
| one-way STOP | an agent un-stopping itself | the stop sweep arms |
| hash-chained call log and events | tampering, lost evidence | the call log selftest |
| the neuter ratchet | silent regression of all of the above | itself: one killing row per guard |

### Theatre. Each costs the owner time and stops no one.

| What | Why it is theatre | Re-homed in | Status |
|---|---|---|---|
| signing a plan whose rows cannot fail on wrong work | the signature certifies nothing about truth | M3 | built (M3): a row that cannot fail reads `reviewed-only` on its result, in the pack and in the digest; an existence-class anchor and a one-byte anchor refuse; the shipped templates' rows go red on the hollow twins |
| refusing all network to a worker that holds no secret and delivers through the write gate | blocks work, not the threat | M2 | open |
| human-only `review_red` after three tries | a person rubber-stamping an LLM's opinion at 2 AM | M4 | open |
| re-arming to raise a budget | the owner as a budget clerk | M4 | open |
| owner ruling rows for anything a pinned image could run | the engine refuses to know about containers | M1 | open |
| "zero-AI gates" beside an AI review gate | overclaim | M6 | open |

## 11. Decisions and milestones

The owner set the direction on 2026-11-27 and adopted the recommendation on
each row by delegation.

| # | Question | Adopted |
|---|---|---|
| D1 | What is reserved to the owner by default? | the six items of section 7, nothing else |
| D2 | What does the `dev` profile allow on the network? | registries, documentation hosts, fetch-only forges, and up to ten manager-declared hosts on 443, each logged |
| D3 | May the manager retry, reassign or skip past a red review? | yes; the owner sees it only for a `must` task at its cap |
| D4 | Who is the manager first? | OPERATOR's built-in seat (M4); an external orchestrator through `ctl` after (M5) |
| D5 | Is a charter standing, or per run? | standing, with `not_after` |
| D6 | When does the public wording change? | after M4's exit, not before |
| D7 | Containers on the same host, or in a VM? | same host first, with signed specs; a VM when there is more than one tenant |
| D8 | Default purse for the `dev` profile | none: the purse is a required ceiling and the number is the owner's |

| # | Milestone | Un-rails | Status |
|---|---|---|---|
| M0 | Charter law | the signed plan | this document |
| M1 | Environments | container and GPU work | built: the charter, the door, `env` rows, the worker socket, a fingerprint of the work directory in every receipt, every run labelled with what it is and removed when a dead engine leaves it behind. The daemon's live arms (`bin/environment.py --first-level`) are proven on one host only until CI's first run with `OPERATOR_REQUIRE_LIVE=1` is green (section 4). The exit is the parked program's two rows closing as machine rows |
| M2 | Reach | network, shell, read | built: a seat's network from the charter, through the egress proxy; a credential shape refused on the wire; `shell` on the three adapters, the jail the law, the key a declaration (its cell's no-grant twin not yet green in CI); `read`: host directories the charter lists, bound read-only at their own path, with the signed `rule-of-two` waiver beside `network`, asked for the older key `ro` too; the `declared` rule and the operator's `net.allow`, its brief naming the hosts the charter refused; the writable clone for `shell` seats, with the delivery invariant whole behind it (section 5); the clone's conformance cells are CI's to confirm |
| M3 | Evidence | contract authoring as a precondition | built: `operator derive`, the hollow twins (every body emptied, every body one line of text, and on a row with an oracle the oracle bodies one line of text: a green that stays green there never read what the seal pins, so `sealed` means the check was shown to read the pinned oracle) and the `reviewed-only` label, the measured lint against existence-class anchors, the mutation floor, the evidence mix in the digest and on each task's line, the derived baseline measured at start and named in the digest, the templates, linters and type checks as their own derived rows; the pin runs each derived row on a hollow twin of the commit, prints which stay green, and the label reads that record (`hollow_green`): one that stayed green is `reviewed-only` at most, and one whose twin did not run is named unknown on every line that shows the evidence; a known red is still a red at the gate (any red keeps the goal open: fix it, or the owner takes the row out of the contract); a receipt beats a note (`evidence.attach`, M4 stage C1) |
| M4 | The manager | triage seat becomes executive | in progress, stages C1 to C4 built so far: the door with its seventeen verbs, built and reviewed (C1 and C1b: every verb through `operator ctl` on the operator seat's turns alone, eight requests a turn, refusals counted, one row of the call log per request, twenty-seven stable refusal codes (`ctl why`)); the stop law's six gaps (C2); the owner's goal, `run.py start --goal` seeding the must goal and the base commit's derivation as the run's first plan version (C3 turn 1); the manager's cell (C3 turn 2): the read-only fenced `/w/compiled/state.md` view written before each operator turn, `operator ctl` first on the jail's PATH, SELF-scope program memory written from the report's `notes` list, the charter's reach over `[seat.op]` unchanged, and `[seat.op]`'s model family apart from every worker's by default; the digest with its non-goals, its spend and the manager's own notes, and the four default charters (C3 turn 3); C4 turn 1: the five-task synthetic as a first-level arm (a run started the owner's way, the stub manager decomposing the goal into four tasks through the door, one impossible task and one red review closing as non-goals with their reasons, the run ending `done` with no hand verb), and the manager's hold past a red review (decision D3: a hold with the verdict on disk at its own act stands and the verdict stays in the receipts and the digest, and a hold placed before a verdict that lands later never masks it). C4 turn 2: a hold that stands archives the task's open resolvable questions and its `review_red` when the hold answered it, one `auto-resolve` event per file with the hold's receipt, so the run ends with no escalation live and nobody paged (the synthetic asserts it). The purse (C2): the charter's run-wide ceilings on every reservation and the pause with one owner's ask when one is spent. The revised control and pilot ran unattended on 2026-12-16 (below). |
| M5 | Enclose | external orchestrators as workers or managers | in progress. Two worker probes passed on fixed tasks. External management is open. |
| M6 | Scale and prove | serial dispatch; the claim | open |

Order: M0, then M1 and M2, then M3, M4, M5, M6. M3 comes before M4 because
more power to act needs the evidence law first.

**M4 verification, 2026-12-16.** The five-task synthetic closed with three
passed tasks, two reported non-goals and no open questions. In the revised
live evaluation at `8f03a8d`, the Wordstats fixture at `d45c580` served as
the small control. The Local Deep Research pilot used a signed, focused
contract for issue #10991 on `835e4c4`. The manager reassigned the
task to a worker with the required write grant and resolved the original
question. Both runs finished with passing sealed checks, green cross-family
reviews, zero human interventions and no open escalations. This exercises
a source repair. Running the application itself belongs to M5.

**M5 worker probes, 2026-12-16.** In two Linux comparisons, a standalone
run and a supervised run used the same task and the same brokered model.
Both supervised runs finished with a sealed check, a green cross-family
review and zero human interventions.

- Claude Code 2.1.318 ran a named workflow with two child agents on a
  six-item packing calculation. Both runs produced identical code. The
  supervised worker initially completed the edit but could not deliver its
  report. The successful probe used the standard mount at `3136d16`.
  The worker now gets Edit on the exact configured report file in
  addition to its source grants. A pinned CLI test covers the default
  and an alternate path. The worker's default mode is unchanged.
- Local Deep Research at `835e4c4` ran its source-based `quick_summary`
  pipeline over two pinned installation excerpts. Both runs returned
  identical port numbers and source citations. The fixed retriever
  supplied both excerpts for every query. Open-web retrieval remains
  untested.

These probes used local adapter configurations for a saved workflow and a
fixed corpus. They establish completion on those tasks. Running an external
manager or shipping general-purpose adapters requires separate work.

The owner's goal is the one `must` task, and no model writes it.
`run.py start --goal "<text>"` writes it, with the derivation's sealed rows
beside it as the run's first plan version. It closes on
two things together: the sealed baseline is green, and a cross-family reviewer
verdicts green against the goal's own text. Everything under it is the
manager's to decompose, and to skip with a reason.

A run ends in exactly three ways: the goal is green; stopped; or a reserved
question is waiting. Every other ending is a bug.

## 12. What never moves

1. Zero LLM in the TCB. Every model is untrusted, the manager included.
2. No worker or manager holds a usable credential. Spend settles on the
   broker's numbers.
3. Delivery only through the git-object gate.
4. Evidence labels are structural. No model chooses one.
5. Sealed means sealed: pin-first export, candidate diff outside the oracle,
   runner configs pinned, `pytest-guard` receipts.
6. Promotion only through the dual gate.
7. Cross-family review, enforced; waivers signed by the owner.
8. No editable guardrails, no sandbox-off switch, no judge-as-truth.
9. Reserved questions stay with the owner.
10. STOP is one-way for every model.

This is not one principal that acts and certifies. Certification is
unreachable, the blast radius is the charter, and the reserved questions are
the owner's.
