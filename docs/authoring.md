# Authoring teams and contracts

A program is a directory: `team.toml` (who works), `contract.toml` (what done
means), `roles/*.md` (the persona each seat reads). The engine refuses what
these files don't name -- unknown keys are findings, not style warnings -- so
this page is the complete vocabulary. `bin/operator.sh team validate <dir>` checks
the team; `bin/operator.sh contract validate <dir>` checks the whole table.

## team.toml

```toml
schema = 1
name = "my-team"
max_parallel = 1

[seat.writer]                       # the seat name is [a-z0-9][a-z0-9._-]{0,63}
role = "roles/writer.md"            # the persona: signed ruled text, composed unfenced
adapter = "claude-code"             # stub | claude-code | codex | opencode | zcode
model = "claude-sonnet-4-6"         # optional BYO model id overriding manifest default_model
repo_context = "hide"               # "hide" (default: 0 bytes injected) | "load" (fenced repo instructions)
write = ["src/**"]                  # delivery grants: repo-relative globs
see = [".github/**"]                # visibility: present in the sparse checkout, grants no writes
gpu = true                          # the nvidia devices ride this seat's jails
ro = ["/data/models"]               # read-only host paths (the model tree): mounted
                                    # at their own paths; never on a jail-owned
                                    # mount, never the engine's own tree or state.
                                    # Beside `network`: the rule-of-two waiver
read = ["/data/datasets/x"]         # host directories the charter lists (the read
                                    # class): read-only, at their own paths
env = ["tests"]                     # environments this seat may call in its jail (charter.toml)

[seat.writer.budget]
usd = 6.0                           # reservations settle against this, ALWAYS

[seat.reviewer]
role = "roles/reviewer.md"
adapter = "codex"
write = ["docs/**"]

[seat.op]                           # optional; required for `--autonomy unattended`
role = "roles/op.md"
adapter = "claude-code"             # must be an adapter with report_mount (claude-code, opencode, zcode)
[seat.op.budget]
usd = 2.0
```

### The operator seat (`[seat.op]`)

Shipped templates default to `adapter = "stub"` and omit `[seat.op]`. Starting a run with `--autonomy unattended` refuses unless `[seat.op]` is defined with an `adapter` (in `bin/run.py`, `cmd_operate` refuses with `no op seat on this team`).

- **Empty repo grants:** `[seat.op]` carries no `write` grants; its attempts are never sealed, imported, or promoted into the repository.
- **Adapter requirement:** `[seat.op]` delivers its directive JSON via `/w/repo/report-out.json`, so choose an adapter whose manifest defines `report_mount` (`claude-code`, `opencode`, or `zcode`; `codex` and `stub` do not mount it). An adapter without it can still act, through the manager's door below: a turn that ran a verb through the door is not failed for leaving no report.
- **Bounded effect:** The engine consumes only `report.json` from an operator turn and accepts at most 8 whitelisted directives per turn from 6 verbs on that report channel: `retry`, `reply`, `resolve`, `cancel`, `stop`, and `net.allow` (`{"seat": "<seat>", "host": "<host>"}`: one host on 443 for a seat that already holds a network grant, inside the charter's `declared_max` and `declared_ttl`, never a denied host; `docs/charter.md`). Those six plus the charter's eleven executive verbs (seventeen in all) go through the manager's door, below, with its own per-turn allowance of 8 requests (refused requests counted): one request at a time, each answered in JSON and logged.
- **Evidence in the brief:** the brief lists the hosts the charter's proxy refused in the run's attempts, per seat with a count, fenced as untrusted, so `net.allow` answers on evidence. Host guards block `resolve` (and autonomous `retry` on `review_red`) for protected escalations (`halt`, `stop`, `security`, `ruling`, `gate_refused`, `retry_cap`, `review_red`, and the reserved owner kinds `escalate.owner` drafts) and enforce `MAX_TASK_RETRIES = 3`.

### The manager's door (`operator ctl`)

The seat that holds the operator role (today `[seat.op]` with an adapter) gets
one more thing in its jail on its operator turns alone (never on a worker or
review turn of the seat): the engine's door (`bin/ctl.py`;
`docs/charter.md` section 6). Its turn's jail carries a socket,
`/op-ctld.sock` (`OPERATOR_CTL_SOCKET`), served by the engine from outside it,
and `operator` first on the PATH, so nothing in the CLI tree an operator names
(`OPERATOR_CLI_DIR`) shadows it. No other seat's jail, and no non-operator turn
of `[seat.op]`, has either: a worker cannot reach the operator's socket, by its
jail path or by its own.

```sh
operator ctl retry task=build
operator ctl reply task=build note="the tests want a fixture; see src/t/"
operator ctl net.allow seat=w host=docs.example.net
operator ctl why E_RETRY_CAP     # any refusal's rule, bound and fix
operator ctl help                # the verbs and what each takes
```

Every call prints one JSON object and nothing else. Exit 0: the verb ran. Exit
1: the door refused; the JSON names the code and the fix. Exit 2: no door in
this jail, a malformed ask (`E_USAGE`), no rendered table (`E_TABLE`), or the
door could not answer or record (the JSON says whether the verb ran). `help`
and `why` read the table the engine renders into the jail and send nothing.
A value that holds spaces or newlines is one word to the shell:
`note="$(cat note.md)"`; `--json FILE` (or `-` for stdin) carries the arguments
as one JSON object beside, or instead of, `key=value`.

A request carries the verb and its arguments; nothing else in it is trusted.
The run, the seat and the attempt are the door's own, read from the attempt it
serves. One request runs at a time per seat and the others wait in a bounded
queue (8), under one monotonic read deadline (10 s) across the whole request
read. At most 8 requests a turn go through the door, refused requests counted
(`E_ALLOWANCE`; the report transport above keeps its own cap of 8 directives).
A time-out in the client after the request was sent answers `E_VOID` (60 s
wait: the request may still run, so read the run's events and call log before
asking again), never `E_CLOSED` (which means the turn is over and nothing ran).
A request is at most 512 KiB and one JSON object nested at most 64
deep; text arguments refuse control and Unicode format characters and any
repetition of the `[op-reply` advisory tag (LF and TAB are allowed only in
multiline `note` and `ask`, never in single-line `reason` or `recommendation`).
A verb runs only when the call log can take its row: each request,
refused or not, is then one hash-chained row with the label `ctl` (keys `run`,
`seat`, `attempt`, `verb`, `args` -- the arguments' SHA-256, never the
arguments --, `result`, `code`; the row's stdout hash is the answer's) and one
`ctl` event in the run (if the log refuses the row after the verb ran, the verb
stands, the answer is `E_VOID` with `logged: false`, and `run.py report` names
it as `a verb ran unlogged`).

The report directive (above) still works in a turn that holds the door: both
transports call the same functions for the six legacy verbs, and the process
`stdout`/`stderr` capture swap stays scoped around those six CLI functions alone
(a known process-wide window during their execution; the eleven new verbs return
their words and never touch the process streams). A turn that ran a verb through
the door may leave the report empty or write none. If it also submits a report,
the engine skips any action whose verb and arguments match a successful door
call in this turn. Other directives still run in order and notes are kept.
`stop` through the door ends
the turn that asked: its row is written engine-side, its answer may not reach
the jail, and the door closes with it, so nothing more is served in that turn.

| Verb | Takes | Bound | Never |
|---|---|---|---|
| `plan.set plan=<plan>` | `plan` (`--json`) | 1..256 rows linted in memory under `<run>/.lock`, timeout within the signed ceiling, hash-chained under `<run>/plan/`; a new row is work for a worker seat only, and a signed row keeps every signed claim and evidence ask | alter a green-reviewed task (`E_APPEND_ONLY`), drop or author a `must` (`E_MUST`) or `ruling` (`E_LABEL`) row, claim `gpu`/`env` (`E_GRANT`) or `oracle`/`oracle_from`/`evidence` (`E_LABEL`), assign a human seat (`E_LINT`), lower a signed row's `min_mutation_kill`, `test_paths`, `min_tests`, `runner` or `mutable_configs`, or swap a reviewer (`E_REVIEWER`) |
| `task.add row=<row>` | `row` (`--json`) | one worker row linted in memory against the active plan (up to 256 rows and the signed timeout ceiling), appended as a hash-chained version | shadow a green-reviewed row, author a `must` or `ruling` row, claim `gpu`, `env`, `oracle`, `oracle_from` or `evidence`, assign a human seat, or pick a disallowed or same-family reviewer |
| `task.skip task=<id> reason=<text>` | `task`, `reason` (1..500 chars, one line) | one contract task under `<run>/.lock`; row in `skips.tsv` with its call-log receipt, fenced wherever shown (a run ends `done` when all tasks are `passed` or `skipped` with at least one `passed`) | on a `must` task (`E_MUST`), while a verdict is pending (`E_PROTECTED`), or on a task carrying a `ruling` row or human seat (`E_RESERVED`); erases nothing and masks no verdict |
| `task.defer task=<id> reason=<text>` | `task`, `reason` (1..500 chars, one line) | one contract task under `<run>/.lock`; row in `skips.tsv`, lifted by `spawn` (stays owed, so the run does not end `done` on it) | same nevers as `task.skip` |
| `spawn task=<id>` | `task` | records a dispatch request for a ready or deferred task inside `team.toml`'s `max_parallel` ceiling (absent ceiling refuses `E_CEILING`); the next tick dispatches | choose a reviewer (`E_REVIEWER`), dispatch a passed task (`E_ENGINE`), or exceed `max_parallel` (`E_CEILING`) |
| `reassign task=<id> seat=<id>` | `task`, `seat` | moves a task's rows to another worker seat through the chained plan pipeline, keeping the reviewer and every signed claim and evidence ask, under the cross-family law on moved rows | choose or swap a reviewer (`E_REVIEWER`), move a green-reviewed task (`E_APPEND_ONLY`), or move to the same (`E_ARG`) or a human seat (`E_LINT`) |
| `rebudget seat=<id> usd=<num>` | `seat`, `usd` (`num` >= 0) | records an allocation at or below the seat's `usd` ceiling in `team.toml` by exact comparison (an absent ceiling refuses `E_CEILING`. The charter limits total spend. The seat allocation is a record only) | raise a ceiling (`E_CEILING`) |
| `env.run env=<id> argv=<argv>` | `env`, `argv` (`--json`, 1..64 strings) | runs `argv` through `bin/environment.py`'s door when today's `team.toml` grants `env` to `[seat.op]` and `charter.toml` signs `[[environment.<env>]]` (`rule-of-two` waived beside `network` when mounting), inside `budget.env_minutes`, filing `env:<env>`; a record of an earlier turn in the attempt's `envd/sock` is used only when it is the engine's own (the line `environment.Door.start` writes: an `op-envd-*` room's `s.sock` under a room root), read once without following a link; a record that is not the engine's own, or that names a door which does not answer, refuses `E_VOID` and opens no second door; an absent record alone opens the box's own door; the grant is judged before the record | widen an `env` grant, run an undeclared or unsigned environment, mount a host path (`mounts` is `E_GRANT`), pass extra keys, or see a container socket |
| `review.request task=<id>` | `task` | asks the contract row's reviewer seat on a candidate whose `contract.json` machine checks ran and passed, under `<run>/.lock` and the cross-family law (one open human-review wait per task) | pick a friendlier reviewer (`E_REVIEWER`), ask when machine checks have not run or are red (`E_LINT`), or re-sample an existing red verdict (`E_PROTECTED`) |
| `evidence.attach task=<id> note=<text>` | `task`, `note` (1..2000 chars, multiline) | stores an unverified claim under the manager seat's name (`evidence-claims.jsonl`), fenced as unverified in the receipts, pack and digest; at most 64 claims per run (`E_CEILING`) | label or upgrade evidence, forge `sealed` (`E_LABEL`), or satisfy a machine check or review gate |
| `escalate.owner kind=<id> ask=<text> recommendation=<text>` | `kind`, `ask` (1..2000 chars), `recommendation` (1..500 chars, one line) | drafts a protected owner escalation for the six reserved classes of `docs/charter.md` section 7 (plus signed `[reserved].extra`), fenced beside trusted engine evidence; one open question per kind and task | ask a non-reserved question or trust an unsigned `[reserved].extra` (`E_RESERVED`), or resolve or retire an escalation |
| `retry task=<id>` | `task` | the per-task retry ceiling (3; run.json's `max_retries` replaces it), and never over an active review_red | retry past a red review or the ceiling: a protected escalation stays |
| `reply task=<id> [note=<text>]` | `task`, `note` (optional) | a note of 2000 characters on a row of the run's contract, riding the task's next attempt as mail tagged advisory | instruct as an authority: the note is tagged advisory and alters no grant, contract or ruling |
| `resolve file=<file>` | `file` | a live escalation of a resolvable kind, by its bare file name | resolve a protected escalation: halt, stop, security, ruling, gate_refused, retry_cap, review_red, and the reserved owner kinds |
| `cancel attempt=<id>` | `attempt` | one open reservation whose worker is provably dead | release a live worker's slot |
| `stop [reason=<text>]` | `reason` (optional) | the whole run: every live jail dies and the STOP sentinel holds | resume: STOP is one-way for every model (the owner resumes) |
| `net.allow seat=<id> host=<host>` | `seat`, `host` | the declared rule: one host on 443, for a seat that holds a network grant, inside declared_max for declared_ttl | touch the deny classes, or open a grant a seat does not hold |

A refusal names its fix, and one code names one rule (twenty-seven codes in all);
`operator ctl why <code>` prints the rule, the bound and the fix:

| Code | Rule | Bound | Fix |
|---|---|---|---|
| `E_SHAPE` | a request is one JSON object | UTF-8 JSON, one object, nested at most 64 deep | `operator ctl <verb> key=value ...` (`operator ctl help` lists the verbs and what each takes) |
| `E_SIZE` | a request is bounded | 512 KiB (524288 bytes) | shorten the arguments: what a verb's own bound cannot carry belongs in a file the task reads |
| `E_ALLOWANCE` | requests through the door are capped per turn, refusals counted | 8 requests per operator turn (`ALLOWANCE`) | finish this turn; the allowance resets on the seat's next turn (until the purse prices requests) |
| `E_VERB` | only a verb of the table goes through the door | the table: `operator ctl help`, or `ctl.py verbs` | `operator ctl help` lists the verbs; the six reserved questions are the owner's and no verb decides them |
| `E_ARG` | every argument is one the verb takes, in its shape | the verb's own shape: `operator ctl help <verb>` | pass only the verb's arguments |
| `E_MUST` | a `must` task is the owner's and cannot be skipped, deferred, dropped or authored by a model | rows marked `must = true` in `contract.toml` (the owner's goal) | deliver, rework or reassign the task, or ask the owner through `operator ctl escalate.owner` |
| `E_APPEND_ONLY` | checks on a green-reviewed task are append-only, and a signed row keeps its evidence ask | existing rows of a green-reviewed task stay unchanged (only new rows may join); a signed row keeps `min_mutation_kill`, `test_paths`, `min_tests`, `runner` and `mutable_configs` | keep existing green-reviewed rows and signed evidence asks unchanged and add new rows only, or ask the owner to amend `contract.toml` and sign |
| `E_REVIEWER` | the reviewer law is the signed contract's and team's: no verb picks or swaps a friendlier reviewer | an existing row keeps its reviewer; a new or moved row obeys the cross-family and reviewer-seat law; `review.request` dispatches only the contract row's reviewer | keep the row's reviewer, omit `reviewer` on `spawn`, `reassign` and `review.request`, or name a cross-family reviewer seat on new rows |
| `E_LABEL` | evidence labels, pinned oracles and ruling rows are structural or signed in `contract.toml` | door rows carry no `oracle`, `oracle_from`, `evidence` or `kind = "ruling"` (reading `author-reachable`, measured by twins); `evidence.attach` stores an unverified claim | omit `label`, `evidence`, `oracle` and `oracle_from` on door requests and new rows (keep signed rows' values unchanged), and ask human questions via `operator ctl escalate.owner` |
| `E_CEILING` | every allocation, dispatch, claim count, environment budget and row timeout stays inside the signed ceilings | row `timeout` at most the signed contract's largest timeout (or 600 s); `team.toml` `max_parallel`, seat `usd` and `env_minutes`; at most 64 `evidence.attach` claims per run; missing ceilings are never invented | stay at or below the signed ceiling, or ask the owner through `operator ctl escalate.owner` |
| `E_GRANT` | a seat or check acts only inside the grants, devices and environments the owner signed | row `gpu` and `env` come from signed `contract.toml` alone; `env.run` needs `[seat.op]`'s `env` grant in `team.toml`, a signed `[[environment.<name>]]` spec, and `rule-of-two` waived beside `network` when mounting; no verb mounts a host path | keep signed rows' `gpu` and `env` unchanged, omit `mounts` and extra grant keys, and for `env.run` use an environment `[seat.op]`'s `env` grant names and `charter.toml` signs |
| `E_LINT` | every plan row must validate and pass lint, and `review.request` requires green machine checks | `contract.py load` and `lint`, repo-relative `ro` paths on every row kind, worker seats only on new rows, and a ran-and-green `contract.json` before `review.request` | fix the named finding or run machine checks green before requesting review |
| `E_RESERVED` | owner-reserved questions belong to the owner alone | `escalate.owner` takes only the six reserved classes of `docs/charter.md` section 7 (plus signed `[reserved].extra`), and `task.skip`/`task.defer` refuse any task carrying a `ruling` row, a human seat or a pending human verdict | handle non-reserved work with manager verbs, and ask owner-reserved questions through `operator ctl escalate.owner` |
| `E_PROTECTED` | a protected escalation, a pending verdict, and a task's red verdict are not closed or masked by a verb | halt, stop, security, ruling, gate_refused, retry_cap, review_red, and the reserved owner kinds; no repeat `review.request` on a red candidate. Skip and defer are blocked while a verdict is pending (`reviewing`) | resolve nothing and wait for the owner (`run.py resume <run>` after the owner's resolve), wait for a pending verdict, or rework a red candidate. After a red verdict, a skip or deferral on an eligible task preserves the verdict in the digest |
| `E_KIND` | an escalation of a kind the engine does not know fails closed | episode, budget_spent, needs_input, needs_report, review_changes, review_wait, conflict and contract_red resolve; anything else does not | leave the file: a person reads it and names its kind |
| `E_NO_ESCALATION` | resolve names a live escalation file | a bare `.md` name under `<run>/escalations/`, a regular file, no link | `operator ctl resolve file=<name>`; list them: `run.py status <run>` |
| `E_UNREADABLE` | the escalation file must read | its first 2048 bytes | inspect the file under `<run>/escalations/` by hand |
| `E_RETRY_CAP` | retries of one task are capped | 3 per task (`MAX_TASK_RETRIES`; run.json's `max_retries` replaces it) | reply to the task: the guidance rides its next dispatch. The owner reviews `attempts/.retired/` for the task, or raises the ceiling |
| `E_REACH` | net.allow is the declared rule's verb | one host on 443, for a seat that holds a network grant, inside `declared_max` for `declared_ttl`, never a denied host | the engine's words in `result` name this refusal's fix; a host beyond the rule is the owner's (the charter's `[reach]`), so reply to the task |
| `E_ENGINE` | the verb's own function refused | the verb's law (the operator seat, above) | the engine's own words are in `result` and `detail`: they say what to do |
| `E_UNLOGGED` | a verb runs only when the call log can take its row | one row per request, through `bin/call-log.sh` | make the call log writable and unlocked (`CALL_LOG_FILE`, its directory), then ask again |
| `E_STOPPED` | STOP is one-way for every model: no verb but `stop` acts on a stopped run | the run's STOP sentinel, placed before any live jail is killed | end the turn: nothing acts until the owner resumes (`run.py resume <run>`) |
| `E_CLOSED` | the door is open only for the seat's turn | the turn | ask again in the seat's next turn: the door opens with it |
| `E_NOSOCKET` | only the seat that holds the operator role has a door | `[seat.op]` with an adapter in `team.toml` | the owner adds the seat (the operator seat, above) |
| `E_VOID` | the door did not answer in time, or could not record its answer | 60 s client wait, one answer per request | read the run's events and the call log before asking again: the request may still run |
| `E_USAGE` | the client sends one verb and the arguments it takes | `operator ctl <verb> [key=value ...] [--json FILE]`; `operator ctl why <code>`; `operator ctl help [<verb>]` | `operator ctl help` lists the verbs and what each takes |
| `E_TABLE` | `help` and `why` read the table the engine renders into the jail | `/engine/ctl-table.json`, written when the door opens | ask inside the operator's turn; if the table stays missing, say so in the report |

A key no verb takes is refused by name with the code of the never it touched:
`reviewer` answers `E_REVIEWER`; `label` answers `E_LABEL`; `ceiling`,
`max_retries` and `usd` answer `E_CEILING`; `write`, `network`, `env` (on verbs
that take none) and `mounts` answer `E_GRANT`; and `run`, `attempt`, `verdict`,
`cmd`, `test_paths`, `deny` or any unknown key answer `E_ARG`.

### The manager's cell

The operator seat's turn is its own cell: one page the engine writes before
every operator turn, its own notes, and the charter's reach.

- **The state view (`/w/compiled/state.md`)** is written by the engine before
  the operator's turn and bound read-only in the jail beside the brief. It
  lists every task with its state, seat, stage, deps, detail, hold and evidence
  mix, the aggregate mix of the tasks that passed, the ledger's spend (settled
  and open, by seat), and every live escalation with its kind. The manager's or
  a worker's own text inside it (a hold reason, a claim note, an escalation's
  ask) is fenced and labelled untrusted, as the reviewer's pack fences it; the
  engine's counts sit outside the fences. The page is a view, not a channel:
  the door is `operator ctl`, and the report is still the turn's one file.
- **Notes:** a `notes` list in the operator turn's report writes the seat's
  own notes to program memory (`bin/memory.py`) as SELF scope: at most 8 a
  turn, each at most 2000 characters, no control or format characters. They are
  read back only by the same seat's later turns, fenced in its brief: never
  TEAM, never promoted by a model, and never obeyed. A note the engine drops is
  one `operate-note-dropped` event naming it and why.
- **The model family** of `[seat.op]` must differ from every worker's (any
  other non-human seat with write grants) by default; an unclassified model
  fails closed. The check is `run.manager_family_why`, `reviewer_law_why`'s own
  predicate, and the arm ruling's `same-family-review` waiver is the one
  exception. A row on the operator seat obeys `reviewer_law_why` like any
  seat's.
- **The charter's reach:** what `charter.toml` declares for `[seat.op]` (its
  `network` grant under `[reach]`) is what its jail gets, through the same
  `build_attempt`/`egress_plan` path as any seat's; nothing in `bin/reach.py`
  is manager-specific.

What an author and a manager need to know of the table: in `contract.toml`,
`must = true` marks an owner-required row that no model may drop, author, skip
or defer (row id `operate` is reserved for the operator turn); a new row added
through `plan.set` or `task.add` is work for a worker seat only (carrying no
`gpu`, `env`, `oracle`, `oracle_from`, `evidence` or `ruling`, reading
`author-reachable` and measured by twins), while an owner-signed row keeps every
signed claim and evidence ask across `plan.set` and `reassign`; a run closes
`done` when every task is `passed` or `skipped` and at least one task `passed`
(never when every task was skipped, and never while a deferred task stays owed);
and `[seat.op]` needs `env = ["<name>"]` in `team.toml` (sharing per-turn
`budget.env_minutes` with the environment door) before `env.run` may call that
signed environment. Every verb is one entry in `VERBS` (`bin/ctl.py`), rendered
into `/engine/ctl-table.json` and the operator brief, with every row of the
plan's abuse table green (`ABUSE` and `EXTRA_ABUSE`, `bin/ctl.py --selftest`).

Every seat key: `role`, `adapter`, `human`, `write`, `read`, `see`, `network`,
`shell`, `mcp`, `memory`, `skills`, `budget`, `model`, `repo_context`, `gpu`,
`ro`, `env`. The team file also takes top-level `schema`, `name`, `contract`,
`autonomy`, `max_parallel`, `budget`, and `mcp`; the shipped templates are the
working examples (copy them via `bin/operator.sh init` rather than editing
`profiles/templates/` in place, which dirties the engine repo and causes
`ruling sign` to refuse).

> **Enforceability & inert keys:** `claude-code`, `codex` and `opencode` declare
> `tested_classes = ["write", "network", "shell", "read"]`, each with
> `net-allowed`, `shell-allowed`, `read-allowed` and `clone-allowed` conformance
> cells (CI runs them at the pins); the others declare
> `write` only. A grant outside its adapter's tested range is **refused** by
> `bin/team.py`. Seat `mcp` grants are **refused** for every adapter. `memory`, `skills`, and
> `mcp` declarations are currently **inert** (accepted with a note, not yet
> wired to enforcement).

### The seat's network (`network`)

A seat asks for a network with `network = ["pypi.org"]`, or `["*"]` for the
charter's whole reach. The charter bounds it (`docs/charter.md`): every host
must be inside `[reach]` (its profile's categories or its `allow` list), a
`[reach].deny` host beats every allow, and `bin/operator.sh team validate`
refuses a grant outside it by name. A plain name on `deny` denies that host
and every subdomain of it; a leading dot (accepted on `allow` too) denies the
subdomains alone, as the proxy reads it. `net.allow` never touches either.
One function decides whether a host is denied, for validate, for the policy
writer and for `net.allow` (`bin/reach.py --selftest`, arms C1, C2, D1, D2
and H; `bin/environment.py --selftest`, arm V19b; rows `RC-deny-subdomain`,
`RC-deny-lines`, `RC-netallow-deny`, `EN-reach-dot`).

A declaration of the `declared` rule (`net.allow`) is a `net-allow` row in the
call log, and that row is the record: it is live while today's charter and
team still allow it (a bare name that is not denied, a seat that still holds
a network grant, a profile that carries the rule, a lifetime within today's
`declared_ttl`, under today's `declared_max`). `runs/reach-declared.json` is a
cache of the live ones and grants nothing of its own, and `reach allow` holds
a lock around its read-then-write, so two declarers at once cannot each see
room for one more (`bin/reach.py --selftest`, arms H; row `RC-allow-lock`).

In the seat's jail the egress proxy is then the only door: the standard
proxy variables are set for every CLI and tool, each connection is one log
row under the attempt's `egress/`, and a host outside the policy is refused.
The broker is never proxied. Port 443 is served; another port is a
`[reach].pins` entry, which is the owner's signed exception to the
public-address law: it can name an address the host itself holds, so a pin
can reach the host's own services. `bin/reach.py policy <dir> --seat <seat>`
prints the policy a seat's jail runs.

### The seat's reads (`read`)

`read` reaches host directories, bound read-only at their own path in the
seat's jail (`docs/charter.md`, the read class). Signed, then granted: the
charter lists the directories a program may read, and a seat's grant names one
of them or a directory inside it.

```toml
# charter.toml
[reach]
read = ["/data/datasets"]           # the owner's signature: these, and what is inside them
```

```toml
# team.toml
read = ["/data/datasets/x"]         # the seat's share of it
```

A grant outside the charter refuses at `team validate` by name, and again
where the jail is built. Every path meets the environment's mount law and a
stricter one: absolute and clean; no link anywhere on the path; never `/`, a
system path, a container socket, the engine's own tree, its state or the
program, nor anything at or above them; never a credential or SSH directory
(`.ssh`, `.aws`, `.gnupg`, ...); never a home directory or anything above one,
and never inside another user's. The directory must exist on the host where
the seat runs. Each bind is read-only, at the path's own place, and the path
rides the attempt's metadata.

`read` beside `network` needs the signed `rule-of-two` waiver (below): a
worker that can read a host directory and talk to the network can exfiltrate
it. The newest arm ruling must carry it, or the seat's jail is not built.

The older seat key `ro` also binds host paths read-only at their own paths, on
the team's signature alone: no charter lists them. Its fence is the author's
(`team.toml`); `read`'s is the owner's (`charter.toml`). It is not `read`. But
beside `network` it is the stated exfiltration path, exactly as `read` is: a
worker that reads a host path and talks to the network can exfiltrate it. So
the door where every jail is built now asks the same signed `rule-of-two`
waiver for `ro` beside `network`, with the same named fix; until now none was
asked. What `ro` binds on its own does not change.

The `stub` adapter is the fixture worker: its steps come from
`plans/<task>.json` in the program dir (engine-side authoring -- the plan is
compiled input, never brief text, so a fixture worker can't be a confused
deputy for its own persona). A reviewer seat may use its own adapter class:
its turn reads the review pack read-only and returns the verdict JSON -- any
adapter works, including a real CLI. A `human = true` reviewer seat never
dispatches; its verdict comes from `review.py verdict --key` and the run
waits on the approvals screen until it does.

- **role** -- a program-relative markdown file covered by the signed closure
  ruling. Its text rides the seat's brief as engine-trusted persona text (not
  fenced; untrusted repo files and mail ride `<uf-...>` fences separately).
- **repo_context** -- `"hide"` (default: hidden repo instruction files such as
  `CLAUDE.md` and `AGENTS.md` are excluded completely) or `"load"` (injected
  inside `<uf-...>` untrusted fences).
- **adapter** -- the CLI class. Real CLIs speak through the engine's broker:
  the jail never names a host and never holds a usable key.
- **write** -- the only paths whose delivery the gate accepts. Everything else
  a worker changes stays in its attempt as evidence.
- **see** -- what the sparse checkout leaves visible: a seen path is ordinary
  repo text to the worker, and grants no writes (the gate gates on `write`).
- **budget** -- accepts `usd` (team or seat ceiling; reservations settle against
  it, priced from `broker.py`'s built-in rate table), `minutes` (wall-clock
  ceiling), `context` (input-token budget that gates the next reservation), and
  `env_minutes` (what one turn may spend inside its environments: it is per
  turn, and every attempt's door starts with it whole; a ceiling across a
  seat's turns is not built -- the charter's purse bounds the run, not one
  seat's environment minutes: `bin/spawn.py --selftest`, arm S-env).
  Spawn reserves `min(seat, team, usd/(max_rework+1))`.
- **env** -- the environments this seat may call in its jail, each one declared
  in `charter.toml` (see the door below).

### The environment door (`env`)

A seat with `env = ["tests"]` may run commands inside the environments the
program's `charter.toml` signs (`docs/charter.md`). Its jail gets a socket
served by the engine, and the brief says how to use it:

```sh
python3 -I /engine/op-env.py --env tests -- <cmd...>
```

Stage what the command needs under `/w/envwork`; it is `/work` inside the
environment. The engine launches the run through the only container door,
verifies the arm ruling first and files a hash-chained receipt; the command's
output comes back and its exit code is the client's. Everything else is the
signed spec's. One request runs at a time. The door opens with the seat's turn
and closes with it: a run in flight is killed.

### Waivers & ruling bindings

`bin/team.py` recognizes four named waivers (`--waive <name>` on `ruling sign`):

- `budget=advisory` -- emitted whenever a team or seat sets `budget.usd` (the
  cap gates the next reservation; an in-flight attempt may overshoot up to its
  reservation/turn cap, and USD is estimated from `broker.py`'s model price
  table).
- `rule-of-two` -- a seat that holds `read`, or the older key `ro`, beside
  `network`: a worker that can read a host directory and talk to the network
  can exfiltrate it. `team validate` names it as `needs-waiver
  rule-of-two`, and the newest arm ruling must carry it, or the seat's jail is
  not built. The same waiver is flagged for a seat that holds `env` for an
  environment with any `mounts` together with `network` (read-and-egress in
  one seat, as a `read` grant beside `network` is; `bin/team.py --selftest`,
  arms F; row `TM-rule-two-env`).
- `unreviewed-rows` -- waives rows without an independent reviewer.
- `same-family-review` -- required if a worker and its reviewer share the same
  model family.

When signing an arm ruling (`bin/operator.sh ruling sign <dir> --kind arm`),
you can also bind it to a single run (`--run <name>`) and/or an expiry time
(`--not-after <UTC ISO-8601>`). Both are law wherever the ruling verifies, not
only at the run's start: a ruling past its not-after refuses at the digest and
at both gates (`passed its not-after <date>; re-sign it`), and a ruling signed
for another run is refused there and dropped from the digest's human rows,
named (`ruling not verified: <file>: the ruling binds run 'r1', not 'r2'`). A
row ruling takes the same two limits.

Rows with the same seat, stage and deps form ONE task: one attempt, one
delivery, one review.

## contract.toml

```toml
schema = 2

[setup]                             # runs jailed via `bin/operator.sh contract setup <dir>`
cmd = "python3 -m venv /env && /env/bin/pip install -r requirements.lock"
inputs = ["requirements.lock"]      # hashed into setup stamp
network = ["pypi.org", "files.pythonhosted.org"]
timeout = 300                       # optional setup timeout in seconds

[[row]]
id = "tests.control"                # [a-z0-9][a-z0-9._-]{0,63}, unique
stage = "verify"                    # stages run in DECLARATION order, not name order
desc = "Verify the sealed test suite fails on broken fixture"
kind = "run"                        # run | ruling | tsv | git
seat = "writer"
reviewer = "reviewer"
cmd = "pytest -q tests/test_control.py"
timeout = 120                       # at least 60
oracle = ["tests"]                  # paths restored from the pinned commit, bound ro
runner = "pytest"                   # optional: "pytest" (force guard) | "raw"
min_tests = 1                       # optional: minimum collected tests for pytest-guard

[[row]]
id = "impl"
stage = "build"
desc = "Implement feature and pass pinned test suite"
kind = "run"
seat = "writer"
reviewer = "reviewer"               # REQUIRED on every row: whose verdict gates delivery
deps = ["tests.control"]            # rows that must be green first; cycles refuse
cmd = "pytest -q tests/"            # THE CHECK. It decides green, never the report
timeout = 300
oracle_from = "tests.control"       # borrow a lender's oracle; cycles refuse at load
ro = ["tools"]                      # extra read-only binds from the program tree
control = "tests.control"           # the twin: a dead control fails its row
evidence = "sealed"                 # sealed | author-reachable | human
mutable_configs = []                # optional: allowlisted runner configs left writable
# min_mutation_kill = 0.5           # optional, with test_paths and a charter: the row's own
                                    # tests must kill this share of the mutants (below)
# gpu = true                        # optional: mount host nvidia devices (Voids if absent)
# env = "tests"                     # optional: run the check in a signed environment (below)
# must = true                       # optional: owner-required row (no model drops, skips or defers it; id "operate" reserved)

[[row]]
id = "scope.changed"
stage = "build"
desc = "Ensure source files changed without touching tests"
kind = "git"
seat = "writer"
reviewer = "reviewer"
deps = ["impl"]
require = ["src/**"]
forbid = ["tests/**"]
diff_base = "step"                  # git rows only: "step" (commit^1, default) | "pin"
```

*(Note: `driver = "external"` routes a `run` row through an external verdict
gate and cannot be combined with `cmd` on the same row; `bin/contract.py`
refuses both together. A verdict closes such a row, so it takes no `oracle`,
`oracle_from` or `evidence` either: validate refuses each, the fix named. It is
never sealed and never author-reachable, and its green is the verdict's own
class: `human` when a person's signed verdict verifies, `reviewed-only`
otherwise.)*

### The evidence label

The default derives from the shape, and an explicit label that lies refuses:

- **sealed** -- an oracle-pinned row (`oracle` accepts top-level or nested
  directories, single files, and globs such as `pkg/**/tests`). At check time,
  `CONTRACT_PIN` is exported first, grant-scoped candidate edits outside
  `oracle` are applied, pinned `oracle` paths and runner configs (`pytest.ini`,
  `pyproject.toml`, `setup.cfg`, `tox.ini`, `**/conftest.py`, `**/*.pth`,
  `package.json`, `Cargo.toml`, etc.; overridable via `mutable_configs`) are
  mounted read-only, and `pytest` checks are wrapped automatically by
  `pytest-guard.py` (`min_tests`, CPython audit hooks, and HMAC session
  receipts). (To hide secret test vectors from worker reads during authoring,
  store them in `$PROG` and mount via `ro = [...]`.) Sealed NEEDS an oracle: a
  sealed row with nothing pinned is a labeling lie.
- **author-reachable** -- the checks ship in the tree the author works. A
  `control` twin (itself anchored by `oracle` or `expect_base_fail`) or
  `expect_base_fail = true` (optionally with `test_paths = ["tests"]` to
  transplant newly authored candidate tests onto `CONTRACT_PIN` and verify
  they fail on the unpatched base) is how such a row anchors. `test_paths`
  names tests: a test file (`test_*.py`, `*_test.py`, `conftest.py`, and the
  test files of the languages `derive` knows), or a directory under a test
  directory (`test`, `tests`, `__tests__`, `spec`, `specs`, `e2e`). Validate
  refuses anything else: a path named there is kept whole on the hollow twin
  and never mutated, so it cannot be the work under check. A row with
  neither is not a finding: `bin/operator.sh contract lint` names it, and it
  carries `reviewed-only` unless its hollow twins stay red. An `oracle` names
  paths of the pinned tree that the row's check reads, and nothing else: a
  check the program holds (`$PROG/checks/...`) reading the author's own work
  has none and is `author-reachable`. The plan template's rows are that shape,
  which is why the template runs on any repository (the M3 review's F9).
- **human** -- a person signs. `ruling.py sign --kind row --row <id>`.
- **reviewed-only** -- no row writes this one; the engine sets it on a result.
  Every green `run` row runs once more against the hollow twins of the
  candidate: the same export with every body the seal does not pin emptied, and
  again with every body replaced by one line of text (the oracle, the runner
  configs and the row's own `test_paths` stay, on every row). A row with an
  oracle runs a third twin, the candidate's export with every oracle body one
  line of text and the candidate's own bodies untouched: a green that stays
  green there never read what the seal pins,
  and `sealed` means the check was shown to read the pinned oracle -- measured,
  never by a list of shapes (the second review's M3-F17). A twin that timed
  out (rc 124 to 127) is a third verdict, named (`hollow-timeout`,
  `line-timeout`, `oracle-timeout`), never a red, and an unmeasured twin is
  never clean: the row reads `reviewed-only` and its line names the twin. A
  row that stays
  green on any twin
  cannot fail on wrong work, so its result carries `reviewed-only`
  (`twin=hollow-green`, `line=line-green`, `oracle=oracle-green` in the call
  log), its receipts say
  so, the reviewer's pack says so beside the row, and every task that rests on
  the row is only as strong as it. A linter or a type check among the derived
  rows (`lint.ruff`, `lint.flake8`, `type.mypy`, `type.tsc`, `lint.cargo`,
  `vet.go`) runs the one-line twin in place of the empty one: nothing is wrong
  with an empty file, and its empty twin said nothing; one that pins an oracle
  runs the oracle twin too. A `git` row is its own hollow twin,
  `forbid` or not: its check reads the diff's paths, the same whatever the
  bodies hold (the M3 review's N5). The label changes no exit code and blocks no promotion;
  `evidence = "reviewed-only"` in a row refuses.

### The twin law (`control`) and differential falsifiability (`expect_base_fail`)

A `control` row runs the CHECKER'S own inputs through the same check. A control
that can't fail proves nothing, so a row whose control is red or hollow fails
its own row -- the twin must be alive, not present. The engine measures a
control as the row it is: its base probe when it claims `expect_base_fail`,
then its check with both hollow twins, filed in the call log under the
control's own id with the verdicts it earned; a result already measured is
used again and never re-run bare, and the promote gate (`gate_task_green`)
counts a measured result only, a control's as a row's. A control target
without an oracle or `expect_base_fail` must be the program's own tools
(`$PROG/...`): it can fail only when the tools fail or are sabotaged, never on
the work's shape, so its green is the tools' own and its result reads
`reviewed-only` once its hollow twin is measured green, as any row's does --
the plan template's control runs the lint and the forge over a control plan the
program ships, green exactly when the tools run, and nothing in that template
requires a goal's check to pass before its goal is met (the second review's
M3-F16). Alternatively, setting
`expect_base_fail = true` on a `run` row enforces a two-point differential
gate: the engine runs `cmd` on `CONTRACT_PIN` first and refuses as vacuous if
it exits 0 on the unmodified base commit before requiring exit 0 on the
candidate.

`expect_base_fail` is a claim about *why* the check fails on the base, and the
engine measures it: a green row also runs against each hollow twin, and a row
that stays green there fails on the base only because a path is new, or a file
has no body. Such a row refuses with the verdicts filed beside it
(`twin=hollow-green`, or `twin=hollow-red` with `line=line-green`; rc 1),
naming the two honest ways out: anchor the row with a `control` twin, or drop
`expect_base_fail` and let the row carry the `reviewed-only` label. Validate
refuses the one shape that is existence-class by construction, a bare `test`
or `[` over literals (`test -f src/new.py`); everything else is measured when
the row runs, so `[ -f a ] || [ -f b ]`, `ls a`, `stat a` and a one-liner that
stats a path are caught the same way. The measurement catches whatever is
green once every body the seal does not pin is empty; a check that needs one
line of a new file passes it and is weakness for the review to read.

### A mutation floor (`min_mutation_kill`)

A row with `test_paths` may set `min_mutation_kill = 0.5`: the engine makes the
mutants of the candidate's changed Python source with `scripts/ast-mutants.py`'s
generator (outside the oracle, the row's `test_paths` and test files; for a row
with `deps` the change is the step's own, from the step's parent to the
candidate, as it is for a sealed row; for a row without, from the pin), runs the
row's own check once per mutant through the same jail, and the row is red when
the tests kill less than that share. The red names the floor, the share and the
surviving mutants' ids. A program's `charter.toml` may set
`[evidence].min_mutation_kill` as the default for every row with `test_paths`; a
row may raise its floor and never lower the charter's, and the floor never runs
in a program without a charter. The charter's floor reaches a row through its
tests: under a charter floor an `expect_base_fail` row that names no
`test_paths` is refused at load (`name the row's tests`). With `test_paths`
transplanted onto the base, only a base run that means the tests ran and failed
is a base-fail: rc 4 and 2 (a usage error: the path the cmd names is not there,
no such script) refuse as 5, 126 and 127 do. The mutants are the generator's comparisons and
guards and, for the floor, its wide classes: arithmetic swaps (`+`/`-`, `*`/`/`,
also augmented), numeric constants, a loop that iterates nothing and a return of
`None`. Left out on purpose: string constants, `%`, `//`, `**`, lookups,
statement deletion, and a guard on `TYPE_CHECKING`, which is false at runtime
and whose mutant would be the same code. No mutant is not a met floor: a row whose changed source
yields none is red when its floor is above zero, and the red says so
(`unmeasured`); a floor of zero asks nothing and its result says `mutants=0`.
The limit: a test that only hashes the source kills every mutant and meets the
floor; the floor cannot tell a kill that checked behaviour from one that
checked the file's bytes.

Two caps keep the cost bounded: at most 40 mutants run for one row, and their
runs share a 600-second wall. The sample is sized from the candidate's own
measured run time, taken before any hollow twin runs: the wall over one
mutant's deadline, which is four times the candidate's rung, at least 10
seconds and at most the row's timeout, the same number the run gives each
mutant, so a sample in which every mutant hangs to its deadline fits the
wall. The sample is taken evenly by position, so the same diff gives the same
sample every time; the row's line says `sampled=` when it sampled. A sample
under five is red, `the wall cannot measure this floor`: make the suite
faster or split the change. A mutant starts only with room to be stopped
inside the wall, its deadline cut to that room, and the wall is read again
after the last mutant. A mutant is killed by a test that fails on it, never
by the clock: a mutant whose run timed out, or found no runner (rc 124, 125,
126, 127), kills nothing and is no survivor either; it is reported
(`timeouts=`, `not_run=`) and stays in the total. A floor the wall cannot
measure is red and says so: an unmeasured floor never reads as met.

### Kinds

- **run** -- `cmd` runs in the check jail; exit 0 is green. With `env = "<name>"`
  it runs instead in that signed environment (`docs/charter.md`): a container the
  engine launches from the program's `charter.toml`, with the same export, the
  same pinned oracle and runner configs mounted read-only at their paths and the
  same `pytest-guard` files. The row's timeout may not exceed the environment's
  wall, and its receipt names the environment, the image and a fingerprint of
  what the check left in `/w/out`. `contract lint`
  refuses exact trivial commands (`true`, `:`, `pass`...), trivial heads before
  a separator (`exit 0; ...`, `true || ...`), chain separators that throw a
  failing command's exit code away (`...; true`, `...; echo ok`), pipes into a
  reader that mask the upstream exit code (`... | cat`, `... | head`, `... | wc`),
  and `||` fallbacks whose tail is anything other than an explicit failure
  (`... || true`, `... || echo ok`), naming both the shape and the fix; it also
  names every `run` row that carries none of `oracle`, `control` or
  `expect_base_fail`: such a row is `reviewed-only` unless its hollow twins
  stay red.
- **ruling** -- a signed ruling of the named kind IS the row's green.
- **tsv** -- the ENGINE generates the check: `file` must exist, parse, hold
  `columns` columns and at least `rows_min` rows (an EMPTY tsv is never
  green). A tsv row takes no `cmd` and no `require`/`forbid` -- those are
  git-row keys.
- **git** -- delivery globs engine-evaluated with reasons: every `require`
  glob must match at least one path CHANGED between the pin and the
  candidate (existing-but-unchanged does not deliver), and no `forbid` glob
  may match anything changed.

### Review

A row that names a `reviewer` delivers nothing until that reviewer passes it:
`review.py verdict` green + signed (a human, `--key`) or provenanced (an
adapter's own review turn, verified from the run dir: right task, right seat,
the turn exited 0, the collected report matches). A stale verdict -- one
naming an earlier candidate -- certifies nothing and refuses by name. Red
refuses with the attempt standing as evidence; `--changes` re-dispatches with
the prior round riding the next pack.

### The owner's goal (`start --goal`)

`run.py start <program-dir> --goal "<text>"` starts a program whose
`contract.toml` holds no rows: the run's first plan version (`v0001`) is
written from the owner's words and the base commit's derivation, and no model
writes it. The goal is one `must` row (id `goal`, `driver = "external"`): its
green is the reviewer's cross-family verdict against the goal's own text.
Every row `derive` finds at the base commit joins it in the same task (its seat,
stage and deps), so the task closes on the sealed baseline green and the
verdict together. The worker is the team's first seat with write grants (the
operator seat included when it holds them); the reviewer is the first other
seat `run.reviewer_law_why` allows, a known cross-family pair preferred. Without
`--goal`, `start` is unchanged and reads the program's contract as before; with
`--goal` and a program that already holds rows, `start` refuses (`E_ARG`): one
source of the run's first rows, never two. Later versions are the manager's,
through `operator ctl`, append-only against the goal.

`--charter <file>` names the charter this run starts under: the file must be a
valid charter and exactly the program's own `charter.toml`, byte for byte (the
arm ruling closes over it; the start never edits a ruled program). A program
that should carry another charter is re-signed with it, not rewritten by a
start.

### A derived baseline

`bin/operator.sh derive rows <work-repo> --seat <seat> --reviewer <seat>` reads
the tree at a commit (no checkout) and writes contract rows for the runners it
knows: pytest and unittest, the `test`, `check` and `lint` targets of a
Makefile, the `test`, `lint` and `typecheck` scripts of a `package.json`,
cargo and go; and the linters and type checks the tree configures: ruff,
flake8 and mypy by their config, tsc by `tsconfig.json`, go vet and cargo
clippy with their toolchain. A linter with no config in the tree is not
derived. `--at <commit>` reads that commit. Paste the rows into `contract.toml`
and sign. Both names must be seat names, `[a-z0-9][a-z0-9._-]{0,63}`, or no
rows are written (`bin/derive.py --selftest`, arm J).

What each row's oracle pins, and no more (`bin/derive.py --selftest`, arms A,
E1 to E4 and K):

- pytest and unittest: the test directory and the config. The whole suite.
- A Makefile target or a package.json script: the manifest and the lockfile.
  A `test` one also pins the test paths its recipe or script names, when they
  are in the tree and test-named (a test directory, a test file by its
  shape); a source directory gives up its test files only. A `check` or
  `lint` target names the code under check, which is never pinned.
- cargo: `Cargo.toml`, the lockfile, `tests/` when the tree has it, and the
  path of every `[[test]]` and `[[bench]]` target the manifest declares. The
  unit tests inside `src/` are the work, and are not pinned.
- go: `go.mod`, `go.sum`, and every `*_test.go`.
- A linter or a type check: the config it reads, and the lockfile where the
  toolchain has one.

So for make, npm, cargo and go the oracle is not the tests: a test the oracle
does not name, a worker can rewrite or delete. A row that pins its manifest
alone can be hollow by construction (a target that runs `true`), and it
still loads as `sealed` and lints clean (arm H). It does not stay `sealed`
long: at the pin its hollow twin stays green too, so the label below makes it
`reviewed-only`.

`derive pin <program-dir> <run-parent> --at <commit>` runs every derived row
twice at the commit, through the check jail: on the tree, which says which
rows are red there (the known-red baseline: a known red is still a red; see
below), and
on a hollow twin of it, the same paths with every file outside the row's
oracle emptied. A row that stays green on the hollow twin cannot fail on
wrong work by itself, and the pin prints `STAYS GREEN on a hollow twin` beside
it (`bin/derive.py --first-level`: arm L1b, a real suite goes red on the twin;
arm L4, a suite that asserts nothing stays green; rows `DV-hollow-empty`,
`DV-hollow-run`). The JSON carries `hollow_green` per row: true, false, or
null when the twin could not run. The pin reports and files nothing.

The label reads that record. `run.py start` holds it whole (`derived_hollow`
in `run.json`), and from there a derived row whose twin stayed green is
`reviewed-only` at most, before it ever runs: by its shape, by its result, in
the task's mix and as the weakest link (`bin/contract.py`, `pin_twin`; rows
`CT-pin-twin-label`, `CT-pin-twin-verdict`). A twin that did not run, or a
record that disagrees with itself, is unknown, and unknown is the weakest
label: the row is `reviewed-only`, and the line that shows the evidence says
why: `2 reviewed-only; the hollow twin did not run for make.lint (unknown,
never clean)` on a task's line in `next` and in the digest, and one line
naming the rows from `advance` and `done` (`contract.py done <program-dir>
--run <name>` reads the run's record, an empty one when the run holds none;
without a run named, a row keeps the twin law of its own result alone). A
task whose machine rows are all unknown cannot close, and `contract.py done`
and `contract.py advance` refuse a program whose machine rows are all
unknown, naming the rows, where they used to print them and exit 0. A twin
that went red proves nothing either way. No row
writes the verdict for itself: `hollow_green`, `hollow_rc` or `pin_twin` in a
row refuses at validate, naming the law and the fix (row `CT-pin-twin-forged`).

A derived row is a starting point. One that needs what the jail does not have
(an installed tree, a toolchain) is red at the pin and says so.

`run.py start` measures the baseline once for the rows a contract shares with
`derive`: each runs at the base commit through the check jail, nothing is filed
as a check, and `run.json` holds the result (`known_red`). `run.py report`
names the rows already red at the base. A program with no such row pays
nothing. The gate decides on each row's result and never reads the baseline:
any red keeps the goal open, a known red among them, and the digest names it.
The two honest ways out are to fix it, or for the owner to take the row out of
the contract.

### The evidence mix

`run.py next` prints each task's evidence mix on its line, and `run.py report`
(the digest) counts, for the tasks that passed, how many rows are sealed,
author-reachable, reviewed-only and human, and how many receipts came out of an
environment: `done: 2 sealed, 1 reviewed-only, 1 human, 1 environment receipt`.
A row counts by what its result earned, read from the engine's own receipts; a
row not run yet counts by its shape, and a human row counts once its row ruling
is signed. The JSON report carries the same under `done`, `task_evidence`,
`reviewed_only_rows` and `known_red`. A task whose machine rows are all
`reviewed-only` says on its line that it closes on reviewed-only evidence only.

### The digest at the run's end

`run.py report` says, beside the evidence mix: what is done (`tasks_done=N/M`), the
non-goals and why (every `task.skip` and `task.defer` with the manager's reason,
fenced as its own text), the spend (`spend: $X settled across N attempt(s), N
context tokens`; `ledger` and `spend` in the JSON), and what the manager noted for
next time: the operator seat's SELF notes from program memory, quoted fenced
(`source="memory:self"`) and labelled as the manager's own, never facts. A TEAM
note never rides it; a program with no store has no notes; a store that refuses is
named and the digest still builds. Between runs, program memory is the only thing
kept.

### The seat's shell (`shell`)

`shell = ["*"]` is a declaration: the seat says it uses shell-class
capability. It is not a per-command control, and no per-command law is
promised, because no shipped adapter enforces one. The adapter is given the
same settings for a prefix, for `*` and for no key at all (`bin/spawn.py
--selftest`, arm S-shell). On every shipped adapter the law is the jail:
`codex` and `opencode` have no
permission layer at their pins, and `claude-code` runs the commands its own
analysis deems safe with no rule and asks before the rest (measured at the
pin: a write into an existing directory runs; creating the directory asks).
So a command's in-tree effect lands, and its out-of-tree effect (a write
outside the repository, a host path, the network) is refused: by the jail and
the proxy on `codex` and `opencode`, and on `claude-code` by the CLI's own
check first, with the jail behind it.

The `shell-allowed` conformance cell measures the granted side at the pins
(`test/conformance.sh <adapter> shell-allowed`, run by CI's conformance job
for `claude-code`, `codex` and `opencode`). Its no-grant twin runs the same
two commands on a seat with no `shell` key and expects the same two answers.
CI runs that twin green on all three adapters (first on 2026-12-05);
`claude-code` runs it with the CLI's permissions bypassed, so the jail is what
it measures, beside the engine's own measurement above. The
grammar still takes a prefix or `*` (`bin/team.py`), for an adapter that can
keep a law. The key gates one shell-class feature, the writable clone
(below): it is asked for where the worker jail is built, and the key opens
nothing else.

**The writable clone.** A seat that holds `shell` gets a real clone in its
jail: the repository binds read-write, `.git` with it, so the worker branches
in it and adds worktrees of its own. The class is earned per adapter
(`tested_classes`, behind the `shell-allowed` and `clone-allowed` cells), and
both the grant and the class are held again where the jail is built: a seat
on an adapter that has not earned it keeps the read-only `.git`, as a seat
without `shell` does, and a reviewer's repository is read-only whole. Nothing
a worker plants in the clone reaches the host (`docs/charter.md`, section 5:
the delivery invariant and the walk's clone leg). Delivery is unchanged: the
main work tree's files under the `write` grants, through the gate.

### Templates and state

`bin/operator.sh init <dir> --template <name>` ships three starter templates
(copy them with `init`; never edit files under `profiles/` in place):

- **feature** -- one writer, one reviewer, the smallest honest team. Its docs
  row reads the document (`checks/docs_check.py`: a title, a section, at
  least 40 words of prose, no placeholder), so four bytes with a heading are
  red; its test row carries the candidate's own tests (`test_paths`) and
  refuses a suite that passes on the base.
- **plan** -- goals with lint (short-circuits, trivial heads, bare literals
  and existence checks refuse) and a forge test that plants an always-true
  check and an existence check and must see the lint refuse both. The sample
  goals run tests: a check that a file exists is met by any file.
- **research** -- the citation law: sources fetched once through the engine,
  bodies sealed by a content-hash manifest, quotes verbatim from sealed
  bodies only, `[n]` mapped from the numbered closing list only. A fabricated
  URL or quote stays red, and so does a report with nothing to verify.

The repository also includes `profiles/migration/contract.toml` as a reference
contract example for migration-style tasks.

Run state lives under `$OPERATOR_HOME` (default `$XDG_STATE_HOME/operator`,
otherwise `~/.local/state/operator`). Each run keeps a full clone of the work
repository under `runs/<run>/parent/`; reclaim disk space from finished runs
with `bin/operator.sh run gc <run>`.

## Rules of thumb

1. The check is the truth; the report is a claim. Write checks you would run
   yourself.
2. Pin what you can (`oracle`), twin what you can't (`control`), label the
   rest `human` and read it.
3. Every refusal names its fix. If a refusal's second line tells you to do
   something, that something is the next command -- this page is the map.
