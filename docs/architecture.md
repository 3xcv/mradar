# How Mradar works

```mermaid
flowchart LR
    subgraph Sources
        A[Recordings<br>.json .zip .tar.gz .log]
        B[Windows event logs<br>Get-WinEvent]
        C[Syslog UDP<br>RFC 3164 / 5424]
        D[Growing log files<br>Keystone, sshd]
        E[Mradar's own logins]
    end
    A & B & C & D & E --> N[Normalise<br>normalize.py]
    N --> S[(SQLite<br>events + batches)]
    S --> R[Rule engine<br>match / threshold / sequence]
    R --> AL[Alerts]
    AL --> O[Offenses<br>magnitude]
    S --> Q[VQL search]
    O --> W[Console]
    Q --> W
    O --> EV[Evidence zip<br>manifest + custody]
```

## Ingest and provenance

Every load is a **batch**. For a file, the batch stores the SHA-256 of the exact bytes received, its size, who
loaded it and when. Loading the same file twice is refused. Streams (syslog, follow, the live collector) get one batch
per session.

Every event keeps its **original record** (`raw`) and the SHA-256 of it (`raw_sha256`). A normalised field can be
wrong; the original can always be checked against its hash.

## The event schema

| Field | Example | From |
|---|---|---|
| `ts` | 1600618616.57 | Sysmon `UtcTime`; else `@timestamp`/`TimeCreated`, corrected for the file's clock offset |
| `host` | `workstation6` | `Hostname` / `computer_name`, short name, lower case |
| `source` | `sysmon`, `security`, `system`, `powershell`, `syslog`, `keystone`, `mradar` | the channel |
| `event_id`, `channel`, `provider` | 4697, `Security` | as logged |
| `category`, `action` | `service`, `service_install` | mapping table per source and event id |
| `user` | `pgustavo` | the acting account, without domain, lower case |
| `src_ip`, `src_port`, `dst_ip`, `dst_port` | `172.18.39.5` | network and logon events |
| `process`, `pid`, `parent_process`, `command_line`, `parent_command_line` | | process events |
| `target` | `C:\windows\system32\lsass.exe`, `Updater`, a registry key | what was acted on |
| `details`, `access`, `logon_type` | `0x1fffff`, a service binary path | the rest |

The same `action` across sources is what makes rules portable. `logon_failure` means Windows 4625, sshd "Failed
password", Keystone `login_failed` and Mradar's own failed logins, so one brute-force rule covers all four.

## Rules

Rules are INI files in `rules/`; each section is one rule (see [writing rules](writing-rules.md)). The engine keeps,
for each rule, the id of the last event it evaluated, so a run only looks at new events. For windowed rules it also
reads older events close enough in time to complete a window.

- **match**: each matching event raises an alert. More matches for the same key within `window` join that alert
  instead of creating new ones, so 40 audit-policy changes in a second are one alert.
- **threshold**: `count` matches (or `distinct` values of a field) for the same key within `window`.
- **sequence**: `step1`, `step2`, … in order for the same key within `window`; `stepN_count` asks for several matches
  of a step (for example 5 failures and then a success).
- **building_block = yes**: the alert never opens an offense by itself. It joins an offense on the same source.

Detection runs as one `BEGIN IMMEDIATE` transaction, so the console, a collector and the CLI can all run it without
creating duplicate alerts.

## Offenses

An alert joins the open offense for the same source (`offense_by`: host, src_ip or user) if their times are within
24 hours. Otherwise it opens a new offense.

```
magnitude = round(0.5 × severity + 0.2 × credibility + 0.3 × relevance) + 1 if 3+ tactics, capped at 10
```

- **severity**: the highest severity among the offense's rules (how bad it is if true).
- **credibility**: the highest credibility (how likely it is true).
- **relevance**: from `config/assets.ini` (how much the asset matters). Domain controllers are 10, workstations 6.

The bonus for three or more tactics rewards an attack that is progressing (execution → persistence → credential
access) over a single noisy rule.

## Evidence

See [the walkthrough](investigation-walkthrough.md#5-evidence). `verify` checks two things:
- every file's hash against `manifest.sha256`;
- every record in `raw/events.jsonl` against its `raw_sha256` in `timeline.csv`.

Rewriting the manifest after editing an event still fails the second check. For stronger guarantees, sign the zip's
SHA-256, which is also stored in the custody log, or send it to the case system when you export.

## Security of the console

The console shows attacker-controlled text all day (command lines, script blocks, registry values), so:

- **Escaping:** every value is HTML-escaped on output.
- **CSP:** `default-src 'self'` with no inline scripts at all. Charts are server-made SVG.
- **SQL:** VQL compiles to parameterised SQL. Field names are checked against the schema, and `raw.<Field>` names
  against `[A-Za-z0-9_@]`.
- **Accounts:** PBKDF2-SHA256 with 600,000 iterations, lockout after 5 failures, HttpOnly SameSite session cookies
  stored as hashes, and a CSRF token on every form.
- **Self-monitoring:** failed console logins are events in Mradar itself, so guessing analyst passwords raises an offense.

## Performance

Measured on a laptop with Python 3.10 and 59,403 events:
- loading the 18 recordings takes about 20 seconds;
- running all 29 rules over them takes about 11 seconds;
- a filtered search with `count by` takes 0.25-0.5 seconds;
- a bare-word search over every text field takes about 1 second. SQLite is
the limit: it suits a lab, a small office or a course. A larger site needs a proper store; the rule engine and VQL
compile to SQL, so moving to PostgreSQL is a contained change.
