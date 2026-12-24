<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:0d1117,100:e5534b&height=180&section=header&text=Mradar&fontSize=56&fontColor=ffffff&fontAlignY=34&desc=a%20SIEM%20that%20catches%20real%20attacks%20in%20real%20logs&descAlignY=56&descSize=17" alt="Mradar: a SIEM that catches real attacks in real logs" width="100%"/>
</p>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=500&size=19&pause=1200&color=FF6B6B&center=true&vCenter=true&width=640&lines=A%20SIEM%20tested%20on%20real%20attacks;29%20rules%2C%2027%20ATT%26CK%20techniques;Offenses%2C%20VQL%20search%2C%20evidence%20with%20custody" alt="A SIEM tested on real attacks · 29 rules, 27 ATT&CK techniques · Offenses, VQL search, evidence with custody"/>
</p>

<p align="center">
  <a href="https://github.com/3xcv/mradar/actions/workflows/tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/3xcv/mradar/tests.yml?branch=main&style=for-the-badge&label=tests&labelColor=0d1117" alt="tests"/></a>
  <a href="https://github.com/3xcv/mradar/releases/latest"><img src="https://img.shields.io/github/v/release/3xcv/mradar?style=for-the-badge&labelColor=0d1117&color=00d4ff" alt="latest release"/></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&labelColor=0d1117" alt="Python: 3.10+"/>
  <img src="https://img.shields.io/badge/Dependencies-none-2ea44f?style=for-the-badge&labelColor=0d1117" alt="Dependencies: none"/>
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge&labelColor=0d1117" alt="License: MIT"/>
</p>
<p align="center">
  <img src="https://img.shields.io/badge/ATT%26CK-27%20techniques-C8102E?style=for-the-badge&labelColor=0d1117" alt="ATT&CK: 27 techniques"/>
  <img src="https://img.shields.io/badge/Data-18%20OTRF%20recordings-0f3460?style=for-the-badge&labelColor=0d1117" alt="Data: 18 OTRF recordings"/>
</p>

<p align="center"><a href="#what-it-does">What it does</a> · <a href="#quick-start">Quick start</a> · <a href="#the-console">The console</a> · <a href="#what-the-real-recordings-show">What the real recordings show</a> · <a href="#walkthrough">Walkthrough</a> · <a href="#commands">Commands</a></p>

---

<p align="center"><img src="docs/demo.gif" alt="Mradar listing offenses from real attack recordings, searching LSASS access, then the console" width="100%"/></p>

Mradar is a small security information and event management system:

1. **Collect** Windows event logs, syslog and application logs.
2. **Normalise** them into one schema.
3. **Search** them with a query language.
4. **Detect** attacks with correlation rules mapped to MITRE ATT&CK.
5. **Chain** the alerts into offenses ranked by magnitude.
6. **Hand over** each case as an evidence package that proves it has not been altered.

It was built with the offense model of enterprise SIEMs in mind, as a working way to learn how they think. The
code, the query language and the rules are its own.

**Everything it detects is real.** It comes with:
- **59,403 events** from 18 attacks recorded in a Windows domain lab: Mimikatz, Empire, Covenant, DCSync, PsExec,
  UAC bypass, NTDS theft and more, from the [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets);
- a **login attack** recorded against [Keystone](https://github.com/3xcv/keystone).

The tests check that each recording raises exactly the rules it should, and that the thousands of normal events
around each attack raise nothing.

![Overview](docs/img/overview.png)

## What it does

| | |
|---|---|
| **Collect** | Recordings (`.json` lines, `.zip`, `.tar.gz`, `.log`), **this PC's live event logs** (Get-WinEvent with every EventData field, remembering where it stopped), **syslog** over UDP (RFC 3164/5424; sshd and sudo understood), **tail** of growing log files, and the console's own logins |
| **Normalise** | Sysmon (16 event types), Security (34 event ids), System, PowerShell, winlogbeat JSON, sshd, Keystone. One schema: `host user process parent_process command_line target src_ip action ...`. Clock offsets in the recordings are corrected |
| **Search** | **VQL**: `source = "sysmon" and event_id = 10 and target endswith "\lsass.exe" \| count by process, access`. Compiles to parameterised SQL. Clickable drill-down, pivots from any event |
| **Detect** | 29 rules: **match**, **threshold** (`count`, `distinct`) and **sequence** (A then B within a window, for the same host or IP), plus **building blocks** that add context without opening offenses |
| **Offenses** | Alerts about one host, IP or user chain into an offense. **Magnitude** comes from severity, credibility and asset relevance, plus a bonus when the attack spans 3+ tactics. Triage with status, assignee, verdict and notes |
| **ATT&CK** | Every rule maps to a technique. The coverage matrix shows what is covered and what fired |
| **Evidence** | Per offense, a zip with the original records byte for byte, a timeline, the rules, notes, a **chain-of-custody** record (source file hashes, who loaded and touched what) and a SHA-256 manifest. `mradar verify` names any record that was changed |

## Quick start

```bash
git clone https://github.com/3xcv/mradar && cd mradar
python -m mradar demo        # loads the 19 real recordings and runs every rule (about 30 seconds)
python -m mradar serve       # http://127.0.0.1:8090: analyst / night-shift-demo (demo only)
```

```
#5    mag 10  open   host=dc01           Active Directory database (ntds.dit) extracted and 1 more rule
#8    mag 10  open   host=mordordc       Directory replication requested by a non-DC account (DCSync)
#11   mag  9  open   host=workstation6   Remote service execution (PsExec style) and 6 more rules
#10   mag  9  open   host=workstation5   UAC bypass through a hijacked shell\open\command key and 4 more rules
#7    mag  9  open   host=workstation5   Encoded PowerShell followed by LSASS access and 2 more rules
#6    mag  8  open   src_ip=127.0.0.1    Successful logon after repeated failures and 2 more rules
...   14 offenses
```

Then point it at **your own PC**:

```bash
python -m mradar collect --db mine.db     # run as administrator to include Security and Sysmon
```

## The console

| | |
|---|---|
| ![Offense](docs/img/offense.png) | ![Search](docs/img/search.png) |
| ![Event](docs/img/event.png) | ![ATT&CK](docs/img/attack.png) |

- **Offense:** magnitude and its parts, the ATT&CK techniques, every alert with the rule's description, response
  and query, the event timeline, triage, notes, the chain of custody, and *Download evidence package*.
- **Log search:** VQL with time ranges, statistics with drill-down, and examples.
- **Event:** the normalised fields, the original record, its hash and source batch, the offenses it is in, and
  pivots: the same host ±10 minutes, the same program, the same user, the same address. `powershell -enc`
  payloads are decoded.
- **Rules, ATT&CK and Sources:** what is loaded, what fired, and every ingest batch with its SHA-256.

## What the real recordings show

| Attack (tool) | What Mradar saw | Rule(s) |
|---|---|---|
| LSASS dump with comsvcs.dll (Atomic) | `rundll32 comsvcs.dll MiniDump 756 ...lsass-comsvcs.dmp full`, then Sysmon 10 on lsass with **0x1fffff** | `lsass-dump-comsvcs`, `lsass-memory-access` |
| Mimikatz logonpasswords (Empire) | PowerShell opening lsass with **0x1010** seconds after an encoded stager started | `encoded-powershell-then-lsass` (sequence) |
| DCSync (Covenant) | 4662 with the DS-Replication-Get-Changes GUIDs from the user `pgustavo`, not a DC account | `dcsync` |
| NTDS.dit theft (Atomic) | `ntdsutil "ac i ntds" "ifm" "create full C:\Windows\Temp\ntds_T1003"` on DC01 | `ntds-extraction` |
| PsExec (Empire) | service `Updater` = `%COMSPEC% /C start /b powershell -enc ...` from WORKSTATION5 over RPC | `psexec-style-remote-service` and 5 more |
| UAC bypass (Empire) | `HKU\...\_Classes\ms-settings\Shell\Open\command` set, then fodhelper starting PowerShell | `uac-bypass-registry` |
| WDigest downgrade (Empire) | `UseLogonCredential = 1` | `wdigest-downgrade` |
| Audit policy cleared (Atomic) | `auditpol /clear /y` and 4719 events removing auditing | `audit-policy-disabled` |
| Login attack on Keystone | 12 guesses, a 7-account spray, then a correct password | `brute-force`, `password-spray`, `brute-force-success` |

Plus scheduled tasks, Run keys, service hijack, WMI and script-host execution, mshta, bitsadmin, firewall changes,
SAM copy and AMSI bypass. The full list is in [datasets/README.md](datasets/README.md). The normal events around
the attacks raise nothing:
- 180 VBoxService lsass reads;
- svchost and WMI lsass queries;
- Office updates and Windows servicing;
- monitoring-agent scripts;
- on a real home PC, 9,500 events including 453 PowerShell script blocks.

## Walkthrough

[Investigating the PsExec offense](docs/investigation-walkthrough.md), from the alert to the source host, using only
the console. It goes from the service `Updater`, to the type 3 logon from 172.18.39.5, to PowerShell on
WORKSTATION5 calling RPC ports 135 and 49726. It ends with a verdict, the response steps and an evidence package that
verifies.

## Commands

```
python -m mradar demo [--force]                    build a database from the bundled recordings
python -m mradar serve [--port 8090] [--syslog 5514] [--secure-cookies]
python -m mradar ingest FILES... [--host H] [--analyst NAME]
python -m mradar collect [--channel LOG]... [--every SECONDS]
python -m mradar syslog [--bind 0.0.0.0] [--port 5514]
python -m mradar follow FILE [--host H]
python -m mradar search 'QUERY' [--limit N]
python -m mradar detect [--reset]                  run rules; --reset rebuilds all alerts after rule changes
python -m mradar offenses [--all]
python -m mradar evidence ID [-o file.zip]
python -m mradar verify file.zip
python -m mradar fetch atomic/windows/<tactic>/host/<recording>.zip
python -m mradar user NAME [--role admin]
```

The database is `--db` or `$MRADAR_DB` (default `mradar.db`).

## Documentation

- [How it works](docs/architecture.md): pipeline, schema, rule engine semantics, offense magnitude, evidence format,
  console security, performance
- [Writing rules](docs/writing-rules.md): the rule format, VQL, and testing a rule against real recordings
- [Collecting live logs](docs/collecting-logs.md): Windows (Sysmon, audit policy, script block logging), rsyslog,
  application logs
- [Recorded attacks](datasets/README.md): the sources, their hashes, and what each must raise

## Tests

```bash
python -m unittest discover -s tests -v       # 30 tests, about 20 seconds
```

- **Real detections:** each of the 18 recordings raises exactly its expected rules, and the Keystone attack raises
  its three.
- **Correlation:** 9 failures don't fire but 10 do; slow guessing stays under the window; spraying counts distinct
  users; success after failures; running the rules again creates no duplicates; a reset rebuilds the same result.
- **Normalising:** Sysmon, Security, winlogbeat, syslog 3164/5424, sshd, sudo, Keystone, and the clock-offset
  correction.
- **VQL:** filters, pipelines, SQL injection attempts and error messages.
- **Evidence:** a package verifies; an edited event, an edited event with a rewritten manifest, and an extra file
  are all caught.
- **Console:** login and CSRF, escaping of a real `<script>` in a command line, triage, evidence download, the
  PowerShell decoder, and password guessing against the console itself raising an offense.

CI runs them on Linux and Windows with Python 3.10-3.13, and also collects the Windows runner's own event log.

## Limitations

- SQLite: fine for a lab, a small office or a course, not for a large network.
- Syslog over UDP only (no TLS). There are no agents for Linux auditd or EDR telemetry.
- Rules are files. Editing them in the console, suppression rules and scheduled reports are not built.
- No threat-intelligence enrichment of IPs and hashes. [Sift](https://github.com/3xcv/sift) does that, and feeding
  it offense IOCs is a natural next step.
- The OTRF recordings are from 2019-2023 lab domains (`theshire.local`, `pandalab.com`), so their times are old.

## Credits

- Attack recordings: [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets) by Roberto and Jose Rodriguez
  and contributors, MIT License.
- Technique ids and names: [MITRE ATT&CK](https://attack.mitre.org/).

## License

MIT. See [LICENSE](LICENSE).
