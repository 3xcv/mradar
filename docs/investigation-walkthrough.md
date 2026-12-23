# Walkthrough: investigating offense "Remote service execution (PsExec style)"

This is a real investigation in the Mradar console, done on the bundled recording
`empire_psexec_dcerpc_tcp_svcctl.zip`, with `empire_wmi_dcerpc_wmi_IWbemServices_ExecMethod.zip` from the next day.
Every value below comes from the events. To follow along:

```bash
python -m mradar demo
python -m mradar serve        # sign in as analyst / night-shift-demo
```

## 1. The offense

![Offense](img/offense.png)

| | |
|---|---|
| Offense source | host `workstation6` |
| Magnitude | 9: severity 9 (PsExec-style rule), credibility 9 (AMSI bypass), relevance 6 (workstation) + 1 for five tactics |
| Window | 2020-09-20 16:16:56 to 2020-09-21 04:15:14 UTC |
| Rules | 10 alerts from 7 rules, two of them building blocks (`whoami`) |

The title comes from the most severe rule, *Remote service execution (PsExec style)*. That is a **sequence** rule:
a service installed with a command as its binary path, followed within 5 minutes by `services.exe` starting a shell.

## 2. What happened on WORKSTATION6

The event timeline, oldest first (all UTC):

| Time | Source | What |
|---|---|---|
| 16:16:56 | Sysmon 13 | `services.exe` writes `HKLM\...\Services\Updater\ImagePath` |
| 16:16:56 | Sysmon 1 | `services.exe` → `cmd.exe /C start /b ...\powershell -noP -sta -w 1 -enc SQBmACgAJAB...` as SYSTEM |
| 16:16:56 | Sysmon 1 | `cmd.exe` → `powershell -noP -sta -w 1 -enc ...` |
| 16:16:58 | Security 4697 | Service **Updater** installed by **pgustavo**, binary `%COMSPEC% /C start /b ...powershell ... -enc ...` |
| 16:16:58 | System 7045 | Same service, from the Service Control Manager |
| 16:17:01 | PowerShell 4104 | Script block: `[Ref].Assembly.GetType('System.Management.Automation.Utils')` … `'Amsi'+'Utils'` … `amsiInitF'+'ailed` |
| 16:17:18 | Sysmon 1 | `powershell` → `whoami.exe` |
| next day 04:14:53 | Sysmon 1 | `WmiPrvSE.exe` → `powershell -noP -sta -w 1 -enc ...` as pgustavo |
| 04:14:56 | PowerShell 4104 | The same AMSI bypass again |
| 04:15:12 | Sysmon 1 | `whoami.exe` again |

Open the `powershell -enc` event: the console decodes the payload. It is an Empire stager. Its first job is to turn
off PowerShell script block logging (`cachedGroupPolicySettings` → `EnableScriptBlockLogging = 0`), and then AMSI.
The string `'Amsi'+'Utils'` is split in two to get past simple keyword matching, so the AMSI rule uses a fuzzy
regular expression as well as plain keywords.

## 3. Where it came from

Pivot from the 4697 event, "Same host, 10 minutes either side", then narrow to logons:

```
host = "workstation6" and event_id = 4624 and ts >= 1600618500 and ts <= 1600618700 | fields ts user src_ip logon_type
```

→ **pgustavo** logged on with **logon type 3** (network) from **172.18.39.5** at 16:16:58, the same second the
service was installed. Who is 172.18.39.5?

```
src_ip = "172.18.39.5" | count by host, source
```

→ it is **WORKSTATION5**. Its Sysmon network events show the other half:

```
host = "workstation5" and source = "sysmon" and event_id = 3 and dst_ip = "172.18.39.6" | fields ts process user dst_ip dst_port
```

| Time | Process | User | Destination |
|---|---|---|---|
| 16:16:58 | powershell.exe | pgustavo | 172.18.39.6:135 (RPC endpoint mapper) |
| 16:16:58 | powershell.exe | pgustavo | 172.18.39.6:49726 (the service control manager's dynamic RPC port) |

So an implant **already running on WORKSTATION5 as pgustavo** used pgustavo's credentials to create a service on
WORKSTATION6 over DCE/RPC (svcctl). That is Empire's `psexec` module (ATT&CK T1021.002 + T1569.002). WORKSTATION5
has its own offenses (UAC bypass, LSASS access) in the same console.

## 4. Verdict and response

- **Verdict:** true positive, lateral movement by an attacker with pgustavo's credentials.
- **Scope:** WORKSTATION5 (where the implant is), WORKSTATION6 (where it moved), the account `pgustavo`.
- **Contain:** isolate both hosts, disable `pgustavo` and reset its password, delete the `Updater` service.
- **Eradicate and recover:** reimage both hosts. Then check for every other machine pgustavo logged on to (4624
  type 3 from 172.18.39.5) and for the other offenses on WORKSTATION5.
- **Improve:** block workstation-to-workstation SMB/RPC at the host firewall. Only admin jump hosts should reach
  135/445 on workstations.

In the console, set the status to *investigating*, assign it, and write the note. Every change goes into the chain of
custody at the bottom of the page.

## 5. Evidence

*Download evidence package* gives a zip. Check it anywhere with Python:

```
$ python -m mradar verify mradar-offense-11-evidence.zip
mradar-offense-11-evidence.zip  SHA-256 ebbfa0cf...
  OK: every file matches the manifest and every event matches its SHA-256
```

| File | Contents |
|---|---|
| `raw/events.jsonl` | the 15 original records, byte for byte as received |
| `timeline.csv` | normalised timeline with each record's SHA-256 |
| `offense.json` | offense, alerts, the rules with their queries, notes |
| `custody.json` | source file `empire_psexec_dcerpc_tcp_svcctl.zip` with its SHA-256, who loaded it and when, every analyst action |
| `report.html` | readable report |
| `manifest.sha256` | hashes of all of the above |

If anyone edits an event, `verify` names the record that changed, even if they also rewrote the manifest.
