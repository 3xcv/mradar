# Writing rules

A rule is a section in any `rules/*.ini` file. The smallest useful rule:

```ini
[certutil-download]
title = certutil used to download a file
tactic = command-and-control
technique = T1105
severity = 6
credibility = 7
description = certutil -urlcache -f http://... saves a file from the internet; a common way to bring tools in.
query = action = "process_create" and process endswith "\certutil.exe" and command_line contains ("urlcache", "verifyctl")
response = Look at the URL and the saved file; block certutil's network access if nothing needs it.
```

| Key | Required | Meaning |
|---|---|---|
| `title`, `description`, `response`, `falsepositives` | title | shown to analysts; `response` is the first steps |
| `tactic` | yes | ATT&CK tactic, lower case with dashes (`credential-access`) |
| `technique` | yes | `T1003` or `T1003.001` |
| `severity`, `credibility` | yes | 1-10, used for the offense magnitude |
| `type` | | `match` (default), `threshold` or `sequence` |
| `query` | match/threshold | VQL filter |
| `by` | | fields that must be equal for events to count together (default: `offense_by`) |
| `offense_by` | | `host` (default), `src_ip` or `user`: what the offense is about |
| `window` | | `30s`, `10m`, `2h` (default 10m) |
| `count`, `distinct` | threshold | how many matches, or how many different values of `distinct` |
| `step1`, `step2`, … `stepN_count` | sequence | VQL filters in order, and how many matches each step needs |
| `building_block` | | `yes`: adds to offenses, never opens one |

## VQL in one table

| Write | Means |
|---|---|
| `host = "dc01"` | equal, ignoring case |
| `event_id in (4624, 4625)` | one of |
| `process endswith "\rundll32.exe"` | ends with; `startswith`, `contains` too |
| `command_line contains ("-enc", "-ec ")` | contains any of |
| `target matches "\\Run(Once)?\\"` | regular expression, ignoring case |
| `user exists` | the field has a value |
| `not process endswith "\MsMpEng.exe"` | negation (an empty field counts as not matching) |
| `raw.ServiceFileName contains "%COMSPEC%"` | any original field by its name |
| `mimikatz` | bare word: searches message, command line, target, details, process names |
| `... \| count by host, user` | group and count; also `top N f`, `fields a, b`, `sort f desc`, `head N` |

Inside a quoted string a backslash is just a backslash, so Windows paths need no escaping. To put a `"` inside a
string, write it twice: `""`.

## Test a rule against real data

1. Search first. Put the query in **Log search** over the bundled recordings and look at what it matches. Then
   search for what it should not match (`... | count by process`).
2. Add the rule and rebuild the detections:
   ```bash
   python -m mradar detect --reset
   ```
3. Add the recording that should trigger it to `EXPECTED` in `tests/test_mradar.py` and run the tests. The test
   checks that every recording raises **exactly** its expected rules, so a new rule that also fires on some other
   recording's background noise fails the build until you fix it or decide the extra hit is right.

To get a recording for a technique, pick one from the
[OTRF Security Datasets](https://github.com/OTRF/Security-Datasets/tree/master/datasets/atomic/windows):

```bash
python -m mradar fetch atomic/windows/credential_access/host/empire_mimikatz_sam_access.zip
python -m mradar ingest datasets/otrf/empire_mimikatz_sam_access.zip
```

## Tuning

- **Exclusions:** exclude by full path and parent rather than by name alone. Attackers can name a file
  `MsMpEng.exe`, but they can't easily put it in `C:\ProgramData\Microsoft\Windows Defender\Platform\`.
- **Building blocks:** lower the severity, or make a rule a building block, rather than deleting a noisy but useful
  signal. `whoami` is useless alone and valuable next to an AMSI bypass.
- **Correlation:** a sequence rule turns two medium signals into one high-credibility alert. An example is
  `encoded-powershell-then-lsass`.
