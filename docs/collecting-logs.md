# Collecting live logs

## This Windows PC

```powershell
python -m mradar collect                 # new events since the last run, then detection
python -m mradar collect --every 60      # keep collecting every minute
```

The collector reads System, Application, PowerShell (both logs), Defender, Security and Sysmon through Get-WinEvent,
with every EventData field, and remembers the last record it read in each log.

- **Security and Sysmon need administrator rights.** From a normal prompt they are skipped with "unauthorized
  operation". Run the prompt as administrator, or run the collector as a scheduled task under SYSTEM.
- **Sysmon** gives the process, network, registry and LSASS-access events most rules need. Install it from
  [Sysinternals](https://learn.microsoft.com/sysinternals/downloads/sysmon) with a community configuration, such as
  SwiftOnSecurity's or Olaf Hartong's sysmon-modular.
- **Command lines in 4688:** enable *Include command line in process creation events* (Group Policy: Administrative
  Templates → System → Audit Process Creation) and audit *Process Creation*.
- **PowerShell:** enable *Script Block Logging* (Administrative Templates → Windows Components → Windows PowerShell)
  to get event 4104 for every script, not only the ones Windows flags as suspicious.

Live data stays in your database. Keep the database out of anything you publish: it contains your machine name,
accounts and software.

## Linux servers (syslog)

```bash
python -m mradar serve --syslog 5514           # console and a syslog listener in one process
# or on its own:
python -m mradar syslog --bind 0.0.0.0 --port 5514
```

On each server, send auth logs with rsyslog (`/etc/rsyslog.d/60-mradar.conf`):

```
auth,authpriv.*  @mradar.example:5514
```

Then `systemctl restart rsyslog`. sshd failures and successes become `logon_failure` / `logon_success`, and sudo
becomes `sudo` with the command. Syslog over UDP is not encrypted or authenticated, so keep it on a management
network, or use TCP+TLS through a relay.

## Application logs (Keystone and others)

```bash
python -m mradar follow /var/log/keystone/keystone.log --host keystone
```

`follow` tails the file, survives log rotation, and only reads complete lines. Any log that writes lines like
`2026-12-24 01:26:00,461 app.auth WARNING login_failed user=x src=10.0.0.5 reason=bad_password` is understood. The
source is the first part of the logger name.

## A recording someone sends you

```bash
python -m mradar ingest case-files/*.zip --analyst your.name
```

The SHA-256 of each file is stored with the batch and appears in every evidence package built from its events.
