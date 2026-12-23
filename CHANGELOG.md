# Changelog

## 1.0.0 (2026-12-24)

First release.

- **Collection:**
  - recordings (JSON lines, zip, tar.gz, logs) with a SHA-256 per batch;
  - live Windows event logs with bookmarks;
  - syslog over UDP (RFC 3164/5424);
  - tailing log files;
  - the console's own logins.
- **Normalisation:**
  - Sysmon, Security, System, PowerShell and winlogbeat formats;
  - sshd and sudo over syslog;
  - Keystone/Mradar auth logs;
  - clock-offset correction for exports that stamp local time.
- **VQL:**
  - filters with `contains/startswith/endswith/matches/in/exists`, lists and `raw.<field>`;
  - `count by`, `top`, `fields`, `sort`, `head`;
  - compiled to parameterised SQL.
- **Detection:** 29 rules mapped to 27 ATT&CK techniques: match, threshold (count / distinct), sequence (with step
  counts) and building blocks.
- **Offenses:**
  - grouped by host, IP or user;
  - magnitude from severity, credibility, asset relevance and tactic spread;
  - triage with status, assignee, verdict and notes;
  - custody log.
- **Evidence packages:** original records, timeline, rules, notes, chain of custody, manifest, `verify`.
- **Console:** overview, offenses, log search with drill-down and pivots, an event page with a PowerShell decoder,
  rules, the ATT&CK matrix and sources. Strict CSP, CSRF tokens, lockout, self-monitoring.
- **Recordings:** 18 real OTRF recordings and a real login attack on Keystone, each with its expected detections
  under test.
