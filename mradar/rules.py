"""Detection rules (INI files) and the engine that runs them over new events.

Rule types:
  match      every matching event raises an alert; repeats for the same key within `window` join that alert
  threshold  `count` matching events (or `distinct` values of a field) for the same key within `window`
  sequence   step1, step2, ... happen in order for the same key within `window`; stepN_count needs N matches

Alerts carry the rule's ATT&CK technique and are grouped into offenses (see offenses.py).
"""
import configparser
import glob
import json
import os
import re
from collections import defaultdict, deque

from . import query
from .db import now

TACTICS = ("reconnaissance", "resource-development", "initial-access", "execution", "persistence",
           "privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement",
           "collection", "command-and-control", "exfiltration", "impact")
MAX_CHAIN = 100           # most events a sequence keeps as evidence for one chain
REQUIRED = ("title", "tactic", "technique", "severity", "credibility")


def seconds(text):
    m = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", str(text))
    if not m:
        raise ValueError(f"bad duration {text!r}: use e.g. 30s, 10m, 2h, 1d")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


class Rule:
    def __init__(self, rid, sec, path):
        self.id, self.path = rid, path
        missing = [k for k in REQUIRED if k not in sec]
        if missing:
            raise ValueError(f"rule {rid} ({path}): missing {', '.join(missing)}")
        self.title, self.tactic, self.technique = sec["title"], sec["tactic"], sec["technique"]
        if self.tactic not in TACTICS:
            raise ValueError(f"rule {rid}: unknown tactic {self.tactic!r}")
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", self.technique):
            raise ValueError(f"rule {rid}: technique must look like T1003 or T1003.001")
        self.severity, self.credibility = int(sec["severity"]), int(sec["credibility"])
        if not (1 <= self.severity <= 10 and 1 <= self.credibility <= 10):
            raise ValueError(f"rule {rid}: severity and credibility are 1-10")
        self.type = sec.get("type", "match")
        self.description = sec.get("description", "")
        self.response = sec.get("response", "")
        self.falsepositives = sec.get("falsepositives", "")
        self.building_block = sec.getboolean("building_block", False)
        self.offense_by = sec.get("offense_by", "host")
        self.by = [f.strip() for f in sec.get("by", self.offense_by).split(",") if f.strip()]
        self.window = seconds(sec.get("window", "10m"))
        if self.offense_by not in self.by:
            raise ValueError(f"rule {rid}: offense_by ({self.offense_by}) must be one of the 'by' fields")
        for f in self.by:
            query.field_sql(f)
        if self.type == "sequence":
            self.steps = []
            i = 1
            while f"step{i}" in sec:
                self.steps.append((sec[f"step{i}"], int(sec.get(f"step{i}_count", 1))))
                i += 1
            if len(self.steps) < 2:
                raise ValueError(f"rule {rid}: a sequence needs step1 and step2")
            self.compiled = [query.compile_filter(q) for q, _ in self.steps]
        elif self.type in ("match", "threshold"):
            self.query = sec["query"]
            self.compiled = [query.compile_filter(self.query)]
            self.count = int(sec.get("count", 1)) if self.type == "threshold" else 1
            self.distinct = sec.get("distinct")
            if self.distinct:
                query.field_sql(self.distinct)
        else:
            raise ValueError(f"rule {rid}: type must be match, threshold or sequence")

    @property
    def text(self):
        if self.type == "sequence":
            return "\n".join(f"step {i}{f' (x{n})' if n > 1 else ''}: {q}" for i, (q, n) in enumerate(self.steps, 1))
        return self.query


def load(paths):
    """Load every rule from the given INI files or directories."""
    rules = {}
    files = []
    for p in ([paths] if isinstance(paths, str) else paths):
        files += sorted(glob.glob(os.path.join(p, "*.ini"))) if os.path.isdir(p) else [p]
    for path in files:
        cp = configparser.ConfigParser(interpolation=None)
        with open(path, encoding="utf-8") as f:
            cp.read_file(f)
        for rid in cp.sections():
            if rid in rules:
                raise ValueError(f"rule {rid} is defined twice ({rules[rid].path}, {path})")
            rules[rid] = Rule(rid, cp[rid], path)
    return rules


def _key(row, fields):
    vals = [row[f] for f in fields]
    return None if any(v in (None, "") for v in vals) else json.dumps([str(v).lower() for v in vals])


class Engine:
    def __init__(self, conn, rules):
        self.conn, self.rules = conn, rules

    def _candidates(self, sql, params, last, window, fields):
        """Matching events: the new ones (id > last) plus older ones close enough in time to complete a window."""
        lo = self.conn.execute("SELECT MIN(ts) FROM events WHERE id > ?", (last,)).fetchone()[0]
        if lo is None:
            return []
        cols = ", ".join(sorted({"id", "ts"} | {query.field_sql(f) + f" AS \"{f}\"" if f.startswith("raw.") else f for f in fields}))
        return self.conn.execute(f"SELECT {cols} FROM events WHERE ({sql}) AND (id > ? OR ts >= ?) ORDER BY ts, id",
                                 params + [last, lo - window]).fetchall()

    def _open_alert(self, rule, key, ts):
        return self.conn.execute("SELECT id FROM alerts WHERE rule = ? AND key = ? AND last_ts >= ? ORDER BY id DESC LIMIT 1",
                                 (rule.id, key, ts - rule.window)).fetchone()

    def _alert(self, rule, key, offense_key, events, alerts):
        ids = [e["id"] for e in events]
        first, last = min(e["ts"] for e in events), max(e["ts"] for e in events)
        cur = self.conn.execute("INSERT INTO alerts (rule, key, offense_key, first_ts, last_ts, created) VALUES (?, ?, ?, ?, ?, ?)",
                                (rule.id, key, offense_key, first, last, now()))
        self.conn.executemany("INSERT OR IGNORE INTO alert_events VALUES (?, ?)", [(cur.lastrowid, i) for i in ids])
        alerts.add(cur.lastrowid)

    def _extend(self, alert_id, event, alerts):
        self.conn.execute("INSERT OR IGNORE INTO alert_events VALUES (?, ?)", (alert_id, event["id"]))
        self.conn.execute("UPDATE alerts SET last_ts = MAX(last_ts, ?), first_ts = MIN(first_ts, ?) WHERE id = ?",
                          (event["ts"], event["ts"], alert_id))
        alerts.add(alert_id)

    def run_window(self, rule, last, alerts):
        sql, params = rule.compiled[0]
        fields = rule.by + ([rule.distinct] if rule.distinct else [])
        windows = defaultdict(deque)
        for ev in self._candidates(sql, params, last, rule.window, fields):
            key = _key(ev, rule.by)
            if key is None:
                continue
            dq = windows[key]
            dq.append(ev)
            while dq[0]["ts"] < ev["ts"] - rule.window:
                dq.popleft()
            if ev["id"] <= last:
                continue
            open_ = self._open_alert(rule, key, ev["ts"])
            if open_:
                self._extend(open_["id"], ev, alerts)
                continue
            n = len({str(e[rule.distinct]).lower() for e in dq if e[rule.distinct]}) if rule.distinct else len(dq)
            if n >= rule.count:
                self._alert(rule, key, str(ev[rule.offense_by]).lower(), list(dq), alerts)

    def run_sequence(self, rule, last, alerts):
        merged = {}
        for step, (sql, params) in enumerate(rule.compiled):
            for ev in self._candidates(sql, params, last, rule.window, rule.by):
                merged.setdefault(ev["id"], (ev, set()))[1].add(step)
        state = {}                     # key -> [step index, events matched so far, matches of the current step]
        for ev, steps in sorted(merged.values(), key=lambda x: (x[0]["ts"], x[0]["id"])):
            key = _key(ev, rule.by)
            if key is None:
                continue
            st = state.get(key)
            if st and ev["ts"] - st[1][0]["ts"] > rule.window:
                st = None
            if st is None:
                if 0 not in steps:
                    continue
                st = state[key] = [0, [], 0]
            i = st[0]
            if i in steps:
                st[1].append(ev)
                st[2] += 1
                if st[2] >= rule.steps[i][1]:
                    st[0], st[2] = i + 1, 0
            elif i > 0 and i - 1 in steps and len(st[1]) < MAX_CHAIN:
                st[1].append(ev)     # more of the previous step, still evidence (a beaconing stager repeats for hours)
            if st[0] == len(rule.steps):
                if any(e["id"] > last for e in st[1]):
                    open_ = self._open_alert(rule, key, st[1][0]["ts"])
                    if open_:
                        for e in st[1]:
                            self._extend(open_["id"], e, alerts)
                    else:
                        self._alert(rule, key, str(ev[rule.offense_by]).lower(), st[1], alerts)
                del state[key]

    def run(self, commit=True):
        """Evaluate every rule over the events it has not seen. Returns the ids of alerts created or extended."""
        top = self.conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
        alerts = set()
        for rule in self.rules.values():
            row = self.conn.execute("SELECT last_event FROM rule_state WHERE rule = ?", (rule.id,)).fetchone()
            last = row["last_event"] if row else 0
            if last >= top:
                continue
            (self.run_sequence if rule.type == "sequence" else self.run_window)(rule, last, alerts)
            self.conn.execute("INSERT INTO rule_state (rule, last_event) VALUES (?, ?) ON CONFLICT(rule) "
                              "DO UPDATE SET last_event = excluded.last_event", (rule.id, top))
        if commit:
            self.conn.commit()
        return alerts


def reset(conn):
    """Forget all detections so the rules run again from the first event (after changing rules)."""
    conn.executescript("DELETE FROM alert_events; DELETE FROM notes; DELETE FROM alerts; DELETE FROM offenses; "
                       "DELETE FROM rule_state;")
    conn.commit()


# Names of the ATT&CK techniques the rules use (MITRE ATT&CK v15), for the coverage view.
TECHNIQUES = {
    "T1003": "OS Credential Dumping", "T1003.001": "LSASS Memory", "T1003.002": "Security Account Manager",
    "T1003.003": "NTDS", "T1003.006": "DCSync", "T1021.002": "SMB/Windows Admin Shares", "T1033": "System Owner/User Discovery",
    "T1047": "Windows Management Instrumentation", "T1053.005": "Scheduled Task", "T1059.001": "PowerShell",
    "T1059.005": "Visual Basic", "T1069.001": "Local Groups", "T1070.001": "Clear Windows Event Logs",
    "T1078.003": "Local Accounts", "T1110": "Brute Force", "T1110.001": "Password Guessing", "T1110.003": "Password Spraying",
    "T1112": "Modify Registry", "T1197": "BITS Jobs", "T1218.005": "Mshta", "T1543.003": "Windows Service",
    "T1547.001": "Registry Run Keys / Startup Folder", "T1548.002": "Bypass User Account Control",
    "T1562.001": "Disable or Modify Tools", "T1562.002": "Disable Windows Event Logging",
    "T1562.004": "Disable or Modify System Firewall", "T1569.002": "Service Execution",
    "T1574.011": "Services Registry Permissions Weakness",
}
