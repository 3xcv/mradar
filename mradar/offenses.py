"""Offenses: alerts about the same source (a host, an IP or a user) chained into one case to investigate.

magnitude = round(0.5 * severity + 0.2 * credibility + 0.3 * relevance), +1 when the alerts span three or
more ATT&CK tactics (an attack progressing), capped at 10. Severity and credibility are the highest of the
offense's rules; relevance is how important the asset is (config/assets.ini).
"""
import configparser
import fnmatch
import json

from .db import now

GAP = 24 * 3600          # a new alert joins an open offense on the same source if it is within a day of it
STATUSES = ("open", "investigating", "closed")
VERDICTS = ("true positive", "benign true positive", "false positive")


def load_assets(path):
    """[relevance] patterns: 'mordordc = 10', '*dc* = 9'. First match wins; default 5."""
    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str
    if path:
        with open(path, encoding="utf-8") as f:
            cp.read_file(f)
    return [(p.lower(), int(v)) for p, v in (cp["relevance"].items() if cp.has_section("relevance") else [])]


def relevance(assets, key_type, value):
    for pattern, score in assets:
        if fnmatch.fnmatch(str(value).lower(), pattern):
            return score
    return 5


def magnitude(severity, credibility, rel, tactics):
    return max(1, min(10, round(0.5 * severity + 0.2 * credibility + 0.3 * rel) + (1 if tactics >= 3 else 0)))


def refresh(conn, offense_id, rules, assets):
    """Recompute an offense's title, scores and times from its alerts."""
    o = conn.execute("SELECT * FROM offenses WHERE id = ?", (offense_id,)).fetchone()
    alerts = conn.execute("SELECT * FROM alerts WHERE offense_id = ? ORDER BY first_ts", (offense_id,)).fetchall()
    rs = [rules[a["rule"]] for a in alerts if a["rule"] in rules]
    if not rs:
        return
    lead = max(rs, key=lambda r: (not r.building_block, r.severity, r.credibility))
    others = len({r.id for r in rs}) - 1
    title = lead.title + (f" and {others} more rule{'s' if others > 1 else ''}" if others else "")
    sev, cred = max(r.severity for r in rs), max(r.credibility for r in rs)
    rel = relevance(assets, o["key_type"], o["key_value"])
    tactics = len({r.tactic for r in rs})
    conn.execute("UPDATE offenses SET title = ?, first_ts = ?, last_ts = ?, severity = ?, credibility = ?, relevance = ?, "
                 "magnitude = ?, updated = ? WHERE id = ?",
                 (title, min(a["first_ts"] for a in alerts), max(a["last_ts"] for a in alerts), sev, cred, rel,
                  magnitude(sev, cred, rel, tactics), now(), offense_id))


def attach(conn, alert_ids, rules, assets):
    """Put new alerts into offenses. Building-block alerts only join an existing offense. Returns touched offense ids."""
    touched = set()
    for aid in sorted(alert_ids):
        a = conn.execute("SELECT * FROM alerts WHERE id = ?", (aid,)).fetchone()
        rule = rules.get(a["rule"])
        if rule is None:
            continue
        if a["offense_id"]:
            touched.add(a["offense_id"])
            continue
        o = conn.execute("SELECT id FROM offenses WHERE key_type = ? AND key_value = ? AND status != 'closed' "
                         "AND last_ts >= ? AND first_ts <= ? ORDER BY id DESC LIMIT 1",
                         (rule.offense_by, a["offense_key"], a["first_ts"] - GAP, a["last_ts"] + GAP)).fetchone()
        if o is None:
            if rule.building_block:
                continue
            t = now()
            cur = conn.execute("INSERT INTO offenses (key_type, key_value, title, first_ts, last_ts, created, updated, "
                               "magnitude, severity, credibility, relevance) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 1, 1)",
                               (rule.offense_by, a["offense_key"], rule.title, a["first_ts"], a["last_ts"], t, t))
            oid = cur.lastrowid
        else:
            oid = o["id"]
        conn.execute("UPDATE alerts SET offense_id = ? WHERE id = ?", (oid, aid))
        touched.add(oid)
    for oid in touched:
        refresh(conn, oid, rules, assets)
    # building blocks seen before their offense existed: attach them now
    for oid in touched:
        o = conn.execute("SELECT * FROM offenses WHERE id = ?", (oid,)).fetchone()
        bb = [r.id for r in rules.values() if r.building_block and r.offense_by == o["key_type"]]
        if bb:
            conn.execute("UPDATE alerts SET offense_id = ? WHERE offense_id IS NULL AND offense_key = ? AND last_ts >= ? "
                         "AND first_ts <= ? AND rule IN (%s)" % ",".join("?" * len(bb)),
                         [oid, o["key_value"], o["first_ts"] - GAP, o["last_ts"] + GAP] + bb)
            refresh(conn, oid, rules, assets)
    conn.commit()
    return touched


def detect(conn, rules, assets):
    """Run the rules over new events and update offenses, as one write transaction (safe with several processes)."""
    from .rules import Engine
    if conn.in_transaction:
        conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        alerts = Engine(conn, rules).run(commit=False)
        return alerts, attach(conn, alerts, rules, assets)
    except BaseException:
        conn.rollback()
        raise


def events(conn, offense_id, limit=None):
    sql = ("SELECT DISTINCT e.* FROM events e JOIN alert_events ae ON ae.event_id = e.id JOIN alerts a ON a.id = ae.alert_id "
           "WHERE a.offense_id = ? ORDER BY e.ts, e.id")
    return conn.execute(sql + (f" LIMIT {int(limit)}" if limit else ""), (offense_id,)).fetchall()


def summary(conn, offense_id, rules):
    o = conn.execute("SELECT * FROM offenses WHERE id = ?", (offense_id,)).fetchone()
    if o is None:
        return None
    alerts = conn.execute("SELECT a.*, COUNT(ae.event_id) AS events FROM alerts a LEFT JOIN alert_events ae ON ae.alert_id = a.id "
                          "WHERE a.offense_id = ? GROUP BY a.id ORDER BY a.first_ts", (offense_id,)).fetchall()
    techniques = {}
    for a in alerts:
        r = rules.get(a["rule"])
        if r:
            techniques.setdefault(r.technique, (r.tactic, r.title))
    counts = conn.execute("SELECT COUNT(DISTINCT ae.event_id), COUNT(DISTINCT e.host), COUNT(DISTINCT e.user) FROM alert_events ae "
                          "JOIN alerts a ON a.id = ae.alert_id JOIN events e ON e.id = ae.event_id WHERE a.offense_id = ?",
                          (offense_id,)).fetchone()
    return {"offense": o, "alerts": alerts, "techniques": techniques, "event_count": counts[0], "hosts": counts[1],
            "users": counts[2]}


def set_status(conn, offense_id, analyst, status=None, assignee=None, verdict=None, note=None):
    o = conn.execute("SELECT * FROM offenses WHERE id = ?", (offense_id,)).fetchone()
    if o is None:
        raise KeyError(offense_id)
    if status and status not in STATUSES:
        raise ValueError("status must be one of " + ", ".join(STATUSES))
    if status == "closed" and verdict not in VERDICTS:
        raise ValueError("closing needs a verdict: " + ", ".join(VERDICTS))
    changes = {}
    if status and status != o["status"]:
        changes["status"] = status
        changes["closed"] = now() if status == "closed" else None
        changes["verdict"] = verdict if status == "closed" else None
    if assignee is not None and assignee != (o["assignee"] or ""):
        changes["assignee"] = assignee or None
    if changes:
        conn.execute(f"UPDATE offenses SET {', '.join(f'{k} = ?' for k in changes)}, updated = ? WHERE id = ?",
                     list(changes.values()) + [now(), offense_id])
        from .db import custody
        custody(conn, analyst, "offense_update", offense_id, json.dumps({k: v for k, v in changes.items() if k != "closed"}))
    if note and note.strip():
        conn.execute("INSERT INTO notes (offense_id, analyst, created, body) VALUES (?, ?, ?, ?)",
                     (offense_id, analyst, now(), note.strip()[:5000]))
    conn.commit()
    return bool(changes or note)
