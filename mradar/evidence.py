"""Evidence packages: everything about an offense in one zip that can be checked later for tampering.

    raw/events.jsonl    each original record exactly as received, one per line (its SHA-256 is in timeline.csv)
    timeline.csv        the normalised events in time order, with raw_sha256 and the source batch
    offense.json        the offense, its alerts, the rules that fired (with their queries) and analyst notes
    custody.json        chain of custody: source files and their SHA-256, who loaded them, every analyst action
    report.html         the same, readable by people
    manifest.sha256     SHA-256 of every file above; verify() checks it and each event's hash
"""
import csv
import hashlib
import html
import io
import json
import zipfile
from datetime import datetime, timezone

from . import __version__, offenses
from .db import custody, now

TIMELINE = ("id", "ts", "time_utc", "host", "source", "event_id", "action", "user", "src_ip", "dst_ip", "process",
            "parent_process", "command_line", "target", "details", "access", "raw_sha256", "batch_id")


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z" if ts else ""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _csv_safe(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def build(conn, offense_id, rules, analyst):
    """Return (zip bytes, sha256 of the zip). Records the export in the custody log."""
    info = offenses.summary(conn, offense_id, rules)
    if info is None:
        raise KeyError(offense_id)
    o = info["offense"]
    evs = offenses.events(conn, offense_id)
    ids = sorted({e["batch_id"] for e in evs})
    batches = conn.execute(f"SELECT * FROM batches WHERE id IN ({','.join('?' * len(ids))}) ORDER BY id", ids).fetchall() if ids else []
    alert_events = {}
    for a in info["alerts"]:
        alert_events[a["id"]] = [r[0] for r in conn.execute("SELECT event_id FROM alert_events WHERE alert_id = ? ORDER BY event_id", (a["id"],))]
    notes = conn.execute("SELECT analyst, created, body FROM notes WHERE offense_id = ? ORDER BY id", (offense_id,)).fetchall()
    actions = conn.execute("SELECT ts, analyst, action, detail, sha256 FROM custody WHERE offense_id = ? ORDER BY id", (offense_id,)).fetchall()
    exported = now()

    raw = "".join(e["raw"] + "\n" for e in evs).encode("utf-8")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(TIMELINE)
    for e in evs:
        w.writerow([_csv_safe(utc(e["ts"]) if c == "time_utc" else e[c]) for c in TIMELINE])
    timeline = buf.getvalue().encode("utf-8")

    rule_info = {}
    for a in info["alerts"]:
        r = rules.get(a["rule"])
        if r:
            rule_info[r.id] = {"title": r.title, "tactic": r.tactic, "technique": r.technique, "type": r.type,
                               "severity": r.severity, "credibility": r.credibility, "building_block": r.building_block,
                               "query": r.text, "description": r.description, "response": r.response}
    offense_doc = {
        "offense": {k: o[k] for k in o.keys()} | {"first_utc": utc(o["first_ts"]), "last_utc": utc(o["last_ts"])},
        "alerts": [{"id": a["id"], "rule": a["rule"], "first_utc": utc(a["first_ts"]), "last_utc": utc(a["last_ts"]),
                    "events": alert_events[a["id"]]} for a in info["alerts"]],
        "rules": rule_info,
        "attack": [{"technique": t, "tactic": tac, "rule": title} for t, (tac, title) in sorted(info["techniques"].items())],
        "notes": [{"analyst": n["analyst"], "utc": utc(n["created"]), "body": n["body"]} for n in notes],
    }
    custody_doc = {
        "case": f"MRADAR-OFFENSE-{offense_id}",
        "exported_utc": utc(exported), "exported_by": analyst, "tool": f"Mradar {__version__}",
        "event_count": len(evs),
        "sources": [{"batch": b["id"], "name": b["name"], "kind": b["kind"], "sha256": b["sha256"], "bytes": b["size"],
                     "received_utc": utc(b["received"]), "loaded_by": b["analyst"], "note": b["note"]} for b in batches],
        "actions": [{"utc": utc(a["ts"]), "analyst": a["analyst"], "action": a["action"], "detail": a["detail"],
                     "sha256": a["sha256"]} for a in actions],
        "integrity": "Each line of raw/events.jsonl is a record exactly as received; its SHA-256 is the raw_sha256 "
                     "column of timeline.csv. manifest.sha256 covers every file. Check with: python -m mradar verify <zip>",
    }
    files = {
        "raw/events.jsonl": raw,
        "timeline.csv": timeline,
        "offense.json": json.dumps(offense_doc, indent=2, default=str).encode("utf-8"),
        "custody.json": json.dumps(custody_doc, indent=2).encode("utf-8"),
    }
    files["report.html"] = report(offense_doc, custody_doc, evs).encode("utf-8")
    files["manifest.sha256"] = "".join(f"{sha(data)}  {name}\n" for name, data in files.items()).encode("ascii")

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    data = out.getvalue()
    digest = sha(data)
    custody(conn, analyst, "evidence_export", offense_id, f"{len(evs)} events, {len(data)} bytes", digest)
    conn.commit()
    return data, digest


def verify(data):
    """Check an evidence zip. Returns a list of problems (empty = intact)."""
    problems = []
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return ["not a zip file"]
    names = set(z.namelist())
    if "manifest.sha256" not in names:
        return ["manifest.sha256 is missing"]
    listed = {}
    for line in z.read("manifest.sha256").decode("ascii", "replace").splitlines():
        digest, _, name = line.partition("  ")
        listed[name] = digest
    for name, digest in listed.items():
        if name not in names:
            problems.append(f"{name}: listed in the manifest but missing")
        elif sha(z.read(name)) != digest:
            problems.append(f"{name}: SHA-256 does not match the manifest")
    for name in names - set(listed) - {"manifest.sha256"}:
        problems.append(f"{name}: not in the manifest")
    if "raw/events.jsonl" in names and "timeline.csv" in names:
        raw_lines = z.read("raw/events.jsonl").decode("utf-8").split("\n")[:-1]
        rows = list(csv.DictReader(io.StringIO(z.read("timeline.csv").decode("utf-8"))))
        if len(raw_lines) != len(rows):
            problems.append(f"raw/events.jsonl has {len(raw_lines)} records, timeline.csv {len(rows)}")
        for i, (line, row) in enumerate(zip(raw_lines, rows), 1):
            if sha(line.encode("utf-8")) != row["raw_sha256"]:
                problems.append(f"event {row['id']} (line {i}): record does not match its SHA-256")
    return problems


def report(o, c, evs):
    e = html.escape
    off = o["offense"]
    rows = "".join(f"<tr><td>{e(utc(x['ts']))}</td><td>{e(x['host'] or '')}</td><td>{e(x['source'])} {x['event_id'] or ''}</td>"
                   f"<td>{e(x['user'] or '')}</td><td><code>{e((x['command_line'] or x['target'] or x['message'] or '')[:400])}</code></td>"
                   f"<td><code>{x['raw_sha256'][:16]}</code></td></tr>" for x in evs)
    rules_html = "".join(f"<li><b>{e(r['title'])}</b> ({e(r['technique'])}, {e(r['tactic'])}): {e(r['description'])}"
                         f"<br><i>Response:</i> {e(r['response'])}</li>" for r in o["rules"].values())
    notes = "".join(f"<li>{e(n['utc'])} {e(n['analyst'])}: {e(n['body'])}</li>" for n in o["notes"]) or "<li>None</li>"
    sources = "".join(f"<li>{e(s['name'])} ({e(s['kind'])}), SHA-256 <code>{e(s['sha256'] or 'stream')}</code>, "
                      f"received {e(s['received_utc'])} by {e(s['loaded_by'])}</li>" for s in c["sources"])
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{e(c['case'])}</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#1b2430}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ccd;padding:4px 6px;text-align:left;vertical-align:top}}code{{font-size:12px;word-break:break-all}}</style></head><body>
<h1>{e(c['case'])}: {e(off['title'])}</h1>
<p>Magnitude <b>{off['magnitude']}</b>/10 (severity {off['severity']}, credibility {off['credibility']}, relevance {off['relevance']}).
Source {e(off['key_type'])} <b>{e(off['key_value'])}</b>. First seen {e(o['offense']['first_utc'])}, last {e(o['offense']['last_utc'])}.
Status {e(off['status'])}{' (' + e(off['verdict']) + ')' if off['verdict'] else ''}.</p>
<p>Exported {e(c['exported_utc'])} by {e(c['exported_by'])} with {e(c['tool'])}. {c['event_count']} events.</p>
<h2>What fired</h2><ul>{rules_html}</ul>
<h2>Timeline (UTC)</h2><table><tr><th>Time</th><th>Host</th><th>Source</th><th>User</th><th>Detail</th><th>SHA-256</th></tr>{rows}</table>
<h2>Analyst notes</h2><ul>{notes}</ul>
<h2>Sources</h2><ul>{sources}</ul>
<p>{e(c['integrity'])}</p></body></html>"""
