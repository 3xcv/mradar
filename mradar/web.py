"""The analyst console: Python standard library only (http.server + sqlite3).

Security: sessions in HttpOnly SameSite cookies, CSRF token on every form, all output escaped (attacker-controlled
command lines are shown here, so this matters), parameterised SQL, a strict Content-Security-Policy, login
lockout. The console's own logins are logged and fed back into Mradar, so attacks on it raise offenses too.
"""
import hmac
import html
import json
import logging
import mimetypes
import os
import re
import threading
import time
import urllib.parse
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import auth, db, evidence, ingest, normalize, offenses as O, query
from .rules import TACTICS, TECHNIQUES

STATIC = os.path.join(os.path.dirname(__file__), "static")
MAX_BODY = 64 * 1024
COOKIE = "mradar_session"
authlog = logging.getLogger("mradar.auth")
e = lambda v: html.escape("" if v is None else str(v), quote=True)


def utc(ts, fmt="%Y-%m-%d %H:%M:%S"):
    return time.strftime(fmt, time.gmtime(ts)) if ts else ""


def ago(ts):
    if not ts:
        return ""
    s = max(0, time.time() - ts)
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= n:
            return f"{int(s // n)}{unit} ago"
    return "just now"


def num(n):
    return f"{n:,}"


# ------------------------------------------------------------------------------------------ request/response
class HTTPError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status, self.message = status, message


class Request:
    def __init__(self, handler, conn):
        self.h, self.conn, self.server = handler, conn, handler.server
        parsed = urllib.parse.urlsplit(handler.path)
        self.path = parsed.path
        self.query = {k: v[-1] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
        self.method = handler.command
        self.ip = handler.client_address[0]
        cookie = SimpleCookie()
        try:
            cookie.load(handler.headers.get("Cookie", ""))
        except Exception:
            pass
        self.token = cookie[COOKIE].value if COOKIE in cookie else None
        self.user = auth.get_session(conn, self.token)
        self.form = {}
        if self.method == "POST":
            n = int(handler.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise HTTPError(413, "Request too large")
            body = handler.rfile.read(n).decode("utf-8", "replace")
            self.form = {k: v[-1] for k, v in urllib.parse.parse_qs(body, keep_blank_values=True).items()}


class Response:
    def __init__(self, body="", status=200, ctype="text/html; charset=utf-8", headers=None):
        self.body = body.encode() if isinstance(body, str) else body
        self.status, self.ctype, self.headers = status, ctype, headers or {}


def redirect(url, flash=None):
    if flash:
        url += ("&" if "?" in url else "?") + "msg=" + urllib.parse.quote(flash)
    return Response("", 303, headers={"Location": url})


def q(text):
    return "/search?q=" + urllib.parse.quote(text)


def qv(value):
    """A value quoted for VQL."""
    return '"' + str(value).replace('"', '""') + '"'


# ------------------------------------------------------------------------------------------ layout
NAV = [("/", "Overview"), ("/offenses", "Offenses"), ("/search", "Log search"), ("/rules", "Rules"),
       ("/attack", "ATT&CK"), ("/sources", "Sources")]


def layout(req, title, body, active=""):
    u = req.user
    nav = ""
    if u:
        nav = "".join(f'<a href="{h}"{" class=on" if active == h else ""}>{t}</a>' for h, t in NAV)
        nav += (f'<span class="who">{e(u["name"])} · {e(u["role"])}</span>'
                f'<form method="post" action="/logout" class="inline">{csrf(req)}<button class="link">Sign out</button></form>')
    msg = req.query.get("msg")
    flash = f'<div class="flash" role="status">{e(msg)}</div>' if msg else ""
    return Response(f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)} · Mradar</title><link rel="stylesheet" href="/static/style.css"></head>
<body><header><a class="brand" href="/"><span class="eye"></span>Mradar</a><nav>{nav}</nav></header>
<main>{flash}{body}</main>
<footer>Mradar {e(__import__("mradar").__version__)} · times are UTC</footer></body></html>""")


def csrf(req):
    return f'<input type="hidden" name="csrf" value="{e(req.user["csrf"])}">' if req.user else ""


def mag(m):
    level = "hi" if m >= 8 else "mid" if m >= 5 else "lo"
    cells = "".join(f'<i class="{"on" if i < m else ""}"></i>' for i in range(10))
    return f'<span class="mag {level}" title="magnitude {m}/10"><span class="cells">{cells}</span><b>{m}</b></span>'


def badge(text, kind=""):
    return f'<span class="badge {e(kind)}">{e(text)}</span>'


def options(pairs, selected):
    return "".join(f'<option value="{e(v)}"{" selected" if str(v) == str(selected) else ""}>{e(t)}</option>' for v, t in pairs)


def summary_text(ev):
    for f in ("command_line", "target", "message", "details"):
        if ev[f]:
            return str(ev[f])
    return ""


def events_table(rows, link_pivots=True):
    if not rows:
        return '<p class="empty">No events.</p>'
    body = "".join(
        f'<tr><td class="t"><a href="/events/{r["id"]}">{utc(r["ts"])}</a></td><td>{e(r["host"])}</td>'
        f'<td>{e(r["source"])} <span class="sub">{e(r["event_id"] or "")}</span></td><td>{e(r["action"] or "")}</td>'
        f'<td>{e(r["user"] or "")}</td><td class="proc">{e(os.path.basename(str(r["process"] or "").replace(chr(92), "/")))}</td>'
        f'<td class="cmd"><code>{e(summary_text(r)[:300])}</code></td></tr>' for r in rows)
    return ('<table class="list ev"><tr><th>Time</th><th>Host</th><th>Source</th><th>Action</th><th>User</th>'
            f'<th>Process</th><th>Detail</th></tr>{body}</table>')


def bars(pairs, href=None):
    """Horizontal bar chart in SVG (no inline scripts or styles: the CSP stays strict)."""
    if not pairs:
        return '<p class="empty">Nothing yet.</p>'
    top = max(v for _, v in pairs) or 1
    h = 26
    rows = []
    for i, (label, v) in enumerate(pairs):
        w = max(2, int(260 * v / top))
        y = i * h
        text = f'<text x="0" y="{y + 17}" class="lbl">{e(str(label)[:28])}</text>'
        if href:
            text = f'<a href="{e(href(label))}">{text}</a>'
        rows.append(f'{text}<rect x="190" y="{y + 5}" width="{w}" height="15" rx="2" class="bar"></rect>'
                    f'<text x="{196 + w}" y="{y + 17}" class="val">{num(v)}</text>')
    return f'<svg class="chart" viewBox="0 0 520 {len(pairs) * h}" role="img">{"".join(rows)}</svg>'


# ------------------------------------------------------------------------------------------ routes
ROUTES = []


def route(method, pattern, role="analyst"):
    def deco(fn):
        ROUTES.append((method, re.compile("^" + pattern + "$"), role, fn))
        return fn
    return deco


def self_event(req, word, username, reason=None, extra=""):
    """Log a console auth event and feed it to Mradar itself."""
    line = f"{time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime())}Z mradar.auth {word} user={username or '-'} src={req.ip}" + \
           (f" reason={reason}" if reason else "") + extra
    authlog.info(line.split(" ", 2)[2])
    ev = normalize.keyvalue(line, "mradar")
    if ev:
        ev["host"] = "mradar"
        srv = req.server
        with srv.lock:
            if srv.self_batch is None:
                srv.self_batch = ingest.new_batch(req.conn, "mradar console auth log", "self", "mradar",
                                                  note="stream: each event keeps its own SHA-256")
            ingest.store(req.conn, srv.self_batch, [ev])
            req.conn.commit()
            O.detect(req.conn, srv.rules, srv.assets)


@route("GET", "/login", None)
def login_page(req, error=""):
    if req.user:
        return redirect("/")
    err = f'<p class="error" role="alert">{e(error)}</p>' if error else ""
    return layout(req, "Sign in", f"""<section class="narrow card"><h1>Sign in to Mradar</h1>{err}
<form method="post" action="/login"><label>Username<input name="username" autocomplete="username" required autofocus></label>
<label>Password<input type="password" name="password" autocomplete="current-password" required></label>
<button class="primary">Sign in</button></form>
<p class="sub">Failed sign-ins are recorded and analysed by this SIEM.</p></section>""")


@route("POST", "/login", None)
def login_post(req):
    username = req.form.get("username", "").strip()[:64]
    user, reason = auth.login(req.conn, username, req.form.get("password", ""))
    if not user:
        self_event(req, "login_failed", re.sub(r"\s", "_", username), reason)
        return login_page(req, "Wrong username or password, or the account is locked (5 failures lock it for 15 minutes).")
    self_event(req, "login_success", user["username"], extra=f" role={user['role']}")
    token = auth.create_session(req.conn, user["id"])
    secure = "; Secure" if req.server.secure_cookies else ""
    return Response("", 303, headers={"Location": "/", "Set-Cookie":
                    f"{COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={auth.SESSION_SECONDS}{secure}"})


@route("POST", "/logout")
def logout(req):
    self_event(req, "logout", req.user["username"])
    auth.end_session(req.conn, req.token)
    return Response("", 303, headers={"Location": "/login", "Set-Cookie": f"{COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"})


def offense_rows(rows):
    if not rows:
        return '<p class="empty">No offenses.</p>'
    body = "".join(
        f'<tr><td><a href="/offenses/{o["id"]}">#{o["id"]}</a></td><td>{mag(o["magnitude"])}</td>'
        f'<td><a href="/offenses/{o["id"]}">{e(o["title"])}</a><div class="sub">{e(o["tactics"] or "")}</div></td>'
        f'<td>{e(o["key_type"])} <b>{e(o["key_value"])}</b></td><td>{o["alerts"]}</td><td>{num(o["events"])}</td>'
        f'<td class="t">{utc(o["last_ts"])}</td><td>{badge(o["status"], "st-" + o["status"])}'
        f'{"<div class=sub>" + e(o["verdict"]) + "</div>" if o["verdict"] else ""}</td><td>{e(o["assignee"] or "")}</td></tr>'
        for o in rows)
    return ('<table class="list"><tr><th>#</th><th>Magnitude</th><th>Offense</th><th>Source</th><th>Alerts</th><th>Events</th>'
            f'<th>Last event</th><th>Status</th><th>Assigned</th></tr>{body}</table>')


def offense_query(req, where="1", params=(), order="o.magnitude DESC, o.last_ts DESC", limit=200):
    rows = req.conn.execute(
        "SELECT o.*, (SELECT COUNT(*) FROM alerts a WHERE a.offense_id = o.id) AS alerts, "
        "(SELECT COUNT(DISTINCT ae.event_id) FROM alerts a JOIN alert_events ae ON ae.alert_id = a.id WHERE a.offense_id = o.id) AS events, "
        "(SELECT GROUP_CONCAT(DISTINCT a.rule) FROM alerts a WHERE a.offense_id = o.id) AS rule_ids "
        f"FROM offenses o WHERE {where} ORDER BY {order} LIMIT ?", list(params) + [limit]).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        ids = (r["rule_ids"] or "").split(",")
        d["tactics"] = " · ".join(t for t in TACTICS if any(req.server.rules[i].tactic == t for i in ids if i in req.server.rules))
        out.append(d)
    return out


@route("GET", "/")
def overview(req):
    c = req.conn
    total, sources, first, last = c.execute("SELECT COUNT(*), COUNT(DISTINCT source), MIN(ts), MAX(ts) FROM events").fetchone()
    open_n = c.execute("SELECT COUNT(*) FROM offenses WHERE status != 'closed'").fetchone()[0]
    top = c.execute("SELECT MAX(magnitude) FROM offenses WHERE status != 'closed'").fetchone()[0] or 0
    alerts = c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    by_source = [(r[0], r[1]) for r in c.execute("SELECT source, COUNT(*) n FROM events GROUP BY source ORDER BY n DESC LIMIT 10")]
    tactic_counts = {}
    for (rid,) in c.execute("SELECT rule FROM alerts"):
        r = req.server.rules.get(rid)
        if r:
            tactic_counts[r.tactic] = tactic_counts.get(r.tactic, 0) + 1
    by_tactic = [(t, tactic_counts[t]) for t in TACTICS if t in tactic_counts]
    hosts = [(r[0], r[1]) for r in c.execute(
        "SELECT e.host, COUNT(DISTINCT a.id) n FROM alerts a JOIN alert_events ae ON ae.alert_id = a.id JOIN events e ON e.id = ae.event_id "
        "WHERE e.host IS NOT NULL GROUP BY e.host ORDER BY n DESC LIMIT 8")]
    tiles = [(num(total), "events stored", f"{sources} sources"), (str(open_n), "open offenses", f"highest magnitude {top}"),
             (num(alerts), "alerts", f"{len(req.server.rules)} rules loaded"),
             (utc(last, "%Y-%m-%d") or "-", "latest event", f"earliest {utc(first, '%Y-%m-%d')}" if first else "")]
    tiles_html = "".join(f'<div class="tile"><b>{e(a)}</b><span>{e(b)}</span><small>{e(c_)}</small></div>' for a, b, c_ in tiles)
    return layout(req, "Overview", f"""<h1>Overview</h1><div class="tiles">{tiles_html}</div>
<section><h2>Open offenses by magnitude</h2>{offense_rows(offense_query(req, "o.status != 'closed'", limit=10))}
<p><a href="/offenses">All offenses</a></p></section>
<div class="cols3"><section class="card"><h2>Events by source</h2>{bars(by_source, lambda s: q(f"source = {qv(s)} | top 10 event_id"))}</section>
<section class="card"><h2>Alerts by ATT&amp;CK tactic</h2>{bars(by_tactic)}</section>
<section class="card"><h2>Hosts with the most alerts</h2>{bars(hosts, lambda h: q(f"host = {qv(h)}"))}</section></div>""", "/")


@route("GET", "/offenses")
def offense_list(req):
    status = req.query.get("status", "active")
    where = {"active": "o.status != 'closed'", "closed": "o.status = 'closed'", "all": "1"}.get(status, "o.status != 'closed'")
    tabs = " ".join(f'<a href="/offenses?status={s}" class="tab{" on" if s == status else ""}">{t}</a>'
                    for s, t in (("active", "Open and investigating"), ("closed", "Closed"), ("all", "All")))
    return layout(req, "Offenses", f"<h1>Offenses</h1><p class='tabs'>{tabs}</p>{offense_rows(offense_query(req, where))}", "/offenses")


@route("GET", r"/offenses/(\d+)")
def offense_page(req, oid):
    info = O.summary(req.conn, int(oid), req.server.rules)
    if info is None:
        raise HTTPError(404, "No such offense")
    o, rules = info["offense"], req.server.rules
    evs = O.events(req.conn, int(oid), limit=500)
    techniques = "".join(
        f'<a class="tech" href="https://attack.mitre.org/techniques/{e(t.replace(".", "/"))}/" rel="noopener noreferrer">'
        f'<b>{e(t)}</b> {e(TECHNIQUES.get(t, ""))}<span>{e(tac)}</span></a>' for t, (tac, _) in sorted(info["techniques"].items()))
    alert_rows = ""
    for a in info["alerts"]:
        r = rules.get(a["rule"])
        if not r:
            continue
        alert_rows += (f'<tr><td><details><summary><b>{e(r.title)}</b>{" " + badge("building block") if r.building_block else ""}</summary>'
                       f'<p>{e(r.description)}</p><p><b>Response:</b> {e(r.response)}</p>'
                       f'{"<p><b>False positives:</b> " + e(r.falsepositives) + "</p>" if r.falsepositives else ""}'
                       f'<pre>{e(r.text)}</pre><p><a href="/rules#{e(r.id)}">Rule {e(r.id)}</a></p></details></td>'
                       f'<td>{e(r.technique)}</td><td>{e(r.type)}</td><td>{r.severity}/{r.credibility}</td><td>{a["events"]}</td>'
                       f'<td class="t">{utc(a["first_ts"])}</td></tr>')
    users = [r[0] for r in req.conn.execute("SELECT username FROM users WHERE active = 1 ORDER BY username")]
    notes = "".join(f'<li><b>{e(n["analyst"])}</b> <span class="sub">{utc(n["created"])}</span><p>{e(n["body"])}</p></li>'
                    for n in req.conn.execute("SELECT * FROM notes WHERE offense_id = ? ORDER BY id", (o["id"],))) or "<li class='sub'>No notes yet.</li>"
    custody = "".join(f'<tr><td class="t">{utc(c["ts"])}</td><td>{e(c["analyst"])}</td><td>{e(c["action"])}</td>'
                      f'<td><code>{e(c["detail"] or "")}</code></td><td><code>{e((c["sha256"] or "")[:16])}</code></td></tr>'
                      for c in req.conn.execute("SELECT * FROM custody WHERE offense_id = ? ORDER BY id", (o["id"],)))
    status_opts = options([(s, s.title()) for s in O.STATUSES], o["status"])
    verdict_opts = options([("", "(needed to close)")] + [(v, v.capitalize()) for v in O.VERDICTS], o["verdict"] or "")
    assignee_opts = options([("", "Unassigned")] + [(u, u) for u in users], o["assignee"] or "")
    more = f'<p class="sub">Showing the first 500 of {num(info["event_count"])} events.</p>' if info["event_count"] > 500 else ""
    pivot = q(f'{o["key_type"]} = {qv(o["key_value"])}')
    return layout(req, f"Offense {o['id']}", f"""<p class="crumbs"><a href="/offenses">Offenses</a> / #{o['id']}</p>
<div class="ohead"><div><h1>{e(o['title'])}</h1>
<p>{e(o['key_type'])} <b><a href="{e(pivot)}">{e(o['key_value'])}</a></b> · {utc(o['first_ts'])} to {utc(o['last_ts'])} UTC ·
{len(info['alerts'])} alerts · {num(info['event_count'])} events · {info['hosts']} host(s) · {info['users']} user(s)</p></div>
<div class="score">{mag(o['magnitude'])}<div class="sub">severity {o['severity']} · credibility {o['credibility']} · relevance {o['relevance']}</div>
<p><a class="button primary" href="/offenses/{o['id']}/evidence.zip">Download evidence package</a></p></div></div>
<section><h2>ATT&amp;CK techniques</h2><div class="techs">{techniques}</div></section>
<div class="cols2"><section><h2>Alerts</h2><table class="list"><tr><th>Rule</th><th>Technique</th><th>Type</th><th>Sev/Cred</th><th>Events</th><th>First</th></tr>{alert_rows}</table></section>
<section class="card"><h2>Triage</h2><form method="post" action="/offenses/{o['id']}">{csrf(req)}
<label>Status<select name="status">{status_opts}</select></label><label>Verdict<select name="verdict">{verdict_opts}</select></label>
<label>Assigned to<select name="assignee">{assignee_opts}</select></label><label>Note<textarea name="note" rows="3" maxlength="5000"
placeholder="What you checked, what you found"></textarea></label><button class="primary">Save</button></form>
<h3>Notes</h3><ul class="notes">{notes}</ul></section></div>
<section><h2>Event timeline</h2>{events_table(evs)}{more}</section>
<section><h2>Chain of custody</h2><table class="list"><tr><th>Time</th><th>Analyst</th><th>Action</th><th>Detail</th><th>SHA-256</th></tr>{custody or '<tr><td colspan=5 class=sub>No actions yet.</td></tr>'}</table></section>""", "/offenses")


@route("POST", r"/offenses/(\d+)")
def offense_update(req, oid):
    f = req.form
    try:
        O.set_status(req.conn, int(oid), req.user["username"], f.get("status") or None, f.get("assignee", ""),
                     f.get("verdict") or None, f.get("note"))
    except KeyError:
        raise HTTPError(404, "No such offense")
    except ValueError as err:
        return redirect(f"/offenses/{oid}", str(err))
    return redirect(f"/offenses/{oid}", "Saved.")


@route("GET", r"/offenses/(\d+)/evidence\.zip")
def offense_evidence(req, oid):
    try:
        data, digest = evidence.build(req.conn, int(oid), req.server.rules, req.user["username"])
    except KeyError:
        raise HTTPError(404, "No such offense")
    return Response(data, ctype="application/zip", headers={
        "Content-Disposition": f'attachment; filename="mradar-offense-{int(oid)}-evidence.zip"', "X-Evidence-SHA256": digest})


EXAMPLES = [
    ('source = "sysmon" and event_id = 10 and target endswith "\\lsass.exe" | count by process, access', "Who opens LSASS, with which rights"),
    ('action = "process_create" and parent_process endswith "\\wmiprvse.exe"', "Processes started through WMI"),
    ('command_line contains ("-enc", "-encodedcommand") | count by host, user', "Encoded PowerShell by host"),
    ('action = "logon_failure" | count by src_ip, user', "Failed logons by source"),
    ('action = "service_install" | fields ts host user target details', "Services installed"),
    ('source = "powershell" and event_id = 4104 and command_line contains "AmsiUtils"', "AMSI bypass script blocks"),
    ('raw.TaskName exists | fields ts host user target', "Scheduled tasks (an original field)"),
    ('ts > 0 | top 15 source', "Volume by source"),
]
RANGES = [("", "All time"), ("1h", "Last hour"), ("24h", "Last 24 hours"), ("7d", "Last 7 days"), ("30d", "Last 30 days")]


@route("GET", "/search")
def search_page(req):
    text = req.query.get("q", "").strip()[:4000]
    rng = req.query.get("range", "")
    start = time.time() - {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}[rng] if rng in ("1h", "24h", "7d", "30d") else None
    result_html = ""
    if text:
        try:
            t0 = time.perf_counter()
            r = query.search(req.conn, text, start=start)
            took = (time.perf_counter() - t0) * 1000
            if r["kind"] == "stats":
                head = "".join(f"<th>{e(c)}</th>" for c in r["columns"])
                by = r["columns"][:-1]
                rows = ""
                for row in r["rows"]:
                    cells = ""
                    for i, v in enumerate(row):
                        if i < len(by) and v is not None:
                            base = text.split("|")[0].strip()
                            drill = f"({base}) and {by[i]} = {qv(v)}" if base else f"{by[i]} = {qv(v)}"
                            cells += f'<td><a href="{e(q(drill))}">{e(v)}</a></td>'
                        else:
                            cells += f"<td>{e(num(v) if isinstance(v, int) and i == len(row) - 1 else v)}</td>"
                    rows += f"<tr>{cells}</tr>"
                result_html = f'<p class="sub">{r["total"]} rows · {took:.0f} ms</p><table class="list">{"<tr>" + head + "</tr>"}{rows}</table>'
            elif r["columns"]:
                head = "".join(f"<th>{e(c)}</th>" for c in ["id"] + r["columns"])
                rows = "".join("<tr>" + f'<td><a href="/events/{x["id"]}">{x["id"]}</a></td>' +
                               "".join(f"<td>{e(utc(x[c]) if c == 'ts' else (x[c] if c in x.keys() else ''))}</td>" for c in r["columns"]) + "</tr>"
                               for x in r["rows"])
                result_html = f'<p class="sub">{num(r["total"])} events · showing {len(r["rows"])} · {took:.0f} ms</p><table class="list">{"<tr>" + head + "</tr>"}{rows}</table>'
            else:
                result_html = f'<p class="sub">{num(r["total"])} events · showing {len(r["rows"])} newest · {took:.0f} ms</p>{events_table(r["rows"])}'
        except query.QueryError as err:
            result_html = f'<p class="error" role="alert">{e(err)}</p>'
    examples = "".join(f'<li><a href="{e(q(x))}"><code>{e(x)}</code></a> <span class="sub">{e(d)}</span></li>' for x, d in EXAMPLES)
    help_ = f"""<details class="help"{"" if text else " open"}><summary>Query language</summary>
<p><code>field op value</code> joined with <code>and</code>, <code>or</code>, <code>not</code> and brackets. Text comparisons ignore case.
Operators: <code>= != &gt; &gt;= &lt; &lt;= contains startswith endswith matches in exists</code>. A list after contains/startswith/endswith
matches any value. Bare words search the text fields. <code>raw.Field</code> reads any original field.
After <code>|</code>: <code>count by f, …</code>, <code>top N f</code>, <code>fields f, …</code>, <code>sort f desc</code>, <code>head N</code>.</p>
<p>Fields: {e(", ".join(query.COLUMNS))}</p><ul class="examples">{examples}</ul></details>"""
    return layout(req, "Log search", f"""<h1>Log search</h1>
<form method="get" action="/search" class="searchbar"><input name="q" value="{e(text)}" aria-label="Query" placeholder='e.g. action = "logon_failure" | count by src_ip'>
<select name="range" aria-label="Time range">{options(RANGES, rng)}</select><button class="primary">Search</button></form>
{help_}{result_html}""", "/search")


ENCODED = re.compile(r"\s[-/]e[a-z]*\s+([A-Za-z0-9+/]{20,}={0,2})", re.IGNORECASE)


def decode_powershell(text):
    """The script inside powershell -EncodedCommand (base64 of UTF-16LE), or None."""
    m = ENCODED.search(text or "")
    if not m:
        return None
    try:
        import base64
        return base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-16-le")
    except (ValueError, UnicodeDecodeError):
        return None


@route("GET", r"/events/(\d+)")
def event_page(req, eid):
    ev = req.conn.execute("SELECT * FROM events WHERE id = ?", (int(eid),)).fetchone()
    if ev is None:
        raise HTTPError(404, "No such event")
    b = req.conn.execute("SELECT * FROM batches WHERE id = ?", (ev["batch_id"],)).fetchone()
    try:
        raw = json.dumps(json.loads(ev["raw"]), indent=2, ensure_ascii=False)
    except ValueError:
        raw = ev["raw"]
    rows = "".join(f'<tr><th>{f}</th><td>{e(utc(ev[f]) + " UTC" if f == "ts" else ev[f])}</td></tr>'
                   for f in normalize.FIELDS if ev[f] not in (None, ""))
    linked = "".join(f'<li><a href="/offenses/{a["offense_id"]}">Offense #{a["offense_id"]}</a>: {e(req.server.rules[a["rule"]].title if a["rule"] in req.server.rules else a["rule"])}</li>'
                     for a in req.conn.execute("SELECT a.* FROM alerts a JOIN alert_events ae ON ae.alert_id = a.id WHERE ae.event_id = ? AND a.offense_id IS NOT NULL", (ev["id"],)))
    lo, hi = int(ev["ts"] - 600), int(ev["ts"] + 600)
    pivots = [(f'host = {qv(ev["host"])} and ts >= {lo} and ts <= {hi}', "Same host, 10 minutes either side")]
    if ev["process"]:
        pivots.append((f'host = {qv(ev["host"])} and (process = {qv(ev["process"])} or parent_process = {qv(ev["process"])})', "This program on this host"))
    if ev["user"]:
        pivots.append((f'user = {qv(ev["user"])} | count by host, action', "This user's activity"))
    if ev["src_ip"]:
        pivots.append((f'src_ip = {qv(ev["src_ip"])} | count by action, user', "Everything from this address"))
    piv = "".join(f'<li><a href="{e(q(p))}">{e(t)}</a></li>' for p, t in pivots)
    decoded = next((d for d in (decode_powershell(ev[f]) for f in ("command_line", "details")) if d), None)
    decoded_html = (f'<section><h2>Decoded PowerShell</h2><p class="sub">The -EncodedCommand payload, base64 of UTF-16LE. '
                    f'Shown as text only.</p><pre class="raw">{e(decoded)}</pre></section>') if decoded else ""
    return layout(req, f"Event {ev['id']}", f"""<p class="crumbs"><a href="/search">Log search</a> / event {ev['id']}</p>
<h1>{e(ev['source'])} {e(ev['event_id'] or '')} {e(ev['action'] or '')} on {e(ev['host'] or 'unknown host')}</h1>
<div class="cols2"><section><h2>Normalised fields</h2><table class="kv">{rows}</table></section>
<section><h2>Provenance</h2><table class="kv"><tr><th>Record SHA-256</th><td><code>{e(ev['raw_sha256'])}</code></td></tr>
<tr><th>Batch</th><td>#{b['id']} {e(b['name'])} ({e(b['kind'])})</td></tr><tr><th>Batch SHA-256</th><td><code>{e(b['sha256'] or 'stream')}</code></td></tr>
<tr><th>Received</th><td>{utc(b['received'])} UTC by {e(b['analyst'])}</td></tr></table>
<h2>In offenses</h2><ul>{linked or '<li class="sub">Not part of any offense.</li>'}</ul><h2>Pivot</h2><ul>{piv}</ul></section></div>
{decoded_html}<section><h2>Original record</h2><pre class="raw">{e(raw)}</pre></section>""", "/search")


@route("GET", "/rules")
def rules_page(req):
    stats = {r["rule"]: r for r in req.conn.execute("SELECT rule, COUNT(*) n, MAX(last_ts) last FROM alerts GROUP BY rule")}
    rows = ""
    for r in sorted(req.server.rules.values(), key=lambda r: (TACTICS.index(r.tactic), r.id)):
        s = stats.get(r.id)
        rows += (f'<tr id="{e(r.id)}"><td><details><summary><b>{e(r.title)}</b> <span class="sub">{e(r.id)}</span>'
                 f'{" " + badge("building block") if r.building_block else ""}</summary><p>{e(r.description)}</p>'
                 f'<pre>{e(r.text)}</pre><p class="sub">Group by {e(", ".join(r.by))} · window {r.window}s'
                 f'{f" · count {r.count}" if r.type == "threshold" else ""}{f" · distinct {e(r.distinct)}" if getattr(r, "distinct", None) else ""}'
                 f' · offense by {e(r.offense_by)} · {e(os.path.basename(r.path))}</p></details></td>'
                 f'<td>{e(r.tactic)}</td><td>{e(r.technique)}</td><td>{e(r.type)}</td><td>{r.severity}/{r.credibility}</td>'
                 f'<td>{s["n"] if s else 0}</td><td class="t">{utc(s["last"]) if s else ""}</td></tr>')
    return layout(req, "Rules", f"""<h1>Detection rules</h1><p class="sub">{len(req.server.rules)} rules from <code>rules/*.ini</code>.
Edit a file, then run <code>python -m mradar detect --reset</code> to apply it to stored events.</p>
<table class="list"><tr><th>Rule</th><th>Tactic</th><th>Technique</th><th>Type</th><th>Sev/Cred</th><th>Alerts</th><th>Last fired</th></tr>{rows}</table>""", "/rules")


@route("GET", "/attack")
def attack_page(req):
    fired = {r[0] for r in req.conn.execute("SELECT DISTINCT rule FROM alerts")}
    cols = ""
    covered = set()
    for t in TACTICS:
        rules = [r for r in req.server.rules.values() if r.tactic == t]
        if not rules:
            cols += f'<div class="tactic empty"><h3>{e(t.replace("-", " "))}</h3><p class="sub">No rules yet</p></div>'
            continue
        techs = {}
        for r in rules:
            techs.setdefault(r.technique, []).append(r)
            covered.add(r.technique)
        cards = "".join(
            f'<div class="tcard{" hit" if any(x.id in fired for x in rs) else ""}"><b>{e(tid)}</b> {e(TECHNIQUES.get(tid, ""))}'
            f'<ul>{"".join(f"<li><a href=/rules#{e(x.id)}>{e(x.title)}</a></li>" for x in rs)}</ul></div>'
            for tid, rs in sorted(techs.items()))
        cols += f'<div class="tactic"><h3>{e(t.replace("-", " "))}</h3>{cards}</div>'
    return layout(req, "ATT&CK coverage", f"""<h1>MITRE ATT&amp;CK coverage</h1>
<p class="sub">{len(covered)} techniques covered by {len(req.server.rules)} rules. Highlighted: fired on the stored events.</p>
<div class="matrix">{cols}</div>""", "/attack")


@route("GET", "/sources")
def sources_page(req):
    src = "".join(f'<tr><td><a href="{e(q(f"source = {qv(r[0])} | top 20 event_id"))}">{e(r[0])}</a></td><td>{num(r[1])}</td>'
                  f'<td>{r[2]}</td><td class="t">{utc(r[3])}</td><td class="t">{utc(r[4])}</td></tr>'
                  for r in req.conn.execute("SELECT source, COUNT(*), COUNT(DISTINCT host), MIN(ts), MAX(ts) FROM events GROUP BY source ORDER BY 2 DESC"))
    batches = "".join(f'<tr><td>#{b["id"]}</td><td>{e(b["name"])}</td><td>{e(b["kind"])}</td><td>{num(b["events"])}</td>'
                      f'<td><code>{e((b["sha256"] or "stream")[:16])}</code></td><td class="t">{utc(b["received"])}</td><td>{e(b["analyst"])}</td></tr>'
                      for b in req.conn.execute("SELECT * FROM batches ORDER BY id DESC LIMIT 300"))
    return layout(req, "Sources", f"""<h1>Log sources</h1><table class="list"><tr><th>Source</th><th>Events</th><th>Hosts</th><th>First event</th><th>Last event</th></tr>{src}</table>
<h2>Ingest batches</h2><p class="sub">Each load keeps the SHA-256 of what was received, for the chain of custody.</p>
<table class="list"><tr><th>#</th><th>Name</th><th>Kind</th><th>Events</th><th>SHA-256</th><th>Received</th><th>By</th></tr>{batches}</table>""", "/sources")


@route("GET", "/healthz", None)
def healthz(req):
    req.conn.execute("SELECT 1")
    return Response('{"status": "ok"}', ctype="application/json")


@route("GET", r"/static/([\w.-]+)", None)
def static(req, name):
    path = os.path.join(STATIC, name)
    if not os.path.isfile(path):
        raise HTTPError(404, "Not found")
    with open(path, "rb") as f:
        return Response(f.read(), ctype=mimetypes.guess_type(name)[0] or "application/octet-stream", headers={"Cache-Control": "max-age=3600"})


# ------------------------------------------------------------------------------------------ server
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                               "frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "Mradar"
    sys_version = ""

    def log_message(self, fmt, *args):
        logging.getLogger("mradar.http").info("%s %s", self.client_address[0], fmt % args)

    def handle_one(self):
        conn = db.connect(self.server.db_path)
        req = None
        try:
            try:
                req = Request(self, conn)
                resp = self.dispatch(req)
            except HTTPError as err:
                resp = self.error_page(req, err.status, err.message)
            except Exception:
                logging.getLogger("mradar").exception("unhandled error on %s", self.path)
                resp = Response("Something went wrong. The error was logged.", 500, "text/plain")
        finally:
            conn.close()
        self.send_response(resp.status)
        headers = {**SECURITY_HEADERS, "Content-Type": resp.ctype, "Content-Length": str(len(resp.body)), **resp.headers}
        if resp.ctype.startswith("text/html"):
            headers["Cache-Control"] = "no-store"
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(resp.body)

    do_GET = do_POST = do_HEAD = handle_one

    def dispatch(self, req):
        method = "GET" if req.method == "HEAD" else req.method
        allowed = False
        for m, rx, role, fn in ROUTES:
            match = rx.match(req.path)
            if not match:
                continue
            allowed = True
            if m != method:
                continue
            if role and not req.user:
                return redirect("/login")
            if role == "admin" and req.user["role"] != "admin":
                raise HTTPError(403, "Admins only.")
            if method == "POST" and role and not hmac.compare_digest(req.form.get("csrf", ""), req.user["csrf"]):
                raise HTTPError(403, "This form expired. Reload the page and try again.")
            return fn(req, *match.groups())
        raise HTTPError(405 if allowed else 404, "Method not allowed" if allowed else "Page not found")

    def error_page(self, req, status, message):
        if req is None:
            return Response(json.dumps({"error": message}), status, "application/json")
        r = layout(req, "Error", f'<section class="narrow card"><h1>{status}</h1><p>{e(message)}</p><p><a href="/">Back to the overview</a></p></section>')
        r.status = status
        return r


def make_server(db_path, rules, assets, host="127.0.0.1", port=8090, secure_cookies=False):
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.db_path, srv.rules, srv.assets, srv.secure_cookies = db_path, rules, assets, secure_cookies
    srv.lock, srv.self_batch = threading.Lock(), None
    srv.daemon_threads = True
    return srv
