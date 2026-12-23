"""Command line: python -m mradar <command>. Run with -h for help."""
import argparse
import getpass
import glob
import hashlib
import logging
import os
import sys
import threading
import time
import urllib.request

from . import __version__, auth, db, evidence, ingest, offenses as O, query, rules as R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO_PASSWORDS = {"analyst": "night-shift-demo", "lead": "morning-brief-demo"}
OTRF = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/"


def open_db(a):
    conn = db.connect(a.db)
    db.init(conn)
    return conn


def load(a):
    return R.load(a.rules), O.load_assets(a.assets if os.path.exists(a.assets) else None)


def detect_and_report(conn, a, quiet=False):
    rules, assets = load(a)
    alerts, touched = O.detect(conn, rules, assets)
    if not quiet:
        print(f"detection: {len(alerts)} alert(s) new or updated, {len(touched)} offense(s) touched")
    return touched


def cmd_init(a):
    open_db(a)
    print(f"database ready: {a.db}")


def cmd_user(a):
    conn = open_db(a)
    pw = sys.stdin.readline().rstrip("\n") if a.password_stdin else getpass.getpass(f"Password for {a.username}: ")
    try:
        auth.create_user(conn, a.username, a.name or a.username, pw, a.role)
    except auth.PolicyError as err:
        sys.exit(f"password rejected: {err}")
    except Exception as err:
        sys.exit(f"could not create user: {err}")
    print(f"user {a.username} ({a.role}) created")


def cmd_ingest(a):
    conn = open_db(a)
    for pattern in a.files:
        for path in sorted(glob.glob(pattern)) or [pattern]:
            try:
                batch, n, skipped = ingest.ingest_file(conn, path, a.analyst, a.host, a.source, a.force)
            except (OSError, ValueError) as err:
                print(f"skip {path}: {err}")
                continue
            print(f"batch {batch}: {n} events from {os.path.basename(path)}" + (f" ({skipped} unreadable lines)" if skipped else ""))
    detect_and_report(conn, a)


def cmd_collect(a):
    conn = open_db(a)
    channels = a.channel or ingest.DEFAULT_CHANNELS
    while True:
        for ch, res in ingest.collect_windows(conn, channels, a.max).items():
            print(f"{ch}: {res}")
        detect_and_report(conn, a)
        if not a.every:
            break
        time.sleep(a.every)


def cmd_syslog(a):
    conn = open_db(a)
    print(f"listening for syslog on udp/{a.port}; Ctrl+C to stop")
    try:
        ingest.syslog_server(conn, a.bind, a.port, on_batch=lambda: detect_and_report(conn, a, quiet=True))
    except KeyboardInterrupt:
        pass
    detect_and_report(conn, a)


def cmd_follow(a):
    conn = open_db(a)
    print(f"following {a.file}; Ctrl+C to stop")
    try:
        ingest.follow(conn, a.file, host=a.host, source=a.source, on_batch=lambda: detect_and_report(conn, a))
    except KeyboardInterrupt:
        pass


def cmd_detect(a):
    conn = open_db(a)
    if a.reset:
        R.reset(conn)
        print("previous alerts and offenses removed; running every rule over all events")
    detect_and_report(conn, a)


def cmd_offenses(a):
    conn = open_db(a)
    where = "1" if a.all else "status != 'closed'"
    rows = conn.execute(f"SELECT * FROM offenses WHERE {where} ORDER BY magnitude DESC, last_ts DESC").fetchall()
    for o in rows:
        print(f"#{o['id']:<4} mag {o['magnitude']:>2}  {o['status']:<13} {o['key_type']}={o['key_value']:<16} {o['title']}")
    print(f"{len(rows)} offense(s)")


def cmd_search(a):
    conn = open_db(a)
    try:
        r = query.search(conn, a.query, limit=a.limit)
    except query.QueryError as err:
        sys.exit(f"query error: {err}")
    if r["kind"] == "stats":
        print("\t".join(r["columns"]))
        for row in r["rows"]:
            print("\t".join("" if v is None else str(v) for v in row))
        return
    from .web import summary_text, utc
    if r["columns"]:
        print("\t".join(r["columns"]))
        for ev in r["rows"]:
            print("\t".join(utc(ev[c]) if c == "ts" else "" if ev[c] is None else str(ev[c]) for c in r["columns"]))
        print(f"{r['total']} matching event(s), {len(r['rows'])} shown")
        return
    for ev in r["rows"]:
        print(f"{utc(ev['ts'])}  {ev['host'] or '-':<14} {ev['source']:<11} {ev['event_id'] or '':<5} {summary_text(ev)[:150]}")
    print(f"{r['total']} matching event(s), {len(r['rows'])} shown")


def cmd_evidence(a):
    conn = open_db(a)
    rules, _ = load(a)
    try:
        data, digest = evidence.build(conn, a.offense, rules, a.analyst)
    except KeyError:
        sys.exit(f"no offense #{a.offense}")
    out = a.output or f"mradar-offense-{a.offense}-evidence.zip"
    with open(out, "wb") as f:
        f.write(data)
    print(f"{out}: {len(data)} bytes, SHA-256 {digest} (recorded in the custody log)")


def cmd_verify(a):
    with open(a.file, "rb") as f:
        data = f.read()
    problems = evidence.verify(data)
    print(f"{a.file}  SHA-256 {hashlib.sha256(data).hexdigest()}")
    if problems:
        for p in problems:
            print("  FAIL", p)
        sys.exit(1)
    print("  OK: every file matches the manifest and every event matches its SHA-256")


def cmd_fetch(a):
    os.makedirs(a.dest, exist_ok=True)
    for path in a.paths:
        if ".." in path or path.startswith(("/", "\\")):
            sys.exit(f"bad dataset path: {path}")
        url = OTRF + path.lstrip("/")
        out = os.path.join(a.dest, os.path.basename(path))
        with urllib.request.urlopen(url, timeout=60) as r:
            data = r.read()
        with open(out, "wb") as f:
            f.write(data)
        print(f"{out}: {len(data)} bytes, SHA-256 {hashlib.sha256(data).hexdigest()}")


def cmd_demo(a):
    if os.path.exists(a.db):
        if not a.force:
            sys.exit(f"{a.db} exists; use --force to rebuild it")
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(a.db + suffix):
                os.remove(a.db + suffix)
    conn = open_db(a)
    for username, (name, role) in {"analyst": ("Demo Analyst", "analyst"), "lead": ("Demo SOC Lead", "admin")}.items():
        auth.create_user(conn, username, name, DEMO_PASSWORDS[username], role)
    files = sorted(glob.glob(os.path.join(ROOT, "datasets", "otrf", "*.zip")) + glob.glob(os.path.join(ROOT, "datasets", "otrf", "*.tar.gz")))
    files += sorted(glob.glob(os.path.join(ROOT, "datasets", "mradar", "*.log")))
    total = 0
    for path in files:
        host = "keystone" if "keystone" in os.path.basename(path) else None
        _, n, _ = ingest.ingest_file(conn, path, "demo", host)
        total += n
    print(f"loaded {total} real recorded events from {len(files)} files")
    detect_and_report(conn, a)
    cmd_offenses(argparse.Namespace(db=a.db, all=False))
    print("\nsign in with:  " + "  ".join(f"{u} / {p}" for u, p in DEMO_PASSWORDS.items()) + "   (demo only)")
    print(f"then run:      python -m mradar serve --db {a.db}")


def cmd_serve(a):
    from .web import make_server
    handlers = [logging.StreamHandler()]
    if a.log:
        handlers.append(logging.FileHandler(a.log, encoding="utf-8"))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s", handlers=handlers)
    open_db(a)
    rules, assets = load(a)
    srv = make_server(a.db, rules, assets, a.host, a.port, a.secure_cookies)
    if a.syslog:
        def listen():
            conn = db.connect(a.db)
            ingest.syslog_server(conn, a.host, a.syslog, on_batch=lambda: O.detect(conn, rules, assets))
        threading.Thread(target=listen, daemon=True).start()
        print(f"syslog on udp/{a.syslog}")
    print(f"Mradar {__version__} on http://{a.host}:{srv.server_address[1]}  ({len(rules)} rules)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


def main(argv=None):
    p = argparse.ArgumentParser(prog="mradar", description="Mradar SIEM: collect, search, detect, investigate.")
    p.add_argument("--db", default=os.environ.get("MRADAR_DB", "mradar.db"))
    p.add_argument("--rules", default=os.path.join(ROOT, "rules"), help="rule file or folder")
    p.add_argument("--assets", default=os.path.join(ROOT, "config", "assets.ini"))
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="create the database").set_defaults(fn=cmd_init)
    s = sub.add_parser("user", help="add an analyst account")
    s.add_argument("username"); s.add_argument("--name"); s.add_argument("--role", choices=["analyst", "admin"], default="analyst")
    s.add_argument("--password-stdin", action="store_true"); s.set_defaults(fn=cmd_user)
    s = sub.add_parser("ingest", help="load log files or recordings (.json/.log/.zip/.tar.gz), then detect")
    s.add_argument("files", nargs="+"); s.add_argument("--host", help="host name for logs that do not carry one")
    s.add_argument("--source", help="source name for key=value auth logs"); s.add_argument("--analyst", default="cli")
    s.add_argument("--force", action="store_true", help="load a file again even if its SHA-256 was seen"); s.set_defaults(fn=cmd_ingest)
    s = sub.add_parser("collect", help="read this PC's Windows event logs (new events since the last run), then detect")
    s.add_argument("--channel", action="append", help="log name; repeat for several (default: the usual security-relevant logs)")
    s.add_argument("--max", type=int, default=5000); s.add_argument("--every", type=int, default=0, help="repeat every N seconds")
    s.set_defaults(fn=cmd_collect)
    s = sub.add_parser("syslog", help="receive syslog over UDP"); s.add_argument("--port", type=int, default=5514)
    s.add_argument("--bind", default="127.0.0.1"); s.set_defaults(fn=cmd_syslog)
    s = sub.add_parser("follow", help="tail a growing log file"); s.add_argument("file"); s.add_argument("--host"); s.add_argument("--source")
    s.set_defaults(fn=cmd_follow)
    s = sub.add_parser("detect", help="run the rules over new events"); s.add_argument("--reset", action="store_true",
                                                                                     help="drop alerts/offenses and start again")
    s.set_defaults(fn=cmd_detect)
    s = sub.add_parser("offenses", help="list offenses"); s.add_argument("--all", action="store_true"); s.set_defaults(fn=cmd_offenses)
    s = sub.add_parser("search", help="run a VQL query"); s.add_argument("query"); s.add_argument("--limit", type=int, default=50)
    s.set_defaults(fn=cmd_search)
    s = sub.add_parser("evidence", help="export an offense's evidence package"); s.add_argument("offense", type=int)
    s.add_argument("-o", "--output"); s.add_argument("--analyst", default="cli"); s.set_defaults(fn=cmd_evidence)
    s = sub.add_parser("verify", help="check an evidence package for tampering"); s.add_argument("file"); s.set_defaults(fn=cmd_verify)
    s = sub.add_parser("fetch", help="download more OTRF Security-Datasets recordings")
    s.add_argument("paths", nargs="+", help="e.g. atomic/windows/credential_access/host/empire_mimikatz_sam_access.zip")
    s.add_argument("--dest", default=os.path.join(ROOT, "datasets", "otrf")); s.set_defaults(fn=cmd_fetch)
    s = sub.add_parser("demo", help="build a database from the bundled real recordings")
    s.add_argument("--force", action="store_true"); s.set_defaults(fn=cmd_demo)
    s = sub.add_parser("serve", help="start the web console")
    s.add_argument("--host", default="127.0.0.1"); s.add_argument("--port", type=int, default=8090)
    s.add_argument("--log"); s.add_argument("--secure-cookies", action="store_true")
    s.add_argument("--syslog", type=int, help="also receive syslog on this UDP port"); s.set_defaults(fn=cmd_serve)
    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
