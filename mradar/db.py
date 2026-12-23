"""SQLite storage: events, ingest batches, alerts, offenses, users and the chain-of-custody log."""
import re
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS batches (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, sha256 TEXT, size INTEGER,
    received REAL NOT NULL, analyst TEXT NOT NULL, events INTEGER DEFAULT 0, note TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, host TEXT, source TEXT NOT NULL, channel TEXT, event_id INTEGER,
    provider TEXT, category TEXT, action TEXT, user TEXT, src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
    process TEXT, pid INTEGER, parent_process TEXT, command_line TEXT, parent_command_line TEXT,
    target TEXT, details TEXT, access TEXT, logon_type INTEGER, message TEXT,
    raw TEXT NOT NULL, raw_sha256 TEXT NOT NULL, batch_id INTEGER REFERENCES batches(id)
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_host ON events(host, ts);
CREATE INDEX IF NOT EXISTS events_src ON events(source, event_id);
CREATE TABLE IF NOT EXISTS rule_state (rule TEXT PRIMARY KEY, last_event INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, rule TEXT NOT NULL, key TEXT NOT NULL, offense_key TEXT NOT NULL,
    first_ts REAL NOT NULL, last_ts REAL NOT NULL, created REAL NOT NULL, offense_id INTEGER REFERENCES offenses(id)
);
CREATE INDEX IF NOT EXISTS alerts_rule ON alerts(rule, key, last_ts);
CREATE TABLE IF NOT EXISTS alert_events (
    alert_id INTEGER NOT NULL REFERENCES alerts(id), event_id INTEGER NOT NULL REFERENCES events(id),
    PRIMARY KEY (alert_id, event_id)
);
CREATE TABLE IF NOT EXISTS offenses (
    id INTEGER PRIMARY KEY, key_type TEXT NOT NULL, key_value TEXT NOT NULL, title TEXT NOT NULL,
    first_ts REAL NOT NULL, last_ts REAL NOT NULL, created REAL NOT NULL, updated REAL NOT NULL,
    magnitude INTEGER NOT NULL, severity INTEGER NOT NULL, credibility INTEGER NOT NULL, relevance INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'open', assignee TEXT, verdict TEXT, closed REAL
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY, offense_id INTEGER NOT NULL REFERENCES offenses(id), analyst TEXT NOT NULL,
    created REAL NOT NULL, body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS custody (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, analyst TEXT NOT NULL, action TEXT NOT NULL,
    offense_id INTEGER, detail TEXT, sha256 TEXT
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE, name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('analyst', 'admin')), password TEXT NOT NULL,
    failed INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), csrf TEXT NOT NULL,
    created REAL NOT NULL, expires REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS bookmarks (name TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def _regexp(pattern, value):
    return value is not None and re.search(pattern, str(value), re.IGNORECASE) is not None


def connect(path):
    conn = sqlite3.connect(path, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.create_function("REGEXP", 2, _regexp, deterministic=True)
    return conn


def init(conn):
    conn.executescript(SCHEMA)
    conn.commit()


def now():
    return time.time()


def custody(conn, analyst, action, offense_id=None, detail=None, sha256=None):
    conn.execute("INSERT INTO custody (ts, analyst, action, offense_id, detail, sha256) VALUES (?, ?, ?, ?, ?, ?)",
                 (now(), analyst, action, offense_id, detail, sha256))
