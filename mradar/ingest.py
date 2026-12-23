"""Get events in: recorded files and archives, live Windows event logs, syslog over UDP, and growing log files.

Every load is a batch with the SHA-256 of what was received, so each event can be traced back to its source
file for the chain of custody.
"""
import hashlib
import io
import json
import os
import socket
import subprocess
import tarfile
import time
import zipfile

from . import normalize
from .db import now

COLUMNS = normalize.FIELDS + ("raw", "raw_sha256", "batch_id")
INSERT = f"INSERT INTO events ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})"


def new_batch(conn, name, kind, analyst, sha256=None, size=None, note=None):
    cur = conn.execute("INSERT INTO batches (name, kind, sha256, size, received, analyst, note) VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (name, kind, sha256, size, now(), analyst, note))
    return cur.lastrowid


def store(conn, batch_id, events, host=None):
    rows = []
    for ev in events:
        if ev is None:
            continue
        if host and not ev.get("host"):
            ev["host"] = normalize.short_host(host)
        ev["batch_id"] = batch_id
        rows.append(tuple(ev[c] for c in COLUMNS))
    conn.executemany(INSERT, rows)
    conn.execute("UPDATE batches SET events = events + ? WHERE id = ?", (len(rows), batch_id))
    return len(rows)


def _text_members(path, data):
    """Yield the text lines of a file, a .zip or a .tar.gz (JSON lines or plain logs inside)."""
    if path.lower().endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if not info.is_dir() and info.filename.lower().endswith((".json", ".jsonl", ".log", ".txt")):
                    yield from z.read(info).decode("utf-8", "replace").splitlines()
    elif path.lower().endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            for m in t.getmembers():
                if m.isfile() and m.name.lower().endswith((".json", ".jsonl", ".log", ".txt")):
                    yield from t.extractfile(m).read().decode("utf-8", "replace").splitlines()
    else:
        yield from data.decode("utf-8", "replace").splitlines()


def ingest_file(conn, path, analyst="cli", host=None, source=None, force=False):
    """Load a recording. Returns (batch id, events stored, lines skipped); a file loaded before is refused."""
    with open(path, "rb") as f:
        data = f.read()
    digest = hashlib.sha256(data).hexdigest()
    old = conn.execute("SELECT id FROM batches WHERE sha256 = ?", (digest,)).fetchone()
    if old and not force:
        raise ValueError(f"{os.path.basename(path)} was already loaded as batch {old['id']} (same SHA-256)")
    batch = new_batch(conn, os.path.basename(path), "file", analyst, digest, len(data))
    events, skipped = [], 0
    for line in _text_members(path, data):
        ev = normalize.parse_line(line, source)
        if ev is None:
            skipped += bool(line.strip())
        else:
            events.append(ev)
    offset = normalize.clock_offset(events)
    if offset:   # this file's non-Sysmon stamps are off by whole hours (local time): line them up with UtcTime
        for e in events:
            if e.get("_stamped"):
                e["ts"] += offset
    stored = store(conn, batch, events, host)
    conn.commit()
    return batch, stored, skipped


# Live Windows collection: Get-WinEvent, one flat JSON object per event with its EventData fields.
PS_COLLECT = r"""
$ErrorActionPreference = 'Stop'
$ch = $env:MRADAR_CHANNEL; $after = [long]$env:MRADAR_AFTER; $max = [int]$env:MRADAR_MAX
$xpath = if ($after -gt 0) { "*[System[EventRecordID > $after]]" } else { '*' }
try { $events = Get-WinEvent -LogName $ch -FilterXPath $xpath -MaxEvents $max -ErrorAction Stop | Sort-Object RecordId }
catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { exit 0 }; [Console]::Error.WriteLine($_.Exception.Message); exit 3 }
foreach ($e in $events) {
    $h = [ordered]@{ EventID = $e.Id; Channel = $e.LogName; Hostname = $e.MachineName; SourceName = $e.ProviderName
                     TimeCreated = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); RecordNumber = $e.RecordId
                     Level = $e.LevelDisplayName; Message = $e.Message }
    $x = [xml]$e.ToXml()
    $i = 0
    foreach ($d in @($x.Event.EventData.Data)) {
        if ($null -eq $d) { continue }
        $name = if ($d.Name) { $d.Name } else { "param$((++$i))" }
        $h[$name] = if ($d -is [string]) { $d } else { $d.'#text' }
    }
    [Console]::Out.WriteLine(($h | ConvertTo-Json -Compress -Depth 3))
}
"""
DEFAULT_CHANNELS = ("System", "Application", "Microsoft-Windows-PowerShell/Operational", "Windows PowerShell",
                    "Security", "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Windows Defender/Operational")


def powershell():
    native = os.path.expandvars(r"%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe")  # 64-bit from 32-bit Python
    return native if os.path.exists(native) else "powershell"


def collect_windows(conn, channels=DEFAULT_CHANNELS, max_events=5000, analyst="collector"):
    """Read new events from local Windows logs since the last run. Returns {channel: count or error text}."""
    results = {}
    for ch in channels:
        mark = f"winlog:{ch}"
        row = conn.execute("SELECT value FROM bookmarks WHERE name = ?", (mark,)).fetchone()
        env = dict(os.environ, MRADAR_CHANNEL=ch, MRADAR_AFTER=row["value"] if row else "0", MRADAR_MAX=str(max_events))
        proc = subprocess.run([powershell(), "-NoProfile", "-NonInteractive", "-Command", PS_COLLECT], env=env,
                              capture_output=True, timeout=600)
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
            results[ch] = "skipped: " + (err[-1] if err else f"exit {proc.returncode}")
            continue
        out = proc.stdout.decode("utf-8", "replace")
        lines = [l for l in out.splitlines() if l.strip()]
        if not lines:
            results[ch] = 0
            continue
        batch = new_batch(conn, f"live {ch}", "windows", analyst, hashlib.sha256(out.encode()).hexdigest(), len(out))
        n = store(conn, batch, (normalize.parse_line(l) for l in lines))
        last = max(json.loads(l).get("RecordNumber", 0) for l in lines)
        conn.execute("INSERT INTO bookmarks (name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value",
                     (mark, str(last)))
        conn.commit()
        results[ch] = n
    return results


def syslog_server(conn, host="0.0.0.0", port=5514, analyst="syslog", on_batch=None, stop=None, flush_every=2.0):
    """Receive RFC 3164/5424 syslog over UDP; events are committed every couple of seconds."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    sock.settimeout(0.5)
    batch = new_batch(conn, f"syslog udp/{port}", "syslog", analyst, note="stream: each event keeps its own SHA-256")
    pending, last = [], time.time()
    try:
        while not (stop and stop.is_set()):
            try:
                data, addr = sock.recvfrom(65535)
                ev = normalize.syslog(data.decode("utf-8", "replace").strip())
                if ev:
                    if not ev.get("host"):
                        ev["host"] = addr[0]
                    pending.append(ev)
            except socket.timeout:
                pass
            if pending and time.time() - last >= flush_every:
                store(conn, batch, pending)
                conn.commit()
                pending, last = [], time.time()
                if on_batch:
                    on_batch()
    finally:
        if pending:
            store(conn, batch, pending)
            conn.commit()
        sock.close()
    return batch


def follow(conn, path, analyst="follow", host=None, source=None, on_batch=None, stop=None, interval=2.0):
    """tail -f a log file (Keystone auth log, syslog file, JSON lines), surviving rotation."""
    batch = new_batch(conn, f"follow {os.path.basename(path)}", "follow", analyst, note="stream: each event keeps its own SHA-256")
    pos, inode = 0, None
    while not (stop and stop.is_set()):
        try:
            st = os.stat(path)
            if inode is not None and (st.st_ino != inode or st.st_size < pos):
                pos = 0                      # rotated or truncated
            inode = st.st_ino
            with open(path, "rb") as f:
                f.seek(pos)
                data = f.read()
            complete = data[:data.rfind(b"\n") + 1]
            pos += len(complete)
            lines = complete.decode("utf-8", "replace").splitlines()
            if lines:
                n = store(conn, batch, (normalize.parse_line(l, source) for l in lines), host)
                conn.commit()
                if n and on_batch:
                    on_batch()
        except FileNotFoundError:
            pass
        if stop:
            stop.wait(interval)
        else:
            time.sleep(interval)
    return batch
