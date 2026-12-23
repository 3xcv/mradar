"""Turn raw records from each log source into one event schema.

Windows events arrive flat (EventData fields at the top level, as Get-WinEvent, NXLog and the OTRF recordings
write them) or nested (winlogbeat's event_data). Syslog and key=value auth logs are parsed from text lines.
"""
import hashlib
import json
import re
from datetime import datetime, timezone

FIELDS = ("ts", "host", "source", "channel", "event_id", "provider", "category", "action", "user", "src_ip",
          "src_port", "dst_ip", "dst_port", "process", "pid", "parent_process", "command_line", "parent_command_line",
          "target", "details", "access", "logon_type", "message")
INT_FIELDS = {"event_id", "src_port", "dst_port", "pid", "logon_type"}

# (category, action, {schema field: Windows field})
SYSMON = {
    1: ("process", "process_create", {"process": "Image", "pid": "ProcessId", "parent_process": "ParentImage",
        "command_line": "CommandLine", "parent_command_line": "ParentCommandLine", "user": "User", "details": "Hashes"}),
    3: ("network", "connection", {"process": "Image", "user": "User", "src_ip": "SourceIp", "src_port": "SourcePort",
        "dst_ip": "DestinationIp", "dst_port": "DestinationPort", "target": "DestinationHostname"}),
    5: ("process", "process_end", {"process": "Image", "pid": "ProcessId"}),
    6: ("driver", "driver_load", {"target": "ImageLoaded", "details": "Signature"}),
    7: ("process", "image_load", {"process": "Image", "target": "ImageLoaded", "details": "Signature"}),
    8: ("process", "remote_thread", {"process": "SourceImage", "target": "TargetImage", "details": "StartFunction"}),
    10: ("process", "process_access", {"process": "SourceImage", "pid": "SourceProcessId", "target": "TargetImage",
         "access": "GrantedAccess", "details": "CallTrace"}),
    11: ("file", "file_create", {"process": "Image", "target": "TargetFilename"}),
    12: ("registry", "registry_key", {"process": "Image", "target": "TargetObject", "details": "EventType"}),
    13: ("registry", "registry_set", {"process": "Image", "target": "TargetObject", "details": "Details"}),
    14: ("registry", "registry_rename", {"process": "Image", "target": "TargetObject", "details": "NewName"}),
    15: ("file", "stream_create", {"process": "Image", "target": "TargetFilename"}),
    17: ("pipe", "pipe_create", {"process": "Image", "target": "PipeName"}),
    18: ("pipe", "pipe_connect", {"process": "Image", "target": "PipeName"}),
    22: ("network", "dns_query", {"process": "Image", "target": "QueryName", "details": "QueryResults"}),
    23: ("file", "file_delete", {"process": "Image", "target": "TargetFilename"}),
}
_logon = {"user": "TargetUserName", "src_ip": "IpAddress", "src_port": "IpPort", "logon_type": "LogonType",
          "process": "ProcessName", "target": "WorkstationName"}
_member = {"user": "SubjectUserName", "target": "TargetUserName", "details": "MemberName"}
SECURITY = {
    1102: ("policy", "log_cleared", {"user": "SubjectUserName"}),
    4624: ("authentication", "logon_success", _logon),
    4625: ("authentication", "logon_failure", dict(_logon, details="SubStatus")),
    4634: ("authentication", "logoff", {"user": "TargetUserName", "logon_type": "LogonType"}),
    4648: ("authentication", "explicit_credentials", {"user": "SubjectUserName", "target": "TargetUserName",
           "details": "TargetServerName", "process": "ProcessName", "src_ip": "IpAddress"}),
    4656: ("object", "object_handle", {"user": "SubjectUserName", "process": "ProcessName", "target": "ObjectName", "access": "AccessMask"}),
    4663: ("object", "object_access", {"user": "SubjectUserName", "process": "ProcessName", "target": "ObjectName", "access": "AccessMask"}),
    4657: ("registry", "registry_set", {"user": "SubjectUserName", "process": "ProcessName", "target": "ObjectName", "details": "NewValue"}),
    4662: ("directory", "ds_access", {"user": "SubjectUserName", "target": "ObjectName", "details": "Properties", "access": "AccessMask"}),
    4672: ("authentication", "special_privileges", {"user": "SubjectUserName", "details": "PrivilegeList"}),
    4688: ("process", "process_create", {"user": "SubjectUserName", "process": "NewProcessName", "pid": "NewProcessId",
           "parent_process": "ParentProcessName", "command_line": "CommandLine"}),
    4689: ("process", "process_end", {"user": "SubjectUserName", "process": "ProcessName"}),
    4697: ("service", "service_install", {"user": "SubjectUserName", "target": "ServiceName", "details": "ServiceFileName"}),
    4698: ("task", "task_create", {"user": "SubjectUserName", "target": "TaskName", "details": "TaskContent"}),
    4699: ("task", "task_delete", {"user": "SubjectUserName", "target": "TaskName"}),
    4702: ("task", "task_update", {"user": "SubjectUserName", "target": "TaskName", "details": "TaskContentNew"}),
    4719: ("policy", "audit_policy_change", {"user": "SubjectUserName", "target": "SubcategoryGuid", "details": "AuditPolicyChanges"}),
    4720: ("account", "user_create", {"user": "SubjectUserName", "target": "TargetUserName"}),
    4722: ("account", "user_enable", {"user": "SubjectUserName", "target": "TargetUserName"}),
    4724: ("account", "password_reset", {"user": "SubjectUserName", "target": "TargetUserName"}),
    4725: ("account", "user_disable", {"user": "SubjectUserName", "target": "TargetUserName"}),
    4726: ("account", "user_delete", {"user": "SubjectUserName", "target": "TargetUserName"}),
    4728: ("account", "group_member_add", _member),
    4732: ("account", "group_member_add", _member),
    4756: ("account", "group_member_add", _member),
    4740: ("account", "lockout", {"user": "TargetUserName", "target": "TargetDomainName"}),
    4768: ("authentication", "kerberos_tgt", {"user": "TargetUserName", "src_ip": "IpAddress", "details": "Status"}),
    4769: ("authentication", "kerberos_service", {"user": "TargetUserName", "src_ip": "IpAddress", "target": "ServiceName", "details": "TicketEncryptionType"}),
    4771: ("authentication", "kerberos_preauth_failed", {"user": "TargetUserName", "src_ip": "IpAddress", "details": "Status"}),
    4776: ("authentication", "ntlm_validate", {"user": "TargetUserName", "target": "Workstation", "details": "Status"}),
    5140: ("file", "share_access", {"user": "SubjectUserName", "src_ip": "IpAddress", "target": "ShareName", "access": "AccessMask"}),
    5145: ("file", "share_access", {"user": "SubjectUserName", "src_ip": "IpAddress", "target": "RelativeTargetName",
           "details": "ShareName", "access": "AccessMask"}),
    5156: ("network", "connection", {"process": "Application", "src_ip": "SourceAddress", "src_port": "SourcePort",
           "dst_ip": "DestAddress", "dst_port": "DestPort"}),
    5158: ("network", "bind", {"process": "Application", "src_ip": "SourceAddress", "src_port": "SourcePort"}),
}
SYSTEM = {
    104: ("policy", "log_cleared", {"user": "SubjectUserName", "target": "Channel"}),
    7036: ("service", "service_state", {"target": "param1", "details": "param2"}),
    7040: ("service", "service_start_type", {"target": "param1", "details": "param3"}),
    7045: ("service", "service_install", {"target": "ServiceName", "details": "ImagePath", "user": "AccountName"}),
}
POWERSHELL = {
    4103: ("script", "pipeline", {"command_line": "Payload", "details": "ContextInfo"}),
    4104: ("script", "script_block", {"command_line": "ScriptBlockText", "target": "Path"}),
}
SOURCES = {"microsoft-windows-sysmon/operational": ("sysmon", SYSMON), "security": ("security", SECURITY),
           "system": ("system", SYSTEM), "microsoft-windows-powershell/operational": ("powershell", POWERSHELL),
           "windows powershell": ("powershell-classic", {}), "application": ("application", {}),
           "microsoft-windows-wmi-activity/operational": ("wmi", {}),
           "microsoft-windows-taskscheduler/operational": ("taskscheduler", {}),
           "microsoft-windows-windows defender/operational": ("defender", {})}
GENERIC = {"user": ("SubjectUserName", "TargetUserName", "User", "AccountName", "UserID")}


def parse_time(value):
    """Epoch seconds from ISO 8601 / 'YYYY-MM-DD HH:MM:SS(.fff)' (taken as UTC) / epoch numbers."""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value / 1000 if value > 1e11 else value)
    s = str(value).strip().replace("Z", "+00:00")
    m = re.match(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)?\s*([+-]\d\d:?\d\d)?$", s)
    if not m:
        return None
    frac = float(m.group(3) or 0)
    tz = (m.group(4) or "+00:00").replace(":", "")
    dt = datetime.strptime(f"{m.group(1)} {m.group(2)} {tz}", "%Y-%m-%d %H:%M:%S %z")
    return dt.timestamp() + frac


def short_host(name):
    if not name:
        return None
    name = str(name).strip().lower()
    return name if re.match(r"^[\d.:]+$", name) else name.split(".")[0]


def short_user(name):
    if name in (None, "", "-"):
        return None
    name = str(name).split("\\")[-1].split("@")[0].strip()
    return name.lower() or None


def _int(v):
    try:
        return int(str(v), 0) if str(v).lower().startswith("0x") else int(v)
    except (TypeError, ValueError):
        return None


def finish(ev, raw_text):
    for f in FIELDS:
        ev.setdefault(f, None)
    for f in INT_FIELDS:
        if ev[f] is not None:
            ev[f] = _int(ev[f])
    for f in ("src_ip", "dst_ip"):
        if ev[f] in ("-", ""):
            ev[f] = None
    if ev["message"]:
        ev["message"] = str(ev["message"]).strip().split("\n")[0][:300]
    ev["raw"] = raw_text
    ev["raw_sha256"] = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    return ev


def windows(rec, raw_text):
    """A Windows event record (flat or winlogbeat) to the schema; None if it is not one."""
    if "event_data" in rec or "winlog" in rec:       # winlogbeat 6 (event_data) / 7+ (winlog.event_data)
        w = rec.get("winlog", rec)
        data = dict(w.get("event_data") or {})
        eid, channel = w.get("event_id"), w.get("channel") or w.get("log_name")
        host = w.get("computer_name") or (rec["host"].get("name") if isinstance(rec.get("host"), dict) else None)
        provider, message = w.get("provider_name") or w.get("source_name"), rec.get("message")
        utc, stamp = parse_time(data.get("UtcTime")), parse_time(rec.get("@timestamp"))
    else:
        data = rec
        eid, channel, host = rec.get("EventID"), rec.get("Channel"), rec.get("Hostname") or rec.get("Computer")
        provider, message = rec.get("SourceName") or rec.get("ProviderName"), rec.get("Message")
        utc = parse_time(rec.get("UtcTime"))
        stamp = next((t for t in (parse_time(rec.get(k)) for k in ("@timestamp", "TimeCreated", "EventTime")) if t), None)
    ts = utc or stamp
    if eid is None or not channel or ts is None:
        return None
    eid = _int(eid)
    source, table = SOURCES.get(str(channel).lower(), (str(channel).lower().replace("microsoft-windows-", "").split("/")[0], {}))
    category, action, mapping = table.get(eid, (None, None, {}))
    ev = {"ts": ts, "host": short_host(host), "source": source, "channel": channel, "event_id": eid,
          "provider": provider, "category": category, "action": action, "message": message}
    for field, name in mapping.items():
        if data.get(name) not in (None, ""):
            ev[field] = data[name]
    if not ev.get("user"):
        ev["user"] = next((data[k] for k in GENERIC["user"] if data.get(k) not in (None, "", "-")), None)
    ev["user"] = short_user(ev.get("user"))
    if source == "powershell-classic" and message:        # 400/403/600/800 carry the command line in the text
        m = re.search(r"HostApplication=(.*)", message)
        if m:
            ev["command_line"] = m.group(1).strip()
        ev["category"], ev["action"] = "script", "engine"
    ev = finish(ev, raw_text)
    # Sysmon's UtcTime is reliable; other stamps are sometimes local time (even when marked Z). Keep what the
    # file needs to correct them: see clock_offset().
    ev["_delta"] = utc - stamp if utc and stamp else None
    ev["_stamped"] = utc is None
    return ev


def clock_offset(events):
    """Most common (UtcTime - stamp) among events that have both, to the nearest 15 minutes; 0 if none do."""
    from collections import Counter
    deltas = Counter(round(e["_delta"] / 900) * 900 for e in events if e.get("_delta") is not None)
    return deltas.most_common(1)[0][0] if deltas else 0


SSHD = [
    (re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+) port (\d+)"), "logon_failure"),
    (re.compile(r"Invalid user (\S+) from (\S+) port (\d+)"), "logon_failure"),
    (re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+) port (\d+)"), "logon_success"),
]
SYSLOG_3164 = re.compile(r"^(?:<(\d{1,3})>)?([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^:\[\s]+)(?:\[(\d+)\])?: ?(.*)$")
SYSLOG_5424 = re.compile(r"^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (?:-|\[.*?\]) ?(.*)$")
KV = re.compile(r'(\w+)=("[^"]*"|\S*)')


def syslog(line, received=None, year=None):
    """RFC 3164 / RFC 5424 line; sshd and sudo messages become authentication/privilege events."""
    received = received or datetime.now(timezone.utc).timestamp()
    m5 = SYSLOG_5424.match(line)
    if m5:
        pri, ts, host, app, pid, _msgid, msg = m5.groups()
        ts = parse_time(ts) or received
    else:
        m3 = SYSLOG_3164.match(line)
        if not m3:
            return None
        pri, stamp, host, app, pid, msg = m3.groups()
        year = year or datetime.now(timezone.utc).year
        try:
            ts = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            ts = received
    ev = {"ts": ts, "host": short_host(host), "source": "syslog", "channel": app, "provider": app,
          "pid": pid if pid not in (None, "-") else None, "message": msg, "category": "syslog", "action": "message"}
    if pri:
        ev["details"] = f"facility={int(pri) // 8} severity={int(pri) % 8}"
    if app == "sshd":
        for rx, action in SSHD:
            m = rx.search(msg)
            if m:
                ev.update(category="authentication", action=action, user=short_user(m.group(1)), src_ip=m.group(2),
                          src_port=m.group(3), process="sshd")
                break
    elif app == "sudo" and "COMMAND=" in msg:
        user = msg.split(":")[0].strip()
        ev.update(category="privilege", action="sudo", user=short_user(user),
                  command_line=msg.split("COMMAND=", 1)[1].strip(), target=(re.search(r"USER=(\S+)", msg) or [None, None])[1])
    return finish(ev, line)


KV_ACTIONS = {"login_failed": "logon_failure", "login_success": "logon_success", "login_locked": "lockout",
              "logout": "logoff", "password_changed": "password_change", "user_created": "user_create",
              "user_disable": "user_disable", "user_enable": "user_enable", "user_reset_password": "password_reset",
              "user_role": "role_change"}
KV_LINE = re.compile(r"^(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d)(?:[.,](\d+))?(Z|[+-]\d\d:?\d\d)?\s+(?:(\S+)\s+)?(?:[A-Z]+\s+)?"
                     r"(" + "|".join(KV_ACTIONS) + r")\b(.*)$")


def keyvalue(line, source=None):
    """Application auth logs (Keystone, Mradar):
    '2026-12-24 00:44:11,274 keystone.auth WARNING login_failed user=x src=10.0.0.5 reason=wrong_password'.
    A timestamp without an offset is the writer's local time, as Python logging writes it."""
    m = KV_LINE.match(line)
    if not m:
        return None
    stamp, frac, tz, logger, word, rest = m.groups()
    dt = datetime.strptime(stamp.replace("T", " "), "%Y-%m-%d %H:%M:%S")
    if tz:
        dt = dt.replace(tzinfo=timezone.utc) if tz == "Z" else datetime.strptime(f"{stamp.replace('T', ' ')} {tz.replace(':', '')}", "%Y-%m-%d %H:%M:%S %z")
    ts = dt.timestamp() + (float("0." + frac) if frac else 0)
    kv = {k: v.strip('"') for k, v in KV.findall(rest)}
    source = source or (logger.split(".")[0].lower() if logger else "app")
    ev = {"ts": ts, "host": short_host(kv.get("host")), "source": source, "channel": logger or "auth",
          "category": "authentication" if word.startswith(("login", "logout")) else "account", "action": KV_ACTIONS[word],
          "user": short_user(kv.get("user")), "src_ip": kv.get("src"), "details": kv.get("reason") or kv.get("role"),
          "target": kv.get("by"), "message": f"{word}{rest}"}
    return finish(ev, line)


def parse_line(line, source_hint=None):
    """Auto-detect one text line: JSON Windows event, key=value auth log or syslog."""
    line = line.rstrip("\r\n")
    if not line.strip():
        return None
    if line.lstrip().startswith("{"):
        try:
            return windows(json.loads(line), line)
        except ValueError:
            return None
    return keyvalue(line, source_hint) or syslog(line)
