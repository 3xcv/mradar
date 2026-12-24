"""Mradar tests. The detection tests run the real rules over the real OTRF recordings in datasets/otrf."""
import glob
import http.client
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from mradar import auth, db, evidence, ingest, normalize as N, offenses as O, query as Q, rules as R  # noqa: E402

auth.ITERATIONS = 1000
RULES = R.load(os.path.join(ROOT, "rules"))
ASSETS = O.load_assets(os.path.join(ROOT, "config", "assets.ini"))
OTRF = os.path.join(ROOT, "datasets", "otrf")

# What each real recording must raise: no more, no less. security-log-cleared is correct: the OTRF lab cleared the
# Security log before recording these tests, and that clearing is in the data.
EXPECTED = {
    "auditpol_system_user_auditpolicy_modification.zip": {"audit-policy-disabled", "security-log-cleared"},
    "cmd_bitsadmin_download_psh_script.zip": {"bitsadmin-transfer", "security-log-cleared"},
    "cmd_dumping_ntds_dit_file_ntdsutil.zip": {"ntds-extraction", "security-log-cleared"},
    "cmd_mshta_vbscript_execute_psh.zip": {"mshta-script", "security-log-cleared"},
    "cmd_netsh_fw_mod_open_ports.zip": {"firewall-rule-added", "security-log-cleared"},
    "cmd_sam_copy_esentutl.zip": {"sam-hive-copy", "security-log-cleared"},
    "cmd_service_mod_fax.zip": {"service-binpath-change", "service-spawns-shell", "suspicious-service-install", "security-log-cleared"},
    "covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip": {"dcsync"},
    "empire_launcher_vbs.zip": {"script-host-spawns-shell", "encoded-powershell", "amsi-bypass", "whoami-from-shell"},
    "empire_mimikatz_logonpasswords.zip": {"lsass-memory-access", "encoded-powershell-then-lsass", "whoami-from-shell"},
    "empire_persistence_registry_modification_run_keys_elevated_user.zip": {"run-key-persistence"},
    "empire_psexec_dcerpc_tcp_svcctl.zip": {"psexec-style-remote-service", "suspicious-service-install", "service-spawns-shell",
                                            "encoded-powershell", "amsi-bypass", "whoami-from-shell"},
    "empire_shell_net_localgroup_administrators.zip": {"local-admin-discovery"},
    "empire_uac_shellapi_fodhelper.zip": {"uac-bypass-registry", "encoded-powershell", "amsi-bypass", "whoami-from-shell"},
    "empire_wdigest_downgrade.tar.gz": {"wdigest-downgrade"},
    "empire_wmi_dcerpc_wmi_IWbemServices_ExecMethod.zip": {"wmi-spawns-process", "encoded-powershell", "amsi-bypass", "whoami-from-shell"},
    "psh_lsass_memory_dump_comsvcs.zip": {"lsass-dump-comsvcs", "lsass-memory-access", "security-log-cleared"},
    "schtask_create.zip": {"scheduled-task-shell"},
}


def mem():
    conn = db.connect(":memory:")
    db.init(conn)
    return conn


def kv_lines(conn, lines, host="app01"):
    batch = ingest.new_batch(conn, "test", "test", "test")
    ingest.store(conn, batch, [N.parse_line(l) for l in lines], host)
    conn.commit()


def stamp(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + "Z"


class Normalize(unittest.TestCase):
    def test_sysmon_process_access(self):
        rec = {"EventID": 10, "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "WORKSTATION5.theshire.local",
               "UtcTime": "2020-10-18 23:50:09.088", "SourceImage": "C:\\Windows\\System32\\rundll32.exe",
               "TargetImage": "C:\\windows\\system32\\lsass.exe", "GrantedAccess": "0x1fffff", "SourceProcessId": "4424"}
        ev = N.windows(rec, json.dumps(rec))
        self.assertEqual((ev["source"], ev["action"], ev["host"], ev["access"], ev["pid"]),
                         ("sysmon", "process_access", "workstation5", "0x1fffff", 4424))
        self.assertEqual(ev["target"], "C:\\windows\\system32\\lsass.exe")
        self.assertEqual(len(ev["raw_sha256"]), 64)

    def test_security_logon_and_users(self):
        rec = {"EventID": 4625, "Channel": "Security", "Hostname": "DC01", "@timestamp": "2026-12-21T10:00:00.000Z",
               "TargetUserName": "FALCON\\T.Saleh", "IpAddress": "10.10.30.7", "IpPort": "-", "LogonType": "3", "SubStatus": "0xc000006a"}
        ev = N.windows(rec, json.dumps(rec))
        self.assertEqual((ev["action"], ev["user"], ev["src_ip"], ev["src_port"], ev["logon_type"]),
                         ("logon_failure", "t.saleh", "10.10.30.7", None, 3))

    def test_winlogbeat_nested(self):
        rec = {"@timestamp": "2019-05-18T20:19:20.052Z", "computer_name": "HR001.shire.com", "event_id": 13,
               "log_name": "Microsoft-Windows-Sysmon/Operational", "source_name": "Microsoft-Windows-Sysmon",
               "event_data": {"TargetObject": "HKLM\\System\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential",
                              "Details": "DWORD (0x00000001)", "Image": "C:\\x\\powershell.exe", "UtcTime": "2019-05-18 20:19:18.000"}}
        ev = N.windows(rec, json.dumps(rec))
        self.assertEqual((ev["host"], ev["action"], ev["details"]), ("hr001", "registry_set", "DWORD (0x00000001)"))
        self.assertAlmostEqual(ev["ts"], N.parse_time("2019-05-18T20:19:18Z"))

    def test_syslog_sshd_and_sudo(self):
        ev = N.parse_line("<38>Dec 21 10:01:02 ftp01 sshd[811]: Failed password for invalid user oracle from 203.0.113.9 port 50122 ssh2")
        self.assertEqual((ev["source"], ev["host"], ev["action"], ev["user"], ev["src_ip"], ev["src_port"]),
                         ("syslog", "ftp01", "logon_failure", "oracle", "203.0.113.9", 50122))
        ev = N.parse_line("<86>1 2026-12-21T10:05:00.123Z ftp01 sshd 812 - - Accepted publickey for root from 10.10.30.51 port 50300 ssh2")
        self.assertEqual((ev["action"], ev["user"]), ("logon_success", "root"))
        self.assertAlmostEqual(ev["ts"], N.parse_time("2026-12-21T10:05:00.123Z"))
        ev = N.parse_line("Dec 21 10:07:00 ftp01 sudo:   f.ali : TTY=pts/0 ; PWD=/home/f.ali ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")
        self.assertEqual((ev["action"], ev["user"], ev["target"], ev["command_line"]), ("sudo", "f.ali", "root", "/usr/bin/cat /etc/shadow"))

    def test_keystone_and_mradar_auth_lines(self):
        ev = N.parse_line("2026-12-24 01:26:00,461 keystone.auth WARNING login_failed user=a.kumar src=127.0.0.1 reason=bad_password")
        self.assertEqual((ev["source"], ev["action"], ev["user"], ev["src_ip"], ev["details"]),
                         ("keystone", "logon_failure", "a.kumar", "127.0.0.1", "bad_password"))
        ev = N.parse_line("2026-12-24T09:00:00Z mradar.auth login_success user=lead src=10.0.0.5 role=admin")
        self.assertEqual((ev["source"], ev["action"], ev["ts"]), ("mradar", "logon_success", N.parse_time("2026-12-24T09:00:00Z")))
        self.assertIsNone(N.parse_line("just some text"))

    def test_mislabelled_local_time_is_corrected(self):
        # In this recording Security events carry local time marked as UTC; Sysmon's UtcTime is 4 h later.
        conn = mem()
        ingest.ingest_file(conn, os.path.join(OTRF, "cmd_bitsadmin_download_psh_script.zip"))
        rows = conn.execute("SELECT source, ts FROM events WHERE command_line LIKE 'bitsadmin%/transfer%'").fetchall()
        self.assertEqual({r["source"] for r in rows}, {"sysmon", "security"})
        self.assertLess(abs(rows[0]["ts"] - rows[1]["ts"]), 2)

    def test_same_file_is_not_loaded_twice(self):
        conn = mem()
        path = os.path.join(OTRF, "psh_lsass_memory_dump_comsvcs.zip")
        ingest.ingest_file(conn, path)
        with self.assertRaises(ValueError):
            ingest.ingest_file(conn, path)


class Query(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.conn = mem()
        ingest.ingest_file(cls.conn, os.path.join(OTRF, "psh_lsass_memory_dump_comsvcs.zip"))

    def count(self, text):
        return Q.search(self.conn, text)["total"]

    def test_filters(self):
        self.assertEqual(self.count('source = "sysmon" and event_id = 10 and target endswith "\\lsass.exe" and access = "0x1FFFFF"'), 1)
        self.assertEqual(self.count('command_line contains ("comsvcs", "nothing-like-this") and action = "process_create"'), 2)
        self.assertEqual(self.count('process matches "rundll32\\.exe$" and event_id = 10'), 2)
        self.assertGreater(self.count("minidump"), 0)                 # bare word = text search
        self.assertEqual(self.count('raw.GrantedAccess = "0x1410"'), 6)
        self.assertEqual(self.count('raw.GrantedAccess = "0x1410" and raw.TargetImage endswith "lsass.exe"'), 1)
        everything = self.count("")
        self.assertEqual(self.count('user = "nobody-at-all"') + self.count('not user = "nobody-at-all"'), everything)

    def test_pipeline(self):
        r = Q.search(self.conn, 'source = "sysmon" | count by event_id')
        self.assertEqual(r["kind"], "stats")
        self.assertEqual(sum(row[-1] for row in r["rows"]), self.count('source = "sysmon"'))
        r = Q.search(self.conn, "ts > 0 | top 2 source")
        self.assertEqual(len(r["rows"]), 2)
        r = Q.search(self.conn, 'event_id = 10 | fields ts host process | sort ts desc | head 3')
        self.assertEqual((r["columns"], len(r["rows"])), (["ts", "host", "process"], 3))

    def test_injection_and_errors(self):
        self.assertEqual(self.count("host = \"x' OR 1=1 --\""), 0)
        self.assertEqual(self.count('command_line contains "100%"'), 0)       # % is literal, not a wildcard
        for bad in ['nosuchfield = 1', 'raw.a;drop = 1', 'host =', '(host = "a"', 'host = "a" | explode',
                    'process matches "("', 'host = "a" | top x host']:
            with self.assertRaises(Q.QueryError, msg=bad):
                Q.search(self.conn, bad)


class Rules(unittest.TestCase):
    def test_all_rules_load_and_map_to_attack(self):
        self.assertGreaterEqual(len(RULES), 25)
        for r in RULES.values():
            self.assertIn(r.technique, R.TECHNIQUES, r.id)
            self.assertTrue(r.description and (r.response or r.building_block), r.id)

    def test_bad_rule_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "bad.ini")
            for body in ("[x]\ntitle = t\ntactic = nonsense\ntechnique = T1003\nseverity = 5\ncredibility = 5\nquery = host = \"a\"\n",
                         "[x]\ntitle = t\ntactic = execution\ntechnique = T1003\nseverity = 5\ncredibility = 5\nquery = nosuch = 1\n",
                         "[x]\ntitle = t\ntactic = execution\ntechnique = T1003\nseverity = 5\ncredibility = 5\ntype = sequence\nstep1 = host = \"a\"\n"):
                with open(path, "w") as f:
                    f.write(body)
                with self.assertRaises(ValueError):
                    R.load(path)


class RealDetections(unittest.TestCase):
    """Every recording raises exactly its expected rules: the attack is caught and its background noise is not."""

    def test_each_recording(self):
        files = sorted(glob.glob(os.path.join(OTRF, "*.zip")) + glob.glob(os.path.join(OTRF, "*.tar.gz")))
        self.assertEqual({os.path.basename(f) for f in files}, set(EXPECTED))
        for path in files:
            with self.subTest(os.path.basename(path)):
                conn = mem()
                ingest.ingest_file(conn, path)
                O.detect(conn, RULES, ASSETS)
                fired = {r[0] for r in conn.execute("SELECT DISTINCT rule FROM alerts")}
                self.assertEqual(fired, EXPECTED[os.path.basename(path)])
                conn.close()

    def test_keystone_login_attack_recording(self):
        conn = mem()
        ingest.ingest_file(conn, os.path.join(ROOT, "datasets", "mradar", "keystone-login-attack.log"), host="keystone")
        O.detect(conn, RULES, ASSETS)
        self.assertEqual({r[0] for r in conn.execute("SELECT rule FROM alerts")}, {"brute-force", "password-spray", "brute-force-success"})
        o = conn.execute("SELECT * FROM offenses").fetchall()
        self.assertEqual([(x["key_type"], x["key_value"]) for x in o], [("src_ip", "127.0.0.1")])

    def test_building_block_alone_opens_no_offense(self):
        conn = mem()
        ingest.ingest_file(conn, os.path.join(OTRF, "empire_shell_net_localgroup_administrators.zip"))
        O.detect(conn, RULES, ASSETS)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM offenses").fetchone()[0], 0)

    def test_offense_chains_alerts_and_scores(self):
        conn = mem()
        ingest.ingest_file(conn, os.path.join(OTRF, "empire_psexec_dcerpc_tcp_svcctl.zip"))
        O.detect(conn, RULES, ASSETS)
        (o,) = conn.execute("SELECT * FROM offenses").fetchall()
        self.assertEqual((o["key_type"], o["key_value"]), ("host", "workstation6"))
        self.assertTrue(o["title"].startswith("Remote service execution (PsExec style) and "))
        self.assertEqual((o["severity"], o["credibility"], o["relevance"]), (9, 9, 6))
        self.assertEqual(o["magnitude"], O.magnitude(9, 9, 6, 5))
        self.assertEqual(o["magnitude"], 9)


class Correlation(unittest.TestCase):
    def setUp(self):
        self.conn = mem()
        self.t0 = 1_800_000_000

    def failures(self, n, src="198.51.100.7", user="admin", start=0, step=10):
        return [f"{stamp(self.t0 + start + i * step)} mradar.auth login_failed user={user if isinstance(user, str) else user[i % len(user)]} "
                f"src={src} reason=wrong_password" for i in range(n)]

    def rules_fired(self):
        O.detect(self.conn, RULES, ASSETS)
        return [r[0] for r in self.conn.execute("SELECT rule FROM alerts ORDER BY id")]

    def test_threshold_needs_ten_in_five_minutes(self):
        kv_lines(self.conn, self.failures(9))
        self.assertEqual(self.rules_fired(), [])
        kv_lines(self.conn, self.failures(1, start=200))
        self.assertEqual(self.rules_fired(), ["brute-force"])

    def test_slow_guessing_stays_under_the_window(self):
        kv_lines(self.conn, self.failures(12, step=60))      # one a minute: never 10 within 5 minutes
        self.assertEqual(self.rules_fired(), [])

    def test_spray_counts_distinct_users(self):
        kv_lines(self.conn, self.failures(5, user=["a", "b", "c", "d", "e"]))
        self.assertEqual(self.rules_fired(), ["password-spray"])

    def test_success_after_failures_and_incremental_runs(self):
        kv_lines(self.conn, self.failures(6))
        self.assertEqual(self.rules_fired(), [])
        kv_lines(self.conn, [f"{stamp(self.t0 + 90)} mradar.auth login_success user=admin src=198.51.100.7 role=admin"])
        self.assertEqual(self.rules_fired(), ["brute-force-success"])
        kv_lines(self.conn, self.failures(10, start=100, step=5))     # more guessing later joins the same offense
        fired = self.rules_fired()
        self.assertEqual(sorted(fired), ["brute-force", "brute-force-success"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM offenses").fetchone()[0], 1)
        self.rules_fired()                                               # nothing new: no duplicate alerts
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 2)

    def test_reset_rebuilds_the_same_result(self):
        kv_lines(self.conn, self.failures(12))
        first = self.rules_fired()
        R.reset(self.conn)
        self.assertEqual(self.rules_fired(), first)


class Workflow(unittest.TestCase):
    def setUp(self):
        self.conn = mem()
        ingest.ingest_file(self.conn, os.path.join(OTRF, "psh_lsass_memory_dump_comsvcs.zip"))
        O.detect(self.conn, RULES, ASSETS)
        self.oid = self.conn.execute("SELECT id FROM offenses").fetchone()[0]

    def test_close_needs_verdict_and_is_logged(self):
        with self.assertRaises(ValueError):
            O.set_status(self.conn, self.oid, "analyst", "closed")
        O.set_status(self.conn, self.oid, "analyst", "investigating", "analyst", note="Isolated WORKSTATION5.")
        O.set_status(self.conn, self.oid, "lead", "closed", verdict="true positive")
        o = self.conn.execute("SELECT * FROM offenses WHERE id = ?", (self.oid,)).fetchone()
        self.assertEqual((o["status"], o["verdict"], o["assignee"]), ("closed", "true positive", "analyst"))
        actions = self.conn.execute("SELECT analyst, action FROM custody WHERE offense_id = ?", (self.oid,)).fetchall()
        self.assertEqual([(a[0], a[1]) for a in actions], [("analyst", "offense_update"), ("lead", "offense_update")])

    def test_evidence_package_verifies_and_detects_tampering(self):
        data, digest = evidence.build(self.conn, self.oid, RULES, "analyst")
        self.assertEqual(evidence.verify(data), [])
        z = zipfile.ZipFile(io.BytesIO(data))
        self.assertEqual(set(z.namelist()), {"raw/events.jsonl", "timeline.csv", "offense.json", "custody.json", "report.html", "manifest.sha256"})
        custody = json.loads(z.read("custody.json"))
        self.assertEqual(custody["sources"][0]["name"], "psh_lsass_memory_dump_comsvcs.zip")
        with open(os.path.join(OTRF, "psh_lsass_memory_dump_comsvcs.zip"), "rb") as f:
            self.assertEqual(custody["sources"][0]["sha256"], evidence.sha(f.read()))
        raw = z.read("raw/events.jsonl").decode().split("\n")
        self.assertTrue(any("comsvcs" in line for line in raw))
        self.assertEqual(self.conn.execute("SELECT sha256 FROM custody WHERE action = 'evidence_export'").fetchone()[0], digest)

        def rebuild(change):
            files = {n: z.read(n) for n in z.namelist()}
            change(files)
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as w:
                for n, d in files.items():
                    w.writestr(n, d)
            return evidence.verify(out.getvalue())

        def edit_event(files):
            files["raw/events.jsonl"] = files["raw/events.jsonl"].replace(b"comsvcs", b"COMSVCS", 1)

        def edit_and_rehash(files):        # an editor who also fixes the manifest is still caught by the per-event hashes
            edit_event(files)
            files["manifest.sha256"] = "".join(f"{evidence.sha(d)}  {n}\n" for n, d in files.items() if n != "manifest.sha256").encode()

        self.assertTrue(any("raw/events.jsonl" in p for p in rebuild(edit_event)))
        self.assertTrue(any("does not match its SHA-256" in p for p in rebuild(edit_and_rehash)))
        self.assertTrue(any("not in the manifest" in p for p in rebuild(lambda f: f.update({"extra.txt": b"x"}))))
        self.assertEqual(evidence.verify(b"not a zip"), ["not a zip file"])


class Collectors(unittest.TestCase):
    def test_syslog_udp(self):
        conn = db.connect(os.path.join(self.tmp, "s.db"))
        db.init(conn)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        stop = threading.Event()
        t = threading.Thread(target=ingest.syslog_server, args=(conn, "127.0.0.1", port), kwargs={"stop": stop, "flush_every": 0.2})
        t.start()
        time.sleep(0.3)
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for i in range(3):
            c.sendto(f"<38>Dec 21 10:01:0{i} ftp01 sshd[811]: Failed password for root from 203.0.113.9 port 5012{i} ssh2".encode(), ("127.0.0.1", port))
        c.close()
        time.sleep(0.8)
        stop.set()
        t.join(5)
        rows = conn.execute("SELECT action, user, src_ip FROM events").fetchall()
        self.assertEqual([tuple(r) for r in rows], [("logon_failure", "root", "203.0.113.9")] * 3)
        conn.close()

    def test_follow_a_growing_file(self):
        path = os.path.join(self.tmp, "auth.log")
        with open(path, "w") as f:
            f.write("2026-12-24T09:00:00Z keystone.auth login_failed user=a src=10.0.0.9 reason=bad_password\n")
        conn = db.connect(os.path.join(self.tmp, "f.db"))
        db.init(conn)
        stop = threading.Event()
        t = threading.Thread(target=ingest.follow, args=(conn, path), kwargs={"stop": stop, "interval": 0.1})
        t.start()
        time.sleep(0.4)
        with open(path, "a") as f:
            f.write("2026-12-24T09:00:05Z keystone.auth login_success user=a src=10.0.0.9 role=user\n2026-12-24T09:00:06Z keyst")
        time.sleep(0.4)
        stop.set()
        t.join(5)
        self.assertEqual([r[0] for r in conn.execute("SELECT action FROM events ORDER BY id")], ["logon_failure", "logon_success"])
        conn.close()

    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.tmp = self._d.name

    def tearDown(self):
        self._d.cleanup()


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from mradar.web import make_server
        cls._d = tempfile.TemporaryDirectory()
        cls.path = os.path.join(cls._d.name, "web.db")
        conn = db.connect(cls.path)
        db.init(conn)
        auth.create_user(conn, "analyst", "Test Analyst", "correct-horse-battery", "analyst", check=False)
        ingest.ingest_file(conn, os.path.join(OTRF, "empire_launcher_vbs.zip"))
        batch = ingest.new_batch(conn, "xss", "test", "test")
        rec = {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "ws9", "UtcTime": "2020-01-01 00:00:00.000",
               "Image": "C:\\x\\cmd.exe", "CommandLine": "cmd /c echo <script>alert(1)</script>", "ParentImage": "C:\\x\\explorer.exe"}
        ingest.store(conn, batch, [N.windows(rec, json.dumps(rec))])
        conn.commit()
        O.detect(conn, RULES, ASSETS)
        conn.close()
        cls.srv = make_server(cls.path, RULES, ASSETS, port=0)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    def one(self, sql):
        conn = db.connect(self.path)   # closed explicitly: Windows cannot delete an open database
        try:
            return conn.execute(sql).fetchone()[0]
        finally:
            conn.close()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls._d.cleanup()

    def req(self, method, path, form=None, cookie=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        h = {"Cookie": cookie} if cookie else {}
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            h["Content-Type"] = "application/x-www-form-urlencoded"
        c.request(method, path, body, h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def login(self):
        r, _ = self.req("POST", "/login", {"username": "analyst", "password": "correct-horse-battery"})
        self.assertEqual(r.status, 303)
        cookie = r.getheader("Set-Cookie").split(";")[0]
        _, page = self.req("GET", "/", cookie=cookie)
        csrf = page.decode().split('name="csrf" value="')[1].split('"')[0]
        return cookie, csrf

    def test_pages_need_login_and_send_security_headers(self):
        r, _ = self.req("GET", "/offenses")
        self.assertEqual((r.status, r.getheader("Location")), (303, "/login"))
        r, _ = self.req("GET", "/login")
        self.assertIn("default-src 'self'", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")

    def test_console_pages_render_and_escape(self):
        cookie, _ = self.login()
        for path in ("/", "/offenses", "/offenses?status=all", "/rules", "/attack", "/sources", "/search?q=" + urllib.parse.quote('source = "sysmon" | top 5 event_id')):
            r, body = self.req("GET", path, cookie=cookie)
            self.assertEqual(r.status, 200, path)
        r, body = self.req("GET", "/search?q=" + urllib.parse.quote("alert(1)"), cookie=cookie)
        self.assertNotIn(b"<script>alert(1)", body)
        self.assertIn(b"&lt;script&gt;alert(1)", body)
        r, body = self.req("GET", "/search?q=" + urllib.parse.quote('nosuch = 1'), cookie=cookie)
        self.assertIn(b"unknown field", body)
        r, _ = self.req("GET", "/offenses/9999", cookie=cookie)
        self.assertEqual(r.status, 404)

    def test_encoded_powershell_is_decoded_on_the_event_page(self):
        from mradar.web import decode_powershell
        self.assertEqual(decode_powershell("powershell -noP -enc " + "VwByAGkAdABlAC0ASABvAHMAdAAgADwAYgA+AGgAaQA8AC8AYgA+AA=="), "Write-Host <b>hi</b>")
        self.assertIsNone(decode_powershell("powershell -ExecutionPolicy Bypass -File x.ps1"))
        cookie, _ = self.login()
        eid = self.one("SELECT id FROM events WHERE action = 'process_create' AND command_line LIKE '%-enc %' LIMIT 1")
        r, body = self.req("GET", f"/events/{eid}", cookie=cookie)
        self.assertIn(b"Decoded PowerShell", body)
        self.assertIn(b"EnableScriptBlockInvocationLogging", body)   # the real Empire stager switches off logging first

    def test_offense_triage_csrf_and_evidence(self):
        cookie, csrf = self.login()
        oid = self.one("SELECT id FROM offenses")
        r, body = self.req("GET", f"/offenses/{oid}", cookie=cookie)
        self.assertIn(b"T1059.005", body)
        r, _ = self.req("POST", f"/offenses/{oid}", {"status": "investigating", "csrf": "forged"}, cookie)
        self.assertEqual(r.status, 403)
        r, _ = self.req("POST", f"/offenses/{oid}", {"status": "investigating", "assignee": "analyst", "note": "Checking <b>launcher.vbs</b>", "csrf": csrf}, cookie)
        self.assertEqual(r.status, 303)
        r, body = self.req("GET", f"/offenses/{oid}", cookie=cookie)
        self.assertIn(b"Checking &lt;b&gt;launcher.vbs&lt;/b&gt;", body)
        r, data = self.req("GET", f"/offenses/{oid}/evidence.zip", cookie=cookie)
        self.assertEqual((r.status, r.getheader("Content-Type")), (200, "application/zip"))
        self.assertEqual(evidence.verify(data), [])
        self.assertEqual(r.getheader("X-Evidence-SHA256"), evidence.sha(data))

    def test_attack_on_the_console_raises_an_offense(self):
        for i in range(11):
            r, body = self.req("POST", "/login", {"username": f"admin{i % 6}", "password": "guess"})
            self.assertEqual(r.status, 200)
        conn = db.connect(self.path)
        rules = {r[0] for r in conn.execute("SELECT a.rule FROM alerts a JOIN offenses o ON o.id = a.offense_id WHERE o.key_value = '127.0.0.1'")}
        self.assertTrue({"brute-force", "password-spray"} <= rules)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM events WHERE source = 'mradar' AND action = 'logon_failure'").fetchone()[0], 11)
        conn.close()


if __name__ == "__main__":
    unittest.main()
