"""Unit and server tests for bscope.py (stdlib only). Run via tests/run.sh or
python3 -m unittest discover -s tests."""
import csv
import http.client
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import xml.dom.minidom
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import bscope  # noqa: E402


def write_ndjson(path, records, raw_lines=()):
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
        for line in raw_lines:
            f.write(line + "\n")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


HOSTILE_URL = "http://t.example/a'$(id)'b"
RECORDS = [
    {"type": "URL", "data": HOSTILE_URL, "host": "t.example", "module": "http", "tags": ["in-scope"]},
    {"type": "FINDING", "data_json": {"description": "SQL injection Name: [q;id]", "host": "t.example",
                                      "url": "https://t.example/s", "severity": "HIGH"},
     "module": "hunt", "tags": []},
    {"type": "FINDING", "data_json": {"description": "weird ￾ char <b>x</b>", "host": "t.example",
                                      "url": "https://t.example/x", "severity": "MEDIUM", "name": "Odd"},
     "module": "nuclei", "tags": []},
    {"type": "OPEN_TCP_PORT", "data": "t.example:8080", "host": "t.example", "module": "portscan", "tags": []},
    {"type": "EMAIL_ADDRESS", "data": "admin@t.example", "module": "excavate", "tags": []},
]
ODD_RECORDS = [
    {"type": None, "data": "x"},
    {"type": "FINDING", "module": 5, "data": "x"},
    {"type": "FINDING", "tags": 5, "data": "x"},
    {"type": "FINDING", "data_json": {"description": {"a": 1}}},
    {"type": "FINDING", "data_json": {"severity": 3, "description": "s"}},
    {"type": "FINDING", "data_json": {"name": 5, "description": "n"}},
    {"type": "FINDING", "data_json": {"host": ["a"], "description": "h"}},
    {"type": "FINDING", "data_json": {"url": 5, "description": "u"}},
    {"type": "DNS_NAME", "data": None},
]


class ParsingTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "output.json")

    def test_odd_records_do_not_stop_the_load(self):
        write_ndjson(self.path, RECORDS + ODD_RECORDS,
                     raw_lines=['not json', '{"type":"FINDING","data_json":{"description":"s \\ud800"}}'])
        evs = bscope.load_events(self.path, jsluice_dir="")
        types = [e["type"] for e in evs]
        self.assertIn("URL", types)
        self.assertIn("OPEN_TCP_PORT", types)
        self.assertGreaterEqual(len(evs), len(RECORDS))

    def test_ids_are_stable_across_loads(self):
        write_ndjson(self.path, RECORDS)
        a = [e["id"] for e in bscope.load_events(self.path, jsluice_dir="")]
        b = [e["id"] for e in bscope.load_events(self.path, jsluice_dir="")]
        self.assertEqual(a, b)

    def test_csv_input(self):
        p = os.path.join(self.dir, "output.csv")
        with open(p, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Event type", "Event data", "IP Address", "Source Module", "Event Tags"])
            w.writerow(["DNS_NAME", "a.example.com", "1.2.3.4", "TARGET", "in-scope"])
            w.writerow(["FINDING", json.dumps({"description": "x", "host": "a.example.com"}), "", "nuclei", ""])
        evs = bscope.load_events(p, jsluice_dir="")
        self.assertEqual(sorted(e["type"] for e in evs), ["DNS_NAME", "FINDING"])


class CommandSafetyTests(unittest.TestCase):
    """Copy-paste commands are built from scanned (untrusted) data."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "output.json")
        write_ndjson(p, RECORDS)
        self.events = bscope.load_events(p, jsluice_dir="")

    def all_commands(self):
        return [c[1] for e in self.events for c in e["commands"] if c[2] == "shell"]

    def test_hostile_url_cannot_break_out_of_quotes(self):
        cmds = [c for c in self.all_commands() if "t.example/a" in c]
        self.assertTrue(cmds, "expected commands for the hostile URL")
        for c in cmds:
            self.assertNotIn("a'$(id)'b", c)
            self.assertIn("a%27$(id)%27b", c)

    def test_parameter_name_is_sanitized(self):
        for c in self.all_commands():
            if c.startswith("sqlmap"):
                self.assertNotIn(";id", c)

    def test_sh_quotes_unsafe_words(self):
        self.assertEqual(bscope._sh("a.example.com"), "a.example.com")
        self.assertEqual(bscope._sh("a b"), "'a b'")
        self.assertEqual(bscope._sh("x;id"), "'x;id'")


class JsluiceTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "output.json")
        write_ndjson(self.path, RECORDS[:1])
        jd = os.path.join(self.dir, "jsluice")
        os.makedirs(jd)
        src1, src2 = "https://t.example/app.js", "https://t.example/vendor.js"
        with open(os.path.join(jd, "endpoints.jsonl"), "w") as f:
            for src in (src1, src2):
                f.write(json.dumps({"url": "https://t.example/api/users", "method": "POST",
                                    "queryParams": ["id"], "bodyParams": ["name"],
                                    "headers": {"X-Api": "1"}, "filename": src}) + "\n")
            f.write(json.dumps({"url": "https://t.example/api/items/EXPR", "method": "GET",
                                "filename": src1}) + "\n")
            f.write("not json\n")
        with open(os.path.join(jd, "secrets.jsonl"), "w") as f:
            f.write(json.dumps({"kind": "AWSAccessKey", "data": {"key": "AKIAEXAMPLE"},
                                "filename": src1, "severity": "high"}) + "\n")
        self.jd = jd

    def test_secrets_become_titled_findings(self):
        evs = bscope.load_events(self.path)            # finds ./jsluice by itself
        js = [e for e in evs if e["module"] == "jsluice"]
        self.assertEqual(len(js), 1)
        self.assertEqual(js[0]["title"], "Secret in JavaScript: AWSAccessKey")
        self.assertEqual(js[0]["priority"], "high")
        self.assertEqual(js[0]["lane"], "finding")
        self.assertIsNotNone(bscope.generic_writeup(js[0], fallback=False))

    def test_endpoints_merge_per_url_and_method(self):
        eps = bscope.load_js_endpoints(self.jd)
        self.assertEqual([e["url"] for e in eps],
                         ["https://t.example/api/items/EXPR", "https://t.example/api/users"])
        users = eps[1]
        self.assertEqual(len(users["sources"]), 2)
        self.assertEqual(users["headers"], ["X-Api: 1"])

    def test_no_folder_means_nothing(self):
        self.assertEqual(bscope.load_js_endpoints(""), [])
        evs = bscope.load_events(self.path, jsluice_dir="")
        self.assertFalse([e for e in evs if e["module"] == "jsluice"])


class ExportTests(unittest.TestCase):
    def test_csv_cells_cannot_be_formulas(self):
        self.assertEqual(bscope._csv_cell("=HYPERLINK(1)"), "'=HYPERLINK(1)")
        self.assertEqual(bscope._csv_cell("@x"), "'@x")
        self.assertEqual(bscope._csv_cell("normal"), "normal")

    def test_xlsx_is_valid_xml_with_odd_characters(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "output.json")
        write_ndjson(p, RECORDS, raw_lines=[
            '{"type":"FINDING","data_json":{"description":"surrogate \\ud800 \\u0001","host":"t.example"}}'])
        evs = bscope.load_events(p, jsluice_dir="")
        store = bscope.Store(os.path.join(d, "state.json"))
        blob = bscope.build_xlsx(evs, [e for e in evs if e["lane"] == "finding"],
                                 [e for e in evs if e["lane"] == "asset"], store, [], "t",
                                 [{"url": "https://t.example/a", "method": "GET", "query": [],
                                   "body": [], "headers": [], "sources": ["s"]}])
        z = zipfile.ZipFile(io.BytesIO(blob))
        self.assertIn("JS Endpoints", z.read("xl/workbook.xml").decode())
        for name in z.namelist():
            if name.endswith(".xml"):
                xml.dom.minidom.parseString(z.read(name))      # raises if malformed

    def test_page_javascript_parses(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        js = "\n".join(re.findall(r"<script>(.*?)</script>", bscope.PAGE, re.S))
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
            f.write(js)
        self.addCleanup(os.remove, f.name)
        r = subprocess.run([node, "--check", f.name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(r.returncode, 0, r.stdout.decode(errors="replace"))


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.path = os.path.join(cls.dir, "output.json")
        write_ndjson(cls.path, RECORDS)
        cls.port = free_port()
        cls.proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "bscope.py"), cls.path,
                                     "--port", str(cls.port), "--jsluice", ""],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        evs = bscope.load_events(cls.path, jsluice_dir="")
        cls.fid = next(e["id"] for e in evs if e["type"] == "FINDING")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(10)
        shutil.rmtree(cls.dir, True)

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": "127.0.0.1:%d" % self.port}
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        return r.status, r.read()

    J = {"Content-Type": "application/json"}

    def triage(self, status, extra=None):
        return self.req("POST", "/api/triage", json.dumps({"id": self.fid, "status": status}),
                        dict(self.J, **(extra or {})))[0]

    def test_dashboard_and_data(self):
        st, page = self.req("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn(b'data-tab="jsep"', page)
        st, data = self.req("GET", "/api/findings")
        self.assertEqual(st, 200)
        self.assertIn("jsendpoints", json.loads(data))

    def test_foreign_host_is_refused(self):
        self.assertEqual(self.req("GET", "/api/findings", headers={"Host": "rebind.attacker.example"})[0], 403)

    def test_cross_site_posts_are_refused(self):
        self.assertEqual(self.req("POST", "/api/triage", json.dumps({"id": self.fid, "status": "reviewed"}),
                                  {"Content-Type": "text/plain"})[0], 403)
        self.assertEqual(self.triage("reviewed", {"Origin": "https://evil.example"}), 403)
        self.assertEqual(self.triage("reviewed", {"Origin": "null"}), 403)

    def test_same_origin_post_works(self):
        self.assertEqual(self.triage("confirmed", {"Origin": "http://127.0.0.1:%d" % self.port}), 200)

    def test_odd_text_never_blocks_saving(self):
        st = self.req("POST", "/api/triage", '{"id":"%s","notes":"x\\ud800"}' % self.fid, self.J)[0]
        self.assertEqual(st, 200)
        self.assertEqual(self.triage("reviewed"), 200)
        with open(self.path + ".bscope.json", encoding="utf-8") as f:
            self.assertEqual(json.load(f)[self.fid]["status"], "reviewed")

    def test_malformed_bodies_get_400(self):
        for path, body in (("/api/evidence", "[]"), ("/api/evidence", '{"id":["a"]}'),
                           ("/api/triage", '{"id":5}'), ("/api/triage", "not json")):
            self.assertEqual(self.req("POST", path, body, self.J)[0], 400, (path, body))

    def test_exports(self):
        for fmt in ("md", "csv", "json", "xlsx", "emails", "jsendpoints", "jsendpoints_csv"):
            st, body = self.req("GET", "/api/export?fmt=" + fmt)
            self.assertEqual(st, 200, fmt)

    def test_path_traversal_is_blocked(self):
        self.assertIn(self.req("GET", "/evidence/..%2f..%2fetc%2fpasswd")[0], (403, 404))
        self.assertIn(self.req("GET", "/img/../../etc/passwd")[0], (403, 404))


if __name__ == "__main__":
    unittest.main()
