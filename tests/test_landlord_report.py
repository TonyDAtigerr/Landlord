"""Unit tests for landlord.py (needs requirements.txt) and report.py."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

try:
    import landlord
    import openpyxl
    HAVE_LANDLORD = True
except ImportError:            # netaddr / openpyxl not installed
    HAVE_LANDLORD = False

import bscope  # noqa: E402
import report  # noqa: E402


@unittest.skipUnless(HAVE_LANDLORD, "landlord's requirements (netaddr, openpyxl) not installed")
class LandlordTests(unittest.TestCase):
    def test_malformed_hostname_is_unresolved_not_a_crash(self):
        for name in ("foo..example.com", ".example.com", "a" * 70 + ".example.com"):
            self.assertEqual(landlord.resolve(name), (name, []))

    def test_scope_label_drops_the_comment(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "scope.txt")
        with open(p, "w") as f:
            f.write("10.0.0.0/24  # client office\n2001:db8::/64\n# only a comment\n")
        labels = [label for _, label in landlord.load_scope(p)]
        self.assertEqual(labels, ["10.0.0.0/24", "2001:db8::/64"])

    def test_split_hosts(self):
        rows = [{"host": "a", "ip": "10.0.0.1", "category": "scope", "match": "x"},
                {"host": "a", "ip": "8.8.8.8", "category": "out", "match": ""},
                {"host": "b", "ip": "10.0.0.2", "category": "scope", "match": "x"}]
        split = landlord.mark_split(rows)
        self.assertEqual(list(split), ["a"])
        self.assertTrue(rows[0]["split"] and rows[1]["split"])
        self.assertFalse(rows[2]["split"])

    def test_cloud_service_counts_match_exactly(self):
        rows = []
        for i, (cat, match) in enumerate([
                ("aws", "AMAZON/us-east-1"), ("aws", "AMAZON/eu-west-1"),
                ("aws", "AMAZON_CONNECT/us-east-1"), ("aws", "EC2/us-east-1"),
                ("aws", "EC2_INSTANCE_CONNECT/us-east-1"), ("azure", "AzureAD"),
                ("azure", "AzureAdvancedThreatProtection")]):
            rows.append({"host": "h%d" % i, "ip": "3.0.0.%d" % i, "category": cat, "match": match})
        landlord.mark_split(rows)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "o.xlsx")
        landlord.export_xlsx(p, rows, [])
        wb = openpyxl.load_workbook(p)
        hosts = list(wb["Hosts"].iter_rows(min_row=2, values_only=True))
        got = {}
        for prov, svc, formula in wb["Cloud Services"].iter_rows(min_row=2, values_only=True):
            # evaluate the COUNTIFS the way Excel does: exact, or exact + "/..."
            self.assertIn("COUNTIFS", formula)
            got[svc] = sum(1 for h in hosts if h[3] == prov and h[5] and (
                str(h[5]).lower() == svc.lower() or str(h[5]).lower().startswith(svc.lower() + "/")))
        self.assertEqual(got["AMAZON"], 2)
        self.assertEqual(got["EC2"], 1)
        self.assertEqual(got["AzureAD"], 1)

    def test_runs_offline_end_to_end(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "hosts.txt"), "w") as f:
            f.write("localhost\nfoo..example.com\n8.8.8.8\n")
        with open(os.path.join(d, "scope.txt"), "w") as f:
            f.write("127.0.0.1/32\n")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "landlord.py"), "hosts.txt", "scope.txt",
                            "--no-aws", "--azure-cloud", "none", "--json", "o.json", "--xlsx", "o.xlsx",
                            "-q"], cwd=d, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(r.returncode, 0, r.stdout.decode(errors="replace"))
        self.assertTrue(os.path.getsize(os.path.join(d, "o.xlsx")) > 0)


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "output.json")
        rec = {"type": "FINDING", "module": "x", "tags": [], "data_json": {
            "description": "CORS bad <script>alert(1)</script>\n## Critical: fake",
            "host": "a.example.com", "url": "https://a.example.com/x`y", "severity": "HIGH", "name": "CORS"}}
        with open(self.path, "w") as f:
            f.write(json.dumps(rec) + "\n")
        self.fid = bscope.load_events(self.path, jsluice_dir="")[0]["id"]

    def run_report(self, fmt, state):
        with open(self.path + ".bscope.json", "w") as f:
            json.dump(state, f)
        out = os.path.join(self.dir, "r." + fmt)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "report.py"), self.path,
                            "--format", fmt, "-o", out], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(r.returncode, 0, r.stdout.decode(errors="replace"))
        with open(out, encoding="utf-8") as f:
            return f.read()

    def test_markdown_escapes_scanned_text(self):
        md = self.run_report("md", {self.fid: {"status": "confirmed", "notes": "n1 <b>x</b>\nn2"}})
        self.assertNotIn("<script>", md)
        self.assertIn("&lt;script&gt;", md)
        self.assertNotIn("\n## Critical", md)
        self.assertIn("``https://a.example.com/x`y``", md)
        self.assertIn("n1 &lt;b&gt;x&lt;/b&gt;<br>n2", md)

    def test_html_escapes_scanned_text(self):
        page = self.run_report("html", {self.fid: {"status": "confirmed", "notes": ""}})
        self.assertNotIn("<script>alert", page)

    def test_untriaged_findings_are_left_out(self):
        self.assertIn("No findings matched", self.run_report("md", {}))

    def test_bad_triage_file_is_ignored(self):
        self.assertIn("No findings matched", self.run_report("md", [1, 2]))

    def test_md_helpers(self):
        self.assertEqual(report.md_code("a`b"), "``a`b``")
        self.assertEqual(report.md_text("x\n# y <z>"), "x # y &lt;z&gt;")


if __name__ == "__main__":
    unittest.main()
