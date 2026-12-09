#!/usr/bin/env python3
"""
landlord - find out who owns the building before you knock.

Resolves hostnames and classifies each address as in the agreed scope, inside
a cloud provider's published ranges (Azure / AWS / GCP), out of scope, or
unresolved. Optionally exports a client-ready Excel workbook.

usage: landlord hostnames.txt scope.txt [options]

Hostnames file: one hostname (or IP) per line, optionally followed by
whitespace and a comma-separated list of the sources it came from
("www.example.com  crt,subfinder"). The sources fill the report's Source column.

Scope file accepts CIDRs, single IPs, ranges (a.b.c.d-a.b.c.e), hostnames,
blank lines and '#' comments.

With --domain and/or --name, an in-scope hostname that is not under a client
domain and does not contain a client name is marked "Name unverified": its IP
is in scope, but shared hosting, CDNs and WAFs put other companies' sites on
the same IP, so the hostname must be confirmed before it is tested.
"""
__version__ = "1.0.0"

import argparse
import csv
import json
import os
import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests
from netaddr import IPAddress, IPNetwork, IPRange, IPSet, AddrFormatError

CACHE_DIR = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "landlord"
CACHE_TTL = 7 * 24 * 3600  # Azure updates weekly; AWS/GCP more often but this is fine

AWS_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GCP_URL = "https://www.gstatic.com/ipranges/cloud.json"
AZURE_PAGES = {
    "public": ("https://www.microsoft.com/en-us/download/confirmation.aspx?id=56519", "ServiceTags_Public"),
    "gov": ("https://www.microsoft.com/en-us/download/confirmation.aspx?id=57063", "ServiceTags_AzureGovernment"),
}
POLICY = {
    "azure": "https://learn.microsoft.com/en-us/azure/security/fundamentals/pen-testing",
    "aws": "https://aws.amazon.com/security/penetration-testing/",
    "gcp": "https://cloud.google.com/terms/aup",
}


# --------------------------------------------------------------------------- #
# Fetching / caching
# --------------------------------------------------------------------------- #
def cached_get(name, url, ttl=CACHE_TTL, refresh=False, headers=None):
    """GET url, caching the body on disk under CACHE_DIR/name."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    path = CACHE_DIR / name
    if path.exists() and not refresh and time.time() - path.stat().st_mtime < ttl:
        return path.read_text()
    resp = requests.get(url, timeout=30, headers=headers or {"User-Agent": "Mozilla/5.0"})
    resp.raise_for_status()
    path.write_text(resp.text)
    return resp.text


def find_azure_json_url(cloud):
    """Scrape Microsoft's download confirmation page for the current ServiceTags JSON URL."""
    page_url, prefix = AZURE_PAGES[cloud]
    html = requests.get(page_url, timeout=30, headers={"User-Agent": "Mozilla/5.0"}).text
    m = re.search(r'https://download\.microsoft\.com/download/[^"\']+/%s_\d{8}\.json' % prefix, html)
    if not m:
        raise RuntimeError("could not find %s JSON link on %s" % (prefix, page_url))
    return m.group(0)


# --------------------------------------------------------------------------- #
# Range loaders - each returns a list of (IPNetwork, label)
# --------------------------------------------------------------------------- #
def load_azure(cloud="public", local_file=None, refresh=False):
    """Load Azure service-tag ranges, from local_file or Microsoft's download."""
    if local_file:
        data = json.loads(Path(local_file).read_text())
    else:
        url = find_azure_json_url(cloud)
        data = json.loads(cached_get("azure_%s.json" % cloud, url, refresh=refresh))
    out = []
    for obj in data.get("values", []):
        props = obj.get("properties", {})
        label = props.get("systemService") or obj.get("name", "")
        region = props.get("region") or ""
        tag = "%s/%s" % (label, region) if region else label
        for cidr in props.get("addressPrefixes", []):
            out.append((IPNetwork(cidr), tag))
    return out


def load_aws(refresh=False):
    """Load AWS's published IPv4 and IPv6 ranges, labelled service/region."""
    data = json.loads(cached_get("aws.json", AWS_URL, refresh=refresh))
    out = []
    for obj in data.get("prefixes", []):
        out.append((IPNetwork(obj["ip_prefix"]), "%s/%s" % (obj["service"], obj["region"])))
    for obj in data.get("ipv6_prefixes", []):
        out.append((IPNetwork(obj["ipv6_prefix"]), "%s/%s" % (obj["service"], obj["region"])))
    return out


def load_gcp(refresh=False):
    """Load Google Cloud's published ranges, labelled service/scope."""
    data = json.loads(cached_get("gcp.json", GCP_URL, refresh=refresh))
    out = []
    for obj in data.get("prefixes", []):
        cidr = obj.get("ipv4Prefix") or obj.get("ipv6Prefix")
        out.append((IPNetwork(cidr), "%s/%s" % (obj.get("service", ""), obj.get("scope", ""))))
    return out


def parse_scope_line(line):
    """Parse one scope-file line into a list of IPNetworks (hostnames are resolved)."""
    line = line.split("#", 1)[0].strip()
    if not line:
        return []
    try:
        if "-" in line and "/" not in line:
            a, b = (x.strip() for x in line.split("-", 1))
            return list(IPRange(a, b).cidrs())
        return [IPNetwork(line)]
    except (AddrFormatError, ValueError):
        pass
    # Not an IP/CIDR - treat as hostname and resolve every address
    nets = [IPNetwork(ip) for ip in resolve(line)[1]]
    if not nets:
        print("WARNING: scope entry %r did not parse or resolve, skipping" % line, file=sys.stderr)
    return nets


def load_scope(path):
    """Load the scope file as (IPNetwork, label) pairs; the label is the line sans comment."""
    out = []
    for line in Path(path).read_text().splitlines():
        label = line.split("#", 1)[0].strip()
        for net in parse_scope_line(line):
            out.append((net, label))
    return out


# --------------------------------------------------------------------------- #
# Matching
# --------------------------------------------------------------------------- #
class RangeIndex:
    """Fast membership via a merged IPSet; label lookup only on a hit."""

    def __init__(self, name, entries):
        """Index entries, a list of (IPNetwork, label), under the category name."""
        self.name = name
        self.entries = entries
        self.ipset = IPSet(net for net, _ in entries)

    def match(self, ip):
        """Return the label of the first range holding ip, or None if none does."""
        ip = IPAddress(ip)
        if ip not in self.ipset:
            return None
        for net, label in self.entries:
            if ip in net:
                return label
        return "?"


def resolve(hostname):
    """Resolve hostname to (hostname, sorted unique IPs); [] when it doesn't resolve."""
    try:
        infos = socket.getaddrinfo(hostname, None)
        ips = sorted({i[4][0] for i in infos})
        return hostname, ips
    except (socket.gaierror, socket.herror, UnicodeError, ValueError):
        # UnicodeError: a malformed name (empty or over-long label) fails to
        # encode before any lookup; treat it as unresolved, don't crash the run
        return hostname, []


# --------------------------------------------------------------------------- #
# Hostnames input
# --------------------------------------------------------------------------- #
def load_hostnames(path):
    """Read the hostnames file into {hostname: [sources]}, in file order.

    A line is a hostname, optionally followed by whitespace and comma-separated
    sources. Repeated hostnames merge their sources.
    """
    hosts = {}
    for line in Path(path).read_text().splitlines():
        parts = line.split("#", 1)[0].split()
        if not parts:
            continue
        srcs = hosts.setdefault(parts[0].lower().rstrip("."), [])
        for src in (parts[1].split(",") if len(parts) > 1 else []):
            if src and src not in srcs:
                srcs.append(src)
    return hosts


# --------------------------------------------------------------------------- #
# Client name check
# --------------------------------------------------------------------------- #
def load_domains(items):
    """Expand --domain values (a domain, or a file of them) into a set of domains."""
    out = set()
    for item in items or []:
        lines = Path(item).read_text().splitlines() if os.path.isfile(item) else [item]
        for line in lines:
            d = line.split("#", 1)[0].strip().lower().rstrip(".")
            if d.startswith("*."):
                d = d[2:]
            if d:
                out.add(d)
    return out


def _squash(text):
    """Lowercase text and drop everything but letters and digits."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


def name_keywords(names, domains):
    """Build the client-name keywords a hostname may contain.

    Each --name value counts whole ("Acme Corp" -> "acmecorp"), as does
    the first label of each client domain ("acmecorp.com" -> "acmecorp").
    Keywords shorter than 4 characters would match too much and are dropped.
    """
    words = {_squash(n) for n in names or []}
    words |= {_squash(d.split(".")[0]) for d in domains if d.split(".")[0] != "www"}
    return {w for w in words if len(w) >= 4}


def name_matches(host, domains, keywords):
    """True if host is (under) a client domain, contains a client keyword, or is an IP."""
    try:
        IPAddress(host)
        return True
    except (AddrFormatError, ValueError):
        pass
    if any(host == d or host.endswith("." + d) for d in domains):
        return True
    squashed = _squash(host)
    return any(k in squashed for k in keywords)


def mark_names(results, domains, keywords):
    """Set r["name_verified"] on every row; return the set of unverified hosts.

    Only rows in the agreed scope are checked: the IP is the client's, but the
    hostname may belong to another tenant on the same shared IP. Without any
    domains or keywords nothing is checked and name_verified is None.
    """
    unverified = set()
    for r in results:
        if not (domains or keywords) or r["category"] != "scope":
            r["name_verified"] = None
            continue
        r["name_verified"] = name_matches(r["host"], domains, keywords)
        if not r["name_verified"]:
            unverified.add(r["host"])
    return unverified


# --------------------------------------------------------------------------- #
# Client-facing Excel export
# --------------------------------------------------------------------------- #
CATEGORY_LABELS = {
    "scope": "In agreed scope",
    "azure": "Azure (Public)",
    "azure-gov": "Azure (Government)",
    "aws": "AWS",
    "gcp": "Google Cloud",
    "out": "Out of scope",
    "unresolved": "Did not resolve",
}
CATEGORY_COLORS = {
    "scope": "2E7D32", "azure": "0078D4", "azure-gov": "004578", "aws": "FF9900",
    "gcp": "DB4437", "out": "C62828", "unresolved": "757575",
}

# Plain in-scope verdict per category, for the "In Scope" report column. Cloud
# categories are deliberately "Review (cloud)" rather than Yes/No: the host
# resolves into a provider's published ranges but is not in the agreed IP scope,
# so ownership and the provider's testing authorisation must be confirmed first.
SCOPE_STATUS = {
    "scope": "Yes",
    "out": "No",
    "aws": "Review (cloud)",
    "azure": "Review (cloud)",
    "azure-gov": "Review (cloud)",
    "gcp": "Review (cloud)",
    "unresolved": "Unresolved",
}
SCOPE_STATUS_COLORS = {
    "Yes": "2E7D32",             # green
    "No": "C62828",              # red
    "Review (cloud)": "F9A825",  # amber
    "Unresolved": "757575",      # grey
    "Partly in scope": "6A1B9A", # purple
    "Name unverified": "EF6C00", # orange
}
NAME_NOTE = ("IP is in scope, but the hostname matches no client domain or name. "
             "Shared hosting, CDNs and WAFs serve other companies' sites from the "
             "same IP: confirm this hostname is yours before it is tested.")


def mark_split(results):
    """Flag hosts with some IPs in scope and some not ("split" hosts).

    Each result is one (host, ip) pair, so a host with two IPs is checked twice
    and can land in two classifications. Sets r["split"] on every row and
    returns {host: {"scope": [ips], "other": [rows]}} for the split hosts.
    """
    by_host = {}
    for r in results:
        by_host.setdefault(r["host"], []).append(r)
    split = {}
    for host, rows in by_host.items():
        ins = [r["ip"] for r in rows if r["category"] == "scope"]
        other = [r for r in rows if r["category"] != "scope"]
        if ins and other:
            split[host] = {"scope": ins, "other": other}
    for r in results:
        r["split"] = r["host"] in split
    return split


def split_note(r, split):
    """Notes-column text for one row of a split host."""
    info = split[r["host"]]
    if r["category"] == "scope":
        return "Also resolves to IP(s) outside scope: %s" % ", ".join(o["ip"] for o in info["other"])
    return ("Additional IP for a host that is in scope via %s. Confirm this IP "
            "is yours before it is tested." % ", ".join(info["scope"]))


def export_xlsx(path, results, unresolved, client=None, assessor=None, sources=None):
    """Write a client-ready workbook: Summary (with charts), Hosts, Cloud Services, Methodology.

    sources maps hostname -> [source names] for the Hosts sheet's Source column.
    """
    try:
        from openpyxl import Workbook
        from openpyxl.chart import BarChart, PieChart, Reference
        from openpyxl.chart.label import DataLabelList
        from openpyxl.chart.series import DataPoint
        from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
        from openpyxl.utils import get_column_letter
        from openpyxl.worksheet.table import Table, TableStyleInfo
    except ImportError:
        sys.exit("--xlsx requires openpyxl: pip install openpyxl")

    FONT = "Arial"
    hdr_font = Font(name=FONT, bold=True, color="FFFFFF")
    hdr_fill = PatternFill("solid", fgColor="1F3864")
    body = Font(name=FONT)
    bold = Font(name=FONT, bold=True)
    title = Font(name=FONT, bold=True, size=16)
    thin = Side(style="thin", color="BFBFBF")
    box = Border(left=thin, right=thin, top=thin, bottom=thin)
    cats = [c for c in CATEGORY_LABELS if any(r["category"] == c for r in results)]
    if unresolved:
        cats.append("unresolved")

    def header(ws, row, cols):
        """Write a styled header row."""
        for i, c in enumerate(cols, 1):
            cell = ws.cell(row=row, column=i, value=c)
            cell.font, cell.fill, cell.border = hdr_font, hdr_fill, box
            cell.alignment = Alignment(horizontal="center")

    def autosize(ws, widths):
        """Set column widths, from column A."""
        for i, w in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(i)].width = w

    wb = Workbook()

    sources = sources or {}

    def source(host):
        """Source column text for host."""
        return ", ".join(sources.get(host, []))

    # ---- Hosts sheet ------------------------------------------------------------
    ws = wb.active
    ws.title = "Hosts"
    # Classification (D) and Provider / Service (F) are referenced by formulas on
    # the other sheets; new columns go after them.
    cols = ["Hostname", "IP Address", "IP Version", "Classification", "In Scope",
            "Provider / Service", "Source", "Notes"]
    header(ws, 1, cols)
    split = mark_split(results)

    def sort_key(r):
        """Order rows: in scope, then split hosts (kept together), then the rest by category.

        A split host's in-scope and out-of-scope IPs then read as one host rather
        than a contradiction. Name-unverified hosts follow the verified in-scope ones.
        """
        if r["host"] in split:
            group = 2
        elif r["category"] == "scope":
            group = 1 if r.get("name_verified") is False else 0
        else:
            group = 2 + cats.index(r["category"])
        return (group, r["host"], cats.index(r["category"]), r["ip"])

    rows = sorted(results, key=sort_key)
    r_i = 2
    for r in rows:
        st = SCOPE_STATUS.get(r["category"], "Review (cloud)")
        notes = []
        if r["host"] in split:
            st = "Partly in scope"
            notes.append(split_note(r, split))
        if r.get("name_verified") is False:
            st = "Name unverified"
            notes.append(NAME_NOTE)
        vals = [r["host"], r["ip"], "IPv6" if ":" in r["ip"] else "IPv4",
                CATEGORY_LABELS[r["category"]], st,
                r["match"] if r["category"] != "scope" else "", source(r["host"]), " ".join(notes)]
        for c_i, v in enumerate(vals, 1):
            cell = ws.cell(row=r_i, column=c_i, value=v)
            cell.font, cell.border = body, box
        ws.cell(row=r_i, column=4).fill = PatternFill("solid", fgColor=CATEGORY_COLORS[r["category"]])
        ws.cell(row=r_i, column=4).font = Font(name=FONT, color="FFFFFF", bold=True)
        ws.cell(row=r_i, column=5).fill = PatternFill("solid", fgColor=SCOPE_STATUS_COLORS[st])
        ws.cell(row=r_i, column=5).font = Font(name=FONT, color="FFFFFF", bold=True)
        r_i += 1
    for h in unresolved:
        vals = [h, "", "", CATEGORY_LABELS["unresolved"], SCOPE_STATUS["unresolved"], "",
                source(h), "No DNS record found at time of assessment"]
        for c_i, v in enumerate(vals, 1):
            cell = ws.cell(row=r_i, column=c_i, value=v)
            cell.font, cell.border = body, box
        ws.cell(row=r_i, column=4).fill = PatternFill("solid", fgColor=CATEGORY_COLORS["unresolved"])
        ws.cell(row=r_i, column=4).font = Font(name=FONT, color="FFFFFF", bold=True)
        ws.cell(row=r_i, column=5).fill = PatternFill("solid", fgColor=SCOPE_STATUS_COLORS["Unresolved"])
        ws.cell(row=r_i, column=5).font = Font(name=FONT, color="FFFFFF", bold=True)
        r_i += 1
    last = r_i - 1
    if last >= 2:
        tbl = Table(displayName="Hosts", ref="A1:H%d" % last)
        tbl.tableStyleInfo = TableStyleInfo(name="TableStyleLight1", showRowStripes=True)
        ws.add_table(tbl)
    ws.freeze_panes = "A2"
    autosize(ws, [42, 40, 11, 22, 16, 38, 24, 45])

    # ---- Summary sheet (counts are live formulas over the Hosts sheet) ----------
    ss = wb.create_sheet("Summary", 0)
    ss["A1"] = "External Infrastructure Overview"
    ss["A1"].font = title
    ss["A2"] = "Client: %s" % (client or "")
    ss["A3"] = "Prepared by: %s" % (assessor or "")
    ss["A4"] = "Generated: %s" % time.strftime("%Y-%m-%d")
    for c in ("A2", "A3", "A4"):
        ss[c].font = body

    header(ss, 6, ["Classification", "Hosts", "Share"])
    first = 7
    for i, cat in enumerate(cats):
        row = first + i
        ss.cell(row=row, column=1, value=CATEGORY_LABELS[cat]).font = body
        ss.cell(row=row, column=2, value='=COUNTIF(Hosts!$D:$D,A%d)' % row).font = body
        ss.cell(row=row, column=3, value='=IF($B$%d=0,0,B%d/$B$%d)' % (first + len(cats), row, first + len(cats))).font = body
        ss.cell(row=row, column=3).number_format = "0.0%"
        ss.cell(row=row, column=1).fill = PatternFill("solid", fgColor=CATEGORY_COLORS[cat])
        ss.cell(row=row, column=1).font = Font(name=FONT, color="FFFFFF", bold=True)
        for c in range(1, 4):
            ss.cell(row=row, column=c).border = box
    total_row = first + len(cats)
    ss.cell(row=total_row, column=1, value="Total").font = bold
    ss.cell(row=total_row, column=2, value="=SUM(B%d:B%d)" % (first, total_row - 1)).font = bold
    ss.cell(row=total_row, column=3, value="=IF(B%d=0,0,1)" % total_row).number_format = "0.0%"
    for c in range(1, 4):
        ss.cell(row=total_row, column=c).border = box
    autosize(ss, [26, 10, 10])

    # Pie chart: classification breakdown, coloured to match the table
    pie = PieChart()
    pie.title = "Hosts by classification"
    pie.add_data(Reference(ss, min_col=2, min_row=6, max_row=total_row - 1), titles_from_data=True)
    pie.set_categories(Reference(ss, min_col=1, min_row=first, max_row=total_row - 1))
    pie.height, pie.width = 9, 14
    for i, cat in enumerate(cats):
        pt = DataPoint(idx=i)
        pt.graphicalProperties.solidFill = CATEGORY_COLORS[cat]
        pie.series[0].dPt.append(pt)
    pie.dataLabels = DataLabelList()
    pie.dataLabels.showPercent = True
    pie.dataLabels.showVal = pie.dataLabels.showCatName = pie.dataLabels.showSerName = False
    pie.dataLabels.showLeaderLines = False
    ss.add_chart(pie, "E2")

    # ---- Cloud Services sheet + bar chart ---------------------------------------
    svc_counts = {}
    for r in results:
        if r["category"] not in ("scope", "out"):
            key = (CATEGORY_LABELS[r["category"]], r["match"].split("/")[0] or "(unlabelled)")
            svc_counts[key] = svc_counts.get(key, 0) + 1
    cs = wb.create_sheet("Cloud Services")
    header(cs, 1, ["Provider", "Service", "Hosts"])
    svc_rows = sorted(svc_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    for i, ((prov, svc), n) in enumerate(svc_rows, 2):
        # Count via formula so it stays live if the client edits the Hosts tab
        cs.cell(row=i, column=1, value=prov).font = body
        cs.cell(row=i, column=2, value=svc).font = body
        # "SVC" or "SVC/<region>" exactly; a bare B&"*" would also count longer
        # names that start the same (AMAZON vs AMAZON_CONNECT). The placeholder
        # row has no text to match, so it gets the computed count.
        if svc == "(unlabelled)":
            val = n
        else:
            val = ('=COUNTIFS(Hosts!$D:$D,A{0},Hosts!$F:$F,B{0})'
                   '+COUNTIFS(Hosts!$D:$D,A{0},Hosts!$F:$F,B{0}&"/*")').format(i)
        cs.cell(row=i, column=3, value=val).font = body
        for c in range(1, 4):
            cs.cell(row=i, column=c).border = box
    autosize(cs, [22, 30, 10])
    if svc_rows:
        top = min(len(svc_rows), 15)

        def service_bar():
            """Build the service bar chart; a chart object can only live on one sheet."""
            bar = BarChart()
            bar.type = "bar"
            bar.title = "Hosts by cloud service (top %d)" % top
            bar.add_data(Reference(cs, min_col=3, min_row=1, max_row=top + 1), titles_from_data=True)
            bar.set_categories(Reference(cs, min_col=2, min_row=2, max_row=top + 1))
            bar.legend = None
            bar.height, bar.width = max(7, top * 0.6), 16
            return bar

        cs.add_chart(service_bar(), "E2")
        ss.add_chart(service_bar(), "E22")

    # ---- Methodology sheet --------------------------------------------------------
    ms = wb.create_sheet("Methodology")
    notes = [
        ("How to read this workbook", bold),
        ("Summary: counts per classification with charts. Counts are formulas over the Hosts tab.", body),
        ("Hosts: every hostname with each resolved IP address and its classification. "
         "A hostname with several IPs has one row per IP, and each IP is classified on its own.", body),
        ("Cloud Services: hosts grouped by the cloud provider service their IP belongs to.", body),
        ("", body),
        ("Classifications", bold),
        ("In agreed scope: IP falls within a range in the agreed scope document.", body),
        ("Azure / AWS / Google Cloud: IP is in the provider's published address ranges "
         "(not in the agreed scope). Testing may be covered by the provider's blanket policy.", body),
        ("Out of scope: IP is in none of the above; it may be a third party, a CDN, or on-prem.", body),
        ("Did not resolve: no DNS record existed when the data was collected.", body),
        ("", body),
        ("In Scope column", bold),
        ("Yes: the host is within the agreed scope. No: out of scope. "
         "Review (cloud): the IP is in a cloud provider's ranges and not in the agreed IP "
         "scope - confirm asset ownership and obtain the provider's testing authorisation "
         "before any active testing. Unresolved: no DNS record at collection time. "
         "Partly in scope: the hostname has at least one IP in the agreed scope and at "
         "least one outside it (often an IPv6 address, a CDN, or a second site). Its rows "
         "are kept together; the Classification column still applies to each IP, and the "
         "Notes column names the other addresses. Confirm the out-of-scope IPs before "
         "they are tested. Name unverified: the IP is in the agreed scope, but the "
         "hostname matches no client domain or client name. Shared hosting, CDNs and WAFs "
         "serve other companies' sites from the same IP, so confirm the hostname is yours "
         "before it is tested.", body),
        ("", body),
        ("Source column", bold),
        ("Where each hostname was found: the discovery source(s) that reported it "
         "(certificate transparency, passive DNS, a search engine, ...). 'TARGET' means "
         "it was supplied as a starting domain.", body),
        ("", body),
        ("Sources", bold),
        ("Azure ranges: %s" % AZURE_PAGES["public"][0], body),
        ("AWS ranges: %s" % AWS_URL, body),
        ("GCP ranges: %s" % GCP_URL, body),
        ("Provider policies: Azure %s | AWS %s | GCP %s" % (POLICY["azure"], POLICY["aws"], POLICY["gcp"]), body),
    ]
    for i, (text, font) in enumerate(notes, 1):
        ms.cell(row=i, column=1, value=text).font = font
    ms.column_dimensions["A"].width = 120

    wb.save(path)


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #
def main():
    """Parse arguments, classify every host, print the report and write the exports."""
    ap = argparse.ArgumentParser(prog="landlord", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version="landlord " + __version__)
    ap.add_argument("hostnames", help="file with one hostname (or IP) per line, optionally followed by its sources")
    ap.add_argument("scope", help="scope file: CIDRs, IPs, ranges, hostnames")
    ap.add_argument("--azure-cloud", choices=["public", "gov", "both", "none"], default="public")
    ap.add_argument("--azure-file", help="use a locally downloaded ServiceTags JSON instead of fetching")
    ap.add_argument("--no-aws", action="store_true")
    ap.add_argument("--gcp", action="store_true", help="also check Google Cloud ranges")
    ap.add_argument("--refresh", action="store_true", help="ignore cached provider range files")
    ap.add_argument("-t", "--threads", type=int, default=20, help="concurrent DNS lookups")
    ap.add_argument("--json", metavar="FILE", help="write results as JSON")
    ap.add_argument("--csv", metavar="FILE", help="write results as CSV")
    ap.add_argument("--xlsx", metavar="FILE", help="write a client-ready Excel workbook (Summary with charts, Hosts, Cloud Services)")
    ap.add_argument("--client", help="client name shown on the Summary tab")
    ap.add_argument("--domain", action="append", metavar="DOMAIN|FILE",
                    help="client domain, or a file of them (repeatable); in-scope hostnames "
                         "outside these and not matching --name are marked 'Name unverified'")
    ap.add_argument("--name", action="append", metavar="NAME",
                    help="client name a hostname may contain, e.g. 'Acme Corp' (repeatable)")
    ap.add_argument("--assessor", help="assessor / company name shown on the Summary tab")
    ap.add_argument("-q", "--quiet", action="store_true", help="suppress console report")
    args = ap.parse_args()

    # ---- Build range indexes ---------------------------------------------------
    indexes = [RangeIndex("scope", load_scope(args.scope))]
    try:
        if args.azure_file:
            indexes.append(RangeIndex("azure", load_azure(local_file=args.azure_file)))
        elif args.azure_cloud in ("public", "both"):
            indexes.append(RangeIndex("azure", load_azure("public", refresh=args.refresh)))
        if args.azure_cloud in ("gov", "both") and not args.azure_file:
            indexes.append(RangeIndex("azure-gov", load_azure("gov", refresh=args.refresh)))
    except Exception as e:
        print("WARNING: Azure ranges unavailable (%s). Pass --azure-file to use a local copy." % e, file=sys.stderr)
    if not args.no_aws:
        try:
            indexes.append(RangeIndex("aws", load_aws(refresh=args.refresh)))
        except Exception as e:
            print("WARNING: AWS ranges unavailable (%s)" % e, file=sys.stderr)
    if args.gcp:
        try:
            indexes.append(RangeIndex("gcp", load_gcp(refresh=args.refresh)))
        except Exception as e:
            print("WARNING: GCP ranges unavailable (%s)" % e, file=sys.stderr)

    # ---- Resolve -----------------------------------------------------------------
    sources = load_hostnames(args.hostnames)
    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        resolved = list(pool.map(resolve, sources))

    # ---- Classify ----------------------------------------------------------------
    results = []  # one row per (host, ip)
    unresolved = []
    for host, ips in resolved:
        if not ips:
            unresolved.append(host)
            continue
        for ip in ips:
            row = {"host": host, "ip": ip, "category": "out", "match": "", "sources": sources[host]}
            for idx in indexes:
                label = idx.match(ip)
                if label is not None:
                    row["category"], row["match"] = idx.name, label
                    break  # first index wins: explicit scope beats cloud ranges
            results.append(row)
    split = mark_split(results)
    domains = load_domains(args.domain)
    unverified = mark_names(results, domains, name_keywords(args.name, domains))

    # ---- Output ------------------------------------------------------------------
    if not args.quiet:
        order = [i.name for i in indexes] + ["out"]
        titles = {
            "scope": "IN SCOPE",
            "azure": "IN AZURE PUBLIC RANGES (policy: %s)" % POLICY["azure"],
            "azure-gov": "IN AZURE GOVERNMENT RANGES (policy: %s)" % POLICY["azure"],
            "aws": "IN AWS RANGES (policy: %s)" % POLICY["aws"],
            "gcp": "IN GCP RANGES (policy: %s)" % POLICY["gcp"],
            "out": "OUT OF SCOPE",
        }
        for cat in order:
            rows = [r for r in results if r["category"] == cat and r["host"] not in unverified]
            print("%s  [%d]" % (titles[cat], len(rows)))
            print("*" * 60)
            for r in rows:
                print("%-45s %-40s %s" % (r["host"], r["ip"], r["match"]))
            print()
        print("PARTLY IN SCOPE (some IPs in scope, some not)  [%d]" % len(split))
        print("*" * 60)
        for h in sorted(split):
            print("%-45s in scope: %s" % (h, ", ".join(split[h]["scope"])))
            for o in split[h]["other"]:
                print("%-45s   other: %s  %s %s" % ("", o["ip"], o["category"], o["match"]))
        print()
        print("IN SCOPE BY IP, NAME UNVERIFIED (confirm before testing)  [%d]" % len(unverified))
        print("*" * 60)
        for r in results:
            if r["host"] in unverified and r["category"] == "scope":
                print("%-45s %-40s %s" % (r["host"], r["ip"], ",".join(r["sources"])))
        print()
        print("DID NOT RESOLVE  [%d]" % len(unresolved))
        print("*" * 60)
        for h in unresolved:
            print(h)

    if args.json:
        Path(args.json).write_text(json.dumps({
            "results": results,
            "unresolved": unresolved,
            "unresolved_sources": {h: sources[h] for h in unresolved},
        }, indent=2))
    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["host", "ip", "category", "match", "split",
                                              "name_verified", "sources"])
            w.writeheader()
            for r in results:
                w.writerow(dict(r, sources=";".join(r["sources"])))
            for h in unresolved:
                w.writerow({"host": h, "ip": "", "category": "unresolved", "match": "",
                            "sources": ";".join(sources[h])})
    if args.xlsx:
        export_xlsx(args.xlsx, results, unresolved, client=args.client,
                    assessor=args.assessor, sources=sources)


if __name__ == "__main__":
    main()