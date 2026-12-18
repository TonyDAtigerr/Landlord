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

With --domain, --name and/or --short-name, an in-scope hostname that is not
under a client domain and matches no client-name pattern (built from the long
name, short name and domains: see name_patterns, or run --show-patterns) is
marked "Name unverified": its IP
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
from urllib.parse import quote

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


def _words(text):
    """Lowercase words of a name: letters and digits, '&' and apostrophes dropped."""
    return re.findall(r"[a-z0-9]+", text.lower().replace("'", "").replace("&", " "))


# Words that say what kind of company it is, not which one. They are stripped
# from client names and domain labels to find the distinctive core:
# "Acme Widget Corporation" -> "acmewidget", "acmecorp.com" -> "acme".
LEGAL_WORDS = {
    "inc", "incorporated", "llc", "llp", "lp", "ltd", "limited", "plc", "corp",
    "corporation", "co", "company", "gmbh", "ag", "sa", "sas", "srl", "bv", "nv",
    "pty", "pllc", "pc", "kg", "oy", "ab", "as",
}
FILLER_WORDS = {"the", "and", "of", "for", "a", "an"}
GENERIC_WORDS = LEGAL_WORDS | FILLER_WORDS | {
    "group", "holdings", "holding", "international", "intl", "global", "worldwide",
    "enterprises", "enterprise", "partners", "associates", "solutions", "services",
    "systems", "technologies", "technology", "tech", "software", "labs", "lab",
    "research", "consulting", "networks", "network", "industries", "brands", "corporate",
    "usa", "us", "america", "na", "hq", "online", "digital", "cloud",
}
# Common first words that say nothing about which company it is: "American",
# "National", "First" alone would match other companies' hostnames.
COMMON_FIRST_WORDS = {
    "american", "national", "first", "united", "general", "north", "south", "east",
    "west", "central", "pacific", "atlantic", "new", "best", "smart", "blue", "red",
    "green", "star", "city", "state", "bank", "capital", "premier", "advanced",
    "applied", "integrated", "standard", "universal", "royal", "great", "metro",
    "internet", "data", "info", "cyber", "secure", "total", "pro", "one", "web", "net",
}
# Affixes stripped from domain labels: getacme.com, acmeapp.com, acmecorp.com.
# Three characters or more only: "co", "as" or "my" would cut real words
# ("texas" -> "tex", "mystic" -> "stic").
DOMAIN_PREFIXES = ("get", "try", "use", "join", "hello")
DOMAIN_SUFFIXES = tuple(sorted({w for w in GENERIC_WORDS - FILLER_WORDS if len(w) >= 3}
                               | {"app", "web", "site"}, key=len, reverse=True))
# Two-label public suffixes, so "acme.co.uk" yields "acme" and not "co"
TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "com.au", "net.au",
    "org.au", "co.nz", "org.nz", "co.jp", "ne.jp", "co.za", "com.br", "com.mx", "co.in",
    "com.sg", "com.cn", "com.hk", "co.kr", "com.tr", "com.ar", "co.il", "com.my", "co.id",
}
# A pattern this long is distinctive enough to match anywhere in a hostname
# ("acmewidget" in "eu-acmewidget-portal.example"). A shorter one, and any
# first-word or acronym pattern, must start a word of the hostname ("acme"
# matches "acme-vpn" and "acmeportal", but not "pacmetrics"); under 3
# characters a pattern is dropped.
CONTAINS_MIN = 5
TOKEN_MIN = 3


def registrable_label(domain):
    """The label that names the organization: "acme" from "portal.acme.co.uk"."""
    labels = domain.lower().rstrip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        return labels[-3]
    return labels[-2] if len(labels) >= 2 else labels[0]


def strip_domain_affixes(label):
    """Strip generic prefixes / suffixes from a domain label, repeatedly.

    "getacmecorp" -> "acme", "acme-group" -> "acme". Returns the squashed core,
    which may equal the squashed label when nothing generic is attached.
    """
    core = _squash(label)
    changed = True
    while changed:
        changed = False
        for suf in DOMAIN_SUFFIXES:
            if core.endswith(suf) and len(core) - len(suf) >= TOKEN_MIN:
                core, changed = core[:-len(suf)], True
                break
        for pre in DOMAIN_PREFIXES:
            if core.startswith(pre) and len(core) - len(pre) >= TOKEN_MIN:
                core, changed = core[len(pre):], True
                break
    return core


def name_patterns(names=None, domains=None, short_names=None, tenants=None):
    """Build the client-name patterns a hostname is checked against.

    Returns {pattern: (origin, mode)}: origin says where it came from (shown
    in the report so the operator can see why a hostname passed), mode is
    "anywhere" or "word-start" (see name_match). From each:

      long name  (-c / --name, "Acme Widget Corporation")
        whole name           acmewidgetcorporation
        without generic words acmewidget     (Corporation, Group, Inc, ...)
        first distinctive word acme          (word-start only; not "American"...)
        acronym              awc             (word-start only)
      short name (--short-name, "AWC")
        as given             awc
      domain     (-d, "getacmecorp.co.uk")
        organization label   getacmecorp
        without affixes      acme            (get-, -corp, -group, ...; word-start only)
      azmap tenant (tenants, from azmap_tenants)
        brand name           as a long name
        tenant name          as a domain label ("acmecorp" from acmecorp.onmicrosoft.com)

    Patterns of CONTAINS_MIN+ characters match anywhere in the hostname;
    shorter ones, first words and acronyms must start a word of it.
    """
    out = {}

    def add(pat, origin, word_only=False):
        if len(pat) < TOKEN_MIN or pat.isdigit() or pat in GENERIC_WORDS:
            return
        mode = "word-start" if word_only or len(pat) < CONTAINS_MIN else "anywhere"
        if pat in out and out[pat][1] == "anywhere":
            return            # already matched more broadly
        if pat not in out or mode == "anywhere":
            out[pat] = (origin, mode)

    # Short names first, so a pattern the operator gave is labelled as theirs
    for name in short_names or []:
        tag = "short name '%s'" % name.strip()
        add(_squash(name), tag)
        core = [w for w in _words(name) if w not in GENERIC_WORDS]
        if core:
            add("".join(core), tag)
    def add_long(name, tag):
        words = _words(name)
        if not words:
            return
        add("".join(words), tag)
        core = [w for w in words if w not in GENERIC_WORDS]
        if core:
            add("".join(core), tag + " without generic words")
            if len(core) >= 2 and core[0] not in COMMON_FIRST_WORDS:
                add(core[0], tag + " first word", word_only=True)
        named = [w for w in words if w not in FILLER_WORDS]
        for ws in (named, [w for w in named if w not in LEGAL_WORDS], core):
            if len(ws) >= 2:
                add("".join(w[0] for w in ws), tag + " acronym", word_only=True)

    def add_label(label, tag):
        add(_squash(label), tag)
        core = strip_domain_affixes(label)
        if core != _squash(label):
            add(core, tag + " without generic affixes", word_only=True)

    for name in names or []:
        add_long(name, "name '%s'" % name.strip())
    for t in tenants or []:
        seen = ", ".join(t["domains"])
        if t.get("brand"):
            add_long(t["brand"], "azmap brand '%s' (%s)" % (t["brand"], seen))
        if t.get("tenant"):
            add_label(t["tenant"], "azmap tenant '%s' (%s)" % (t["tenant"], seen))
    for d in sorted(domains or []):
        if all(p.isdigit() for p in d.split(".")):
            continue          # an IP in the seeds list
        add_label(registrable_label(d), "domain %s" % d)
    return out


# --------------------------------------------------------------------------- #
# Client names from Microsoft 365 (azmap.dev)
# --------------------------------------------------------------------------- #
# azmap.dev maps a domain to the Microsoft 365 / Entra tenant it is registered
# in: the tenant's brand name ("Acme Widget Corporation") and its tenant name
# (the "acmewidget" of acmewidget.onmicrosoft.com). LANDLORD_AZMAP_URL points
# the lookup elsewhere (the offline tests use a local server).
AZMAP_URL = "https://azmap.dev/api/tenant?domain={domain}"
# Words that mark a test / default tenant rather than the company's real one.
# Any tenant can claim a domain, so azmap sometimes returns these.
SUSPECT_WORDS = {"test", "testing", "demo", "trial", "sandbox", "dev", "poc", "default", "directory"}


def azmap_lookup(domain, timeout=15):
    """Look domain up on azmap.dev: (record, None) or (None, reason)."""
    url = os.environ.get("LANDLORD_AZMAP_URL", AZMAP_URL).format(domain=quote(domain))
    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "landlord/" + __version__})
    except requests.RequestException as e:
        return None, "lookup failed (%s)" % e.__class__.__name__
    if resp.status_code == 404:
        return None, "no Microsoft 365 tenant"
    if not resp.ok:
        return None, "lookup failed (HTTP %d)" % resp.status_code
    try:
        data = resp.json()
    except ValueError:
        return None, "lookup failed (not JSON)"
    if not isinstance(data, dict) or not data.get("tenant_id"):
        return None, "no Microsoft 365 tenant"
    return data, None


def suspect_name(name):
    """Why a tenant name looks like a test / default tenant, or None."""
    words = _words(name or "")
    hits = [w for w in words if w in SUSPECT_WORDS]
    if hits:
        return "contains '%s'" % hits[0]
    if any(re.search(r"\d{4,}", w) for w in words):
        return "contains a long number"
    if "_" in (name or ""):
        return "contains '_'"
    return None


def azmap_tenants(domains, threads=8):
    """Look every client domain up on azmap.dev and group the answers by tenant.

    Returns (tenants, misses). tenants is a list of {"id", "brand", "tenant",
    "domains", "suspect"}: one per Microsoft 365 tenant, with the client domains
    registered in it. suspect is None, or why the tenant looks like a test or
    default tenant (its names are then not used). misses maps each domain that
    has no tenant, or whose lookup failed, to the reason.
    """
    todo = sorted(d for d in domains if not all(p.isdigit() for p in d.split(".")))
    with ThreadPoolExecutor(max_workers=threads) as pool:
        answers = list(pool.map(azmap_lookup, todo))
    by_id, misses = {}, {}
    for d, (rec, err) in zip(todo, answers):
        if err:
            misses[d] = err
            continue
        t = by_id.setdefault(rec["tenant_id"], {
            "id": rec["tenant_id"],
            "brand": (rec.get("brand_name") or "").strip(),
            "tenant": (rec.get("tenant_name") or "").strip(),
            "domains": [],
        })
        t["domains"].append(d)
    tenants = sorted(by_id.values(), key=lambda t: (-len(t["domains"]), t["brand"]))
    for t in tenants:
        t["suspect"] = suspect_name(t["brand"]) or suspect_name(t["tenant"])
    return tenants, misses


def print_azmap(tenants, misses):
    """Print what azmap.dev said about the client domains, with warnings."""
    print("CLIENT NAMES FROM MICROSOFT 365 (azmap.dev)  [%d tenant(s)]" % len(tenants))
    print("*" * 60)
    for t in tenants:
        state = "NOT USED: looks like a test or default tenant (%s)" % t["suspect"] if t["suspect"] else "used"
        print("  brand: %-35s tenant: %-22s %s" % (t["brand"] or "-", t["tenant"] or "-", state))
        print("    for: %s" % ", ".join(t["domains"]))
    for d in sorted(misses):
        print("  %-42s %s" % (d, misses[d]))
    used = [t for t in tenants if not t["suspect"]]
    if len(used) > 1:
        print("  WARNING: the client domains belong to %d different Microsoft 365 tenants." % len(used))
        print("  Usually subsidiaries or acquisitions, but a domain can also sit in someone")
        print("  else's tenant. Check that each brand above is your client.")
    if not tenants:
        print("  No Microsoft 365 tenant found: the name check uses -c, --name, --short-name")
        print("  and the domains only.")
    print()


def name_match(host, domains, patterns):
    """Why host counts as the client's, or None if nothing matches.

    Returns "IP address", "under <domain>" or "'<pattern>' (<origin>)".
    """
    try:
        IPAddress(host)
        return "IP address"
    except (AddrFormatError, ValueError):
        pass
    host = host.lower().rstrip(".")
    for d in sorted(domains or [], key=len, reverse=True):
        if host == d or host.endswith("." + d):
            return "under %s" % d
    squashed = _squash(host)
    words = re.findall(r"[a-z]+|[0-9]+", host)
    # Longest pattern first, so the most specific reason is reported
    for pat in sorted(patterns, key=lambda p: (-len(p), p)):
        origin, mode = patterns[pat]
        if mode == "anywhere":
            hit = pat in squashed
        else:
            hit = any(w.startswith(pat) for w in words)
        if hit:
            return "'%s' (%s)" % (pat, origin)
    return None


def name_matches(host, domains, patterns):
    """True if host is (under) a client domain, matches a client name pattern, or is an IP."""
    return name_match(host, domains, patterns) is not None


def print_patterns(domains, patterns):
    """Print the client domains and name patterns the name check uses."""
    print("CLIENT NAME CHECK  [%d domain(s), %d pattern(s)]" % (len(domains), len(patterns)))
    print("*" * 60)
    for d in sorted(domains):
        print("  %-28s %s" % ("*." + d, "client domain (and the domain itself)"))
    for pat in sorted(patterns, key=lambda p: (-len(p), p)):
        origin, mode = patterns[pat]
        how = "anywhere in the hostname" if mode == "anywhere" else "at the start of a word"
        print("  %-28s %s; %s" % (pat, how, origin))


def mark_names(results, domains, patterns):
    """Set r["name_verified"] and r["name_match"] on every row; return the unverified hosts.

    Only rows in the agreed scope are checked: the IP is the client's, but the
    hostname may belong to another tenant on the same shared IP. Without any
    domains or patterns nothing is checked and name_verified is None.
    """
    unverified = set()
    for r in results:
        r["name_match"] = None
        if not (domains or patterns) or r["category"] != "scope":
            r["name_verified"] = None
            continue
        r["name_match"] = name_match(r["host"], domains, patterns)
        r["name_verified"] = r["name_match"] is not None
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
        elif r.get("name_match", "") and r["name_match"].startswith("'"):
            # Verified by a name pattern rather than a client domain: say which,
            # so a loose match can be spotted before the host is tested.
            notes.append("Client name match: %s." % r["name_match"])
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
    ap.add_argument("hostnames", nargs="?", help="file with one hostname (or IP) per line, optionally followed by its sources")
    ap.add_argument("scope", nargs="?", help="scope file: CIDRs, IPs, ranges, hostnames")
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
                    help="client's full or brand name, e.g. 'Acme Widget Corporation' (repeatable). "
                         "Variants are derived: without Corp/Group/Inc..., first word, acronym")
    ap.add_argument("--short-name", action="append", metavar="NAME",
                    help="client's short name, acronym or ticker, e.g. 'AWC' (repeatable). "
                         "Under 5 characters it must start a word of the hostname")
    ap.add_argument("--azmap", action="store_true",
                    help="also take client names from the Microsoft 365 tenant of each --domain "
                         "(azmap.dev): its brand name and tenant name are added to the name check")
    ap.add_argument("--show-patterns", action="store_true",
                    help="print the client-name patterns built from --domain / --name / "
                         "--short-name, then exit")
    ap.add_argument("--assessor", help="assessor / company name shown on the Summary tab")
    ap.add_argument("-q", "--quiet", action="store_true", help="suppress console report")
    args = ap.parse_args()

    domains = load_domains(args.domain)
    tenants, misses = azmap_tenants(domains) if args.azmap and domains else ([], {})
    if args.azmap and not args.quiet:
        print_azmap(tenants, misses)
    patterns = name_patterns(args.name, domains, args.short_name,
                             [t for t in tenants if not t["suspect"]])
    if args.show_patterns:
        print_patterns(domains, patterns)
        return
    if not (args.hostnames and args.scope):
        ap.error("the hostnames and scope files are required")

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
    unverified = mark_names(results, domains, patterns)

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
        if domains or patterns:
            print_patterns(domains, patterns)
            print()
            print("IN SCOPE BY CLIENT NAME PATTERN (not under a client domain: check the match)")
            print("*" * 60)
            for r in results:
                if r["category"] == "scope" and (r.get("name_match") or "").startswith("'"):
                    print("%-45s %-40s %s" % (r["host"], r["ip"], r["name_match"]))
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
            "azmap": {"tenants": tenants, "no_tenant": misses},
            "unresolved": unresolved,
            "unresolved_sources": {h: sources[h] for h in unresolved},
        }, indent=2))
    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["host", "ip", "category", "match", "split",
                                              "name_verified", "name_match", "sources"])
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