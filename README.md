# External Recon Kit

![Landlord — know who owns the address before you knock: discover, verify scope, active scan, triage, report](assets/landlord-workflow.png)

A BBOT-powered toolkit for external penetration testing. Give it your scope and
the client's domains, and it takes you to a triaged, client-ready findings
report. Along the way it maps the external attack surface, checks every host
against your scope and the cloud providers' IP ranges, and scans only what's in
scope.

> **Authorization first.** These tools actively test internet-facing systems.
> Only run them against systems you're explicitly authorized to test. Finding
> an asset doesn't make it in scope: anything new goes to the client for
> sign-off before you scan it.

---

## What's in the kit

| Tool | What it does |
| --- | --- |
| `recon.sh` | Runs the whole pipeline end to end. |
| `landlord.py` | Resolves hostnames and sorts each IP into in scope, cloud (Azure/AWS/GCP), out of scope, or unresolved, and flags in-scope hostnames that don't look like the client's. Writes the client's Excel scope report. |
| `bscope.py` | Local web dashboard for triaging BBOT findings, with assets, URLs, emails and screenshots. Exports to Markdown, CSV, JSON and Excel. |
| `report.py` | Turns the findings you triaged in bscope into an HTML or Markdown client report, with a Description / Attack Scenario / Remediation writeup for common finding types. |

```
domains ─▶ 1. DISCOVER ─▶ 2. VERIFY SCOPE ─▶ 3. ACTIVE SCAN ─▶ 4. TRIAGE ─▶ 5. REPORT
            (BBOT,          (landlord.py)       (BBOT, scoped)    (bscope.py)   (report.py)
             passive)             │                   ▲
                                  └── in-scope only ──┘
```

1. **Discover.** BBOT finds subdomains passively and, with a DeHashed key,
   leaked credentials for the seed domains. Nothing touches the client.
2. **Verify scope.** landlord.py classifies every host and writes the scope
   report, plus the list of out-of-scope hosts for the client to confirm.
3. **Active scan.** BBOT scans (web, nuclei, ports, screenshots) **only** the
   hosts confirmed in scope, plus in-scope IPs with no hostname. Scope is
   enforced twice: by landlord's classification and by BBOT's `--strict-scope`.
4. **Triage.** Mark findings confirmed, false positive or reported in bscope.
5. **Report.** report.py writes up the findings you confirmed.

### How scope is verified

landlord.py downloads the cloud providers' published IP ranges, resolves every
discovered hostname, and checks each IP in this order. The first match wins:

| Order | Check | Range source | Result |
| --- | --- | --- | --- |
| 1 | Your scope file | `-s scope_ips.txt` | **In scope.** Gets scanned. |
| 2 | Azure Public | Microsoft Service Tags JSON | **Cloud.** Goes to the client to confirm. |
| 3 | AWS | `ip-ranges.amazonaws.com/ip-ranges.json` | **Cloud.** Goes to the client to confirm. |
| 4 | Google Cloud (only with `--gcp`) | `gstatic.com/ipranges/cloud.json` | **Cloud.** Goes to the client to confirm. |
| 5 | Anything else | | **Out of scope.** Goes to the client to confirm. |

- **Your scope always wins.** An IP in your scope file counts as in scope even
  if it's also in a cloud range.
- **Cloud hosts are never scanned automatically.** A cloud IP may belong to
  another customer of that provider. These hosts go into
  `out_of_scope_for_client.xlsx` with the provider and the matching service
  and region, e.g. AWS `CLOUDFRONT/GLOBAL`.
- **Nothing goes to the client's servers.** landlord downloads the range files
  from Microsoft, Amazon and Google and looks up hostnames through your normal
  DNS resolver. The files are cached for 7 days in `~/.cache/landlord/`.
  `landlord.py --refresh` downloads fresh copies.
- **Each IP is checked on its own.** The report has one row per hostname and
  IP, so a hostname with two IPs appears twice and the two rows can land in
  different classifications. See [Partly in-scope hosts](#partly-in-scope-hosts).
- **Your domains aren't in scope just because you listed them.** `-d` only
  tells BBOT where to start looking. A seed domain is scanned only if it
  resolves to an IP in your scope file, unless you pass `--trust-seeds`.
- **When it runs:** in passive-only and passive + active mode, between
  discovery and the active scan. **`--active-only` skips it**, so cloud ranges
  aren't checked and only BBOT's `--strict-scope` against your scope file
  limits the scan.

### Partly in-scope hosts

A hostname can resolve to one IP in your scope file and another outside it,
for example:

| Hostname | IP | Classification |
| --- | --- | --- |
| portal.client.com | 10.0.0.5 | In agreed scope |
| portal.client.com | 2606:4700::1 | Out of scope |

The hostname isn't both in and out of scope. Each row is about one IP. Common
reasons are an IPv6 address the client didn't list, a CDN or cloud front door,
or a second site. Agreeing that the domain is in scope covers the domain, but
not automatically every IP it points at. Some of those IPs may belong to
someone else, such as a CDN shared with other customers.

How the tool handles them:

- **Reports.** `scope_report.xlsx` keeps the host's rows together, marks them
  **Partly in scope**, and names the other IPs in the Notes column. On
  `out_of_scope_for_client.xlsx` the extra IP is marked "Partly in scope", so
  the client knows it's another address for a host you're already testing.
- **The scan.** The hostname is still scanned, because its in-scope IP shows
  it's the client's (unless it is also [name unverified](#name-unverified-hosts)). But BBOT connects by name, so web requests and the port
  scan can reach the other IPs too. At the `Proceed?` prompt the tool lists
  every partly in-scope host and its other IPs. They're also saved in
  `split_hosts.txt`.

What to do:

1. Ask the client about the extra IPs. The Note column on
   `out_of_scope_for_client.xlsx` asks them directly.
2. If they confirm an IP (usual for IPv6 or a second data center), add it to
   `scope_ips.txt` and run the tool again. The host is then fully in scope.
3. If it's a CDN or cloud address, test the website through the hostname,
   within the provider's testing policy, and don't port-scan that IP.
4. Until then, to stay on your scope IPs only, delete the hostname from
   `active_targets.txt` at the prompt. Its in-scope IP is still scanned.

### Name-unverified hosts

The reverse problem: a hostname resolves to an IP in your scope file, but the
name isn't the client's. One IP can serve many companies' sites (shared cloud
hosting, a WAF or CDN front door, virtual hosting), and passive sources report
every name they ever saw on it. If the client's scope lists a shared Azure or
Barracuda WAF IP, every other tenant on it shows up as "in scope".

landlord checks each in-scope hostname against the `-d` domains and a set of
client-name patterns. A hostname that is under none of the domains and matches
none of the patterns is marked **Name unverified**:

- `scope_report.xlsx` shows it in orange in the In Scope column, with a note.
- `out_of_scope_for_client.xlsx` lists it as "In-scope IP, name unverified" so
  the client can say whether it's theirs.
- It is **not** actively scanned. It's listed in `name_unverified_hosts.txt`
  with its IPs and sources. The IP itself is still scanned, by address, like
  an in-scope IP with no hostname.

**Client-name patterns.** Give the long name with `-c` (or `--name`) and the
short name with `--short-name`; both are repeatable. landlord builds these
patterns from them and from the `-d` domains:

| From | Example | Patterns | Matches |
|---|---|---|---|
| Long name | `-c "Acme Widget Corporation"` | `acmewidgetcorporation`, `acmewidget` (generic words such as Corp, Group, Inc, Holdings removed) | anywhere in the hostname |
| | | `acme` (first word), `awc` (acronym) | at the start of a word only |
| Short name | `--short-name AWX` | `awx` | at the start of a word if under 5 characters, else anywhere |
| Domain | `-d getacmecorp.co.uk` | `getacmecorp` (the label that names the organization) | anywhere |
| | | `acme` (get-, -corp, -group, -app... removed) | at the start of a word only |
| Microsoft 365 (azmap.dev) | brand "Acme Holdings", tenant `acmeholdings` | the brand as a long name, the tenant name as a domain label | as above |

**Names from Microsoft 365.** recon.sh also looks each `-d` domain up on
[azmap.dev](https://azmap.dev), which returns the Microsoft 365 tenant the
domain is registered in: its brand name and its tenant name (the `acmeholdings`
of `acmeholdings.onmicrosoft.com`). Both are added to the name check, so it
works even if you give no names, and catches the spelling the client uses
themselves. Your `-c` name still goes on the reports. landlord prints what it
found before the scope check, and:

- skips a tenant whose names look like a test or default tenant
  (`test_test_06102020MM`, "Default Directory"): any tenant can claim a domain;
- warns when the domains sit in more than one tenant (subsidiaries,
  acquisitions, or a domain in someone else's tenant: check each brand);
- lists domains with no Microsoft 365 tenant. Those clients get no names from
  azmap, only from `-c`, `--short-name` and the domains.

The lookup is passive, but it does send the seed domains to azmap.dev.

"At the start of a word" means after a dot, hyphen, digit or the start of the
name: `acme` matches `acme-vpn` and `acmeportal`, but not `pacmetrics` or
`guardacme`. Patterns under 3 characters, generic words on their own, and
common first words ("American", "National", "First") are never used.

Looser patterns mean more hostnames pass the check, and those are actively
scanned. So landlord shows its work: the console prints every pattern and
where it came from (`landlord.py --show-patterns --name ... --domain ...`
prints them without a scan), plus an IN SCOPE BY CLIENT NAME PATTERN section,
and the scope report's Notes column says which pattern a hostname matched.
Review those before the active scan.

To confirm one, check its TLS certificate and WHOIS, or just ask the client.
If it is theirs, add it (or its parent domain) to `-d` and rerun with
`--resume`; the passive scan isn't repeated.

---

## Install

You need **BBOT 3.x**, **Python 3.7+**, **jq** and **tmux**
(`sudo apt install jq tmux`).

```bash
git clone https://github.com/TonyDAtigerr/Landlord.git
cd Landlord
python3 -m venv .venv               # virtual environment for landlord's dependencies
source .venv/bin/activate
pip install -r requirements.txt     # netaddr, requests, openpyxl (for landlord.py)
chmod +x recon.sh landlord.py bscope.py report.py setup_host.sh
pipx install bbot                   # BBOT gets its own isolated env; works with the venv active or not
```

You only install BBOT once. pipx puts `bbot` on your `PATH` outside the venv,
so you don't need to reinstall it after activating `.venv`.

**Activate the venv (`source .venv/bin/activate`) in each new shell** before
running `recon.sh` or `landlord.py`, so they find landlord's dependencies.

Keep the scripts together. `recon.sh` looks for the others on your `PATH` and
then in its own folder. `bscope.py` and `report.py` use only the standard
library.

**The first run on a new machine** may ask `Prepare it now? Needs your sudo
password once.` Answer yes. It runs [`setup_host.sh`](setup_host.sh), which adds
swap on small machines and keeps your scans running after you log out. See
[Long scans: disconnects and memory](#long-scans-disconnects-and-memory). You
can also run it yourself: `sudo ./setup_host.sh`.

**Optional: [jsluice](https://github.com/BishopFox/jsluice)**, to pull API
endpoints and secrets out of the site's JavaScript. It needs Go
(`sudo apt install golang-go`):

```bash
go install github.com/BishopFox/jsluice/cmd/jsluice@latest
```

recon.sh finds it on your `PATH` or in `~/go/bin`. Without it, that step is
skipped. See [JavaScript endpoints (jsluice)](#javascript-endpoints-jsluice).

### API keys (do this before your first run)

BBOT runs without keys, but passive discovery finds far more with them, and
most of the useful services are free. Set them up once:

```bash
cp free_secrets.example.yml ~/.config/bbot/secrets.yml
chmod 600 ~/.config/bbot/secrets.yml
# then replace every FAKE value with your real key
```

| Service | Sign up | Notes |
| --- | --- | --- |
| VirusTotal | <https://www.virustotal.com/> | Free public API |
| ProjectDiscovery Chaos | <https://cloud.projectdiscovery.io/> | Free key |
| AlienVault OTX | <https://otx.alienvault.com/> | Free key |
| GitHub | <https://github.com/settings/tokens> | Classic token with **no** scopes. One token covers `github_codesearch`, `github_usersearch` and `github_org`. |
| GitLab | <https://gitlab.com/-/user_settings/personal_access_tokens> | Personal access token with `read_api` |
| SecurityTrails | <https://securitytrails.com/> | Free tier |
| LeakIX | <https://leakix.net/> | Free key |
| BeVigil | <https://bevigil.com/osint-api> | Free tier |
| FullHunt | <https://fullhunt.io/> | Free tier |
| BuiltWith | <https://api.builtwith.com/> | Free tier |
| Hunter.io | <https://hunter.io/> | Free tier |
| Postman | <https://www.postman.com/> | Free account key |
| Trickest | <https://trickest.com/> | Free tier |
| Cert Spotter | <https://sslmate.com/ct_search_api/> | SSLMate CT Search API, free tier. Makes the passive scan slower, see [operating notes](#cert-spotter-looks-stuck). |
| Shodan | <https://account.shodan.io/> | Free account key. Shodan sometimes runs a one-time-fee lifetime membership sale around holidays, which is worth grabbing. |

**Not issuing keys** (as of October 2026), so skip them:
**BufferOverrun** (its signup hits a provider key limit) and **SubdomainRadar**
(paused during an ownership change).

**Censys isn't in the free template.** BBOT 3.x's `censys_dns` and `censys_ip`
modules only accept the legacy Censys Search API ID and secret
(`API_ID:API_SECRET`). New Censys accounts get a Censys Platform *Personal
Access Token* instead, which BBOT can't use: the modules fail at startup. If
your account still shows an API ID and secret at
<https://search.censys.io/account/api>, add them using the Censys entries in
[`full_secrets.example.yml`](full_secrets.example.yml). Otherwise skip Censys.

- **Paid keys?** [`full_secrets.example.yml`](full_secrets.example.yml) lists
  every secret option BBOT 3.x supports. Delete every entry you don't have a
  real value for, because a fake key makes that module fail. `bbot
  --reset-secrets` generates BBOT's own commented version.
- **DeHashed (paid).** With a `dehashed` key set, the passive scan searches
  DeHashed for leaked credentials on every seed domain. recon.sh prints the
  count and the command to view them in bscope. `--active-only` skips the
  passive scan, so it skips DeHashed too.
- **Different keys per engagement?** Pass `--secrets FILE` to `recon.sh`. The
  file uses the `secrets.yml` format and is applied on top of your home config
  for that run only.

> `secrets.yml` holds credentials. Keep it `chmod 600` and out of version
> control (it's already in `.gitignore`).

---

## Quick start

Run everything from your engagement folder. All output lands there (or in
`-o DIR`).

```bash
# 1. Two input files:
#    scope_ips.txt : authorized IPs, CIDRs or a-b ranges, one per line
#    domains.txt   : the client's root domains, one per line

# 2. Run the pipeline (-c is the client's full name, --short-name the
#    abbreviation or acronym they go by; both feed the client-name check)
./recon.sh -s scope_ips.txt -d domains.txt -c "Client Name" --short-name CN -a "Your Company"

# 3. Triage in the dashboard it opens (http://127.0.0.1:7373).
#    Closed it? Reopen it with:
./bscope.sh

# 4. Write the report from your triage (recon.sh prints this path at the end)
./report.py 03_active/active_<RUN_ID>/output.json \
    --client "Client Name" --assessor "Your Company" -o client_report_Client_Name.html
```

`recon.sh` asks which mode to run (passive only, passive + active, or active
only) and **pauses before the active scan** to show how many hosts it will
touch.

You don't need to start tmux yourself. Run from a normal terminal, `recon.sh`
restarts itself inside a tmux session called `recon`. If your connection drops,
log back in and run `tmux attach -t recon`.

### Running more than once

Every run gets a **run ID** (its start time, e.g. `20261201_143000`) and its own
BBOT folders, so runs never overwrite or mix with each other:

```
01_passive/passive_20261201_143000/output.json
03_active/active_20261201_143000/output.json
```

- **`runs.txt`** lists every run in the folder: when it ran, the mode, the
  results, and the command to reopen it.
- **`./bscope.sh`** reopens the dashboard for the newest run.
  `./bscope.sh 20261201_143000` opens a specific run, and `./bscope.sh passive`
  opens the newest passive scan (DeHashed credentials). Extra options go to
  bscope, e.g. `./bscope.sh --port 8080`.
- **Your triage is saved per run**, next to that run's `output.json`, so
  closing the dashboard loses nothing. To see what's new since an earlier run,
  use `./bscope.sh --compare 03_active/active_<OLD_RUN_ID>/output.json`.
- The lists and reports in the top folder (`scope_report.xlsx`,
  `active_targets.txt`, ...) always reflect the latest run.

### Running the active scan later (`--resume`)

If a run stops after the passive scan (you answered no at the prompt, ran
`--passive-only`, or the connection dropped while you were deciding), you don't
need to repeat discovery. recon.sh prints the exact command when it stops, and
`runs.txt` keeps it:

```bash
./recon.sh -s scope_ips.txt -d domains.txt -c "Client Name" --resume 20261201_143000
```

It reuses that run's passive results, redoes the scope check (a few minutes of
DNS lookups, so the IPs are current), shows the usual summary and asks before
the active scan. The active scan gets a new run ID. Leave out the run ID to
resume the newest passive run. Give the same `-s` and `-d` as the original
run, and add any active-scan options you want (`--light`, `--trust-seeds`,
`--deep`). Adding a domain to `-d` is fine, for example a
[name-unverified host](#name-unverified-hosts) the client confirmed.

### Pick your starting point

**IPs and domains (the normal case).** Run the full pipeline as above.

**IPs only.** Leave out `-d`. Seed prep finds the hostnames on your IPs, works
out their root domains, expands them through M365 tenant lookups and shared
certificates, and then **stops without scanning**. Review the files it lists,
then run the pipeline:

```bash
./recon.sh -s scope_ips.txt                  # IPs -> draft domains.txt, then stop
./recon.sh -s scope_ips.txt -d domains.txt   # full pipeline with the reviewed list
```

**Domains only.** The scope file can list hostnames, which are resolved to IPs.
Run passive only. Everything found on *other* IPs goes into
`out_of_scope_for_client.xlsx` for the client to confirm:

```bash
./recon.sh -s domains.txt -d domains.txt --passive-only
```

Once the client confirms, put the approved IPs in a scope file and run the full
pipeline. Don't run an active scan from a domain-only scope when the domains
sit behind a CDN, because their IPs are shared with other customers.

**One or two domains, no file.** `-d` accepts domains directly and can be
repeated: `./recon.sh -s scope_ips.txt -d example.com -d example.net`.

### A typical engagement

```bash
mkdir acme && cd acme
cp ~/Downloads/acme_scope.txt scope.txt

../Landlord/recon.sh -s scope.txt                                # 1. IPs -> draft domains
vim domains.txt affiliate_root_domains.txt crtsh_candidates.txt  # 2. review them
../Landlord/recon.sh -s scope.txt -d domains.txt --passive-only \
  -c "Acme Corp" -a "Our Company"                                # 3. scope report
# 4. send out_of_scope_for_client.xlsx; add any IPs they approve to scope.txt
../Landlord/recon.sh -s scope.txt -d domains.txt --active-only \
  -c "Acme Corp" -a "Our Company"                                # 5. scan + triage
./bscope.sh                                                      # reopen triage if needed
../Landlord/report.py 03_active/active_<RUN_ID>/output.json \
  --client "Acme Corp" --assessor "Our Company" -o client_report_Acme_Corp.html   # 6. report
```

---

## Finding the client's root domains

`domains.txt` seeds the whole scan, so **accuracy matters more than size**. A
wrong domain pulls unrelated infrastructure into the scan. Use these sources,
best first:

1. **Ask the client at kickoff.** What they give you is authoritative.
2. **Seed prep from IPs.** Run `recon.sh -s scope.txt` with no `-d` (see
   [IPs only](#pick-your-starting-point)). Then review:
   - `domains.txt`: in-scope root domains plus M365 tenant domains. Remove
     anything that isn't the client.
   - `affiliate_root_domains.txt`: domains found through your IPs that resolve
     **outside** scope (CDNs, cloud, SaaS, or the client's other
     infrastructure). Copy the client's own into `domains.txt`. **Don't test
     affiliate IPs without sign-off.**
   - `crtsh_candidates.txt`: domains that share certificates with yours. Copy
     the keepers into `domains.txt`.
3. **Microsoft 365 tenant domains.** Every domain registered in the same tenant
   as the ones in `domains.txt`:

   ```bash
   for d in $(grep -v '^#' domains.txt); do
     curl -s "https://azmap.dev/api/tenant?domain=$d&extract=true" | jq -r '.related_domains[]?'
   done | tr 'A-Z' 'a-z' >> domains.txt && sort -u -o domains.txt domains.txt
   ```

4. **Shared certificates.** Certificates also carry CDN and hosting names, so
   write the candidates to a review file first, most common first:

   ```bash
   curl -s "https://crt.sh/?q=example.com&output=json" | jq -r '.[].name_value' \
     | tr 'A-Z' 'a-z' | sed 's/^\*\.//' | grep -E '^[a-z0-9.-]+$' \
     | awk -F. 'NF >= 2 {print $(NF-1) "." $NF}' \
     | sort | uniq -c | sort -rn > crtsh_candidates.txt
   # delete the lines that aren't the client, then:
   awk '{print $2}' crtsh_candidates.txt >> domains.txt && sort -u -o domains.txt domains.txt
   ```

   Domains under two-part suffixes (`client.co.uk`) come out as the bare suffix
   (`co.uk`). Add those by hand.

5. **Reverse WHOIS by registrant email.** Needs a Whoxy key in `$WHOXY_KEY`:

   ```bash
   Q="https://api.whoxy.com/?key=$WHOXY_KEY&reverse=whois&email=domains@example.com"
   for page in $(seq 1 "$(curl -s "$Q&page=1" | jq -r '.total_pages // 1')"); do
     curl -s "$Q&page=$page" | jq -r '.search_result[]?.domain_name'
   done | tr 'A-Z' 'a-z' >> domains.txt && sort -u -o domains.txt domains.txt
   ```

6. **The client's websites.** Footers, "our brands" pages and privacy policies
   often list sister domains.

**Verify before adding.** For anything that didn't come from the client, look
for at least two signs it's theirs: the same name servers (`dig +short NS`), the
same mail servers (`dig +short MX`), it resolves into their IP ranges, or it
shares a certificate with a known domain. Large groups often own domains that
belong to separate businesses under separate contracts, so ask when in doubt.

---

## `recon.sh` options

`./recon.sh -h` prints the same list.

| Flag | Argument | What it does |
| --- | --- | --- |
| `-s` | FILE | **Required.** Authorized scope: IPs, CIDRs, `a-b` ranges or hostnames, one per line. |
| `-d` | FILE or DOMAIN | Seed domains. Repeatable, files and domains can be mixed. Leave it out to run seed prep. |
| `-o` | DIR | Output folder (default: the current directory). |
| `-c` / `-a` | "Name" | Client / assessor name on the reports. `-c` is also added to the report file names (`scope_report_Acme_Corp.xlsx`) and to bscope's downloads, and feeds the name check. |
| `--name` | WORD | Another client name or brand a client hostname may contain (repeatable). Variants are derived from it, as from `-c`. See [Name-unverified hosts](#name-unverified-hosts). |
| `--short-name` | WORD | The client's short name, acronym or ticker (repeatable). Under 5 characters it must start a word of the hostname. |
| `--passive-only` | | Discovery and scope report only. Never touches the client. |
| `--active-only` | | Skip discovery and the scope check. Scan the seeds and scope directly, still limited by `--strict-scope`. Use it once scope is settled. |
| `--deep` | | Loud, intrusive active scan (see below). |
| `--active-preset` | "P ..." | Replace the active-scan BBOT presets. |
| `--active-modules` | "M ..." | Replace the active-scan BBOT modules. |
| `--no-config-tuning` | | Turn off the default scan tuning (WAF avoidance, bounded spider, small-machine throttling, etc.). |
| `--light` | | Faster, lighter active scan: nuclei skips its info-severity templates (about a third of them), so you get fewer informational findings. |
| `--resume [RUN_ID]` | | Run only the active scan for an earlier run whose passive scan finished, without repeating discovery. See [Running the active scan later](#running-the-active-scan-later---resume). |
| `--no-tmux` | | Don't restart inside tmux automatically. |
| `--dns-qps` | N | DNS brute-force queries/sec (default 500). |
| `--gcp` | | Also check Google Cloud ranges (Azure and AWS are always checked). |
| `--trust-seeds` | | The client authorized the `-d` domains themselves. Scan each one even if its IPs aren't in the scope file. See [Client-supplied domains](#client-supplied-domains). |
| `--secrets` | FILE | API keys for this run only, layered over `~/.config/bbot/secrets.yml`. |
| `--no-serve` | | Don't open bscope at the end. Prints the command to open it later. |
| `--bscope-port` | N | bscope port (default 7373). |
| `-y` | | Unattended: no mode question, no pause before the active scan. Only use it once you trust the scope file. |

### Tuning the active scan

| Profile | Presets | Modules |
| --- | --- | --- |
| **Standard** (default) | `web-heavy nuclei web-screenshots` | `portscan fingerprintx baddns` |
| **Deep** (`--deep`) | adds `spider webbrute paramminer lightfuzz baddns-heavy cloud-enum code-enum email-enum` | `portscan fingerprintx` |

> **`--deep` is loud.** Directory brute-forcing and fuzzing can trip a WAF or
> the client's SOC. Use it only when that depth of testing is authorized.

For a lighter pass, or any custom mix, replace the presets and modules:

```bash
./recon.sh -s scope_ips.txt -d domains.txt \
  --active-preset "web nuclei-budget web-screenshots" --active-modules "portscan"
```

### Client-supplied domains

When the client hands you a list of domains that are in scope, a domain can
still resolve outside your scope IPs, for example a site behind Cloudflare or
Azure Front Door. By default it isn't scanned and goes to the out-of-scope
sheet instead. Pass `--trust-seeds` to scan it anyway:

```bash
./recon.sh -s scope_ips.txt -d domains.txt --trust-seeds -c "Client Name" --short-name CN -a "Your Company"
```

- **Exact domains only.** `client.com` is scanned, but a discovered
  `dev.client.com` outside your scope IPs still isn't. It stays on the
  out-of-scope sheet for the client to confirm.
- **You see them before anything is sent.** At the active-scan prompt, the
  script lists each trusted domain outside your scope IPs and where it points.
  If it's hosted by a CDN or cloud provider, the scan sends traffic to that
  provider's servers. Delete a line from `active_targets.txt` before answering
  `y` to skip it.
- **It's recorded.** The domains are in `trusted_seeds_outside_scope.txt`
  rather than on the out-of-scope sheet, and `runs.txt` notes the run used
  trusted seeds. `scope_report.xlsx` still shows landlord's raw
  classification.
- With `--active-only`, the seed domains are added to BBOT's scope next to the
  scope file. In passive-only mode the flag does nothing.

Only use it when the client gave you the domain list. Never use it on a
`domains.txt` built by seed prep.

---

## Output files

Paths in the console output are relative to where you ran `recon.sh`, so you
can paste them straight into the next command.

**For the client** (with `-c "Acme Corp"` the reports are named
`scope_report_Acme_Corp.xlsx`, `out_of_scope_for_client_Acme_Corp.xlsx` and
`scope_check_Acme_Corp.json`)
- `scope_report.xlsx`: the full scope classification, with charts. The Hosts
  sheet has a **Source** column: the BBOT module(s) that found each hostname
  (`crt`, `hackertarget`, ...; `TARGET` means it was one of your seeds).
- `out_of_scope_for_client.xlsx`: hosts outside scope or in cloud ranges, plus
  name-unverified hosts, with "Yours?" and "OK to test?" columns for the client
  to fill in.
- `name_unverified_hosts.txt`: hostnames on an in-scope IP that match none of
  the `-d` domains or client names. Not scanned. See
  [Name-unverified hosts](#name-unverified-hosts).
- `seed_hostnames_outside_scope.txt`: hostnames under the seed domains that
  are not on the scope IPs (usually cloud, CDN or SaaS hosting). They are in the
  scope report as Review (cloud) or No and are not scanned. Confirm them with
  the client.
- `out_of_scope_ips.txt`: just the out-of-scope IPs.
- `split_hosts.txt`: in-scope hostnames that also resolve to IPs outside
  scope, with both sets of IPs. See [Partly in-scope hosts](#partly-in-scope-hosts).
- `trusted_seeds_outside_scope.txt` (with `--trust-seeds`): the client's
  domains that were scanned although their IPs aren't in the scope file, and
  where each one points.

**For your scanners (Nessus, nmap...)**
- `active_targets.txt`: one entry per in-scope host. The hostname when it has
  one, otherwise the IP. This is what the active scan uses.
- `inscope_ips.txt`: every in-scope IP, with or without a hostname.
- `inscope_hostnames.txt`, `inscope_ips_no_hostname.txt`: the two halves of
  the list above.
- `open_ports.txt`: open ports BBOT confirmed, as `host:port`.
- `urls.txt`: every live web URL the active scan found, one per line, like
  httpx output. Wayback-only URLs that were never seen live are left out.
- `urls_detailed.txt`: the same URLs with status code and page title, as
  `URL [status] [title]`.
- `js_endpoints.txt` (needs [jsluice](#javascript-endpoints-jsluice)): API
  endpoints and paths found inside the site's JavaScript, on in-scope hosts.
- `js_endpoints_detailed.tsv`: the same, with HTTP method, query and body
  parameters, and the script each was found in.
- `js_secrets.txt`: possible secrets in that JavaScript (API keys, tokens).
- `03_active/active_<RUN_ID>/jsluice/`: the downloaded scripts and raw
  jsluice output for that run. bscope reads it from there.

**From seed prep (run without `-d`)**
- `domains.txt`: the draft seed list to review. An existing `domains.txt` is
  kept as `domains.txt.bak`.
- `affiliate_root_domains.txt`, `crtsh_candidates.txt`: candidates to review.
- `seed_inscope_*.txt`, `affiliate_*.txt`, `root_domains.txt`,
  `azmap_domains.txt`, `hostnames_ips.txt`: the working data behind them.

**Runs**
- `runs.txt`: every run in this folder, with its run ID and output paths.
- `bscope.sh`: reopens the triage dashboard for any run.

**Raw**
- `01_passive/passive_<RUN_ID>/`, `03_active/active_<RUN_ID>/`: BBOT output,
  one folder per run. The active `output.json` is what bscope and report.py
  read. DeHashed credentials are in the passive one (`./bscope.sh passive`).
- `all_hostnames.txt`, `all_hostnames_sources.tsv` (each hostname and the
  BBOT modules that found it), `scope_check.json`: intermediate data.

---

## Using the tools on their own

`recon.sh` just chains the tools, and each one works by itself. Run them by hand
when you already have hostnames (from subfinder, amass, an earlier scan, or the
client), when you want to run your own scan in between, or when you need only
one stage.

The chain is **landlord → BBOT → bscope → report.py**. Each step's output is
the next step's input:

```
hostnames.txt + scope.txt
   │
   ▼  1. landlord.py       → scope_check.json, scope_report.xlsx
   │
   ▼  2. build targets     → active_targets.txt
   │
   ▼  3. BBOT active scan  → 03_active/active/output.json
   │
   ▼  4. bscope.py         → output.json.bscope.json   (your triage)
   │
   ▼  5. report.py         → report.html / report.md
```

### 1. Scope-check your hostnames (`landlord.py`)

Input: hostnames (or IPs), one per line, and your scope file. A line may add
the sources it came from after whitespace (`www.acme.com  crt,subfinder`);
they fill the report's Source column.

```bash
landlord.py hostnames.txt scope.txt \
  --json scope_check.json --xlsx scope_report.xlsx \
  --client "Client" --assessor "Your Co" \
  --domain domains.txt --name "Client Long Name" --short-name "CLN" --azmap
```

- `--domain` (a domain or a file of them), `--name` and `--short-name` turn on
  the name check: an in-scope hostname outside those domains that matches no
  client-name pattern is marked **Name unverified** and gets its own console
  section. `--azmap` adds the names of each domain's Microsoft 365 tenant
  (from azmap.dev; recon.sh always passes it). `--show-patterns` prints the
  patterns and exits (no files needed).
  See [Name-unverified hosts](#name-unverified-hosts).
- `--json` is what step 2 reads. `--xlsx` is the report for the client.
- `--gcp` adds Google Cloud ranges. `--refresh` re-downloads the cloud ranges
  (they're cached for 7 days).
- The console lists every host under IN SCOPE, each cloud provider, OUT OF
  SCOPE, PARTLY IN SCOPE, the client-name patterns, IN SCOPE BY CLIENT NAME
  PATTERN, IN SCOPE BY IP, NAME UNVERIFIED and DID NOT RESOLVE.

Send anything out of scope or in a cloud range to the client before you touch it.

### 2. Build the target list

Pull the in-scope hostnames from landlord's JSON and add any in-scope IPs with
no hostname, since they need scanning too:

```bash
jq -r '.results[] | select(.category=="scope" and .name_verified != false) | .host' scope_check.json \
  | sort -u > inscope_hostnames.txt

cat inscope_hostnames.txt extra_inscope_ips.txt 2>/dev/null \
  | awk 'NF && !seen[$0]++' > active_targets.txt
```

### 3. Run the active scan (BBOT)

bscope and report.py read BBOT output, so this scan has to be BBOT. It's the
same scan `recon.sh` runs, and `--strict-scope` keeps it on your targets:

```bash
bbot -t active_targets.txt -s active_targets.txt \
     -p web-heavy nuclei web-screenshots -m portscan fingerprintx baddns \
     --strict-scope -n active -o 03_active -y
```

On a machine with under 8 GB of RAM, see
[Running BBOT yourself](#running-bbot-yourself) first.

Results: `03_active/active/output.json`. Screenshots:
`03_active/active/gowitness/`.

### 4. Triage (`bscope.py`)

```bash
bscope.py 03_active/active/output.json --shots 03_active/active/gowitness/screenshots
```

Open <http://127.0.0.1:7373>, set each finding's status and add notes. bscope
saves your triage next to the input as **`output.json.bscope.json`**. Leave it
there, because that's where report.py looks for it.

- `--compare old/output.json` flags what's new since an earlier scan.
- `--port 8080` uses another port. `--state FILE` keeps the triage elsewhere.

bscope reads any BBOT output, including scans you ran without landlord.

### 5. Write the report (`report.py`)

Point it at the **same** `output.json` you triaged:

```bash
report.py 03_active/active/output.json \
  --client "Client" --assessor "Your Co" -o client_report.html
```

By default the report includes only findings marked **confirmed**,
**reviewed** or **reported**, so untriaged noise never reaches the client.
Change that with `--include confirmed,reported`, or use `--all` for every
status except *new*. `--format md` writes Markdown. The HTML prints straight to
PDF from a browser.

**Writeups.** Findings of a common type (CORS, open redirect, exposed `.git`,
subdomain takeover, SSRF and about 15 more) get generic Description, Attack
Scenario and Remediation sections. They contain no client details, so they
work on any engagement, but **read them before sending**. Other findings show
the scanner's description and your notes. `--no-writeups` leaves them out.

report.py reads findings through bscope.py, so keep the two in the same folder.

---

## Operating notes

- **Keep the authorization paper trail** (signed scope, emails) in the engagement folder.
- **Nuclei templates update themselves.** At the start of every active scan,
  BBOT updates the templates in its own folder
  (`~/.bbot/tools/nuclei-state/templates`). Running `nuclei -update-templates`
  yourself doesn't touch that folder. If the update fails (no internet), the
  scan uses the templates from the last successful update. BBOT pins the
  nuclei program's version itself, so updating the program by hand has no
  effect either.
- **Refresh cloud ranges** for a formal assessment: `landlord.py ... --refresh`.
- **Watch rate limits and WAFs.** The heavy presets can get your IP blocked or
  trip the client's SOC. Slow down with `--dns-qps` and BBOT's web rate limits.
- **Treat output as sensitive.** It maps the client's whole attack surface.
  Dispose of it according to your engagement's data-handling terms.

### Long scans: disconnects and memory

A full run can take hours. recon.sh makes sure it finishes:

- **Your connection drops.** Started from a normal terminal, recon.sh runs
  inside a tmux session called `recon`. Log back in and run
  `tmux attach -t recon`. When the run ends, the window stays open until you
  press Enter, so you can read the summary. `--no-tmux` turns this off.
- **You log out.** Without "linger", systemd stops all your background
  processes about 10 seconds after your last SSH session ends, scans included.
  `setup_host.sh` turns linger on.
- **The machine runs low on memory.** nuclei and the screenshot browsers can
  use more RAM than a small VM has. Instead of letting Linux kill the scan,
  recon.sh slows it down:
  - Every BBOT scan runs in its own systemd scope with a `MemoryHigh` limit at
    70% of RAM. Above it, Linux slows the scan and moves its memory to swap. It
    never kills it for going over. If one tool is killed anyway, the rest of the
    scan keeps going. A kill can't reach your shell, tmux or SSH session.
  - Under 8 GB of RAM, BBOT starts slowing down at 70% memory instead of 90%,
    and nuclei and the screenshot browsers run with less parallelism. Each
    nuclei batch may also run for up to 24 hours instead of BBOT's 6, so slow
    batches finish instead of being cut off with their checks unfinished.
  - **This needs swap.** Without swap, Linux has nowhere to move the memory,
    and the slowdown can't keep up. `setup_host.sh` adds a 4 GB swap file.

So the cost of a small machine is time, not a lost scan.

#### Preparing a machine (`setup_host.sh`)

The first time recon.sh runs on a machine that isn't ready, it lists what's
missing and asks `Prepare it now? Needs your sudo password once. [Y/n]`. Saying
yes runs `setup_host.sh`, which:

1. adds a 4 GB `/swapfile`, if a machine with under 8 GB of RAM has no swap,
   and keeps it after a reboot,
2. turns on linger for your user,
3. stops `systemd-oomd` from killing user sessions under memory pressure, if
   it's running. It isn't installed on Ubuntu Server by default.

It only changes what's missing, so it's safe to run again. Without sudo, ask an
admin to run `sudo ./setup_host.sh --user YOUR_NAME` once.
`--swap-gb N` sets a different swap size.

If you skip it on a small machine with no swap, recon.sh warns you again before
the active scan.

#### Running BBOT yourself

To get the same protection when you run BBOT by hand, start it like this:

```bash
systemd-run --user --scope --quiet -p OOMPolicy=continue -p MemoryHigh=2600M \
  bbot ... -c max_mem_percent=70 status_frequency=5 modules.nuclei.concurrency=10 \
             modules.nuclei.batch_size=50 modules.nuclei.module_timeout=86400 \
             modules.gowitness.threads=2
```

Set `MemoryHigh` to about 70% of your RAM. Don't use `MemoryMax`: it kills the
scan when it's reached. If systemd answers `Unknown assignment:
OOMPolicy=continue`, leave that `-p` out.

### JavaScript endpoints (jsluice)

BBOT finds URLs in JavaScript by matching text patterns. jsluice reads the
code itself, so it also finds API calls made with `fetch()`, `XMLHttpRequest`
or `$.ajax` (with their method, headers and parameters) and paths built from
pieces, like `"/api/" + version + "/users"`.

When jsluice is installed, recon.sh runs it after every active scan:

1. It collects the `.js` URLs the scan saw, **on in-scope hosts only**, and
   downloads them, 8 at a time (30 seconds and 15 MB per file at most). It
   doesn't follow redirects, so a script that redirects to another host isn't
   fetched.
2. It runs jsluice on each script. Relative paths are joined to that script's
   site, so `/api/users` in `https://app.example.com/main.js` becomes
   `https://app.example.com/api/users`.
3. It keeps endpoints on in-scope hosts only. Third-party URLs in the code
   (analytics, CDNs) are left out, so `js_endpoints.txt` is safe to feed to
   ffuf, Burp or nuclei.

`EXPR` in a URL marks a part the code fills in at runtime, like an ID. Relative
paths are joined to the script's site, not the page that loads it. If the site
serves its app under a subpath, some endpoints may need that path added.

`js_secrets.txt` lists possible secrets with the script they came from. Check
each one by hand: many are public keys meant for the browser, such as map or
analytics keys.

**In the dashboard:** the **JS Endpoints** tab lists every endpoint with its
method, parameters and the script it came from. You can filter by method or
search, and copy or download the list as `.txt` or `.csv`. Possible secrets
show up in **Findings** (module `jsluice`), so you triage them and they go into
the report like any other finding. The Export menu and the XLSX workbook
include the endpoints too. bscope reads them from the `jsluice` folder next to
the run's `output.json`, or from `--jsluice DIR`.

### Cert Spotter looks stuck

Near the end of the passive scan, BBOT can sit on one module for a long time:

```
[INFO] passive: Modules running (incoming:processing:outgoing) certspotter(81:1:0)
```

**It isn't hung.** With an SSLMate key, the `certspotter` module pages through
each domain's entire certificate history, and SSLMate throttles those requests.
Without a key it makes one request per domain. The `81` is mostly duplicates
that get dropped immediately. The `1` is the domain being paged through.

Your options, best first:

1. **Let it finish.** Everything else is done, and this is the thorough result.
2. **Remove the `certspotter` key** from `secrets.yml`. Faster, less complete.
3. **Exclude the module** by adding it to `-em viewdns` in the passive scan line
   of `recon.sh`. Only do this if BBOT's `crt` module is working, since it's the
   other certificate source.

---

## Under the hood

What `recon.sh` runs at each step, plus a manual way to get the same result
with BBOT, `jq`, `dig`, `curl`, [`grepcidr`](https://github.com/jrlevine/grepcidr)
and a little stdlib Python. Useful for checking a result, debugging a run, or
running one stage yourself. The examples assume `scope_ips.txt` and
`domains.txt` are in your engagement folder, which is also the output folder
(`OUT=.`).
recon.sh names its BBOT scans `passive_<RUN_ID>` and `active_<RUN_ID>`. The
examples below use plain `passive` and `active`.

<details>
<summary><b>Seed prep: starting from IPs only</b></summary>

Runs only when `recon.sh` is started without `-d`.

**Find the hostnames and IPs.** `sslcert` connects to the IPs on TLS ports to
read their certificates. The other four modules are passive lookups.

```bash
bbot -t scope_ips.txt -m sslcert shodan_idb viewdns rapiddns hackertarget \
  --brief --event-types DNS_NAME IP_ADDRESS -y | sort -u > hostnames_ips.txt
```

Each line has three tab-separated fields: `TYPE`, `SCOPE` and `DATA`. `SCOPE` is
`in-scope`, `affiliate`, or `distance-N` (treated as affiliate):

```
DNS_NAME     in-scope    www.example.com
IP_ADDRESS   affiliate   198.51.100.7
```

**Split by type and scope:**

```bash
awk -F'\t' '$1=="DNS_NAME"   && $2=="in-scope" {print $3}' hostnames_ips.txt > seed_inscope_hostnames.txt
awk -F'\t' '$1=="IP_ADDRESS" && $2=="in-scope" {print $3}' hostnames_ips.txt > seed_inscope_ips.txt
awk -F'\t' '$1=="DNS_NAME"   && $2!="in-scope" {print $3}' hostnames_ips.txt > affiliate_hostnames.txt
awk -F'\t' '$1=="IP_ADDRESS" && $2!="in-scope" {print $3}' hostnames_ips.txt > affiliate_ips.txt
```

**Reduce hostnames to root domains.** (`recon.sh` also keeps two-part suffixes
like `client.co.uk` whole, which this short version doesn't.)

```bash
roots() { sed 's/\.$//; s/^\*\.//' "$1" | tr 'A-Z' 'a-z' | awk -F. 'NF >= 2 {print $(NF-1) "." $NF}' | sort -u; }
roots seed_inscope_hostnames.txt > root_domains.txt
roots affiliate_hostnames.txt | comm -23 - root_domains.txt > affiliate_root_domains.txt
```

**Expand the in-scope roots** through azmap and crt.sh:

```bash
while read -r d; do
  curl -s "https://azmap.dev/api/tenant?domain=$d&extract=true" | jq -r '.related_domains[]?'
done < root_domains.txt | tr 'A-Z' 'a-z' | sort -u > azmap_domains.txt

sort -u root_domains.txt azmap_domains.txt | while read -r d; do
  curl -s "https://crt.sh/?q=$d&output=json" | jq -r '.[].name_value'
done | tr 'A-Z' 'a-z' | sed 's/^\*\.//' | grep -E '^[a-z0-9.-]+$' \
  | awk -F. 'NF >= 2 {print $(NF-1) "." $NF}' | sort | uniq -c | sort -rn > crtsh_candidates.txt

sort -u root_domains.txt azmap_domains.txt > domains.txt
```

</details>

<details>
<summary><b>0. Prepare the inputs</b></summary>

**Clean the seeds.** Strip comments and whitespace, lowercase, deduplicate:

```bash
sed 's/#.*//; s/[[:space:]]//g' domains.txt | tr 'A-Z' 'a-z' | awk 'NF && !seen[$0]++' > seeds.txt
```

**Expand the scope to single IPs**, so later steps can find in-scope IPs that no
hostname points at. Entries larger than a /16 are skipped, because they're too
big to list host by host.

```bash
python3 - scope_ips.txt > scope_all_ips.txt <<'PY'
import sys, ipaddress
for line in open(sys.argv[1]):
    line = line.split("#", 1)[0].strip()
    if not line: continue
    if "-" in line and "/" not in line:
        a, b = (ipaddress.ip_address(x.strip()) for x in line.split("-", 1))
        nets = list(ipaddress.summarize_address_range(a, b))
    else:
        nets = [ipaddress.ip_network(line, strict=False)]
    if sum(n.num_addresses for n in nets) > 65536: continue
    for n in nets:
        print(*([n.network_address] if n.num_addresses == 1 else n.hosts()), sep="\n")
PY
```

</details>

<details>
<summary><b>1. Passive discovery (BBOT)</b></summary>

The scope file is the target (`-t`) and the domains are the seeds (`-s`).
`-rf passive` keeps BBOT to passive modules. `-em viewdns` drops a noisy
reverse-WHOIS module. `-m dehashed` adds the DeHashed credential search, which
the `subdomain-enum` preset doesn't include.

`scope.report_distance=1` matters. BBOT's scope here is the scope file's IPs, so
a seed-domain subdomain hosted somewhere else (Cloudflare, Azure, AWS, a SaaS
platform) is one hop outside scope. By default BBOT finds it but leaves it out of
`output.json`, and it never reaches the scope report. Reporting one hop out
keeps it. It changes only what BBOT writes, not what it touches.

```bash
bbot -t scope_ips.txt -s seeds.txt \
     -p subdomain-enum -m dehashed -rf passive -em viewdns \
     -c dns.brute_threads=500 scope.report_distance=1 \
     -n passive -o 01_passive -y
```

One hop out also brings in names that aren't the client's: provider hostnames
from CNAME chains (`*.cloudfront.net`, `*.azureedge.net`) and neighbours on
shared hosting. Keep every in-scope name, but keep an out-of-scope name only if
it is under a seed domain:

```bash
jq -r 'select(.type=="DNS_NAME") | [.data, (.scope_distance // 0)] | @tsv' 01_passive/passive/output.json \
  | awk -F'\t' -v seeds=seeds.txt '
      BEGIN { while ((getline s < seeds) > 0) if (s != "") seed[s] = 1 }
      function under_seed(h,  i) { while (h != "") { if (h in seed) return 1
                                     i = index(h, "."); if (!i) return 0; h = substr(h, i + 1) } return 0 }
      { h = tolower($1); sub(/\.$/, "", h); sub(/^\*\./, "", h)
        if (h != "" && ($2 + 0 == 0 || under_seed(h))) print h }' \
  | sort -u > all_hostnames.txt
```

</details>

<details>
<summary><b>2. Scope verification (what <code>landlord.py</code> does)</b></summary>

**2a. Download the cloud ranges** as `CIDR label` lines. The label becomes the
"Provider / Service" column. landlord caches these in `~/.cache/landlord/` for
7 days.

```bash
# AWS
curl -s https://ip-ranges.amazonaws.com/ip-ranges.json \
  | jq -r '(.prefixes[] | "\(.ip_prefix) \(.service)/\(.region)"),
           (.ipv6_prefixes[] | "\(.ipv6_prefix) \(.service)/\(.region)")' > aws_ranges.txt

# Azure Public. The file URL changes, so scrape it from the download page.
# (Azure Government: id=57063 and ServiceTags_AzureGovernment.)
AZ=$(curl -sA 'Mozilla/5.0' 'https://www.microsoft.com/en-us/download/confirmation.aspx?id=56519' \
  | grep -oE 'https://download\.microsoft\.com/download/[^"'\'']+/ServiceTags_Public_[0-9]{8}\.json' | head -1)
curl -s "$AZ" | jq -r '.values[]
  | (if (.properties.systemService // "") == "" then .name else .properties.systemService end) as $s
  | .properties.region as $r | .properties.addressPrefixes[]
  | if ($r // "") == "" then "\(.) \($s)" else "\(.) \($s)/\($r)" end' > azure_ranges.txt

# Google Cloud (only with --gcp)
curl -s https://www.gstatic.com/ipranges/cloud.json \
  | jq -r '.prefixes[] | "\(.ipv4Prefix // .ipv6Prefix) \(.service)/\(.scope)"' > gcp_ranges.txt

# Plain CIDR lists for grepcidr
for p in aws azure gcp; do cut -d' ' -f1 ${p}_ranges.txt > $p.cidrs; done
sed 's/#.*//; s/[[:space:]]//g' scope_ips.txt | awk NF > scope.cidrs
```

If your scope file lists hostnames, replace each in `scope.cidrs` with its
`dig +short A` and `AAAA` results.

**2b. Resolve every hostname** to `ip hostname` pairs (landlord runs 20 lookups
at once, this loop runs one at a time):

```bash
: > unresolved.txt
while read -r h; do
  ips=$( { dig +short A "$h"; dig +short AAAA "$h"; } | grep -E '^[0-9.]+$|:' | sort -u)
  if [ -z "$ips" ]; then echo "$h" >> unresolved.txt
  else for ip in $ips; do echo "$ip $h"; done; fi
done < all_hostnames.txt > resolved.txt
```

**2c. Classify.** Each IP goes into the **first** list that contains it: scope,
then Azure, AWS, GCP. Your agreed scope always wins over a cloud range.
Whatever is left is out of scope.

```bash
cp resolved.txt remaining.txt
for p in scope azure aws gcp; do
  [ -f $p.cidrs ] || continue
  grepcidr    -f $p.cidrs remaining.txt > class_$p.txt
  grepcidr -v -f $p.cidrs remaining.txt > rest.tmp; mv rest.tmp remaining.txt
done
mv remaining.txt class_out.txt
wc -l class_*.txt unresolved.txt
```

To label a cloud list with its provider service:

```bash
python3 - aws_ranges.txt class_aws.txt <<'PY'
import sys, ipaddress
nets = [(ipaddress.ip_network(c, strict=False), l.strip())
        for c, l in (x.split(None, 1) for x in open(sys.argv[1]) if x.strip())]
for line in open(sys.argv[2]):
    ip, host = line.split()
    a = ipaddress.ip_address(ip)
    print(host, ip, next((l for n, l in nets if a in n), "?"), sep="\t")
PY
```

**2d. The report.** `scope_report.xlsx` has a **Summary** (counts and a pie
chart), **Hosts** (hostname, IP, classification, an In Scope verdict of Yes,
No, Review (cloud), Unresolved, Partly in scope or Name unverified, provider
service, Source and Notes), **Cloud Services** (hosts grouped by provider
service), and **Methodology**. The raw data is in `scope_check.json`:
`{"results": [{"host", "ip", "category", "match", "name_verified", "sources"}],
"unresolved": [...], "unresolved_sources": {...}}`.

</details>

<details>
<summary><b>3. Build the target lists</b></summary>

This short version skips landlord's name check: before scanning, remove any
name in `inscope_hostnames.txt` that isn't the client's (see
[Name-unverified hosts](#name-unverified-hosts)).

```bash
cut -d' ' -f2 class_scope.txt | sort -u > inscope_hostnames.txt
cut -d' ' -f1 class_scope.txt | sort -u > inscope_ips_with_hostname.txt

# In-scope IPs no hostname points at. They still get scanned.
comm -23 <(sort -u scope_all_ips.txt) <(sort -u inscope_ips_with_hostname.txt) > inscope_ips_no_hostname.txt

# Out of scope, for the client to confirm
cut -d' ' -f1 class_out.txt | sort -u > out_of_scope_ips.txt

# One entry per host: the hostname if there is one, otherwise the IP
cat inscope_hostnames.txt inscope_ips_no_hostname.txt | awk 'NF && !seen[$0]++' > active_targets.txt

# Every in-scope IP, sorted numerically
cat inscope_ips_with_hostname.txt inscope_ips_no_hostname.txt | awk NF \
  | sort -u -t. -k1,1n -k2,2n -k3,3n -k4,4n > inscope_ips.txt
```

`--passive-only` stops here.

</details>

<details>
<summary><b>4. Active scan (BBOT, scoped)</b></summary>

The targets are both BBOT's target (`-t`) and its seeds (`-s`), and
`--strict-scope` stops it from going anywhere else. Subdomain enumeration isn't
repeated, because this pass goes deeper on known hosts. The `-c` block is the
default tuning: no recursive DNS mutations, WAF avoidance during brute force, a
bounded spider, and wayback for URLs only.

```bash
bbot -t active_targets.txt -s active_targets.txt \
     -p web-heavy nuclei web-screenshots \
     -m portscan fingerprintx baddns \
     -c modules.dnsbrute.recursive_mutations=false \
        modules.dnscommonsrv.recursive_mutations=false \
        modules.webbrute.avoid_wafs=true \
        modules.wayback.urls=true modules.wayback.parameters=false modules.wayback.archive=false \
        web.spider_distance=2 web.spider_depth=3 web.spider_links_per_page=10 \
     --strict-scope \
     -n active -o 03_active -y

jq -r 'select(.type=="OPEN_TCP_PORT") | .data' 03_active/active/output.json | sort -u > open_ports.txt
jq -r 'select(.type=="URL") | .data | strings' 03_active/active/output.json | sort -u > urls.txt
```

- `--deep` and `--active-preset` / `--active-modules` change `-p` and `-m`.
  `--no-config-tuning` drops the `-c` block.
- `--active-only` skips steps 1 to 3. The targets are `seeds.txt` plus
  `scope_all_ips.txt`, and `-t` is the scope file itself, so `--strict-scope`
  holds the scan to your authorized ranges.
- `--trust-seeds` appends the seed domains outside your scope IPs to
  `active_targets.txt`. With `--active-only`, `-t` becomes the scope file plus
  `seeds.txt` (`active_scope.txt`).

</details>

<details>
<summary><b>5. Triage (what <code>bscope.py</code> shows you)</b></summary>

Each bscope tab, rebuilt with `jq`:

```bash
A=03_active/active/output.json

# Findings, critical first
jq -r 'select(.type=="VULNERABILITY" or .type=="FINDING")
  | [(.data.severity // "INFO"), .type, (.data.host // .host // ""), (.data.url // ""),
     (.data.description // "")] | @tsv' "$A" \
  | awk -F'\t' 'BEGIN{r["CRITICAL"]=1;r["HIGH"]=2;r["MEDIUM"]=3;r["LOW"]=4}
                {print (r[toupper($1)]?r[toupper($1)]:5) "\t" $0}' \
  | sort -n | cut -f2- > findings.tsv

# Assets
jq -r 'select(.type=="DNS_NAME") | .data'             "$A" | sort -u > subdomains.txt
jq -r 'select(.type=="OPEN_TCP_PORT") | .data'        "$A" | sort -u > ports.txt
jq -r 'select(.type=="TECHNOLOGY") | "\(.data.host)\t\(.data.technology)"' "$A" | sort -u > tech.tsv
jq -r 'select(.type=="STORAGE_BUCKET") | .data.url'   "$A" | sort -u > buckets.txt

# URLs (for feroxbuster, ffuf or Burp)
jq -r 'select(.type=="URL" or .type=="URL_UNVERIFIED") | .data' "$A" | sort -u > urls.txt

# Emails, grouped by domain
jq -r 'select(.type=="EMAIL_ADDRESS") | .data' "$A" | tr 'A-Z' 'a-z' | sort -u | sort -t@ -k2,2 -k1,1 > emails.txt
```

For triage, open `findings.tsv` in a spreadsheet and add Status and Notes
columns. bscope's statuses are new, triaging, confirmed, false positive, not
exploitable, reviewed and reported.

</details>

<details>
<summary><b>6. Report (what <code>report.py</code> does)</b></summary>

report.py takes the findings marked confirmed, reviewed or reported, sorts them
by severity, and writes each one up with its host, URL, description, your notes
and, for common finding types, a generic Description / Attack Scenario /
Remediation writeup. By hand: filter your triage spreadsheet on those statuses, sort by
severity, and write each finding up as Description, Attack Scenario and
Remediation.

</details>

---

## Tested with

BBOT 3.x and Python 3.10+. BBOT's CLI changed a lot in 3.0 (`--strict-scope`,
the `-t`/`-s` target/seed split), so 2.x won't work.

## Working with Claude Code

When using Claude Code to triage Landlord's xlsx output, see
[CLAUDE.md](./CLAUDE.md) for the DNS verification workflow Claude will
follow. The goal is to make sure the operator understands the
infrastructure behind each target before any active scanning begins.

## Tests

`tests/run.sh` checks the whole toolkit offline in about a minute, with
stand-ins for BBOT and jsluice, so nothing is scanned and no network is used
beyond localhost:

- **Lint:** ruff and shellcheck, when installed.
- **Unit tests:** bscope (parsing, command safety, the dashboard's request
  checks, exports), landlord and report.py.
- **End to end:** full recon.sh runs in every mode, plus `--resume`,
  `--trust-seeds`, `--light`, the jsluice step and past bugs.
- **Dashboard:** every tab in headless Chrome, when `CHROME_BIN` points at a
  Chrome or Chromium binary (needs Node 22+).

```bash
pip install -r requirements.txt ruff shellcheck-py
tests/run.sh                          # KEEP=1 keeps the work folder to look at
CHROME_BIN=/usr/bin/google-chrome tests/run.sh    # include the dashboard test
```

Run it before pushing a change: the toolkit is used by other people, and a broken
scan is expensive to find out about mid-engagement.

## License

MIT. See [`LICENSE`](LICENSE).
