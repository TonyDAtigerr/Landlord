#!/usr/bin/env bash
# recon.sh - end-to-end external recon built entirely on BBOT.
#
# Pipeline (full / "passive + active" mode):
#   1. Passive discovery  (BBOT subdomain-enum + dehashed, passive only) on the seed domains
#   2. Scope verification (landlord.py) on everything found, against scope_ips.txt
#   3. Active coverage     (BBOT, loud web + nuclei + screenshots) on the
#                          in-scope hosts landlord confirmed - nothing else
#   4. Triage              (bscope.py) serves a dashboard of the active results
#
# Scan modes (chosen at launch, interactively, or with a flag):
#   * passive   - steps 1-2 only: discover + scope-check, never touch the target
#   * both      - the full 4-step pipeline above (default)
#   * active    - skip discovery/scope-check and actively scan the seeds + scope
#                 directly, confined by the scope file and BBOT --strict-scope
#
# In passive + active mode, every host that gets actively scanned has first been
# confirmed in scope by landlord.py. Out-of-scope, cloud-provider and
# name-unverified hosts are reported, not scanned (only --trust-seeds adds the
# client's own -d domains outside the scope IPs).
#
# Seed prep (step 0, only IPs to start from):
#   Run with -s and no -d. BBOT pulls every hostname it can find for the scope
#   IPs (sslcert, shodan_idb, viewdns, rapiddns, hackertarget), split into
#   in-scope and affiliate (related but OUT of scope) hostnames and IPs. The
#   in-scope root domains are expanded through azmap (M365 tenant domains) and
#   crt.sh (shared certs); affiliate root domains go to a review file. It
#   then STOPS so you can review the domains before running the full pipeline.
#   Note: sslcert connects to the scope IPs on TLS ports to read certificates.
#
# Usage:
#   ./recon.sh -s scope_ips.txt -d domains.txt [options]
#   ./recon.sh -s scope_ips.txt -d example.com -d example.net [options]
#   ./recon.sh -s scope_ips.txt                 # seed prep: IPs -> domains
#
# Required:
#   -s FILE         authorized scope: IPs, CIDRs, a-b ranges or hostnames
#                   (landlord + BBOT scope)
#   -d FILE|DOMAIN  seed domains: a file (one per line) or a literal domain.
#                   Repeatable; mix files and domains freely. Leave out to run
#                   seed prep (step 0) instead of the pipeline.
#
# Options:
#   -o DIR          output directory (default: the current directory)
#   -c "Name"       client name. Shown in the reports and added to their file
#                   names (scope_report_Client_Name.xlsx, ...). Also used, with
#                   the -d domains, to flag in-scope hostnames that don't look
#                   like the client's (see --name)
#   --name WORD     another client name or brand a hostname may contain
#                   (repeatable). An in-scope hostname outside the -d domains
#                   that contains neither this nor the -c name is marked
#                   "Name unverified" and is NOT actively scanned. Variants
#                   are derived from -c / --name and the -d domains: without
#                   Corp/Group/Inc..., the first word, the acronym, the domain
#                   label without get-/-corp/-hq... (landlord --show-patterns)
#   --short-name W  the client's short name, acronym or ticker (repeatable).
#                   Under 5 characters it must start a word of the hostname
#                   ("ACME" matches acme-vpn and acmeportal, not pacmetrics)
#                   The name check also looks each -d domain up on azmap.dev
#                   and adds the Microsoft 365 tenant's brand and tenant names,
#                   so it works even without -c / --name / --short-name. The
#                   names found are printed; test-looking tenants are skipped.
#   -a "Name"       assessor/company name for the landlord report
#   --gcp           also classify Google Cloud ranges in landlord
#   --trust-seeds   the client authorized the -d domains themselves: actively scan
#                   each one even if its IPs aren't in the scope file (e.g. a
#                   site behind a CDN). Exact domains only - discovered subdomains
#                   still need an in-scope IP. Ignored in passive mode.
#   --passive-only  passive mode: stop after step 2 (discovery + scope check)
#   --active-only   active mode: skip discovery/scope-check, actively scan the
#                   seeds + scope directly (confined by scope + --strict-scope)
#                   With neither flag, on an interactive terminal you'll be asked
#                   to choose passive / both / active at launch.
#   --deep          kitchen-sink active scan: adds cloud-enum, code-enum,
#                   email-enum, spider, webbrute, paramminer, lightfuzz and
#                   baddns-heavy. Loud and intrusive - authorized engagements only.
#   --active-preset "P ..."  override the active-scan presets entirely
#                   (default: "web-heavy nuclei web-screenshots"; --deep adds more)
#   --active-modules "M ..." override the active-scan modules entirely
#                   (default: "portscan fingerprintx baddns")
#   --no-config-tuning  don't apply the quieter/faster active-scan config
#                   (recursive-mutation off, WAF avoidance, bounded spider, and
#                   the small-machine settings below)
#   --light         faster, lighter active scan: skip nuclei's info-severity
#                   templates (about a third of them). Fewer informational findings.
#   --resume [RUN_ID]  run only the active scan for an earlier run whose passive
#                   scan finished (stopped at the prompt, passive-only, or the
#                   connection dropped). Reuses that run's discovery, redoes the
#                   quick scope check, then asks before scanning. Give the same
#                   -s and -d as before. RUN_ID defaults to the newest passive run.
#   --no-tmux       don't start inside tmux automatically
#   --dns-qps N     DNS queries/sec for brute forcing (default: 500)
#   --secrets FILE  BBOT API keys for this run, in secrets.yml format
#                   (top-level "modules:"). Layered over ~/.config/bbot/secrets.yml
#                   for every BBOT call (seed prep, passive, active).
#   --no-serve      do everything but don't launch the bscope dashboard
#   --bscope-port N bscope port (default: 7373)
#   -y              non-interactive: don't pause before the active scan
#   -h              this help
#
# Long scans: started from a terminal outside tmux, recon.sh restarts itself in
# a tmux session ("recon") so a dropped connection doesn't stop it - reconnect
# with: tmux attach -t recon. The first time it sees a machine that isn't ready
# for long scans (no swap on a small machine, linger off), it offers to run
# setup_host.sh with sudo once. Under memory pressure every BBOT scan is slowed
# down, not killed: it runs in its own systemd scope with a MemoryHigh limit,
# and on machines with under 8 GB of RAM BBOT and nuclei throttle earlier.
#
# Needs: bbot (3.x), python3, landlord.py and bscope.py on PATH or beside this
#        script, plus netaddr + requests + openpyxl for landlord.
# Optional: jsluice (JavaScript endpoints and secrets after the active scan).

set -o pipefail
SELF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

SCOPE="" ; OUT="" ; CLIENT="" ; ASSESSOR="" ; GCP=0 ; NAMES=() ; SHORT_NAMES=()
PASSIVE_ONLY=0 ; ACTIVE_ONLY=0 ; MODE="" ; NO_SERVE=0 ; YES=0 ; DNS_QPS=500 ; BSCOPE_PORT=7373
DEEP=0 ; SECRETS="" ; TRUST_SEEDS=0
# Standard active scan: solid coverage without the loudest modules.
STD_PRESETS="web-heavy nuclei web-screenshots"
STD_MODULES="portscan fingerprintx baddns"
# Deep active scan (--deep): the kitchen-sink set. Superset of a full manual
# BBOT scan - adds cloud buckets, code/secret leaks, emails, spidering,
# directory brute-force, parameter mining, light fuzzing, and all takeover checks.
DEEP_PRESETS="web-heavy nuclei web-screenshots spider webbrute paramminer lightfuzz baddns-heavy cloud-enum code-enum email-enum"
DEEP_MODULES="portscan fingerprintx"
ACTIVE_PRESETS="" ; ACTIVE_MODULES=""   # set after arg parsing unless overridden
# Config applied to the active scan: quieter and faster, from hard-won defaults.
# Turn off recursive mutation explosions, avoid WAFs in brute-force, bound the
# spider, and keep wayback to URL discovery only.
ACTIVE_CONFIG=(
  modules.dnsbrute.recursive_mutations=false
  modules.dnscommonsrv.recursive_mutations=false
  modules.webbrute.avoid_wafs=true
  modules.wayback.urls=true
  modules.wayback.parameters=false
  modules.wayback.archive=false
  web.spider_distance=2
  web.spider_depth=3
  web.spider_links_per_page=10
)
declare -a SEEDS_IN=()

# Messages show paths relative to the current directory, so they stay short and
# copy-pasteable (".../recon/domains.txt" prints as "domains.txt").
err() {
  local m="$*"
  [ "$PWD" != / ] && m=${m//"$PWD/"/}
  echo -e "$m" >&2
}
die() { err "[!] $*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# locate a helper script: PATH first, then next to this script. Sets the array
# HELPER to the command that runs it (an array, so a path with spaces works).
find_helper() {
  local name=$1
  if have "$name"; then HELPER=("$(command -v "$name")"); return; fi
  if [ -f "$SELF_DIR/$name" ]; then HELPER=(python3 "$SELF_DIR/$name"); return; fi
  return 1
}

usage() { sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

# ---------------------------------------------------------------- args
ORIG_ARGS=("$@")
while [ $# -gt 0 ]; do
  case $1 in
    -s) SCOPE=$2; shift 2 ;;
    -d) SEEDS_IN+=("$2"); shift 2 ;;
    -o) OUT=$2; shift 2 ;;
    -c) CLIENT=$2; shift 2 ;;
    --name) NAMES+=("$2"); shift 2 ;;
    --short-name) SHORT_NAMES+=("$2"); shift 2 ;;
    -a) ASSESSOR=$2; shift 2 ;;
    --gcp) GCP=1; shift ;;
    --trust-seeds) TRUST_SEEDS=1; shift ;;
    --passive-only) PASSIVE_ONLY=1; shift ;;
    --active-only) ACTIVE_ONLY=1; shift ;;
    --deep) DEEP=1; shift ;;
    --active-preset) ACTIVE_PRESETS=$2; PRESETS_SET=1; shift 2 ;;
    --active-modules) ACTIVE_MODULES=$2; MODULES_SET=1; shift 2 ;;
    --no-config-tuning) ACTIVE_CONFIG=(); NO_TUNING=1; shift ;;
    --light) LIGHT=1; shift ;;
    --no-tmux) NO_TMUX=1; shift ;;
    --resume)
      RESUME=newest
      if [ $# -gt 1 ] && [[ $2 =~ ^[0-9]{8}_[0-9]{6}$ ]]; then RESUME=$2; shift; fi
      shift ;;
    --dns-qps) DNS_QPS=$2; shift 2 ;;
    --secrets) SECRETS=$2; shift 2 ;;
    --no-serve) NO_SERVE=1; shift ;;
    --bscope-port) BSCOPE_PORT=$2; shift 2 ;;
    -y) YES=1; shift ;;
    -h|--help) usage 0 ;;
    *) die "Unknown option: $1 (use -h for help)" ;;
  esac
done

# Choose the active scan profile. An explicit --active-preset / --active-modules
# always wins (even when empty); otherwise --deep picks the kitchen-sink set,
# else the standard one.
if [ "${PRESETS_SET:-0}" != 1 ]; then
  [ "$DEEP" = 1 ] && ACTIVE_PRESETS="$DEEP_PRESETS" || ACTIVE_PRESETS="$STD_PRESETS"
fi
if [ "${MODULES_SET:-0}" != 1 ]; then
  [ "$DEEP" = 1 ] && ACTIVE_MODULES="$DEEP_MODULES" || ACTIVE_MODULES="$STD_MODULES"
fi

# ---------------------------------------------------------------- checks
[ -n "$SCOPE" ] || { err "[!] -s scope file is required."; usage 1; }
[ -f "$SCOPE" ] || die "Scope file not found: $SCOPE"
have bbot || die "bbot not found. Install it: pipx install bbot"
have python3 || die "python3 not found."

# ---------------------------------------------------------------- keep running after a disconnect
# A scan takes hours. Started from a plain SSH terminal, it dies with the
# connection. So when run interactively outside tmux/screen, restart this script
# inside a new tmux session; the window stays open when it finishes so the
# summary can be read. RECON_NO_TMUX=1 or --no-tmux turns this off.
if [ -z "${TMUX:-}" ] && [ -z "${STY:-}" ] && [ "${NO_TMUX:-0}" != 1 ] && [ "${RECON_NO_TMUX:-0}" != 1 ] \
   && [ -t 0 ] && [ -t 1 ]; then
  if have tmux; then
    _sess=recon; _n=2
    while tmux has-session -t "=$_sess" 2>/dev/null; do _sess="recon$_n"; _n=$((_n + 1)); done
    err "[*] Starting inside tmux session '$_sess' so the scan keeps running if your connection drops."
    err "    Reconnect any time with:  tmux attach -t $_sess"
    exec tmux new-session -s "$_sess" -c "$PWD" \
      bash -c 'bash "$0" "$@"; rc=$?; echo; echo "[recon.sh finished (exit $rc). Press Enter to close this tmux window.]"; read -r _' \
      "$SELF_DIR/$(basename "${BASH_SOURCE[0]}")" "${ORIG_ARGS[@]}"
  else
    err "[!] tmux isn't installed, so this scan stops if your connection drops."
    err "    Install it once with: sudo apt install tmux"
  fi
fi
[ -n "${TMUX:-}" ] && _s=$(tmux display-message -p '#S' 2>/dev/null) \
  && err "[*] Running in tmux session '$_s'. Detach: Ctrl+b then d. Reconnect: tmux attach -t $_s"

# ---------------------------------------------------------------- machine readiness
MEM_TOTAL_KB=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null); MEM_TOTAL_KB=${MEM_TOTAL_KB:-0}
read_swap() { SWAP_TOTAL_KB=$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo 2>/dev/null); SWAP_TOTAL_KB=${SWAP_TOTAL_KB:-0}; }
read_swap
mem_gb() { awk -v k="$1" 'BEGIN { printf "%.1f", k / 1048576 }'; }
LOW_MEM=0
[ "$MEM_TOTAL_KB" -gt 0 ] && [ "$MEM_TOTAL_KB" -lt 8000000 ] && LOW_MEM=1

# What a long scan needs from the machine (see setup_host.sh):
#   swap on a small machine - so the memory limit below slows the scan instead of
#                             the kernel killing it
#   linger                  - so systemd doesn't stop the scan after you log out
#   systemd-oomd held off   - so it doesn't kill the session of a throttled scan
host_needs() {
  NEEDS=()
  [ "$LOW_MEM" = 1 ] && [ "$SWAP_TOTAL_KB" -eq 0 ] \
    && NEEDS+=("swap (this machine has $(mem_gb "$MEM_TOTAL_KB") GB of RAM and none)")
  [ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" = no ] \
    && NEEDS+=("linger (scans keep running after you log out)")
  systemctl is-active --quiet systemd-oomd 2>/dev/null \
    && [ ! -f /etc/systemd/system/user@.service.d/zz-recon-no-oomd.conf ] \
    && NEEDS+=("systemd-oomd held off (it kills sessions under memory pressure)")
}
host_needs
if [ "${#NEEDS[@]}" -gt 0 ]; then
  err ""
  err "[!] This machine isn't ready for long scans yet. Missing:"
  for _x in "${NEEDS[@]}"; do err "      - $_x"; done
  SETUP_CMD="sudo $SELF_DIR/setup_host.sh --user $USER"
  if [ "$YES" != 1 ] && { : </dev/tty; } 2>/dev/null; then
    read -rp "Prepare it now? Needs your sudo password once. [Y/n] " _go </dev/tty || _go=n
    case "$(printf '%s' "$_go" | tr -cd '[:alpha:]' | tr 'A-Z' 'a-z')" in
      ""|y|yes) sudo bash "$SELF_DIR/setup_host.sh" --user "$USER" \
                  || err "[!] Setup didn't finish. You can retry later with: $SETUP_CMD" ;;
      *) err "[*] Skipped. Run it later with: $SETUP_CMD" ;;
    esac
    read_swap; host_needs
  else
    err "    Prepare it once with: $SETUP_CMD"
  fi
  err ""
fi

# ---------------------------------------------------------------- memory: slow down, don't die
# Every BBOT call runs in its own transient systemd scope:
#   MemoryHigh (70% of RAM)  above it the kernel throttles the scan and pushes its
#                            memory to swap. It never kills anything for going
#                            over (a hard MemoryMax cap would OOM-kill instead).
#   OOMPolicy=continue       if one tool is OOM-killed anyway, the rest of the
#                            scan keeps going instead of systemd stopping it all
# and the scan's OOM score is raised, so if the whole machine still runs out it
# is the scan that's picked - never sshd, tmux or your shell. Being its own scope
# also means an OOM kill can't take down the tmux pane or SSH session. Without
# swap the throttle has little to work with, which is why setup_host.sh adds it.
SCOPE_RUN=(); SCOPE_PROPS=""; SCOPE_ERR=""
if have systemd-run && [ "$MEM_TOTAL_KB" -gt 0 ]; then
  SCAN_MEM_HIGH="$(( MEM_TOTAL_KB * 7 / 10 / 1024 ))M"
  # Fallbacks for older systemd: without OOMPolicy an OOM kill stops the scan's
  # own scope; a bare scope still keeps that kill away from your shell and tmux.
  for _props in "OOMPolicy=continue MemoryHigh=$SCAN_MEM_HIGH" "MemoryHigh=$SCAN_MEM_HIGH" "-"; do
    _p=(); [ "$_props" != - ] && for _x in $_props; do _p+=(-p "$_x"); done
    if _e=$(systemd-run --user --scope --quiet --collect "${_p[@]}" true 2>&1 >/dev/null); then
      SCOPE_RUN=(systemd-run --user --scope --quiet --collect "${_p[@]}"); SCOPE_PROPS=$_props; break
    fi
    [ -z "$SCOPE_ERR" ] && SCOPE_ERR=${_e:-failed}
  done
fi
_swap_note="no swap"; [ "$SWAP_TOTAL_KB" -gt 0 ] && _swap_note="$(mem_gb "$SWAP_TOTAL_KB") GB swap"
if [ "${#SCOPE_RUN[@]}" -gt 0 ]; then
  case "$SCOPE_PROPS" in
    OOMPolicy=continue*)
      err "[*] Memory: $(mem_gb "$MEM_TOTAL_KB") GB RAM, $_swap_note. Above $SCAN_MEM_HIGH the scan is slowed down, not killed." ;;
    MemoryHigh=*)
      err "[*] Memory: $(mem_gb "$MEM_TOTAL_KB") GB RAM, $_swap_note. Above $SCAN_MEM_HIGH the scan is slowed down, not killed."
      err "    (This systemd can't keep a scan going after a tool is OOM-killed; your shell and tmux are still safe.)" ;;
    *)
      err "[!] Memory: this systemd can't slow the scan down (systemd: $SCOPE_ERR)."
      err "    If it runs out of memory the scan stops, but your shell and tmux are safe." ;;
  esac
else
  err "[!] Memory: couldn't give the scan its own systemd scope${SCOPE_ERR:+ (systemd: $SCOPE_ERR)}."
  err "    If it runs out of memory, systemd may close this tmux pane or SSH session."
fi
# Run BBOT in that scope with a raised OOM score. The subshell keeps this
# script's own score normal; systemd-run --scope execs bbot in the same process.
run_bbot() (
  { echo 500 > /proc/self/oom_score_adj; } 2>/dev/null
  exec "${SCOPE_RUN[@]}" bbot "$@"
)

# Small machines (under 8 GB): throttle earlier instead of growing.
#   BBOT        slows intake from 70% system memory instead of 90%, checking every
#               5s instead of 15s; 15 web request threads instead of 50
#   nuclei      10 templates in parallel instead of 25, 50 targets per run, not 200
#   gowitness   2 screenshot browsers instead of 2 per CPU
# BBOT takes -c as one list, so the passive scan adds BBOT_THROTTLE to its own -c.
#
# BBOT refuses to start a scan with a -c option it doesn't know, and options
# differ between BBOT builds. So each one is checked against the installed BBOT
# first and skipped (with a note) if it isn't there.
BBOT_PY=$(head -1 "$(command -v bbot)" 2>/dev/null | sed -n 's/^#![[:space:]]*//p' | awk '{print $1}')
BBOT_PKG=""
[ -x "$BBOT_PY" ] && BBOT_PKG=$("$BBOT_PY" -c 'import bbot, os; print(os.path.dirname(bbot.__file__))' 2>/dev/null)
bbot_knows() {   # bbot_knows KEY=VALUE: does this BBOT install have that option?
  [ -n "$BBOT_PKG" ] && [ -d "$BBOT_PKG" ] || return 0   # can't tell: trust it
  local k=${1%%=*} mod opt f
  case $k in
    modules.*.*)
      mod=${k#modules.}; opt=${mod#*.}; mod=${mod%%.*}
      f="$BBOT_PKG/modules/$mod.py"
      [ -f "$f" ] || f=$(find "$BBOT_PKG/modules" -name "$mod.py" -not -path '*/output/*' \
                           -not -path '*/internal/*' 2>/dev/null | head -1)
      [ -n "$f" ] && grep -qw "$opt" "$f" ;;
    *) grep -qE "^[[:space:]]*${k##*.}:" "$BBOT_PKG/defaults.yml" 2>/dev/null ;;
  esac
}
known_opts() {   # known_opts KEY=VALUE... -> KNOWN=(the ones this BBOT has)
  KNOWN=(); local x
  for x in "$@"; do
    if bbot_knows "$x"; then KNOWN+=("$x")
    else err "    (this BBOT version has no '${x%%=*}' option; skipped)"; fi
  done
}
BBOT_THROTTLE=()
if [ "$LOW_MEM" = 1 ] && [ "${NO_TUNING:-0}" != 1 ]; then
  err "[*] Under 8 GB of RAM: BBOT, nuclei and screenshots throttle earlier (slower, but they finish)."
  known_opts max_mem_percent=70 status_frequency=5; BBOT_THROTTLE=("${KNOWN[@]}")
  # module_timeout: BBOT cancels a nuclei batch after 6 h (21600 s) by default,
  # and at this lower concurrency a batch can take longer, which silently skips
  # checks on its URLs. 24 h lets every batch finish but still stops a hung one.
  known_opts modules.http.threads=15 modules.nuclei.concurrency=10 modules.nuclei.batch_size=50 \
             modules.nuclei.module_timeout=86400 modules.gowitness.threads=2
  ACTIVE_CONFIG+=("${BBOT_THROTTLE[@]}" "${KNOWN[@]}")
fi
# --light: skip nuclei's info-severity templates (about a third of them).
if [ "${LIGHT:-0}" = 1 ]; then
  err "[*] --light: nuclei skips info-severity templates."
  known_opts modules.nuclei.exclude_severity=info; ACTIVE_CONFIG+=("${KNOWN[@]}")
fi

# --secrets: BBOT's -c only takes inline key=value pairs, but -p takes a preset
# YAML file, and a preset's "config:" block is merged into BBOT's config. So wrap
# the secrets file under "config:" in a private temp preset (deleted on exit) and
# add it to every BBOT call's -p list. A file that is already a preset (has a
# top-level "config:") is used as-is. -p is a single list - passing -p twice
# would drop the first - so SECRETS_PRESET is appended to the existing -p values.
SECRETS_PRESET=()
if [ -n "$SECRETS" ]; then
  [ -f "$SECRETS" ] || die "Secrets file not found: $SECRETS"
  if grep -q '^config:' "$SECRETS"; then
    SECRETS_PRESET=("$SECRETS")
  else
    SECRETS_TMP=$(umask 077; mktemp "${TMPDIR:-/tmp}/recon_secrets.XXXXXX") \
      || die "Could not create a temp file for --secrets."
    trap 'rm -f "$SECRETS_TMP"' EXIT
    { echo "config:"; grep -v '^---' "$SECRETS" | sed 's/^/  /'; } > "$SECRETS_TMP"
    # BBOT recognizes preset files by extension
    mv "$SECRETS_TMP" "$SECRETS_TMP.yml" && SECRETS_TMP="$SECRETS_TMP.yml"
    SECRETS_PRESET=("$SECRETS_TMP")
  fi
  err "[*] Using BBOT API keys from $SECRETS"
fi

# ==================================================================
# STEP 0: Seed prep (no -d given) - scope IPs -> hostnames -> root domains
# ==================================================================
[ -n "${RESUME:-}" ] && [ "${#SEEDS_IN[@]}" -eq 0 ] \
  && die "--resume needs the same -s and -d as the run you're resuming."
if [ "${#SEEDS_IN[@]}" -eq 0 ]; then
  [ "$TRUST_SEEDS" = 1 ] && die "--trust-seeds needs the client's domains with -d."
  have jq   || die "jq not found (needed for azmap / crt.sh parsing)."
  have curl || die "curl not found (needed for azmap / crt.sh lookups)."
  OUT="${OUT:-.}"
  mkdir -p "$OUT" || die "Could not create output dir: $OUT"
  PREP=$(cd "$OUT" && pwd)

  err "==================================================================="
  err " recon.sh - STEP 0  Seed prep (no -d given: starting from scope IPs)"
  err " Scope:  $SCOPE"
  echo " Output: $PREP" >&2
  err "==================================================================="
  err "[*] BBOT: hostnames + IPs for the scope (sslcert, shodan_idb, viewdns, rapiddns, hackertarget)"
  err "    sslcert connects to the scope IPs on TLS ports to read certificates."

  HN_IPS="$PREP/hostnames_ips.txt"
  run_bbot -t "$SCOPE" -m sslcert shodan_idb viewdns rapiddns hackertarget \
       ${SECRETS_PRESET[@]:+-p "${SECRETS_PRESET[@]}"} \
       --brief --event-types DNS_NAME IP_ADDRESS -y \
    | sort -u > "$HN_IPS" \
    || die "Seed-prep BBOT scan failed."

  # --brief lines are tab-separated:  TYPE <tab> SCOPE <tab> DATA
  #   SCOPE "in-scope"              -> inside the scope file (a target)
  #   SCOPE "affiliate"/"distance-N" -> related to a target but OUTSIDE scope
  #                                    (CDN, cloud, SaaS, a name off a cert...)
  # Affiliate hostnames are still leads for the domain list; affiliate IPs are
  # out of scope and must not be tested without client sign-off.
  IN_HOSTS="$PREP/seed_inscope_hostnames.txt"
  IN_IPS="$PREP/seed_inscope_ips.txt"
  AFF_HOSTS="$PREP/affiliate_hostnames.txt"
  AFF_IPS="$PREP/affiliate_ips.txt"
  : > "$IN_HOSTS"; : > "$IN_IPS"; : > "$AFF_HOSTS"; : > "$AFF_IPS"   # no stale entries from a rerun
  awk -F'\t' -v ih="$IN_HOSTS" -v ii="$IN_IPS" -v ah="$AFF_HOSTS" -v ai="$AFF_IPS" '
    NF < 2 { next }
    {
      type = toupper($1); gsub(/[][[:space:]]/, "", type)
      scope = tolower($2); gsub(/[[:space:]]/, "", scope)
      data = tolower($NF); gsub(/[[:space:]]/, "", data)
      sub(/\.$/, "", data); sub(/^\*\./, "", data)
      if (data == "") next
      ins = (scope == "in-scope")
      if (type == "IP_ADDRESS")    print data > (ins ? ii : ai)
      else if (type == "DNS_NAME") print data > (ins ? ih : ah)
    }' "$HN_IPS"
  for f in "$IN_HOSTS" "$IN_IPS" "$AFF_HOSTS" "$AFF_IPS"; do
    touch "$f"; sort -u -o "$f" "$f"
  done
  # A hostname BBOT reported as both in-scope and affiliate counts as in-scope.
  comm -23 "$AFF_HOSTS" "$IN_HOSTS" > "$AFF_HOSTS.tmp" && mv "$AFF_HOSTS.tmp" "$AFF_HOSTS"
  [ -s "$HN_IPS" ] && [ ! -s "$IN_HOSTS" ] && [ ! -s "$AFF_HOSTS" ] && [ ! -s "$IN_IPS" ] && [ ! -s "$AFF_IPS" ] \
    && err "[!] BBOT returned output but none of it parsed as TYPE<tab>SCOPE<tab>DATA - check $HN_IPS"
  err "[+] In scope:   $(wc -l < "$IN_HOSTS" | tr -d ' ') hostname(s) -> $IN_HOSTS"
  err "                $(wc -l < "$IN_IPS" | tr -d ' ') IP(s)       -> $IN_IPS"
  err "[+] Affiliate:  $(wc -l < "$AFF_HOSTS" | tr -d ' ') hostname(s) -> $AFF_HOSTS  (leads only, NOT in scope)"
  err "                $(wc -l < "$AFF_IPS" | tr -d ' ') IP(s)       -> $AFF_IPS  (out of scope - do not test)"

  # Root domains: last two labels, or last three under a common two-part
  # public suffix (client.co.uk, client.com.au).
  to_roots() {
    grep -E '^[a-z0-9_.-]+\.[a-z]{2,}$' "$1" \
      | awk -F. 'NF >= 3 && length($NF) == 2 && $(NF-1) ~ /^(co|com|net|org|gov|ac|edu)$/ \
                   {print $(NF-2) "." $(NF-1) "." $NF; next}
                 NF >= 2 {print $(NF-1) "." $NF}' | sort -u
  }
  # In-scope roots seed the draft list and the azmap / crt.sh lookups.
  ROOTS="$PREP/root_domains.txt"
  to_roots "$IN_HOSTS" > "$ROOTS"
  # Affiliate roots (minus ones already in-scope) are a review file: often the
  # client's own domains hosted elsewhere, but also CDN / cloud / SaaS names.
  AFF_ROOTS="$PREP/affiliate_root_domains.txt"
  to_roots "$AFF_HOSTS" | comm -23 - "$ROOTS" > "$AFF_ROOTS"
  err "[+] $(wc -l < "$ROOTS" | tr -d ' ') in-scope root domain(s) -> $ROOTS"
  err "[+] $(wc -l < "$AFF_ROOTS" | tr -d ' ') affiliate root domain(s), to review -> $AFF_ROOTS"

  # azmap: other domains registered in the same Microsoft 365 tenant.
  AZMAP="$PREP/azmap_domains.txt"
  err "[*] azmap: M365 tenant domains for each root domain..."
  while read -r d; do
    [ -n "$d" ] || continue
    curl -s --max-time 30 "https://azmap.dev/api/tenant?domain=$d&extract=true" \
      | jq -r '.related_domains[]?' 2>/dev/null
  done < "$ROOTS" | tr 'A-Z' 'a-z' | awk 'NF' | sort -u > "$AZMAP"
  err "[+] $(wc -l < "$AZMAP" | tr -d ' ') tenant domain(s) -> $AZMAP"

  # crt.sh: root domains sharing certificates with the known ones. These carry
  # CDN / hosting / CA names too, so they go to a review file, not the seeds.
  CRTSH="$PREP/crtsh_candidates.txt"
  err "[*] crt.sh: root domains on shared certificates (can be slow)..."
  sort -u "$ROOTS" "$AZMAP" | while read -r d; do
    [ -n "$d" ] || continue
    curl -s --max-time 90 "https://crt.sh/?q=$d&output=json" \
      | jq -r '.[].name_value' 2>/dev/null
  done | tr 'A-Z' 'a-z' | sed 's/^\*\.//' | grep -E '^[a-z0-9.-]+$' \
    | awk -F. 'NF >= 2 {print $(NF-1) "." $NF}' \
    | sort | uniq -c | sort -rn > "$CRTSH"
  err "[+] $(wc -l < "$CRTSH" | tr -d ' ') candidate root domain(s), most common first -> $CRTSH"

  # Draft seed list: root domains from the IPs + tenant domains. Keep any
  # existing domains.txt (e.g. one you already reviewed) as domains.txt.bak.
  DRAFT="$PREP/domains.txt"
  if [ -s "$DRAFT" ]; then
    cp "$DRAFT" "$DRAFT.bak"
    err "[*] Existing domains.txt saved as domains.txt.bak"
  fi
  sort -u "$ROOTS" "$AZMAP" | awk 'NF' > "$DRAFT"

  n() { wc -l < "$1" | tr -d ' '; }
  D=$(err "$DRAFT" 2>&1); A=$(err "$AFF_ROOTS" 2>&1); C=$(err "$CRTSH" 2>&1)
  OUT_ARG=""; [ "$PREP" != "$PWD" ] && OUT_ARG=" -o \"$(err "$PREP" 2>&1)\""

  err ""
  err "==================================================================="
  err " Seed prep done. Nothing has been actively scanned yet."
  err "==================================================================="
  err ""
  err " Review these files, then run the pipeline:"
  err ""
  err " 1. $D  ($(n "$DRAFT") domains)"
  err "    In-scope root domains + M365 tenant domains. Remove anything that"
  err "    isn't the client (hosting, CDN, shared-hosting neighbours)."
  err ""
  err " 2. $A  ($(n "$AFF_ROOTS") domains)"
  err "    Root domains of out-of-scope hostnames. Delete the ones that aren't"
  err "    the client (CDN, cloud, SaaS), then add the rest:"
  err ""
  err "      cat $A >> $D && sort -u -o $D $D"
  err ""
  err " 3. $C  ($(n "$CRTSH") domains, most common first)"
  err "    Delete the lines you don't want, then add the rest:"
  err ""
  err "      awk '{print \$2}' $C >> $D && sort -u -o $D $D"
  err ""
  err " 4. Run the pipeline with the reviewed list:"
  err ""
  err "      $0 -s \"$SCOPE\" -d $D$OUT_ARG"
  err ""
  err "==================================================================="
  exit 0
fi

find_helper landlord.py || die "landlord.py not found on PATH or in $SELF_DIR"
LANDLORD=("${HELPER[@]}")
find_helper bscope.py || die "bscope.py not found on PATH or in $SELF_DIR"
BSCOPE=("${HELPER[@]}")
[ -n "$CLIENT" ] && BSCOPE+=(--client "$CLIENT")

# ---------------------------------------------------------------- scan mode
# Explicit flags win. Otherwise ask on an interactive terminal; fall back to the
# full pipeline ("both") when non-interactive or -y, so scripted runs are unchanged.
[ "$PASSIVE_ONLY" = 1 ] && [ "$ACTIVE_ONLY" = 1 ] \
  && die "--passive-only and --active-only are mutually exclusive."
if   [ "$PASSIVE_ONLY" = 1 ]; then MODE=passive
elif [ "$ACTIVE_ONLY" = 1 ];  then MODE=active
fi
if [ -n "${RESUME:-}" ]; then
  [ -n "$MODE" ] && die "--resume runs the active scan for an earlier passive run; leave out --passive-only / --active-only."
  MODE=both
fi
if [ -z "$MODE" ]; then
  if [ "$YES" != 1 ] && { : </dev/tty; } 2>/dev/null; then
    err "Choose a scan mode:"
    err "  1) Passive only        - discovery + scope check, never touches the target"
    err "  2) Passive + Active     - full pipeline: discover, scope-check, then scan (default)"
    err "  3) Active only          - skip discovery/scope-check; scan the seeds + scope directly"
    read -rp "Enter 1, 2 or 3 [2]: " _m </dev/tty
    case "${_m:-2}" in
      1) MODE=passive ;;
      3) MODE=active  ;;
      *) MODE=both    ;;
    esac
  else
    MODE=both
  fi
fi
# The active scan needs a "y" at its prompt (or -y). Without a terminal (cron,
# nohup, ssh host cmd) that can't happen, so say so now rather than after the
# passive scan has run for hours.
if [ "$MODE" != passive ] && [ "$YES" != 1 ] && ! { : </dev/tty; } 2>/dev/null; then
  die "No terminal to confirm the active scan. Re-run with -y, or with --passive-only."
fi
# keep the legacy flag in sync for any downstream check
[ "$MODE" = passive ] && PASSIVE_ONLY=1
err "[*] Scan mode: $MODE"
if [ "$TRUST_SEEDS" = 1 ] && [ "$MODE" = passive ]; then
  err "[*] --trust-seeds has no effect in passive mode (nothing is actively scanned)."
  TRUST_SEEDS=0
fi

OUT="${OUT:-.}"
mkdir -p "$OUT" || die "Could not create output dir: $OUT"
OUT=$(cd "$OUT" && pwd)

# -c "Acme Corp" -> "_Acme_Corp", appended to the report file names
CLIENT_TAG=""
if [ -n "$CLIENT" ]; then
  CLIENT_TAG=$(printf '%s' "$CLIENT" | tr -cs 'A-Za-z0-9' '_' | sed 's/^_*//; s/_*$//')
  [ -n "$CLIENT_TAG" ] && CLIENT_TAG="_$CLIENT_TAG"
fi

# Each run gets its own BBOT folders (01_passive/passive_<RUN_ID>,
# 03_active/active_<RUN_ID>). BBOT appends to an existing output.json, so
# reusing one name would mix runs together. runs.txt records every run.
RUN_ID=$(date +%Y%m%d_%H%M%S)
RUNS_LOG="$OUT/runs.txt"

# --resume: the passive output.json to reuse instead of running discovery again.
RESUME_JSON=""
if [ -n "${RESUME:-}" ]; then
  if [ "$RESUME" = newest ]; then
    _d=$(ls -1d "$OUT"/01_passive/passive_* 2>/dev/null | sort | tail -1)
  else
    _d="$OUT/01_passive/passive_$RESUME"
  fi
  if [ -z "$_d" ] || [ ! -f "$_d/output.json" ]; then
    err "[!] No passive scan to resume${RESUME:+ (${RESUME/newest/newest run})} in $OUT."
    err "    Passive runs here:"
    ls -1d "$OUT"/01_passive/passive_* 2>/dev/null | sed 's#.*/passive_#      #' >&2
    die "Nothing to resume. Check the run ID in runs.txt, or use -o for the right folder."
  fi
  RESUME_JSON="$_d/output.json"
  RESUME_ID=${_d##*/passive_}
fi

# The command that resumes this run later (printed if it stops before the
# active scan): the same arguments, minus any mode flag, plus --resume.
resume_cmd() {
  local a out=() skip=0
  for a in "${ORIG_ARGS[@]}"; do
    if [ "$skip" = 1 ]; then skip=0; [[ $a =~ ^[0-9]{8}_[0-9]{6}$ ]] && continue; fi
    case $a in
      --passive-only|--active-only|-y) continue ;;
      --resume) skip=1; continue ;;
    esac
    out+=("$a")
  done
  local name self
  name=$(basename "${BASH_SOURCE[0]}")
  self="$SELF_DIR/$name"
  [ "$SELF_DIR" = "$PWD" ] && self="./$name"
  printf '%q ' "$self" "${out[@]}"; printf -- '--resume %s' "$1"
}
log_run() {   # log_run STATUS
  {
    echo "$(date '+%Y-%m-%d %H:%M')  run $RUN_ID  mode=$MODE  $1"
    [ -n "$PASSIVE_JSON" ] && echo "    passive: ${PASSIVE_JSON#"$OUT"/}"
    [ -n "$ACTIVE_JSON" ]  && echo "    active : ${ACTIVE_JSON#"$OUT"/}"
    [ -n "$ACTIVE_JSON" ]  && echo "    reopen : ./bscope.sh $RUN_ID"
    [ -n "${RESUME_HINT:-}" ] && echo "    resume : $RESUME_HINT"
    echo ""
  } >> "$RUNS_LOG"
}
PASSIVE_JSON="" ; ACTIVE_JSON=""

# ./bscope.sh reopens the dashboard for any run in this folder, so closing the
# dashboard (or the terminal) loses nothing. Rewritten every run.
cat > "$OUT/bscope.sh" <<EOF
#!/usr/bin/env bash
# Reopen the bscope triage dashboard for a recon.sh run in this folder.
#   ./bscope.sh                   newest active scan
#   ./bscope.sh 20261201_143000   a specific run (run IDs are in runs.txt)
#   ./bscope.sh passive           newest passive scan (DeHashed credentials)
# Anything after that goes to bscope.py, e.g. --port 8080 or --compare FILE.
# Your triage is saved next to each output.json, so it's all still there.
BSCOPE=($(printf '%q ' "${BSCOPE[@]}"))
PORT=$BSCOPE_PORT
EOF
cat >> "$OUT/bscope.sh" <<'EOF'
cd "$(dirname "$0")" || exit 1
newest() { ls -1d $1 2>/dev/null | sort | tail -1; }
SEL=""; if [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; then SEL=$1; shift; fi
case "$SEL" in
  "")      DIR=$(newest '03_active/active_*') ;;
  passive) DIR=$(newest '01_passive/passive_*') ;;
  *)       DIR=$(newest "03_active/active_$SEL"); [ -n "$DIR" ] || DIR=$(newest "01_passive/passive_$SEL") ;;
esac
if [ ! -f "$DIR/output.json" ]; then
  echo "No scan found${SEL:+ for '$SEL'}. Runs in this folder:" >&2
  ls -1d 03_active/active_* 01_passive/passive_* >&2 2>/dev/null
  exit 1
fi
SHOTS=()
for d in "$DIR/gowitness/screenshots" "$DIR/gowitness"; do
  [ -d "$d" ] && { SHOTS=(--shots "$d"); break; }
done
echo "[*] Opening $DIR/output.json on http://127.0.0.1:$PORT (Ctrl-C to stop)" >&2
exec "${BSCOPE[@]}" "$DIR/output.json" "${SHOTS[@]}" --port "$PORT" "$@"
EOF
chmod +x "$OUT/bscope.sh"
# How to call it in messages: ./bscope.sh here, or <dir>/bscope.sh with -o.
if [ "$OUT" = "$PWD" ]; then RELAUNCH=./bscope.sh; else RELAUNCH="$OUT/bscope.sh"; fi

# Expand the scope file to every individual IPv4/IPv6 address it covers, so we
# can later tell which in-scope IPs no discovered hostname points at. Huge
# ranges (e.g. a whole IPv6 /64) are skipped with a note - you can't enumerate
# those host-by-host, so hostname discovery is the only way in for them.
SCOPE_IPS_ALL="$OUT/scope_all_ips.txt"
python3 - "$SCOPE" > "$SCOPE_IPS_ALL" <<'PY'
import sys, ipaddress
MAX = 65536  # don't explode a range bigger than a /16
skipped = []
for line in open(sys.argv[1]):
    line = line.split("#", 1)[0].strip()
    if not line:
        continue
    try:
        if "-" in line and "/" not in line:
            a, b = (ipaddress.ip_address(x.strip()) for x in line.split("-", 1))
            nets = list(ipaddress.summarize_address_range(a, b))
        else:
            nets = [ipaddress.ip_network(line, strict=False)]
    except ValueError:
        continue
    total = sum(n.num_addresses for n in nets)
    if total > MAX:
        skipped.append((line, total)); continue
    for net in nets:
        if net.num_addresses == 1:
            print(net.network_address)
        else:
            for host in net.hosts():
                print(host)
for line, total in skipped:
    print(f"[*] scope entry {line} has {total} addresses - too large to enumerate "
          f"host-by-host; relying on hostname discovery for it.", file=sys.stderr)
PY

# ---------------------------------------------------------------- build seed list
SEEDS="$OUT/seeds.txt"
# Collect into a temp file first: -d may name seeds.txt itself (after you edit
# it), and emptying it up front would wipe the list being read.
for item in "${SEEDS_IN[@]}"; do
  if [ -f "$item" ]; then
    cat "$item"; echo
  else
    echo "$item"
  fi
done > "$SEEDS.new"
# tidy: strip comments/blanks/whitespace, lowercase, dedupe
sed 's/#.*//; s/[[:space:]]//g' "$SEEDS.new" | tr 'A-Z' 'a-z' | awk 'NF && !seen[$0]++' > "$SEEDS.tmp" \
  && mv "$SEEDS.tmp" "$SEEDS"
rm -f "$SEEDS.new"
SEED_COUNT=$(wc -l < "$SEEDS" | tr -d ' ')
[ "$SEED_COUNT" -gt 0 ] || die "No valid seed domains after cleanup."

err "==================================================================="
err " recon.sh - BBOT-only external recon"
echo " Output:   $OUT" >&2
err " Scope:    $SCOPE"
err " Seeds:    $SEED_COUNT domain(s) -> $SEEDS"
err "==================================================================="
err "[*] Review the seed list before the active scan. Anything not clearly"
err "    in your engagement should be removed from $SEEDS now."
err ""

# gcp flag for landlord
LAND_GCP=""; [ "$GCP" = 1 ] && LAND_GCP="--gcp"
LAND_CLIENT=(); [ -n "$CLIENT" ] && LAND_CLIENT=(--client "$CLIENT")
LAND_ASSESSOR=(); [ -n "$ASSESSOR" ] && LAND_ASSESSOR=(--assessor "$ASSESSOR")
# Client-name check: the seeds are the client's domains; -c and --name are
# names a hostname of theirs may contain.
# --azmap adds the brand and tenant names of each seed domain's Microsoft 365
# tenant (a passive lookup on azmap.dev; landlord prints what it found).
LAND_NAMES=(--domain "$SEEDS" --azmap); [ -n "$CLIENT" ] && LAND_NAMES+=(--name "$CLIENT")
for n in ${NAMES[@]+"${NAMES[@]}"}; do LAND_NAMES+=(--name "$n"); done
for n in ${SHORT_NAMES[@]+"${SHORT_NAMES[@]}"}; do LAND_NAMES+=(--short-name "$n"); done

if [ "$MODE" != active ]; then
# ==================================================================
# STEP 1: Passive discovery
# ==================================================================
PASSIVE_DIR="$OUT/01_passive"
if [ -n "$RESUME_JSON" ]; then
err "### STEP 1/4  Passive discovery: reusing run $RESUME_ID (--resume)"
PASSIVE_JSON="$RESUME_JSON"
err "[*] Skipping the passive BBOT scan; using $PASSIVE_JSON"
else
err "### STEP 1/4  Passive discovery (BBOT subdomain-enum + dehashed, passive only)"
# -t scope + seeds: scope is the IPs, seeds are the domains BBOT starts from.
# -rf passive keeps BBOT from touching the client. -em viewdns drops noisy reverse WHOIS.
# -m dehashed searches DeHashed for leaked credentials on the seed domains. It's
# API-only, isn't in the subdomain-enum preset, and is skipped when no key is set.
# scope.report_distance=1: BBOT's scope is the scope file's IPs, so a seed-domain
# subdomain hosted elsewhere (cloud, CDN, SaaS) is one hop outside it, and by
# default BBOT finds it but leaves it out of output.json. Reporting one hop out
# gets those names to landlord. It changes only what is written, not what is
# touched: the passive scan stays passive, and the active scan keeps its own scope.
known_opts scope.report_distance=1; PASSIVE_REPORT=("${KNOWN[@]}")
run_bbot -t "$SCOPE" -s "$SEEDS" \
     -p subdomain-enum "${SECRETS_PRESET[@]}" -m dehashed -rf passive -em viewdns \
     -c dns.brute_threads="$DNS_QPS" "${PASSIVE_REPORT[@]}" "${BBOT_THROTTLE[@]}" \
     -n "passive_$RUN_ID" -o "$PASSIVE_DIR" -y \
  || die "Passive BBOT scan failed."

PASSIVE_JSON="$PASSIVE_DIR/passive_$RUN_ID/output.json"
fi
[ -f "$PASSIVE_JSON" ] || die "Expected BBOT output not found: $PASSIVE_JSON"
# The passive run the active scan can resume from (this one, or the reused one)
PASSIVE_ID=${RESUME_ID:-$RUN_ID}

# Hostnames for landlord, with the BBOT module(s) that reported each one for
# the scope report's Source column:  host <tab> module,module
# Every in-scope name is kept (the ones on scope IPs whose name isn't the
# client's feed the name check). Of the names outside scope, only those under
# a seed domain are kept: the rest are provider names from CNAME chains
# (*.cloudfront.net, *.azureedge.net) and neighbours on shared hosting.
# Seed-domain names BBOT saw only outside scope also go to OUTSIDE_HOSTS.
ALL_HOSTS="$OUT/all_hostnames.txt"
HOST_SOURCES="$OUT/all_hostnames_sources.tsv"
OUTSIDE_HOSTS="$OUT/seed_hostnames_outside_scope.txt"
jq -r 'select(.type=="DNS_NAME") | [.data, (.module // ""), (.scope_distance // 0)] | @tsv' "$PASSIVE_JSON" \
  | awk -F'\t' -v seeds="$SEEDS" -v outside="$OUTSIDE_HOSTS.tmp" '
    BEGIN {
      while ((getline s < seeds) > 0) { sub(/^\*\./, "", s); if (s != "") seed[s] = 1 }
      printf "" > outside
    }
    function under_seed(h,   i) {
      while (h != "") {
        if (h in seed) return 1
        i = index(h, "."); if (i == 0) return 0
        h = substr(h, i + 1)
      }
      return 0
    }
    {
      h = tolower($1); sub(/\.$/, "", h); sub(/^\*\./, "", h)
      if (h == "") next
      if ($3 + 0 > 0) { if (!under_seed(h)) next; far[h] = 1 } else near[h] = 1
      if (!(h in src)) { src[h] = ""; order[++n] = h }
      if ($2 != "" && index("," src[h] ",", "," $2 ",") == 0) src[h] = src[h] (src[h] == "" ? "" : ",") $2
    }
    END {
      for (i = 1; i <= n; i++) {
        print order[i] "\t" src[order[i]]
        if ((order[i] in far) && !(order[i] in near)) print order[i] > outside
      }
    }' \
  | sort > "$HOST_SOURCES"
sort "$OUTSIDE_HOSTS.tmp" > "$OUTSIDE_HOSTS"; rm -f "$OUTSIDE_HOSTS.tmp"
cut -f1 "$HOST_SOURCES" > "$ALL_HOSTS"
HOST_COUNT=$(awk 'NF' "$ALL_HOSTS" | wc -l | tr -d ' ')
err "[+] Discovered $HOST_COUNT unique hostname(s) -> $ALL_HOSTS"
OUTSIDE_COUNT=$(awk 'NF' "$OUTSIDE_HOSTS" | wc -l | tr -d ' ')
if [ "$OUTSIDE_COUNT" -gt 0 ]; then
  err "[!] $OUTSIDE_COUNT hostname(s) under your seed domains are NOT on the scope IPs"
  err "    (usually cloud, CDN or SaaS hosting). They are in the scope report as"
  err "    'Review (cloud)' or 'No' and are not scanned. Confirm ownership and scope"
  err "    with the client before testing them -> $OUTSIDE_HOSTS"
fi
# Leaked credentials (DeHashed). bscope shows them in the passive output.
CRED_COUNT=$(jq -r 'select(.type=="PASSWORD" or .type=="HASHED_PASSWORD" or .type=="USERNAME") | .type' \
  "$PASSIVE_JSON" 2>/dev/null | wc -l | tr -d ' ')
if [ "${CRED_COUNT:-0}" -gt 0 ]; then
  err "[+] Leaked credentials found: $CRED_COUNT -> view with: $RELAUNCH passive"
fi
[ "$HOST_COUNT" -gt 0 ] || die "No hostnames discovered; nothing to check."

# ==================================================================
# STEP 2: Scope verification (landlord.py)
# ==================================================================
err ""
err "### STEP 2/4  Scope verification (landlord.py)"
LAND_JSON="$OUT/scope_check$CLIENT_TAG.json"
LAND_XLSX="$OUT/scope_report$CLIENT_TAG.xlsx"
# shellcheck disable=SC2086
"${LANDLORD[@]}" "$HOST_SOURCES" "$SCOPE" $LAND_GCP \
  --json "$LAND_JSON" --xlsx "$LAND_XLSX" \
  ${LAND_CLIENT[@]+"${LAND_CLIENT[@]}"} ${LAND_ASSESSOR[@]+"${LAND_ASSESSOR[@]}"} "${LAND_NAMES[@]}" \
  || die "landlord.py failed."
err "[+] Scope report: $LAND_XLSX"
err "[+] Classified data: $LAND_JSON"

# Pull the confirmed in-scope hostnames out of landlord's JSON
INSCOPE_HOSTS="$OUT/inscope_hostnames.txt"
python3 - "$LAND_JSON" > "$INSCOPE_HOSTS" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
# A hostname on an in-scope IP whose name isn't the client's (name_verified
# false) is left out: on shared hosting it may be another company's site.
hosts = sorted({r["host"] for r in data.get("results", [])
                if r.get("category") == "scope" and r.get("name_verified") is not False})
print("\n".join(hosts))
PY
INSCOPE_COUNT=$(awk 'NF' "$INSCOPE_HOSTS" | wc -l | tr -d ' ')
err "[+] $INSCOPE_COUNT hostname(s) confirmed in scope -> $INSCOPE_HOSTS"

# In-scope IP, but the hostname matches no -d domain and no client name. Not
# scanned. Confirm each with the client, then add it to -d and rerun with
# --resume. Tab-separated:  host <tab> in-scope IPs <tab> sources
UNVERIFIED_HOSTS="$OUT/name_unverified_hosts.txt"
python3 - "$LAND_JSON" > "$UNVERIFIED_HOSTS" <<'PY'
import json, sys
by_host = {}
for r in json.load(open(sys.argv[1])).get("results", []):
    if r.get("category") == "scope" and r.get("name_verified") is False:
        by_host.setdefault(r["host"], (set(), r.get("sources") or []))[0].add(r["ip"])
for host in sorted(by_host):
    ips, srcs = by_host[host]
    print("%s\t%s\t%s" % (host, ", ".join(sorted(ips)), ",".join(srcs)))
PY
UNVERIFIED_COUNT=$(awk 'NF' "$UNVERIFIED_HOSTS" | wc -l | tr -d ' ')
if [ "$UNVERIFIED_COUNT" -gt 0 ]; then
  err "[!] $UNVERIFIED_COUNT hostname(s) on in-scope IPs don't match the client's domains or name."
  err "    NOT scanned until confirmed (add to -d, rerun with --resume) -> $UNVERIFIED_HOSTS"
fi

# Split hosts: an in-scope hostname that ALSO resolves to IPs outside the scope
# file (often IPv6, a CDN, or a second site). The hostname is scanned, so traffic
# can reach those other IPs. Tab-separated:
#   host <tab> in-scope IPs <tab> other IPs (classification)
SPLIT_HOSTS="$OUT/split_hosts.txt"
python3 - "$LAND_JSON" > "$SPLIT_HOSTS" <<'PY'
import json, sys
labels = {"azure": "Azure", "azure-gov": "Azure Gov", "aws": "AWS", "gcp": "Google Cloud",
          "out": "out of scope"}
by_host = {}
for r in json.load(open(sys.argv[1])).get("results", []):
    by_host.setdefault(r["host"], []).append(r)
for host in sorted(by_host):
    rows = by_host[host]
    ins = [r["ip"] for r in rows if r.get("category") == "scope"]
    other = [r for r in rows if r.get("category") != "scope"]
    if ins and other:
        def desc(r):
            m = (r.get("match") or "").split("/")[0]
            return "%s %s%s" % (r["ip"], labels.get(r["category"], r["category"]), " (%s)" % m if m else "")
        print("%s\t%s\t%s" % (host, ", ".join(ins), ", ".join(desc(r) for r in other)))
PY
SPLIT_COUNT=$(awk 'NF' "$SPLIT_HOSTS" | wc -l | tr -d ' ')
[ "$SPLIT_COUNT" -gt 0 ] && err "[!] $SPLIT_COUNT in-scope hostname(s) also resolve to out-of-scope IPs -> $SPLIT_HOSTS"

# --trust-seeds: the -d domains the client authorized but whose IPs are NOT in
# the scope file. They are added to the active targets as exact hostnames only
# (BBOT --strict-scope keeps their subdomains out). Tab-separated:
#   domain <tab> where it resolves (ip classification, ...)
TRUSTED_EXTRA=""
TRUSTED_COUNT=0
if [ "$TRUST_SEEDS" = 1 ]; then
  TRUSTED_EXTRA="$OUT/trusted_seeds_outside_scope.txt"
  python3 - "$LAND_JSON" "$SEEDS" > "$TRUSTED_EXTRA" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
labels = {"azure": "Azure", "azure-gov": "Azure Gov", "aws": "AWS", "gcp": "Google Cloud",
          "out": "out of scope", "unresolved": "did not resolve"}
by_host = {}
for r in data.get("results", []):
    by_host.setdefault(r.get("host", ""), []).append(r)
for seed in (l.strip() for l in open(sys.argv[2])):
    if not seed:
        continue
    rs = by_host.get(seed, [])
    if any(r.get("category") == "scope" for r in rs):
        continue   # already an in-scope target
    where = []
    for r in rs:
        lbl = labels.get(r.get("category"), r.get("category") or "?")
        m = (r.get("match") or "").split("/")[0]
        where.append(("%s %s" % (r.get("ip") or "", lbl)).strip() + (" (%s)" % m if m and r.get("category") != "out" else ""))
    print("%s\t%s" % (seed, ", ".join(where) or "not checked (BBOT did not report it)"))
PY
  TRUSTED_COUNT=$(awk 'NF' "$TRUSTED_EXTRA" | wc -l | tr -d ' ')
  err "[+] --trust-seeds: $TRUSTED_COUNT seed domain(s) outside the scope IPs will be scanned -> $TRUSTED_EXTRA"
fi

# Out-of-scope but client-related: hosts whose IPs are NOT in scope (out of
# scope, or in a cloud provider's ranges). This is the list to hand the client
# so they can confirm ownership and authorize (or exclude) each one. Written as
# a formatted Excel workbook (with a plain-text IP list alongside).
OOS_XLSX="$OUT/out_of_scope_for_client$CLIENT_TAG.xlsx"
OOS_IPS="$OUT/out_of_scope_ips.txt"
# In-scope IPs that at least one scanned hostname resolves to. Name-unverified
# hostnames don't count: an IP whose only names are unverified is scanned by
# IP, like an IP with no hostname (the IP is authorized, the names aren't).
INSCOPE_IPS_WITH_HOST="$OUT/inscope_ips_with_hostname.txt"
python3 - "$LAND_JSON" > "$INSCOPE_IPS_WITH_HOST" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
ips = sorted({r["ip"] for r in data.get("results", [])
              if r.get("category") == "scope" and r.get("ip")
              and r.get("name_verified") is not False})
print("\n".join(ips))
PY
# In-scope IPs that NO discovered hostname points at. These still get scanned -
# important services often live on bare IPs with no DNS name. Only meaningful
# when the scope was small enough to enumerate (SCOPE_IPS_ALL is non-empty).
NOHOST_IPS="$OUT/inscope_ips_no_hostname.txt"
if [ -s "$SCOPE_IPS_ALL" ]; then
  comm -23 <(sort -u "$SCOPE_IPS_ALL") <(sort -u "$INSCOPE_IPS_WITH_HOST") > "$NOHOST_IPS"
else
  : > "$NOHOST_IPS"
fi
NOHOST_COUNT=$(awk 'NF' "$NOHOST_IPS" | wc -l | tr -d ' ')
err "[+] In-scope IPs with no hostname (scanned anyway): $NOHOST_COUNT -> $NOHOST_IPS"

OOS_COUNT=$(python3 - "$LAND_JSON" "$OOS_XLSX" "$OOS_IPS" "$CLIENT" "$TRUSTED_EXTRA" <<'PY'
import json, sys
land_json, xlsx_path, ips_path, client = sys.argv[1], sys.argv[2], sys.argv[3], (sys.argv[4] if len(sys.argv) > 4 else "")
# Domains the client already authorized (--trust-seeds) aren't asked about again.
trusted = set()
if len(sys.argv) > 5 and sys.argv[5]:
    trusted = {l.split("\t", 1)[0].strip() for l in open(sys.argv[5]) if l.strip()}
data = json.load(open(land_json))
labels = {"azure": "Azure (Public)", "azure-gov": "Azure (Government)",
          "aws": "AWS", "gcp": "Google Cloud", "out": "Out of scope"}
colors = {"Azure (Public)": "0078D4", "Azure (Government)": "004578",
          "AWS": "FF9900", "Google Cloud": "DB4437", "Out of scope": "C62828"}
# In-scope IPs per host: a host listed here that also has an in-scope IP is a
# "split" host - this row is an extra address for a host that is being tested.
in_ips = {}
for r in data.get("results", []):
    if r.get("category") == "scope":
        in_ips.setdefault(r["host"], []).append(r["ip"])
# In-scope IP, but the hostname doesn't look like the client's: ask about it too.
UNVERIFIED = "In-scope IP, name unverified"
colors[UNVERIFIED] = "EF6C00"
rows = {}
for r in data.get("results", []):
    cat = r.get("category")
    if r["host"] in trusted:
        continue
    if cat in labels:
        rows.setdefault((r["host"], r["ip"]), (labels[cat], r.get("match", "")))
    elif cat == "scope" and r.get("name_verified") is False:
        rows.setdefault((r["host"], r["ip"]), (UNVERIFIED, ""))
unverified = {h for (h, _), (lbl, _) in rows.items() if lbl == UNVERIFIED}
def note(h, lbl):
    if lbl == UNVERIFIED:
        return ("This IP is in scope, but the hostname does not match your domains or "
                "name, and other companies' sites can share an IP. Is this hostname yours?")
    if h not in in_ips:
        return ""
    if h in unverified:
        return "Extra address for a hostname on in-scope IP %s that is awaiting your confirmation." \
            % ", ".join(sorted(in_ips[h]))
    return ("Partly in scope: this host is being tested through in-scope IP %s. "
            "Is this extra address yours too?" % ", ".join(sorted(in_ips[h])))
rows = sorted((h, ip, lbl, m, note(h, lbl)) for (h, ip), (lbl, m) in rows.items())

# bare out-of-scope IP list (easy to paste into a ticket)
with open(ips_path, "w") as f:
    f.write("\n".join(sorted({ip for _, ip, lbl, _, _ in rows if lbl == "Out of scope"})) + "\n")

try:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.worksheet.table import Table, TableStyleInfo
    from openpyxl.utils import get_column_letter
except ImportError:
    # openpyxl missing: fall back to a .tsv next to where the xlsx would go
    tsv = xlsx_path[:-5] + ".tsv"
    with open(tsv, "w") as f:
        f.write("hostname\tip_address\tclassification\tprovider_or_service\tnote\n")
        for h, ip, lbl, m, n in rows:
            f.write(f"{h}\t{ip}\t{lbl}\t{m}\t{n}\n")
    print(len(rows)); sys.exit(0)

FONT = "Arial"
wb = Workbook(); ws = wb.active; ws.title = "For Review"
title = Font(name=FONT, bold=True, size=14)
body = Font(name=FONT, size=10)
bold = Font(name=FONT, size=10, bold=True)
hdr_font = Font(name=FONT, bold=True, color="FFFFFF")
hdr_fill = PatternFill("solid", fgColor="1F3864")
wrap = Alignment(wrap_text=True, vertical="top")
thin = Side(style="thin", color="BFBFBF")
box = Border(left=thin, right=thin, top=thin, bottom=thin)
input_fill = PatternFill("solid", fgColor="FFF2CC")

ws["A1"] = (("%s - " % client) if client else "") + "Assets Outside the Agreed Scope"
ws["A1"].font = title
ws["A2"] = ("These hostnames point at your organization but resolve to IP addresses that are "
            "NOT in the agreed testing scope - they are hosted in a cloud provider or elsewhere. "
            "They have NOT been tested. Please confirm which are yours and whether we may test them. "
            "Rows marked 'Partly in scope' are an extra address for a hostname that also has an "
            "address inside the scope. Rows marked 'In-scope IP, name unverified' are on an IP "
            "you gave us, but the hostname does not look like yours.")
ws["A2"].font = body; ws["A2"].alignment = wrap
ws.merge_cells("A2:G2"); ws.row_dimensions[2].height = 60

headers = ["Hostname", "IP Address", "Classification", "Provider / Service",
           "Yours? (Yes/No)", "OK to test? (Yes/No)", "Note"]
hrow = 4
for i, h in enumerate(headers, 1):
    c = ws.cell(row=hrow, column=i, value=h)
    c.font, c.fill, c.border = hdr_font, hdr_fill, box
    c.alignment = Alignment(horizontal="center", wrap_text=True)
for ri, (host, ip, lbl, match, nt) in enumerate(rows, hrow + 1):
    for ci, v in enumerate([host, ip, lbl, match, "", "", nt], 1):
        c = ws.cell(row=ri, column=ci, value=v)
        c.font, c.border, c.alignment = body, box, wrap
    cc = ws.cell(row=ri, column=3)
    cc.fill = PatternFill("solid", fgColor=colors.get(lbl, "C62828"))
    cc.font = Font(name=FONT, color="FFFFFF", bold=True)
    ws.cell(row=ri, column=5).fill = input_fill
    ws.cell(row=ri, column=6).fill = input_fill
last = hrow + len(rows)
if rows:
    t = Table(displayName="OutOfScope", ref="A%d:G%d" % (hrow, last))
    t.tableStyleInfo = TableStyleInfo(name="TableStyleLight1", showRowStripes=True)
    ws.add_table(t)
ws.freeze_panes = "A%d" % (hrow + 1)
for i, w in enumerate([42, 18, 20, 32, 16, 20, 50], 1):
    ws.column_dimensions[get_column_letter(i)].width = w
wb.save(xlsx_path)
print(len(rows))
PY
)
if [ -f "$OOS_XLSX" ]; then
  err "[+] $OOS_COUNT out-of-scope / cloud host(s) for the client -> $OOS_XLSX"
else
  err "[+] $OOS_COUNT out-of-scope / cloud host(s) for the client -> ${OOS_XLSX%.xlsx}.tsv (openpyxl not installed)"
  OOS_XLSX="${OOS_XLSX%.xlsx}.tsv"
fi
err "    (bare out-of-scope IP list -> $OOS_IPS)"

if [ "$MODE" = passive ]; then
  err ""
  err "[*] Passive mode. Stopping after scope verification."
  err "    For the client: $LAND_XLSX (full report)"
  err "                    $OOS_XLSX (out-of-scope / cloud hosts to confirm)"
  RESUME_HINT=$(resume_cmd "$PASSIVE_ID")
  err ""
  err "    To run the active scan later, without repeating discovery:"
  err "      $RESUME_HINT"
  log_run "passive only, $INSCOPE_COUNT host(s) in scope"
  exit 0
fi
fi   # end of passive discovery + scope verification (skipped in active mode)

# Build the active target list.
ACTIVE_TARGETS="$OUT/active_targets.txt"
if [ "$MODE" = active ]; then
  # No discovery / scope-check ran. Targets are your seed domains plus every
  # individually enumerable in-scope IP. BBOT's own scope (the scope file passed
  # as -t) and --strict-scope keep every active module confined to the scope.
  cat "$SEEDS" "$SCOPE_IPS_ALL" 2>/dev/null | awk 'NF && !seen[$0]++' > "$ACTIVE_TARGETS"
else
  # The active scan targets everything in scope: the confirmed hostnames PLUS the
  # bare in-scope IPs no hostname pointed at (so nothing on those IPs is missed).
  # This same list - one entry per host, hostname when there is one else the bare
  # IP, no overlap - is exactly what to feed Nessus/nmap.
  # --trust-seeds adds the client-authorized seed domains outside the scope IPs.
  { cat "$INSCOPE_HOSTS" "$NOHOST_IPS"; [ -z "$TRUSTED_EXTRA" ] || cut -f1 "$TRUSTED_EXTRA"; } \
    | awk 'NF && !seen[$0]++' > "$ACTIVE_TARGETS"
fi
ACTIVE_COUNT=$(wc -l < "$ACTIVE_TARGETS" | tr -d ' ')

if [ "$ACTIVE_COUNT" -eq 0 ]; then
  err ""
  err "[!] Nothing in scope to actively scan. Likely causes:"
  err "    - scope file lists IPs none of the discovered names resolve to, and"
  err "      the range was too large to enumerate host-by-host"
  [ "$MODE" != active ] && err "    - the client's sites are all behind a CDN (see the Azure/AWS tabs" \
                        && err "      of $LAND_XLSX and confirm those ranges with the client)"
  exit 0
fi

# ==================================================================
# STEP 3: Active coverage
# ==================================================================
err ""
if [ "$MODE" = active ]; then
  err "### Active scan for maximum coverage (active-only mode)"
else
  err "### STEP 3/4  Active scan for maximum coverage"
fi
[ "$DEEP" = 1 ] && err "    Profile: DEEP (kitchen-sink: cloud/code/email enum, spider, brute-force, fuzzing)"
err "    Presets: $ACTIVE_PRESETS"
err "    Modules: $ACTIVE_MODULES"
err "    Targets: $ACTIVE_COUNT in-scope target(s) ONLY"
if [ "$MODE" = active ]; then
  err "             (seeds + enumerable in-scope IPs; confined by scope + --strict-scope)"
else
  _trusted=""; [ "${TRUSTED_COUNT:-0}" -gt 0 ] && _trusted=" + $TRUSTED_COUNT trusted seed domain(s)"
  err "             ($INSCOPE_COUNT hostname(s) + $NOHOST_COUNT bare IP(s) with no hostname$_trusted)"
fi
err ""
err "[!] This step sends traffic directly to the targets (port scans, web"
err "    requests, nuclei templates, screenshots)."
if [ "$MODE" = active ]; then
  err "[!] Active-only: passive discovery and the landlord scope-confirmation step"
  err "    were SKIPPED. The scan is confined to your scope file by BBOT"
  err "    --strict-scope; make sure that scope file is correct before proceeding."
else
  err "    Only in-scope targets are included: hostnames landlord confirmed, plus"
  err "    in-scope IPs that no hostname points at (so services on bare IPs aren't missed)."
fi
if [ "${SPLIT_COUNT:-0}" -gt 0 ]; then
  err ""
  err "[!] $SPLIT_COUNT in-scope hostname(s) ALSO resolve to IPs outside your scope file."
  err "    They are scanned by name, so web requests and the port scan can reach"
  err "    those other IPs too:"
  while IFS=$'\t' read -r _h _in _other; do
    [ -n "$_h" ] && err "      $_h  in scope: $_in  |  also: $_other"
  done < "$SPLIT_HOSTS"
  err "    If the client confirms those IPs, add them to $SCOPE. Otherwise remove the"
  err "    hostname from $ACTIVE_TARGETS now to skip it (its in-scope IP is still scanned)."
fi
if [ "$TRUST_SEEDS" = 1 ] && [ "$MODE" = active ]; then
  err "[!] --trust-seeds: your -d domains are added to BBOT's scope as exact hostnames,"
  err "    even where their IPs are outside the scope file."
elif [ "${TRUSTED_COUNT:-0}" -gt 0 ]; then
  err ""
  err "[!] --trust-seeds: these $TRUSTED_COUNT seed domain(s) are NOT on your scope IPs but"
  err "    will be scanned because the client authorized them. If one is hosted by a"
  err "    CDN or cloud provider, the scan also sends traffic to that provider:"
  while IFS=$'\t' read -r _d _w; do
    [ -n "$_d" ] && err "      $_d  ->  $_w"
  done < "$TRUSTED_EXTRA"
  err "    Remove any line from $ACTIVE_TARGETS now to skip it."
fi

# A small machine with no swap (setup declined or failed): the throttle has
# little to work with, so the active scan can still run out of memory.
if [ "$LOW_MEM" = 1 ] && [ "$SWAP_TOTAL_KB" -eq 0 ]; then
  err ""
  err "[!] MEMORY RISK: $(mem_gb "$MEM_TOTAL_KB") GB RAM and no swap. The active scan may still run out"
  err "    of memory. Prepare the machine first: sudo $SELF_DIR/setup_host.sh --user $USER"
fi

if [ "$YES" != 1 ]; then
  if { : </dev/tty; } 2>/dev/null; then
    # BBOT can leave the terminal in an odd mode, and keys pressed (or terminal
    # replies) during the long passive scan sit unread in the input buffer. Reset
    # the terminal and throw that away, or it gets glued onto the answer and a
    # typed "y" reads as "<junk>y".
    stty sane </dev/tty 2>/dev/null
    while IFS= read -r -s -t 0.1 -n 1 _ </dev/tty; do :; done
    while :; do
      read -rp "Proceed with the active scan? [y/N] " go </dev/tty || go=""
      go=$(printf '%s' "$go" | tr -cd '[:alpha:]' | tr 'A-Z' 'a-z')
      case "$go" in
        y|yes) break ;;
        ""|n|no) err "[*] Stopped before active scan. Passive results and scope report are in $OUT."
                 if [ "$MODE" = both ]; then
                   RESUME_HINT=$(resume_cmd "$PASSIVE_ID")
                   err "    To run the active scan later, without repeating discovery:"
                   err "      $RESUME_HINT"
                 fi
                 log_run "stopped before the active scan"; exit 0 ;;
        *) err "    Please type y or n." ;;
      esac
    done
  else
    die "No terminal to confirm the active scan. Re-run with -y to allow it."
  fi
fi

ACTIVE_DIR="$OUT/03_active"
# Active scan. Targets AND seeds are the in-scope hosts + bare in-scope IPs:
# BBOT's own scope control then keeps every active module confined to them.
# subdomain-enum is intentionally NOT re-run here; this pass is about depth on
# known in-scope targets, not discovery.
# ACTIVE_CONFIG tunes the scan quieter/faster (see top of script); empty if
# --no-config-tuning was passed.
# In active-only mode nothing was scope-verified first, so pass the scope FILE as
# BBOT's targets (-t) - it covers CIDRs/ranges that can't be enumerated host-by-
# host - and seed from the target list. --strict-scope then confines every module
# to the scope. In both/passive-derived mode, targets are the confirmed in-scope
# hosts themselves.
# With --trust-seeds in active-only mode, the seed domains join the scope file
# as targets, so --strict-scope lets them through even off the scope IPs.
if [ "$MODE" = active ]; then
  SCAN_SCOPE_T="$SCOPE"
  if [ "$TRUST_SEEDS" = 1 ]; then
    SCAN_SCOPE_T="$OUT/active_scope.txt"
    { cat "$SCOPE"; echo; cat "$SEEDS"; } | awk 'NF' > "$SCAN_SCOPE_T"
  fi
else
  SCAN_SCOPE_T="$ACTIVE_TARGETS"
fi
# -p / -m only when there's something to pass: an empty --active-preset or
# --active-modules would otherwise leave a bare flag that BBOT rejects.
read -ra _presets <<< "$ACTIVE_PRESETS"; read -ra _modules <<< "$ACTIVE_MODULES"
_presets+=("${SECRETS_PRESET[@]}")
P_ARGS=(); [ ${#_presets[@]} -gt 0 ] && P_ARGS=(-p "${_presets[@]}")
M_ARGS=(); [ ${#_modules[@]} -gt 0 ] && M_ARGS=(-m "${_modules[@]}")
run_bbot -t "$SCAN_SCOPE_T" -s "$ACTIVE_TARGETS" \
     "${P_ARGS[@]}" "${M_ARGS[@]}" \
     ${ACTIVE_CONFIG:+-c "${ACTIVE_CONFIG[@]}"} \
     --strict-scope \
     -n "active_$RUN_ID" -o "$ACTIVE_DIR" -y \
  || die "Active BBOT scan failed."

ACTIVE_JSON="$ACTIVE_DIR/active_$RUN_ID/output.json"
[ -f "$ACTIVE_JSON" ] || die "Expected active output not found: $ACTIVE_JSON"
err "[+] Active scan complete -> $ACTIVE_JSON"

# Scan-ready target lists for other tools (Nessus, nmap, etc.).
# Open-port targets BBOT confirmed, as host:port (both modes).
jq -r 'select(.type=="OPEN_TCP_PORT") | .data' "$ACTIVE_JSON" 2>/dev/null \
  | sort -u > "$OUT/open_ports.txt"
# Live web URLs, like httpx output. urls.txt is one URL per line (feed it to
# other tools); urls_detailed.txt adds the status code and page title.
# Wayback-only URL_UNVERIFIED events are left out: they weren't seen live.
jq -r 'select(.type=="URL") | (.data_json // .data) | (if type == "object" then .url else . end) | strings' \
  "$ACTIVE_JSON" 2>/dev/null \
  | sort -u > "$OUT/urls.txt"
# BBOT writes dict-valued event data under "data_json" (plain strings under "data")
jq -r 'select(.type=="HTTP_RESPONSE") | (.data_json // .data) | objects
       | "\(.url) [\(.status_code // "")] [\(.title // "" | gsub("[\r\n]+"; " "))]"' \
  "$ACTIVE_JSON" 2>/dev/null | sort -u > "$OUT/urls_detailed.txt"
err "[+] Live URLs: $(awk 'NF' "$OUT/urls.txt" | wc -l | tr -d ' ') -> $OUT/urls.txt"
# JavaScript endpoints and secrets (jsluice, if installed). Downloads every
# in-scope .js file the scan saw and runs jsluice on it: API endpoints built by
# fetch/XHR/$.ajax calls and string-joined paths, plus secrets. Only in-scope
# hosts are downloaded from or listed; redirects aren't followed, so a script
# that redirects off-site isn't fetched.
JSLUICE=""
if have jsluice; then JSLUICE=jsluice
elif [ -x "$HOME/go/bin/jsluice" ]; then JSLUICE="$HOME/go/bin/jsluice"; fi
JS_ENDPOINTS=""; JS_SECRETS=""
if [ -z "$JSLUICE" ]; then
  err "[*] jsluice not installed: skipping JavaScript endpoint extraction."
  err "    To add it: go install github.com/BishopFox/jsluice/cmd/jsluice@latest"
elif ! have curl; then
  err "[*] curl not found: skipping jsluice (it's needed to download the scripts)."
else
  # Kept with this run's active output, where bscope picks it up (JS Endpoints
  # tab, secrets as findings). The js_*.txt files in $OUT are the latest run's.
  JS_DIR="$ACTIVE_DIR/active_$RUN_ID/jsluice"
  rm -rf "$JS_DIR"; mkdir -p "$JS_DIR/files"
  # In-scope hosts (scope distance 0), from the scan itself.
  jq -r 'select((.scope_distance // 0) == 0) | .host | strings' "$ACTIVE_JSON" 2>/dev/null \
    | tr 'A-Z' 'a-z' | sort -u > "$JS_DIR/inscope_hosts.txt"
  # in_scope_urls: keep lines whose first tab field is a URL on an in-scope host.
  in_scope_urls() {
    awk -F'\t' 'NR==FNR { ok[$0]=1; next }
      { h=tolower($1); sub(/^https?:\/\//, "", h); sub(/[\/?#].*$/, "", h)
        sub(/:[0-9]+$/, "", h); if (h in ok) print }' "$JS_DIR/inscope_hosts.txt" -
  }
  jq -r 'select(.type=="URL" or .type=="URL_UNVERIFIED") | (.data_json // .data)
         | (if type == "object" then .url else . end) | strings' "$ACTIVE_JSON" 2>/dev/null \
    | grep -iE '^https?://[^?#]+\.m?js([?#]|$)' | in_scope_urls | sort -u | head -n 3000 \
    | awk '{ printf "%d\t%s\n", NR, $0 }' > "$JS_DIR/js_urls.tsv"
  JS_COUNT=$(awk 'NF' "$JS_DIR/js_urls.tsv" | wc -l | tr -d ' ')
  err "[*] jsluice: downloading $JS_COUNT in-scope JavaScript file(s)..."
  # 8 downloads at a time, 30 s and 15 MB per file at most.
  export JS_FILES="$JS_DIR/files"
  tr '\t' '\n' < "$JS_DIR/js_urls.tsv" | xargs -r -d '\n' -n 2 -P 8 sh -c \
    'curl -sSkf --max-time 30 --max-filesize 15000000 -A "Mozilla/5.0" -o "$JS_FILES/$0.js" "$1" 2>/dev/null || rm -f "$JS_FILES/$0.js"'
  # Drop HTML error pages served with a 200 at a .js URL.
  for f in "$JS_DIR/files"/*.js; do
    [ -f "$f" ] || continue
    head -c 512 "$f" | tr -d '\r\n\t ' | grep -qiE '^<(!doctype|html|head|body)' && rm -f "$f"
  done
  # One jsluice run per file so relative paths resolve against that script's
  # site, and the source shows as the script's URL, not the local file.
  : > "$JS_DIR/jsluice_urls.jsonl"; : > "$JS_DIR/secrets.jsonl"
  while IFS=$'\t' read -r n u; do
    f="$JS_DIR/files/$n.js"; [ -s "$f" ] || continue
    site=$(printf '%s' "$u" | sed -E 's#^(https?://[^/?#]+).*#\1/#')
    "$JSLUICE" urls -u -R "$site" "$f" 2>/dev/null \
      | jq -c --arg s "$u" '.filename = $s' >> "$JS_DIR/jsluice_urls.jsonl" 2>/dev/null
    "$JSLUICE" secrets "$f" 2>/dev/null \
      | jq -c --arg s "$u" '.filename = $s' >> "$JS_DIR/secrets.jsonl" 2>/dev/null
  done < "$JS_DIR/js_urls.tsv"
  JS_DONE=$(find "$JS_DIR/files" -name '*.js' -size +0 2>/dev/null | wc -l | tr -d ' ')
  # Endpoints on in-scope hosts: plain list for other tools, plus a detailed
  # list with the HTTP method, parameters and the script each came from.
  JS_ENDPOINTS="$OUT/js_endpoints.txt"
  jq -r 'select(.url | test("^https?://")) | [.url, (.method // ""),
           ((.queryParams // []) | join(",")), ((.bodyParams // []) | join(",")), .filename] | @tsv' \
    "$JS_DIR/jsluice_urls.jsonl" 2>/dev/null | in_scope_urls | sort -u > "$JS_DIR/endpoints.tsv"
  cut -f1 "$JS_DIR/endpoints.tsv" | sort -u > "$JS_ENDPOINTS"
  { printf 'URL\tMETHOD\tQUERY_PARAMS\tBODY_PARAMS\tFOUND_IN\n'; cat "$JS_DIR/endpoints.tsv"; } \
    > "$OUT/js_endpoints_detailed.tsv"
  rm -f "$JS_DIR/endpoints.tsv"
  # The same in-scope endpoints as JSON lines, for bscope.
  jq -nc --rawfile ok "$JS_ENDPOINTS" \
    '($ok | split("\n") | map(select(length > 0) | {(.): true}) | add // {}) as $s
     | inputs | select((.url | type) == "string" and $s[.url] == true)' \
    "$JS_DIR/jsluice_urls.jsonl" > "$JS_DIR/endpoints.jsonl" 2>/dev/null
  JS_SECRETS="$OUT/js_secrets.txt"
  jq -r '"[\(.severity // "info")] \(.kind) in \(.filename): \(.data | tostring)"' \
    "$JS_DIR/secrets.jsonl" 2>/dev/null | sort -u > "$JS_SECRETS"
  JS_EP_COUNT=$(awk 'NF' "$JS_ENDPOINTS" | wc -l | tr -d ' ')
  JS_SECRET_COUNT=$(awk 'NF' "$JS_SECRETS" | wc -l | tr -d ' ')
  err "[+] jsluice: $JS_DONE script(s) read, $JS_EP_COUNT in-scope endpoint(s) -> $JS_ENDPOINTS"
  [ "$JS_SECRET_COUNT" -gt 0 ] && err "[!] jsluice: $JS_SECRET_COUNT possible secret(s) in JavaScript -> $JS_SECRETS"
fi
# The complete in-scope IP list = IPs hostnames resolve to + bare in-scope IPs
# with no hostname. Only available when the scope-check step ran (not active-only).
INSCOPE_IPS=""
if [ "$MODE" != active ]; then
  INSCOPE_IPS="$OUT/inscope_ips.txt"
  cat "$INSCOPE_IPS_WITH_HOST" "$NOHOST_IPS" \
    | awk 'NF' | sort -u | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n > "$INSCOPE_IPS"
  err "[+] Scan-ready in-scope IPs (for Nessus/nmap) -> $INSCOPE_IPS"
  err "    ($(awk 'NF' "$INSCOPE_IPS_WITH_HOST" | wc -l | tr -d ' ') with a hostname, $NOHOST_COUNT without)"
fi

# Find the screenshots gowitness produced, if any
SHOTS_DIR=""
for cand in "$ACTIVE_DIR/active_$RUN_ID/gowitness/screenshots" "$ACTIVE_DIR/active_$RUN_ID/gowitness"; do
  [ -d "$cand" ] && { SHOTS_DIR=$cand; break; }
done

# ==================================================================
# STEP 4: Triage dashboard (bscope.py)
# ==================================================================
err ""
if [ "$MODE" = active ]; then
  err "### Triage dashboard (bscope.py)"
else
  err "### STEP 4/4  Triage dashboard (bscope.py)"
fi
VULN_COUNT=$(jq -r 'select(.type=="VULNERABILITY" or .type=="FINDING")' "$ACTIVE_JSON" 2>/dev/null | grep -c '"type"')
err "[+] Active scan surfaced findings/vulnerabilities: ${VULN_COUNT:-0}"

SHOTS_ARG=()
[ -n "$SHOTS_DIR" ] && { SHOTS_ARG=(--shots "$SHOTS_DIR"); err "[+] Screenshots: $SHOTS_DIR"; }

TRUST_NOTE=""
[ -n "$RESUME_JSON" ] && TRUST_NOTE=", resumed from passive run $RESUME_ID"
[ "$TRUST_SEEDS" = 1 ] && [ "$MODE" = active ] && TRUST_NOTE+=", trusted seeds: all $SEED_COUNT"
[ "$TRUST_SEEDS" = 1 ] && [ "$MODE" != active ] && TRUST_NOTE+=", trusted seeds: $TRUSTED_COUNT outside scope IPs"
log_run "$ACTIVE_COUNT target(s), ${VULN_COUNT:-0} finding(s)$TRUST_NOTE"

err ""
err "==================================================================="
echo " Done. Run $RUN_ID. Everything is in: $OUT" >&2
if [ "$MODE" != active ]; then
  err "   FOR THE CLIENT:"
  err "     Scope report (Excel)      : $LAND_XLSX"
  err "     Out-of-scope / cloud hosts: $OOS_XLSX"
  err "     Out-of-scope IPs only     : $OOS_IPS"
  [ "${TRUSTED_COUNT:-0}" -gt 0 ] && err "     Trusted seeds scanned     : $TRUSTED_EXTRA (client-authorized, off the scope IPs)"
  [ "${SPLIT_COUNT:-0}" -gt 0 ]   && err "     Partly in-scope hosts     : $SPLIT_HOSTS (also resolve outside scope)"
  [ "${UNVERIFIED_COUNT:-0}" -gt 0 ] && err "     Name-unverified hosts     : $UNVERIFIED_HOSTS (in-scope IP, confirm the name)"
fi
err "   FOR YOUR SCANNERS (Nessus, nmap...):"
err "     Targets, 1 per host (Nessus): $ACTIVE_TARGETS"
[ -n "$INSCOPE_IPS" ]   && err "     In-scope IPs (ALL)        : $INSCOPE_IPS"
[ "$MODE" != active ]   && err "     In-scope hostnames        : $INSCOPE_HOSTS"
[ "$MODE" != active ]   && err "     In-scope IPs, no hostname : $NOHOST_IPS"
err "     Confirmed open ports      : $OUT/open_ports.txt"
err "     Live URLs (httpx-style)   : $OUT/urls.txt"
err "     URLs + status + title     : $OUT/urls_detailed.txt"
[ -n "$JS_ENDPOINTS" ]  && err "     JavaScript endpoints      : $JS_ENDPOINTS (detail: $OUT/js_endpoints_detailed.tsv)"
[ -n "$JS_SECRETS" ]    && err "     JavaScript secrets        : $JS_SECRETS"
err "   RAW BBOT OUTPUT:"
[ "$MODE" != active ]   && err "     Passive                   : $PASSIVE_JSON"
err "     Active                    : $ACTIVE_JSON"
err "   NEXT:"
err "     Reopen the dashboard any time: $RELAUNCH   (all runs: ${RUNS_LOG})"
if [ -n "$CLIENT" ]; then
  err "     Write the report             : report.py $ACTIVE_JSON --client $(printf '%q' "$CLIENT") -o client_report$CLIENT_TAG.html"
else
  err "     Write the report             : report.py $ACTIVE_JSON -o client_report.html"
fi
err "==================================================================="

if [ "$NO_SERVE" = 1 ]; then
  err ""
  err "[*] --no-serve set. Open the dashboard with: $RELAUNCH"
  exit 0
fi

err ""
err "[*] Launching bscope triage dashboard (Ctrl-C to stop, $RELAUNCH to reopen)..."
# exec replaces this shell, so the EXIT trap won't run: remove the temp
# --secrets file (API keys) now. BBOT is done with it.
[ -n "${SECRETS_TMP:-}" ] && rm -f "$SECRETS_TMP"
exec "${BSCOPE[@]}" "$ACTIVE_JSON" "${SHOTS_ARG[@]}" --port "$BSCOPE_PORT"
