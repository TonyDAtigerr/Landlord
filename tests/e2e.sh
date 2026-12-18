#!/usr/bin/env bash
# End-to-end scenarios for recon.sh, run offline against the stand-ins in
# tests/fakes. Called by tests/run.sh, which sets RECON_ROOT, WORK and PATH.
# Each scenario runs recon.sh in its own folder and checks files and output.
set -u
: "${RECON_ROOT:?}" "${WORK:?}"
RECON="$RECON_ROOT/recon.sh"
PASS=0; FAIL=0; FAILED=()

ok()   { PASS=$((PASS+1)); printf '    ok    %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); FAILED+=("$CUR: $1"); printf '    FAIL  %s\n' "$1"; }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
has()   { grep -qF -- "$2" "$1"; }          # has FILE TEXT
hasnt() { ! grep -qF -- "$2" "$1"; }
lines() { [ "$(awk 'NF' "$1" | wc -l | tr -d ' ')" = "$2" ]; }
scenario() { CUR=$1; echo "  - $1"; D="$WORK/e2e/$2"; rm -rf "$D"; mkdir -p "$D"; cd "$D" || exit 1
  printf '127.0.0.1\n10.0.0.5\n' > scope_ips.txt; printf 'localhost\n' > domains.txt
  export BBOT_LOG="$D/bbot_calls.log"; : > "$BBOT_LOG"; }
recon() { bash "$RECON" "$@" </dev/null > out.log 2>&1; echo $? > rc; }
rc_is() { [ "$(cat rc)" = "$1" ]; }
newest() { ls -1d "$1"_* 2>/dev/null | sort | tail -1; }

# ------------------------------------------------------------------ scenarios
scenario "passive + active (-y)" both
recon -s scope_ips.txt -d domains.txt -c "Smoke Client" -a "Tester" -y --no-serve --no-tmux
check "exits 0" rc_is 0
check "BBOT ran passive then active" lines bbot_calls.log 2
check "scope report written, named for the client" test -s scope_report_Smoke_Client.xlsx
check "out-of-scope workbook written, named for the client" test -s out_of_scope_for_client_Smoke_Client.xlsx
check "hostname sources recorded" has all_hostnames_sources.tsv "8.8.8.8	crt"
check "seed hostname passes the name check" lines name_unverified_hosts.txt 0
check "localhost confirmed in scope" has inscope_hostnames.txt localhost
check "8.8.8.8 listed out of scope" has out_of_scope_ips.txt 8.8.8.8
check "active targets: hostname + bare in-scope IP" has active_targets.txt 10.0.0.5
check "urls.txt has all 3 live URLs (string and dict forms)" lines urls.txt 3
check "urls_detailed.txt has status + title" has urls_detailed.txt "[200] [Portal]"
check "open_ports.txt" has open_ports.txt "localhost:443"
check "runs.txt records the run" has runs.txt "mode=both"
check "bscope.sh written" test -x bscope.sh
check "summary printed" has out.log "Done. Run"
check "active scan used --strict-scope" has bbot_calls.log "--strict-scope"
check "jsluice missing -> skipped with a hint" has out.log "jsluice not installed"
check "passive scan reports one hop outside scope" has bbot_calls.log "scope.report_distance=1"
check "out-of-scope name under no seed domain dropped" hasnt all_hostnames.txt "app.acmecorp.example"
check "provider name dropped" hasnt all_hostnames.txt "edge.cdnprovider.example"
check "no outside-scope warning without such names" hasnt out.log "NOT on the scope IPs"

check "azmap unreachable: the run carries on" has out.log "lookup failed"

scenario "seed-domain names outside the scope IPs" outside
printf 'localhost\nacmecorp.example\n' > domains.txt
# A local stand-in for azmap.dev: every domain is in one Microsoft 365 tenant.
mkdir -p azmap
echo '{"tenant_id":"00000000-0000-0000-0000-000000000001","tenant_name":"acmeholdings","brand_name":"Acme Holdings","domain":"acmecorp.example","related_count":1}' > azmap/tenant.json
AZPORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
(cd azmap && exec python3 -m http.server "$AZPORT" --bind 127.0.0.1 >/dev/null 2>&1) &
AZPID=$!
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$AZPORT/tenant.json" && break; sleep 0.1; done
LANDLORD_AZMAP_URL="http://127.0.0.1:$AZPORT/tenant.json?domain={domain}" \
  recon -s scope_ips.txt -d domains.txt -c "Acme Widget Corporation" --short-name AWX \
  -y --no-serve --no-tmux --passive-only
kill "$AZPID" 2>/dev/null; wait "$AZPID" 2>/dev/null
check "exits 0" rc_is 0
check "azmap brand shown" has out.log "brand: Acme Holdings"
check "azmap names feed the name check" has out.log "azmap brand 'Acme Holdings'"
check "your -c name still used" has out.log "name 'Acme Widget Corporation'"
check "--short-name reaches landlord" has out.log "short name 'AWX'"
check "long-name variants built" has out.log "name 'Acme Widget Corporation' without generic words"
check "seed-domain name outside scope goes to landlord" has all_hostnames.txt "app.acmecorp.example"
check "its source is kept" has all_hostnames_sources.tsv "app.acmecorp.example	crt"
check "provider name still dropped" hasnt all_hostnames.txt "edge.cdnprovider.example"
check "in-scope names still kept" has all_hostnames.txt "localhost"
check "outside-scope list written" lines seed_hostnames_outside_scope.txt 1
check "outside-scope warning printed" has out.log "1 hostname(s) under your seed domains are NOT on the scope IPs"
check "not an active target" hasnt inscope_hostnames.txt "app.acmecorp.example"

scenario "passive only, then --resume" resume
recon -s scope_ips.txt -d domains.txt -c "Acme Corp" --passive-only --no-serve --no-tmux
check "passive-only exits 0" rc_is 0
check "no active scan" test ! -d 03_active
check "prints the resume command" has out.log "--resume"
check "runs.txt keeps the resume command" has runs.txt "resume :"
hint=$(grep -A1 "To run the active scan later" out.log | tail -1 | sed 's/^ *//')
check "resume command keeps the client name quoted" has out.log 'Acme\ Corp'
passive_before=$(newest 01_passive/passive)
eval "bash ${hint/recon.sh /recon.sh -y }" </dev/null > out.log 2>&1; echo $? > rc
check "resume exits 0" rc_is 0
check "resume ran only the active BBOT scan" lines bbot_calls.log 2
check "resume reused the passive run" has out.log "reusing run ${passive_before##*passive_}"
check "resume skipped passive discovery" has out.log "Skipping the passive BBOT scan"
check "active output written" test -f "$(newest 03_active/active)/output.json"
check "runs.txt notes the resumed run" has runs.txt "resumed from passive run"
recon -s scope_ips.txt -d domains.txt -y --no-serve --no-tmux --resume 20990101_000000
check "unknown run ID is refused" rc_is 1
recon -s scope_ips.txt -d domains.txt -y --no-serve --no-tmux --resume --active-only
check "--resume with --active-only is refused" has out.log "leave out --passive-only / --active-only"
recon -s scope_ips.txt -y --no-serve --no-tmux --resume
check "--resume without -d is refused" has out.log "needs the same -s and -d"

scenario "active only + --trust-seeds + --light" active
recon -s scope_ips.txt -d domains.txt -y --no-serve --no-tmux --active-only --trust-seeds --light
check "exits 0" rc_is 0
check "BBOT ran once (active only)" lines bbot_calls.log 1
check "trusted seed added to BBOT's scope" has active_scope.txt localhost
check "--light passes nuclei exclude_severity" has bbot_calls.log "modules.nuclei.exclude_severity=info"
check "runs.txt notes trusted seeds" has runs.txt "trusted seeds"

scenario "no terminal and no -y" notty
recon -s scope_ips.txt -d domains.txt --no-serve --no-tmux
check "stops with an error" rc_is 1
check "explains -y / --passive-only" has out.log "Re-run with -y"
check "stops before any BBOT scan" lines bbot_calls.log 0
recon -s scope_ips.txt -d domains.txt --no-serve --no-tmux --passive-only
check "passive-only still runs without a terminal" rc_is 0

scenario "-d seeds.txt keeps its own content" seedsfile
printf 'localhost\n# a comment\n' > seeds.txt
recon -s scope_ips.txt -d seeds.txt -y --no-serve --no-tmux --passive-only
check "exits 0" rc_is 0
check "seeds.txt still has the domain" has seeds.txt localhost

scenario "empty --active-preset" emptypreset
recon -s scope_ips.txt -d domains.txt -y --no-serve --no-tmux --active-only --active-preset ""
check "exits 0" rc_is 0
check "no bare -p left for BBOT" hasnt bbot_calls.log " -p -m"
check "modules still passed" has bbot_calls.log "-m portscan"

scenario "IPv6 scope entries survive" ipv6
printf '127.0.0.1\n2001:db8::1\n2001:db8::2\n' > scope_ips.txt
recon -s scope_ips.txt -d domains.txt -y --no-serve --no-tmux
check "exits 0" rc_is 0
check "first IPv6 address kept" has inscope_ips.txt "2001:db8::1"
check "second IPv6 address kept" has inscope_ips.txt "2001:db8::2"

scenario "install path with a space" spaced
mkdir -p "$WORK/My Tools"
cp "$RECON_ROOT"/recon.sh "$RECON_ROOT"/bscope.py "$RECON_ROOT"/report.py "$RECON_ROOT"/setup_host.sh "$WORK/My Tools/"
RECON_SAVE=$RECON; RECON="$WORK/My Tools/recon.sh"
recon -s scope_ips.txt -d domains.txt -y --no-serve --no-tmux --active-only
RECON=$RECON_SAVE
check "exits 0" rc_is 0
check "bscope.sh quotes the path" has bscope.sh 'My\ Tools/bscope.py'
check "bscope.sh starts bscope" bash -c 'bash bscope.sh --help | grep -q usage'

scenario "jsluice step" jsluice
mkdir -p www/static
echo 'fetch("/api/v1/users",{method:"POST"})' > www/static/app.js
cp www/static/app.js www/static/vendor.js
JSPORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
(cd www && exec python3 -m http.server "$JSPORT" --bind 127.0.0.1 >/dev/null 2>&1) &
JSPID=$!
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$JSPORT/" && break; sleep 0.1; done
mkdir -p jbin; cp "$RECON_ROOT/tests/fakes/jsluice" jbin/; chmod +x jbin/jsluice
PATH="$D/jbin:$PATH" FAKE_JS_BASE="http://127.0.0.1:$JSPORT" \
  recon -s scope_ips.txt -d domains.txt -y --no-serve --no-tmux --active-only
kill "$JSPID" 2>/dev/null; wait "$JSPID" 2>/dev/null
RUNDIR=$(newest 03_active/active)
check "exits 0" rc_is 0
check "in-scope endpoint found" has js_endpoints.txt "http://127.0.0.1:$JSPORT/api/v1/users"
check "third-party URL filtered out" hasnt js_endpoints.txt "google-analytics"
check "detailed TSV has method + params" has js_endpoints_detailed.tsv "POST"
check "secrets listed" has js_secrets.txt "AWSAccessKey"
check "results saved next to the run's output.json" test -s "$RUNDIR/jsluice/endpoints.jsonl"
check "third-party script not downloaded" hasnt "$RUNDIR/jsluice/js_urls.tsv" "thirdparty"
check "missing (404) script skipped" test "$(ls "$RUNDIR/jsluice/files" | wc -l | tr -d ' ')" = 2
echo "$D/$RUNDIR/output.json" > "$WORK/jsluice_run.txt"    # for the GUI test

scenario "bad arguments" args
recon --bogus
check "unknown option refused" has out.log "Unknown option: --bogus"
recon -s /nonexistent.txt -d x.com
check "missing scope file refused" has out.log "Scope file not found"
bash "$RECON" --help > out.log 2>&1
check "--help works" has out.log "--resume"

# ------------------------------------------------------------------ result
echo
echo "  e2e: $PASS passed, $FAIL failed"
for f in "${FAILED[@]}"; do echo "    failed: $f"; done
[ "$FAIL" = 0 ]
