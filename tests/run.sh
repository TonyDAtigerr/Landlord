#!/usr/bin/env bash
# Offline test suite for the toolkit. Runs:
#   1. lint        ruff + shellcheck, when installed
#   2. unit        python unittest (tests/test_*.py)
#   3. e2e         full recon.sh runs against a stand-in BBOT (tests/e2e.sh)
#   4. gui         dashboard in headless Chromium, when $CHROME_BIN is set
# Nothing touches the network except localhost.
#
#   tests/run.sh            everything available
#   KEEP=1 tests/run.sh     keep the work folder for a look afterwards
#   PYTHON=/path/python tests/run.sh    use that Python (needs requirements.txt)
set -u
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export RECON_ROOT="$ROOT"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/recon-tests.XXXXXX")
export WORK
[ "${KEEP:-0}" = 1 ] && echo "work folder: $WORK" || trap 'rm -rf "$WORK"' EXIT

# python3 on PATH, pointing at $PYTHON (recon.sh calls python3 by name)
PY=${PYTHON:-python3}
"$PY" -c 'import sys' >/dev/null 2>&1 || PY=python
"$PY" -c 'import sys' >/dev/null 2>&1 || { echo "No working Python found (set PYTHON=...)"; exit 1; }
PY=$(command -v "$PY")
mkdir -p "$WORK/bin"
printf '#!/usr/bin/env bash\nexec "%s" "$@"\n' "$PY" > "$WORK/bin/python3"
cp "$ROOT/tests/fakes/bbot" "$ROOT/tests/fakes/landlord.py" "$WORK/bin/"
chmod +x "$WORK/bin/"*
export PATH="$WORK/bin:$PATH"
export RECON_NO_TMUX=1
# landlord's azmap.dev lookup: a closed local port, so the tests stay offline.
# Scenarios that need answers point it at a local server instead.
export LANDLORD_AZMAP_URL="http://127.0.0.1:9/{domain}"

FAILS=()
section() { echo; echo "== $1"; }

section "lint"
if command -v ruff >/dev/null 2>&1; then
  ruff check --select E9,F,PLE --target-version py37 "$ROOT"/*.py "$ROOT"/tests/*.py || FAILS+=(ruff)
else echo "  ruff not installed: skipped"; fi
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning "$ROOT/recon.sh" "$ROOT/setup_host.sh" "$ROOT/tests/run.sh" "$ROOT/tests/e2e.sh" \
    "$ROOT/tests/fakes/bbot" "$ROOT/tests/fakes/jsluice" && echo "  shellcheck: clean" || FAILS+=(shellcheck)
else echo "  shellcheck not installed: skipped"; fi
for f in "$ROOT/recon.sh" "$ROOT/setup_host.sh"; do bash -n "$f" || FAILS+=("bash -n $f"); done

section "unit"
(cd "$ROOT" && python3 -m unittest discover -s tests -p 'test_*.py') || FAILS+=(unit)

section "e2e"
bash "$ROOT/tests/e2e.sh" || FAILS+=(e2e)

section "gui"
if [ -n "${CHROME_BIN:-}" ] && command -v node >/dev/null 2>&1 && [ -s "$WORK/jsluice_run.txt" ]; then
  GUI_PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
  python3 "$ROOT/bscope.py" "$(cat "$WORK/jsluice_run.txt")" --port "$GUI_PORT" >"$WORK/bscope_gui.log" 2>&1 &
  BPID=$!
  for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$GUI_PORT/" && break; sleep 0.2; done
  node "$ROOT/tests/gui_test.mjs" "http://127.0.0.1:$GUI_PORT/" "$WORK/chrome" "${GUI_SHOTS:-}" || FAILS+=(gui)
  kill "$BPID" 2>/dev/null; wait "$BPID" 2>/dev/null
else
  echo "  skipped (set CHROME_BIN to a Chromium binary and install Node 22+)"
fi

echo
if [ ${#FAILS[@]} -eq 0 ]; then
  echo "ALL TESTS PASSED"
else
  echo "FAILED: ${FAILS[*]}"
  exit 1
fi
