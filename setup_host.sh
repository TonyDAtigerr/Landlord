#!/usr/bin/env bash
# setup_host.sh - one-time preparation of a scanning machine for long recon.sh
# runs. Needs root. recon.sh offers to run it for you (via sudo) the first time
# it sees a machine that isn't ready; you can also run it yourself:
#
#   sudo ./setup_host.sh                  # prepares it for the user who ran sudo
#   sudo ./setup_host.sh --user alice --swap-gb 8
#
# What it does (each step is skipped if it's already in place):
#   1. Swap. On a small machine an active scan (nuclei, headless Chrome) can
#      need more memory than there is. With swap, recon.sh's memory limit slows
#      the scan down instead of the kernel killing it. Adds /swapfile (default
#      4 GB) and makes it permanent in /etc/fstab.
#   2. Linger. Without it, systemd stops all of a user's background processes
#      shortly after their last SSH session ends - including a running scan.
#   3. systemd-oomd. Where it runs, it kills a whole user session under heavy
#      memory pressure - exactly the state a throttled scan is in. If it's
#      active, a drop-in stops it from acting on user sessions.
#
# Run it again any time: it only changes what isn't set up yet.
set -o pipefail

USER_NAME=${SUDO_USER:-}
SWAP_GB=4
while [ $# -gt 0 ]; do
  case $1 in
    --user) USER_NAME=$2; shift 2 ;;
    --swap-gb) SWAP_GB=$2; shift 2 ;;
    -h|--help) sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

say()  { echo "[setup] $*"; }
warn() { echo "[setup] WARNING: $*" >&2; }
[ "$(id -u)" = 0 ] || { echo "setup_host.sh needs root: sudo $0 $*" >&2; exit 1; }
[[ "$SWAP_GB" =~ ^[0-9]+$ ]] && [ "$SWAP_GB" -ge 1 ] || { echo "--swap-gb must be a whole number of GB" >&2; exit 1; }
RC=0

# ---------------------------------------------------------------- 1. swap
SWAP_KB=$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo)
if [ "${SWAP_KB:-0}" -gt 0 ]; then
  say "Swap: already configured ($((SWAP_KB / 1024)) MB). Nothing to do."
else
  SWAPFILE=/swapfile
  FREE_KB=$(df -Pk / | awk 'NR==2 {print $4}')
  NEED_KB=$(( (SWAP_GB + 1) * 1048576 ))   # the swap file plus 1 GB to spare
  if [ -e "$SWAPFILE" ] && ! grep -q "^$SWAPFILE " /proc/swaps; then
    say "Swap: found an existing $SWAPFILE that isn't in use; turning it on."
    chmod 600 "$SWAPFILE" && { swapon "$SWAPFILE" 2>/dev/null || { mkswap "$SWAPFILE" >/dev/null && swapon "$SWAPFILE"; }; } \
      || { warn "could not use the existing $SWAPFILE."; RC=1; }
  elif [ "${FREE_KB:-0}" -lt "$NEED_KB" ]; then
    warn "not enough free disk on / for a ${SWAP_GB} GB swap file ($((FREE_KB / 1048576)) GB free). Try --swap-gb with a smaller number."
    RC=1
  else
    say "Swap: creating a ${SWAP_GB} GB swap file at $SWAPFILE..."
    if { fallocate -l "${SWAP_GB}G" "$SWAPFILE" 2>/dev/null \
         || dd if=/dev/zero of="$SWAPFILE" bs=1M count=$((SWAP_GB * 1024)) status=none; } \
       && chmod 600 "$SWAPFILE" && mkswap "$SWAPFILE" >/dev/null && swapon "$SWAPFILE"; then
      say "Swap: ${SWAP_GB} GB swap is on."
    else
      warn "creating the swap file failed."; rm -f "$SWAPFILE"; RC=1
    fi
  fi
  # Keep it across reboots.
  if grep -q "^$SWAPFILE " /proc/swaps && ! grep -qE "^[[:space:]]*${SWAPFILE}[[:space:]]" /etc/fstab; then
    echo "$SWAPFILE none swap sw 0 0" >> /etc/fstab && say "Swap: added to /etc/fstab so it survives a reboot."
  fi
fi

# ---------------------------------------------------------------- 2. linger
if [ -z "$USER_NAME" ] || [ "$USER_NAME" = root ]; then
  warn "no user given (run it with sudo from your own account, or pass --user NAME); skipping linger."
elif [ "$(loginctl show-user "$USER_NAME" -p Linger --value 2>/dev/null)" = yes ]; then
  say "Linger: already on for $USER_NAME. Nothing to do."
elif loginctl enable-linger "$USER_NAME"; then
  say "Linger: on for $USER_NAME. Scans keep running after you log out or lose the connection."
else
  warn "could not enable linger for $USER_NAME."; RC=1
fi

# ---------------------------------------------------------------- 3. systemd-oomd
DROPIN=/etc/systemd/system/user@.service.d/zz-recon-no-oomd.conf
if systemctl is-active --quiet systemd-oomd 2>/dev/null; then
  if [ -f "$DROPIN" ]; then
    say "systemd-oomd: already told to leave user sessions alone. Nothing to do."
  else
    mkdir -p "$(dirname "$DROPIN")" && cat > "$DROPIN" <<'EOF'
# Added by recon's setup_host.sh: don't let systemd-oomd kill a whole user
# session because a long scan is running under memory pressure. recon.sh
# throttles the scan itself; swap and the kernel OOM killer remain the backstop.
[Service]
ManagedOOMMemoryPressure=auto
ManagedOOMSwap=auto
EOF
    systemctl daemon-reload && say "systemd-oomd: it no longer kills user sessions under memory pressure ($DROPIN)." \
      || { warn "systemctl daemon-reload failed."; RC=1; }
  fi
else
  say "systemd-oomd: not running. Nothing to do."
fi

[ "$RC" = 0 ] && say "Done. This machine is ready for long scans." || warn "Finished with problems (see above)."
exit "$RC"
