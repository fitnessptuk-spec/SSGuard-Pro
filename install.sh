#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────
#  SSGuard Pro – installer
#
#  ./install.sh              system-wide install (asks for sudo)
#  ./install.sh --user       install into ~/.local (no root needed)
#  ./install.sh --service    + systemd service (system-wide mode only)
#  ./install.sh --uninstall  uninstall (config and data are kept)
# ─────────────────────────────────────────────────────────────────
set -euo pipefail

MODE="system"
ACTION="install"
SERVICE=0

usage() { sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

for arg in "$@"; do
  case "$arg" in
    --user)      MODE="user" ;;
    --service)   SERVICE=1 ;;
    --uninstall) ACTION="uninstall" ;;
    -h|--help)   usage; exit 0 ;;
    *) echo "Unknown option: $arg"; usage; exit 1 ;;
  esac
done

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$MODE" = "user" ]; then
  LIB="$HOME/.local/lib/ssguard-pro"
  BIN="$HOME/.local/bin"
  CONF_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/ssguard-pro"
  SUDO=""
else
  LIB="/usr/local/lib/ssguard-pro"
  BIN="/usr/local/bin"
  CONF_DIR="/etc/ssguard-pro"
  SUDO=""
  [ "$(id -u)" -ne 0 ] && SUDO="sudo"
fi

# Swap two paths in one atomic rename (renameat2 RENAME_EXCHANGE): at every moment
# both names point at a complete package. Uses mv --exchange (coreutils >= 9.5) or,
# failing that, the same syscall through python3. Returns 1 – having changed
# nothing – when neither works (old kernel or a file system without the flag).
exchange_paths() {
  $SUDO mv --exchange -T "$1" "$2" 2>/dev/null && return 0
  $SUDO python3 -I -c '
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
fn = getattr(libc, "renameat2", None)
if fn is None:
    sys.exit("renameat2 is not available in this C library")
AT_FDCWD, RENAME_EXCHANGE = -100, 2
if fn(AT_FDCWD, os.fsencode(sys.argv[1]), AT_FDCWD, os.fsencode(sys.argv[2]), RENAME_EXCHANGE) != 0:
    sys.exit("renameat2(RENAME_EXCHANGE): " + os.strerror(ctypes.get_errno()))
' "$1" "$2"
}

# Copy the package next to the live one, check it, then swap it in with one atomic
# exchange. The live package is never moved away first: if the exchange is not
# possible the install stops and the installed version keeps running. The version
# that was replaced stays in $LIB/ssguard_pro.prev for rollback_package.
install_package() {
  local stage="$LIB/.ssguard-pro.new.$$"
  # leftovers of an interrupted run are never the live package
  $SUDO rm -rf "$LIB"/.ssguard-pro.new.*
  # shellcheck disable=SC2064  # expand now: $stage is local
  trap "$SUDO rm -rf '$stage'" EXIT
  $SUDO cp -r "$REPO/ssguard_pro" "$stage"
  $SUDO find "$stage" -type d -name '__pycache__' -prune -exec rm -rf {} +
  # refuse a copy that is incomplete or does not compile
  if [ ! -f "$stage/__init__.py" ] || [ ! -f "$stage/cli.py" ] || ! python3 -I -c '
import pathlib, sys
for p in pathlib.Path(sys.argv[1]).rglob("*.py"):
    compile(p.read_bytes(), str(p), "exec")
' "$stage"; then
    echo "[✗] the new package failed its check – the installed version was not touched" >&2
    exit 1
  fi
  $SUDO chmod -R u=rwX,go=rX "$stage"
  if [ ! -e "$LIB/ssguard_pro" ]; then
    # first install: nothing is live yet, a plain rename is enough
    $SUDO mv -T "$stage" "$LIB/ssguard_pro"
    trap - EXIT
  else
    if ! exchange_paths "$stage" "$LIB/ssguard_pro"; then
      echo "[✗] cannot swap the package in atomically (needs renameat2 with RENAME_EXCHANGE:" >&2
      echo "    Linux >= 3.15 and a file system that supports it) – the installed version" >&2
      echo "    was not touched and keeps running" >&2
      exit 1
    fi
    # $stage now holds the previous version: keep it, it is the rollback copy
    trap - EXIT
    $SUDO rm -rf "$LIB/ssguard_pro.prev"
    $SUDO mv -T "$stage" "$LIB/ssguard_pro.prev"
  fi

  # launcher: write beside it, then rename over it
  $SUDO install -m 0755 "$REPO/bin/ssguard-pro" "$BIN/.ssguard-pro.new.$$"
  $SUDO mv -f "$BIN/.ssguard-pro.new.$$" "$BIN/ssguard-pro"
}

# Put the previous version back with the same atomic exchange, so the live name
# always holds a complete package; only then delete the version that failed.
rollback_package() {
  [ -d "$LIB/ssguard_pro.prev" ] || return 1
  exchange_paths "$LIB/ssguard_pro.prev" "$LIB/ssguard_pro" || return 1
  # ssguard_pro.prev now holds the version that failed to start
  $SUDO rm -rf "$LIB/ssguard_pro.prev"
}

# restart the service; if the new version does not come up, put the old one back
restart_service_checked() {
  $SUDO systemctl restart ssguard-pro.service || true
  sleep 3
  if systemctl is-active --quiet ssguard-pro.service; then
    return 0
  fi
  echo "[✗] ssguard-pro.service did not start with the new version" >&2
  if rollback_package; then
    $SUDO systemctl restart ssguard-pro.service || true
    echo "[i] rolled back to the previous package – see: journalctl -u ssguard-pro -n 50" >&2
  else
    echo "[✗] could not roll back atomically – the new version was left in place" >&2
    echo "    see: journalctl -u ssguard-pro -n 50" >&2
  fi
  exit 1
}

# the service's state.json is readable only by this group
ensure_group() {
  if ! getent group ssguard-pro >/dev/null; then
    $SUDO groupadd --system ssguard-pro
    echo "[✓] created the 'ssguard-pro' group (it may read /run/ssguard-pro/state.json)"
  fi
  local who="${SUDO_USER:-}"
  [ -z "$who" ] && [ "$(id -u)" -ne 0 ] && who="$(id -un)"
  if [ -n "$who" ] && [ "$who" != "root" ] && ! id -nG "$who" | tr ' ' '\n' | grep -qx ssguard-pro; then
    $SUDO gpasswd -a "$who" ssguard-pro >/dev/null
    echo "[✓] added $who to the 'ssguard-pro' group – log out and back in for the bar widget to see the service"
  fi
}

install_all() {
  $SUDO mkdir -p "$LIB" "$BIN"
  install_package

  # firewall rules: the system essentials (DNS, NTP, DHCP) – never overwrites edits
  $SUDO mkdir -p "$CONF_DIR/rules.d"
  if [ ! -f "$CONF_DIR/rules.d/00-system.json" ]; then
    $SUDO install -m 0644 "$REPO/config/rules.d/00-system.json" "$CONF_DIR/rules.d/00-system.json"
  fi

  if [ ! -f "$CONF_DIR/ssguard-pro.conf" ]; then
    $SUDO mkdir -p "$CONF_DIR"
    $SUDO install -m 0644 "$REPO/config/ssguard-pro.conf.example" "$CONF_DIR/ssguard-pro.conf"
    echo "[i] created config: $CONF_DIR/ssguard-pro.conf (adjust the whitelist!)"
  fi

  echo "[✓] installed: $BIN/ssguard-pro"

  # an installed service still runs the previous version until it restarts;
  # refresh its unit too, so hardening changes reach upgrades without --service
  if [ "$MODE" = "system" ] && [ "$SERVICE" != "1" ] && [ -f /etc/systemd/system/ssguard-pro.service ]; then
    ensure_group
    $SUDO install -m 0644 "$REPO/packaging/ssguard-pro.service" /etc/systemd/system/ssguard-pro.service
    $SUDO systemctl daemon-reload
    if systemctl is-active --quiet ssguard-pro.service 2>/dev/null; then
      restart_service_checked
      echo "[✓] restarted the running ssguard-pro service so it uses the new version"
    fi
  fi
  if [ "$SERVICE" = "1" ]; then
    if [ "$MODE" = "user" ]; then
      echo "[!] --service only works for a system-wide install – skipping"
    else
      install_service
    fi
  fi
  echo
  echo "Run:  ssguard-pro"
  echo "Full view (processes of all users):  sudo ssguard-pro"
}

# SSGuard Pro does everything the plain SSGuard service does; running both would
# watch the same sockets twice and, once the firewall lands, fight over decisions
retire_plain_ssguard() {
  if systemctl is-enabled --quiet ssguard.service 2>/dev/null || systemctl is-active --quiet ssguard.service 2>/dev/null; then
    $SUDO systemctl disable --now ssguard.service
    echo "[i] stopped and disabled the plain ssguard service – SSGuard Pro replaces it"
    echo "    (it stays installed; bring it back with: sudo systemctl enable --now ssguard)"
  fi
}

# kernel modules the firewall needs; the service's sandbox cannot load modules itself
load_firewall_modules() {
  printf '%s\n' "# SSGuard Pro firewall" nfnetlink_queue nft_queue nft_socket nfnetlink_log nft_log \
    | $SUDO tee /etc/modules-load.d/ssguard-pro.conf >/dev/null
  $SUDO modprobe -a nfnetlink_queue nft_queue nft_socket nfnetlink_log nft_log 2>/dev/null \
    || echo "[!] could not load the firewall's kernel modules – [firewall] mode stays unavailable"
}

install_service() {
  ensure_group
  retire_plain_ssguard
  load_firewall_modules
  $SUDO install -m 0644 "$REPO/packaging/ssguard-pro.service" /etc/systemd/system/ssguard-pro.service
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable ssguard-pro.service
  # restart, not just start: a service that is already running keeps the old code otherwise
  restart_service_checked
  echo "[✓] systemd service (re)started – watch it with: journalctl -u ssguard-pro -f"

  # offline IP location databases (DB-IP Lite), refreshed monthly
  $SUDO install -m 0644 "$REPO/packaging/ssguard-pro-geo-update.service" /etc/systemd/system/ssguard-pro-geo-update.service
  $SUDO install -m 0644 "$REPO/packaging/ssguard-pro-geo-update.timer" /etc/systemd/system/ssguard-pro-geo-update.timer
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable --now ssguard-pro-geo-update.timer
  if [ ! -f /var/lib/ssguard-pro/geo/dbip-asn-lite.mmdb ]; then
    # first download (~65 MB) in the background; SSGuard Pro shows locations once it lands
    $SUDO systemctl start --no-block ssguard-pro-geo-update.service
    echo "[i] downloading the IP location databases in the background (~65 MB)"
    echo "    progress: journalctl -u ssguard-pro-geo-update -f"
  fi
}

uninstall_all() {
  if [ -f /etc/systemd/system/ssguard-pro.service ]; then
    $SUDO systemctl disable --now ssguard-pro.service 2>/dev/null || true
    $SUDO rm -f /etc/systemd/system/ssguard-pro.service
  fi
  if [ -f /etc/systemd/system/ssguard-pro-geo-update.timer ]; then
    $SUDO systemctl disable --now ssguard-pro-geo-update.timer 2>/dev/null || true
    $SUDO rm -f /etc/systemd/system/ssguard-pro-geo-update.timer /etc/systemd/system/ssguard-pro-geo-update.service
  fi
  $SUDO systemctl daemon-reload 2>/dev/null || true
  $SUDO nft delete table inet ssguard_pro 2>/dev/null || true
  $SUDO rm -f /etc/modules-load.d/ssguard-pro.conf
  $SUDO rm -rf "$LIB"
  $SUDO rm -f "$BIN/ssguard-pro"
  echo "[✓] uninstalled (config in $CONF_DIR was kept)"
  if [ "$MODE" = "system" ] && getent group ssguard-pro >/dev/null; then
    echo "[i] the 'ssguard-pro' group was kept – remove it with: sudo groupdel ssguard-pro"
  fi
}

case "$ACTION" in
  install)   install_all ;;
  uninstall) uninstall_all ;;
esac
