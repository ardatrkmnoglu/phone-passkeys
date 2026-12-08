#!/usr/bin/env bash
# Installs the native host as a root-owned binary and confines it with the
# AppArmor profile in host/apparmor/. Run install.sh first (it builds the host).
#
# Usage: ./install-apparmor.sh             install, profile in complain mode (logs only)
#        ./install-apparmor.sh --enforce   switch the profile to enforce mode
#        ./install-apparmor.sh --uninstall remove the profile and binary, point the
#                                          manifest back at ~/.local/bin
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOST_NAME="phone_passkeys_host"
EXT_ID="phone-passkeys-fork@arda.local"
BUILT="$ROOT/host/target/release/phone-passkeys-host"
SYS_DIR="/usr/local/lib/phone-passkeys"
SYS_BIN="$SYS_DIR/phone-passkeys-host"
USER_BIN="${XDG_BIN_HOME:-$HOME/.local/bin}/phone-passkeys-host"
PROFILE_SRC="$ROOT/host/apparmor/phone-passkeys-host"
PROFILE_DST="/etc/apparmor.d/phone-passkeys-host"
MANIFEST="$HOME/.mozilla/native-messaging-hosts/$HOST_NAME.json"

MODE=complain
case "${1:-}" in
  "") ;;
  --enforce) MODE=enforce ;;
  --uninstall) MODE=uninstall ;;
  -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
  *) echo "unknown option: $1" >&2; exit 2 ;;
esac

write_manifest() {
  mkdir -p "$(dirname "$MANIFEST")"
  cat > "$MANIFEST" <<JSON
{
  "name": "$HOST_NAME",
  "description": "Phone Passkeys: WebAuthn hybrid (phone QR) ceremonies for the browser extension",
  "path": "$1",
  "type": "stdio",
  "allowed_extensions": ["$EXT_ID"]
}
JSON
  echo "    manifest now points to $1"
}

if [ "$MODE" = uninstall ]; then
  if [ -f "$PROFILE_DST" ]; then
    sudo apparmor_parser -R "$PROFILE_DST" || true
    sudo rm -f "$PROFILE_DST"
  fi
  sudo rm -f "$SYS_BIN"
  sudo rmdir "$SYS_DIR" 2>/dev/null || true
  write_manifest "$USER_BIN"
  echo "Removed. Restart the browser."
  exit 0
fi

command -v apparmor_parser >/dev/null || { echo "apparmor_parser not found (sudo apt install apparmor)" >&2; exit 1; }
[ -x "$BUILT" ] || { echo "$BUILT not found: run ./install.sh first" >&2; exit 1; }

echo "==> Installing the host to $SYS_BIN (root-owned)"
sudo install -D -o root -g root -m 755 "$BUILT" "$SYS_BIN"

echo "==> Loading the AppArmor profile ($MODE mode)"
if [ "$MODE" = enforce ]; then
  sed 's/ flags=(complain)//' "$PROFILE_SRC" | sudo tee "$PROFILE_DST" >/dev/null
else
  sudo install -o root -g root -m 644 "$PROFILE_SRC" "$PROFILE_DST"
fi
sudo apparmor_parser -r "$PROFILE_DST"

echo "==> Pointing the native messaging manifest at the system copy"
write_manifest "$SYS_BIN"

cat <<MSG

Done ($MODE mode). Restart the browser, then:

  1. Self-test (runs under Landlock, seccomp and AppArmor):
       $SYS_BIN --sandbox-selftest
  2. Use the extension normally once (sign in on webauthn.io with your phone).
  3. seccomp: list system calls the filter logged (log mode is the default):
       sudo journalctl -k --since "15 min ago" | $SYS_BIN --seccomp-report
     If it reports nothing, enforce it (unlisted calls then fail with EPERM):
       mkdir -p ~/.config/phone-passkeys && echo enforce > ~/.config/phone-passkeys/seccomp
MSG
if [ "$MODE" = complain ]; then
  cat <<MSG
  4. Check what AppArmor would have blocked:
       sudo journalctl -k --since "15 min ago" | grep 'profile="phone-passkeys-host"'
     No lines (or only harmless ones) -> switch to enforce:
       $ROOT/install-apparmor.sh --enforce
MSG
fi
