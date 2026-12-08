#!/usr/bin/env bash
# Signs the extension as an unlisted (self-distributed) add-on on addons.mozilla.org.
# Nothing is published: AMO signs the package and the signed .xpi lands in dist/.
#
#   ./sign.sh
#
# Credentials come from https://addons.mozilla.org/developers/addon/api/key/.
# WEB_EXT_API_KEY / WEB_EXT_API_SECRET are used if set; otherwise both are read from
# the GNOME keyring, where you can store them once with:
#
#   read -rp  "JWT issuer: " KEY
#   read -rsp "JWT secret: " SECRET; echo
#   printf %s "$SECRET" | secret-tool store --label="AMO API secret" \
#       service addons.mozilla.org username "$KEY"
#   unset KEY SECRET
#
# If neither is available, the script asks for them (the secret is not echoed).
# Credentials are never written to disk by this script.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXT="$ROOT/extension"
VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$EXT/manifest.json")"

# Sign exactly what is committed: AMO will not accept the same version twice, so a
# signed build of uncommitted files could never be reproduced from the repository.
if git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if ! git -C "$ROOT" diff --quiet HEAD -- extension \
     || [ -n "$(git -C "$ROOT" ls-files --others --exclude-standard -- extension)" ]; then
    echo "extension/ has uncommitted changes; commit them before signing:" >&2
    git -C "$ROOT" status --short -- extension >&2
    exit 1
  fi
fi

if [ -z "${WEB_EXT_API_KEY:-}" ] && command -v secret-tool >/dev/null 2>&1; then
  # The issuer is the "username" attribute of the keyring item. secret-tool also
  # prints the secret here, so only the attribute line is kept.
  WEB_EXT_API_KEY="$(secret-tool search service addons.mozilla.org 2>/dev/null \
    | sed -n 's/^attribute\.username = //p' | head -n 1)" || true
fi
if [ -z "${WEB_EXT_API_SECRET:-}" ] && command -v secret-tool >/dev/null 2>&1; then
  WEB_EXT_API_SECRET="$(secret-tool lookup service addons.mozilla.org 2>/dev/null)" || true
fi
if [ -z "${WEB_EXT_API_KEY:-}" ]; then
  read -rp "AMO JWT issuer: " WEB_EXT_API_KEY
fi
if [ -z "${WEB_EXT_API_SECRET:-}" ]; then
  read -rsp "AMO JWT secret: " WEB_EXT_API_SECRET; echo
fi
: "${WEB_EXT_API_KEY:?no JWT issuer}"
: "${WEB_EXT_API_SECRET:?no JWT secret}"
export WEB_EXT_API_KEY WEB_EXT_API_SECRET

if command -v web-ext >/dev/null 2>&1; then
  WEB_EXT=(web-ext)
else
  WEB_EXT=(npx --yes web-ext@10)
fi

echo "==> Linting extension $VERSION"
"${WEB_EXT[@]}" lint --source-dir "$EXT" --no-input

echo "==> Signing extension $VERSION (unlisted) through addons.mozilla.org"
"${WEB_EXT[@]}" sign --source-dir "$EXT" --channel unlisted \
  --artifacts-dir "$ROOT/dist" --no-input

cat <<MSG

Done: the signed .xpi is in dist/. Attach it to the v$VERSION GitHub release.
AMO rejects re-uploads of the same version: bump "version" in
extension/manifest.json before signing the next build.
MSG
