#!/usr/bin/env bash
# segscout installer
#
#   curl -fsSL https://raw.githubusercontent.com/Altroplis98/Cybersecurity-Tools/main/segscout/install/install.sh | bash
#
# Standalone installer for segscout only. To install every tool in the repo,
# use the setup.sh at the repo root instead.
#
# Options (environment variables):
#   BIN_DIR=/opt/bin        install location (default /usr/local/bin as root,
#                           ~/.local/bin otherwise)
#   SEGSCOUT_REF=main       branch or tag to install (default main)
#   SEGSCOUT_REPO=user/repo GitHub repo to pull from
# Uninstall:
#   curl -fsSL .../install.sh | bash -s -- --uninstall
set -euo pipefail

REPO="${SEGSCOUT_REPO:-Altroplis98/Cybersecurity-Tools}"
REF="${SEGSCOUT_REF:-main}"
BASE_URL="${SEGSCOUT_BASE_URL:-https://raw.githubusercontent.com/${REPO}/${REF}/segscout}"
if [ "$(id -u)" -eq 0 ]; then BIN_DIR="${BIN_DIR:-/usr/local/bin}"
else BIN_DIR="${BIN_DIR:-$HOME/.local/bin}"; fi

say()  { printf '\033[36m[*]\033[0m %s\n' "$*"; }
fail() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
  rm -f "$BIN_DIR/segscout" "$BIN_DIR/segscout-lite"
  say "removed segscout and segscout-lite from $BIN_DIR"
  exit 0
fi

fetch() {  # fetch URL DEST
  if command -v curl >/dev/null 2>&1; then curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
  else fail "need curl or wget"; fi
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

say "downloading segscout from $BASE_URL"
fetch "$BASE_URL/segscout.py" "$TMP/segscout"
fetch "$BASE_URL/segscout-lite.sh" "$TMP/segscout-lite"

# Integrity check against the repo's SHA256SUMS. This catches corrupted or
# truncated downloads; it is not a signature (both files come from the repo).
if fetch "$BASE_URL/SHA256SUMS" "$TMP/SHA256SUMS" 2>/dev/null; then
  if command -v sha256sum >/dev/null 2>&1; then SHA="sha256sum"
  elif command -v shasum >/dev/null 2>&1; then SHA="shasum -a 256"
  else SHA=""; fi
  if [ -n "$SHA" ]; then
    for pair in "segscout.py:segscout" "segscout-lite.sh:segscout-lite"; do
      want="$(grep " ${pair%%:*}\$" "$TMP/SHA256SUMS" | awk '{print $1}')"
      got="$($SHA "$TMP/${pair##*:}" | awk '{print $1}')"
      [ -n "$want" ] && [ "$want" != "$got" ] && fail "checksum mismatch for ${pair%%:*}"
    done
    say "checksums OK"
  fi
fi

mkdir -p "$BIN_DIR"
install -m 0755 "$TMP/segscout" "$BIN_DIR/segscout"
install -m 0755 "$TMP/segscout-lite" "$BIN_DIR/segscout-lite"
say "installed $BIN_DIR/segscout and $BIN_DIR/segscout-lite"

if command -v python3 >/dev/null 2>&1 && \
   python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)'; then
  say "$("$BIN_DIR/segscout" --version) ready (Python $(python3 -c 'import platform; print(platform.python_version())'))"
else
  printf '\033[33m[!]\033[0m Python 3.7+ not found. segscout needs it; use segscout-lite (bash only) on this host.\n'
fi

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) printf '\033[33m[!]\033[0m %s is not on your PATH. Add it with:\n    export PATH="%s:$PATH"\n' "$BIN_DIR" "$BIN_DIR" ;;
esac
