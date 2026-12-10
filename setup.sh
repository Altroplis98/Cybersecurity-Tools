#!/usr/bin/env bash
# Cybersecurity-Tools setup: fetch / update every tool and put it on PATH.
#
#   curl -sSL https://raw.githubusercontent.com/Altroplis98/Cybersecurity-Tools/main/setup.sh | bash
#
# Safe to re-run: it updates the existing install instead of duplicating anything.
# Overrides:  TOOLS_DIR=/opt/tools  TOOLS_BIN=/usr/local/bin  TOOLS_REPO=<url>  TOOLS_BRANCH=main
set -euo pipefail

REPO="${TOOLS_REPO:-https://github.com/Altroplis98/Cybersecurity-Tools.git}"
BRANCH="${TOOLS_BRANCH:-main}"
DIR="${TOOLS_DIR:-$HOME/tools}"
BIN="${TOOLS_BIN:-$HOME/.local/bin}"
MARK="# Cybersecurity-Tools PATH"

if [ -t 1 ]; then G=$'\e[92m'; Y=$'\e[93m'; R=$'\e[91m'; C=$'\e[96m'; N=$'\e[0m'; else G=; Y=; R=; C=; N=; fi
info() { echo "${C}[*]${N} $*"; }
ok()   { echo "${G}[+]${N} $*"; }
warn() { echo "${Y}[!]${N} $*"; }
die()  { echo "${R}[x]${N} $*" >&2; exit 1; }

# --------------------------------------------------------------------------- #
# 1. Get / update the repo
# --------------------------------------------------------------------------- #
if [ -d "$DIR/.git" ]; then
    info "Updating $DIR"
    git -C "$DIR" fetch --depth 1 origin "$BRANCH" \
        && git -C "$DIR" reset --hard "origin/$BRANCH" >/dev/null \
        || warn "Update failed. Keeping the existing copy."
elif [ -e "$DIR" ] && [ -n "$(ls -A "$DIR" 2>/dev/null)" ]; then
    die "$DIR exists and is not a git clone of the tools. Move it or set TOOLS_DIR=<other path>."
elif command -v git >/dev/null 2>&1; then
    info "Cloning into $DIR"
    git clone --depth 1 --branch "$BRANCH" "$REPO" "$DIR"
else
    # No git: fall back to the GitHub tarball (no easy updates, but it works).
    info "git not found. Downloading tarball into $DIR"
    mkdir -p "$DIR"
    curl -sSL "${REPO%.git}/archive/refs/heads/$BRANCH.tar.gz" | tar -xz --strip-components=1 -C "$DIR"
fi

# --------------------------------------------------------------------------- #
# 2. Fix line endings, make executable, link into $BIN
#    Every <tool>/*.py or *.sh is linked as a command without its extension:
#    autorecon_lite/autorecon_lite.py -> autorecon_lite
# --------------------------------------------------------------------------- #
mkdir -p "$BIN"
linked=()
while IFS= read -r -d '' f; do
    sed -i 's/\r$//' "$f"                       # guard against CRLF from Windows edits
    chmod +x "$f"
    name="$(basename "$f")"; name="${name%.*}"
    ln -sfn "$f" "$BIN/$name"
    linked+=("$name")
done < <(find "$DIR" -mindepth 2 -maxdepth 2 -type f \( -name '*.py' -o -name '*.sh' \) \
             -not -path '*/.git/*' -print0 | sort -z)
chmod +x "$DIR/setup.sh" 2>/dev/null || true
[ ${#linked[@]} -gt 0 ] && ok "Linked into $BIN: ${linked[*]}" || warn "No tool scripts found in $DIR"

# --------------------------------------------------------------------------- #
# 3. Put $BIN on PATH for bash and zsh (once)
# --------------------------------------------------------------------------- #
for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    [ -f "$rc" ] || [ "$rc" = "$HOME/.bashrc" ] || continue
    if ! grep -qF "$MARK" "$rc" 2>/dev/null; then
        printf '\n%s\ncase ":$PATH:" in *":%s:"*) ;; *) export PATH="%s:$PATH" ;; esac\n' \
            "$MARK" "$BIN" "$BIN" >> "$rc"
        ok "Added $BIN to PATH in $rc"
    fi
done

# --------------------------------------------------------------------------- #
# 4. Python dependencies (only what's missing; Parrot/Kali block plain pip)
# --------------------------------------------------------------------------- #
pip_install() {
    python3 -m pip install --user --quiet "$@" 2>/dev/null \
        || python3 -m pip install --user --quiet --break-system-packages "$@" 2>/dev/null
}
if command -v python3 >/dev/null 2>&1; then
    missing=()
    python3 -c 'import dns.resolver' 2>/dev/null || missing+=(dnspython)
    python3 -c 'import cryptography' 2>/dev/null || missing+=(cryptography)
    if [ ${#missing[@]} -gt 0 ]; then
        info "Installing Python modules: ${missing[*]}"
        pip_install "${missing[@]}" && ok "Python modules installed" \
            || warn "pip failed. Try: sudo apt install -y python3-dnspython python3-cryptography (exposure_mapper still runs, with fewer checks)"
    else
        ok "Python modules already present"
    fi
else
    warn "python3 not found. The tools need Python 3.8+."
fi

# --------------------------------------------------------------------------- #
# 5. External tools check (report only, nothing is installed)
# --------------------------------------------------------------------------- #
ext=(nmap searchsploit enum4linux-ng smbclient smbmap rpcclient nxc snmpwalk onesixtyone
     dig whatweb curl nikto ldapsearch showmount openssl)
absent=()
for t in "${ext[@]}"; do command -v "$t" >/dev/null 2>&1 || absent+=("$t"); done
command -v nmap >/dev/null 2>&1 || warn "nmap is missing. autorecon_lite needs it: sudo apt install -y nmap"
[ ${#absent[@]} -gt 0 ] && warn "Optional tools not found (autorecon_lite skips those steps): ${absent[*]}"

# --------------------------------------------------------------------------- #
echo
ok "Tools installed in $DIR"
case ":$PATH:" in
    *":$BIN:"*) ok "Ready. Try: autorecon_lite -h   |   exposure_mapper --demo   |   netmap_local" ;;
    *) echo "    Run ${C}export PATH=\"$BIN:\$PATH\"${N} (or open a new shell), then try: autorecon_lite -h" ;;
esac
