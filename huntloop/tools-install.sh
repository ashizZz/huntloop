#!/usr/bin/env bash
# =============================================================================
# HuntLoop v2 — Security Tools Installer
# =============================================================================
# Installs missing recon/exploitation tools required by the phase runners.
# Run once: bash tools-install.sh
# =============================================================================
set -euo pipefail

GOBIN="${GOPATH:-$HOME/go}/bin"
export PATH="$GOBIN:$HOME/.local/bin:$PATH"

info()  { echo -e "\033[1;34m[*]\033[0m $*"; }
ok()    { echo -e "\033[1;32m[+]\033[0m $*"; }
warn()  { echo -e "\033[1;33m[!]\033[0m $*"; }
err()   { echo -e "\033[1;31m[-]\033[0m $*"; }

need() {
    if command -v "$1" &>/dev/null; then
        ok "$1 already installed ($(command -v "$1"))"
        return 1
    fi
    return 0
}

# ─── Go tools ────────────────────────────────────────────────────────────────

install_go_tools() {
    if ! command -v go &>/dev/null; then
        err "Go not installed — skipping Go-based tools"
        return 1
    fi

    local go_tools=(
        "github.com/projectdiscovery/katana/cmd/katana@latest"
        "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
        "github.com/lc/gau/v2/cmd/gau@latest"
        "github.com/tomnomnom/unfurl@latest"
        "github.com/LukaSikworking/subzy@latest"
    )

    for tool_path in "${go_tools[@]}"; do
        local name
        name="$(basename "${tool_path%%@*}")"
        if need "$name"; then
            info "Installing $name..."
            go install "$tool_path" 2>&1 && ok "$name installed" || warn "$name failed"
        fi
    done
}

# ─── Python tools ────────────────────────────────────────────────────────────

install_python_tools() {
    if ! command -v pip3 &>/dev/null; then
        err "pip3 not installed — skipping Python tools"
        return 1
    fi

    # sqlmap
    if need sqlmap; then
        info "Installing sqlmap..."
        pip3 install --user sqlmap 2>&1 && ok "sqlmap installed" || warn "sqlmap failed"
    fi

    # commix
    if need commix; then
        info "Installing commix..."
        pip3 install --user commix 2>&1 && ok "commix installed" || warn "commix failed"
    fi
}

# ─── Go source tools (need manual build) ─────────────────────────────────────

install_dalfox() {
    if need dalfox; then
        info "Installing dalfox..."
        go install github.com/hahwul/dalfox/v2@latest 2>&1 && ok "dalfox installed" || warn "dalfox failed"
    fi
}

install_tplmap() {
    if need tplmap; then
        info "Installing tplmap..."
        local tplmap_dir="$HOME/.local/share/tplmap"
        if [[ ! -d "$tplmap_dir" ]]; then
            git clone https://github.com/epinna/tplmap.git "$tplmap_dir" 2>&1
            pip3 install --user -r "$tplmap_dir/requirements.txt" 2>&1 || true
        fi
        # Symlink
        mkdir -p "$HOME/.local/bin"
        ln -sf "$tplmap_dir/tplmap.py" "$HOME/.local/bin/tplmap"
        chmod +x "$HOME/.local/bin/tplmap"
        ok "tplmap installed"
    fi
}

# ─── Verification ─────────────────────────────────────────────────────────────

verify_all() {
    echo ""
    info "Verification:"
    local tools=(subfinder httpx nuclei katana ffuf naabu gau unfurl subzy sqlmap dalfox commix mitmproxy interactsh-client)
    local missing=0
    for t in "${tools[@]}"; do
        if command -v "$t" &>/dev/null; then
            ok "$t  →  $(command -v "$t")"
        else
            warn "$t  →  MISSING"
            ((missing++))
        fi
    done
    echo ""
    if [[ "$missing" -eq 0 ]]; then
        ok "All tools installed!"
    else
        warn "$missing tool(s) still missing"
    fi
}

# ─── Main ─────────────────────────────────────────────────────────────────────

main() {
    echo ""
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║        HuntLoop v2 — Tools Installer                   ║"
    echo "╚══════════════════════════════════════════════════════════╝"
    echo ""

    install_go_tools
    install_python_tools
    install_dalfox
    install_tplmap
    verify_all
}

main "$@"
