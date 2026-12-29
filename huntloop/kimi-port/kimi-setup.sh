#!/usr/bin/env bash
set -euo pipefail

# kimi-setup.sh — Prepare HuntLoop for Kimi Work
# Run this once to verify the environment is ready.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HUNTLOOP_DIR="$(dirname "$SCRIPT_DIR")"
SKILLS_DIR="$(dirname "$HUNTLOOP_DIR")/skills"

echo "============================================"
echo "  HuntLoop → Kimi Work Setup Checker"
echo "============================================"
echo ""

PASS=0
FAIL=0

check() {
    local label="$1" cmd="$2"
    if eval "$cmd" &>/dev/null; then
        printf "  [OK]  %s\n" "$label"
        PASS=$((PASS+1))
    else
        printf "  [!!]  %s\n" "$label"
        FAIL=$((FAIL+1))
    fi
}

echo "--- Core Dependencies ---"
check "jq"        "command -v jq"
check "curl"      "command -v curl"
check "ssh"       "command -v ssh"
check "bash 4+"   "[[ ${BASH_VERSINFO[0]} -ge 4 ]]"

echo ""
echo "--- Security Tools (Core) ---"
check "httpx"     "command -v httpx"
check "subfinder" "command -v subfinder"
check "nuclei"    "command -v nuclei"
check "katana"    "command -v katana"
check "gau"       "command -v gau"
check "ffuf"      "command -v ffuf"
check "nmap"      "command -v nmap"
check "naabu"     "command -v naabu"

echo ""
echo "--- Security Tools (Tier 1) ---"
check "dnsx"      "command -v dnsx"
check "uncover"   "command -v uncover"
check "gobuster"  "command -v gobuster"
check "subzy"     "command -v subzy"
check "commix"    "command -v commix || test -f $HOME/tools/commix/commix.py"

echo ""
echo "--- Security Tools (Tier 2) ---"
check "puredns"     "command -v puredns"
check "gospider"    "command -v gospider"
check "feroxbuster" "command -v feroxbuster"
check "paramspider" "command -v paramspider"

echo ""
echo "--- Existing Tools ---"
check "sqlmap"       "command -v sqlmap"
check "dalfox"       "command -v dalfox"
check "arjun"        "command -v arjun"
check "interactsh"   "command -v interactsh-client"
check "trufflehog"   "command -v trufflehog"
check "gitleaks"     "command -v gitleaks"
check "semgrep"      "command -v semgrep"
check "massdns"      "command -v massdns"

echo ""
echo "--- HuntLoop Files ---"
check "artex.sh"             "test -f '$HUNTLOOP_DIR/artex.sh'"
check "WORKFLOW.md"          "test -f '$HUNTLOOP_DIR/WORKFLOW.md'"
check "lib/ directory"       "test -d '$HUNTLOOP_DIR/lib'"
check "config/ directory"    "test -d '$HUNTLOOP_DIR/config'"
check "targets/ directory"   "test -d '$HUNTLOOP_DIR/targets'"
check "SYSTEM_PROMPT.md"     "test -f '$SCRIPT_DIR/SYSTEM_PROMPT.md'"

echo ""
echo "--- Safety Modules ---"
check "scope-guard.sh"       "test -f '$HUNTLOOP_DIR/lib/scope-guard.sh'"
check "exec-controller.sh"   "test -f '$HUNTLOOP_DIR/lib/exec-controller.sh'"
check "evidence-vault.sh"    "test -f '$HUNTLOOP_DIR/lib/evidence-vault.sh'"
check "audit.sh"             "test -f '$HUNTLOOP_DIR/lib/audit.sh'"
check "secrets.sh"           "test -f '$HUNTLOOP_DIR/lib/secrets.sh'"

echo ""
echo "--- Skills ---"
check "skills/ directory"    "test -d '$SKILLS_DIR'"
SKILL_COUNT=$(find "$SKILLS_DIR" -maxdepth 2 -name "SKILL.md" 2>/dev/null | wc -l)
echo "  Found: $SKILL_COUNT skill files"
check "skills >= 150"        "[[ $SKILL_COUNT -ge 150 ]]"

echo ""
echo "--- Configs ---"
check "artex.conf"           "test -f '$HUNTLOOP_DIR/config/artex.conf'"
check "hexbrain.conf"        "test -f '$HUNTLOOP_DIR/config/hexbrain.conf'"

echo ""
echo "--- Wordlists (SecLists) ---"
SECLISTS="/usr/share/seclists"
if test -d "$SECLISTS"; then
    printf "  [OK]  SecLists at %s\n" "$SECLISTS"
    PASS=$((PASS+1))
    check "Discovery/Web-Content"  "test -d '$SECLISTS/Discovery/Web-Content'"
    check "Discovery/DNS"          "test -d '$SECLISTS/Discovery/DNS'"
    check "Fuzzing"                "test -d '$SECLISTS/Fuzzing'"
    check "Payloads"               "test -d '$SECLISTS/Payloads'"
else
    printf "  [!!]  SecLists not found (sudo apt install seclists)\n"
    FAIL=$((FAIL+1))
fi

echo ""
echo "--- Proxy Chain ---"
if curl -s --max-time 2 --proxy http://127.0.0.1:8788 http://httpbin.org/ip &>/dev/null; then
    printf "  [OK]  mitmproxy at 127.0.0.1:8788\n"
    PASS=$((PASS+1))
else
    printf "  [!!]  mitmproxy NOT running (bash $SCRIPT_DIR/start-proxy.sh)\n"
    FAIL=$((FAIL+1))
fi

if timeout 2 bash -c "echo >/dev/tcp/127.0.0.1/8080" 2>/dev/null; then
    printf "  [OK]  Burp proxy at 127.0.0.1:8080 (Windows)\n"
    PASS=$((PASS+1))
else
    printf "  [--]  Burp proxy at 127.0.0.1:8080 not reachable (optional)\n"
fi

if timeout 2 bash -c "echo >/dev/tcp/127.0.0.1/8111" 2>/dev/null; then
    printf "  [OK]  Praetor API at 127.0.0.1:8111\n"
    PASS=$((PASS+1))
else
    printf "  [--]  Praetor API at 127.0.0.1:8111 not reachable (optional)\n"
fi

echo ""
echo "--- Praetor MCP ---"
if command -v uvx &>/dev/null && uvx --from "git+https://github.com/TyrusRC/praetor.git@20bc5c3c8fdd#subdirectory=mcp-server" praetor-mcp --version &>/dev/null 2>&1; then
    printf "  [OK]  praetor-mcp installed (uvx)\n"
    PASS=$((PASS+1))
elif python3 -c "import praetor" &>/dev/null 2>&1; then
    printf "  [OK]  praetor-mcp installed (python)\n"
    PASS=$((PASS+1))
else
    printf "  [--]  praetor-mcp not installed (optional: uvx --from 'git+https://github.com/TyrusRC/praetor.git@20bc5c3c8fdd#subdirectory=mcp-server' praetor-mcp)\n"
fi

if test -f "$HUNTLOOP_DIR/.mcp.json"; then
    printf "  [OK]  .mcp.json (Praetor MCP server config)\n"
    PASS=$((PASS+1))
else
    printf "  [--]  .mcp.json not found at $HUNTLOOP_DIR/.mcp.json\n"
fi

echo ""
echo "============================================"
echo "  Results: $PASS passed, $FAIL failed"
echo "============================================"

if [[ $FAIL -gt 0 ]]; then
    echo ""
    echo "Fix the [!!] items above before starting."
    echo "For missing security tools: bash $HUNTLOOP_DIR/tools-install.sh"
fi

echo ""
echo "--- Launch ---"
echo ""
echo "  kimi --agent-file $SCRIPT_DIR/huntloop-agent.md \\"
echo "       --add-dir $HUNTLOOP_DIR/.."
echo ""
echo "  Then type: huntloop <target_name>"
echo ""
