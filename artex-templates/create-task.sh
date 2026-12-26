#!/usr/bin/env bash
# =============================================================================
# ARTEX Universal Task Creator
# =============================================================================
# Usage: ./create-task.sh [task-type] [task-name]
#
# Task types: auth, idor, injection, lfi, money, recon, api, full, custom
#
# Prerequisites:
#   1. Copy target-config.env.example → target-config.env and fill it out
#   2. SSH access to your ARTEX server
#   3. Docker access on the server
#
# Examples:
#   ./create-task.sh auth "Auth Bypass Testing"
#   ./create-task.sh full "Comprehensive VAPT"
#   ./create-task.sh custom "Custom Task"    # uses custom-goal.txt
# =============================================================================
set -euo pipefail

# --- Colors ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${CYAN}[INFO]${NC} $*"; }
ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()   { echo -e "${RED}[ERROR]${NC} $*" >&2; }

# --- Arguments ---
TASK_TYPE="${1:-}"
TASK_NAME="${2:-}"

if [[ -z "$TASK_TYPE" ]]; then
    echo "Usage: $0 <task-type> [task-name]"
    echo ""
    echo "Task types:"
    echo "  auth       — Authentication & session security"
    echo "  idor       — Broken object-level authorization"
    echo "  injection  — SQL/XSS/SSTI/XXE/Command injection"
    echo "  lfi        — File inclusion, upload, traversal"
    echo "  money      — Financial & business logic"
    echo "  recon      — Reconnaissance & surface mapping"
    echo "  api        — API-specific vulnerabilities"
    echo "  full       — Comprehensive all-category VAPT"
    echo "  custom     — Your own goal (reads custom-goal.txt)"
    exit 1
fi

# --- Load config ---
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="${SCRIPT_DIR}/target-config.env"

if [[ ! -f "$CONFIG_FILE" ]]; then
    err "Config file not found: $CONFIG_FILE"
    err "Copy target-config.env.example → target-config.env and fill it out"
    exit 1
fi

# shellcheck source=/dev/null
source "$CONFIG_FILE"

# --- Validate required config ---
: "${TARGET_NAME:?TARGET_NAME not set in config}"
: "${TARGET_DOMAINS:?TARGET_DOMAINS not set in config}"
: "${ARTEX_SSH:?ARTEX_SSH not set in config}"
: "${ARTEX_DB_USER:?ARTEX_DB_USER not set in config}"
: "${ARTEX_DB_NAME:?ARTEX_DB_NAME not set in config}"
: "${ARTEX_POSTGRES_CONTAINER:?ARTEX_POSTGRES_CONTAINER not set in config}"

# --- Defaults ---
PROXY="${PROXY:-127.0.0.1:8788}"
RATE_LIMIT="${RATE_LIMIT:-5}"
CONSTRAINTS="${CONSTRAINTS:-Stay in scope. Do not test accounts you don't own.}"
TASK_NAME="${TASK_NAME:-${TARGET_NAME} ${TASK_TYPE} task}"

API_BASE_PATH="${API_BASE_PATH:-/api}"
TECH_BACKEND="${TECH_BACKEND:-unknown}"
TECH_AUTH="${TECH_AUTH:-bearer}"
TECH_WAF="${TECH_WAF:-none}"
TECH_GATEWAY="${TECH_GATEWAY:-none}"

# --- Build goal prompt ---
GOAL_FILE="/tmp/artex-goal-${TASK_TYPE}-$(date +%s).txt"

info "Building goal prompt for type: $TASK_TYPE"

# --- Header ---
cat > "$GOAL_FILE" <<HEADER_EOF
## Target
- **Name**: ${TARGET_NAME}
- **Host(s)**: ${TARGET_DOMAINS}
- **Base path**: ${API_BASE_PATH}
- **Tech stack**: ${TECH_BACKEND}, ${TECH_AUTH} auth, ${TECH_WAF} WAF, ${TECH_GATEWAY} gateway

## Credentials
HEADER_EOF

# Account A
if [[ -n "${ACCOUNT_A_USERNAME:-}" ]]; then
    cat >> "$GOAL_FILE" <<ACCT_A_EOF
- **Account A**: Username \`${ACCOUNT_A_USERNAME}\`, Password \`${ACCOUNT_A_PASSWORD}\`
  ${ACCOUNT_A_NOTE:-Standard user}. ${ACCOUNT_A_EXTRA:-}
ACCT_A_EOF
fi

# Account B
if [[ -n "${ACCOUNT_B_USERNAME:-}" ]]; then
    cat >> "$GOAL_FILE" <<ACCT_B_EOF
- **Account B**: Username \`${ACCOUNT_B_USERNAME}\`, Password \`${ACCOUNT_B_PASSWORD}\`
  ${ACCOUNT_B_NOTE:-Standard user}. ${ACCOUNT_B_EXTRA:-}
ACCT_B_EOF
fi

# Account C (admin)
if [[ -n "${ACCOUNT_C_USERNAME:-}" ]]; then
    cat >> "$GOAL_FILE" <<ACCT_C_EOF
- **Account C (Admin)**: Username \`${ACCOUNT_C_USERNAME}\`, Password \`${ACCOUNT_C_PASSWORD}\`
  ${ACCOUNT_C_NOTE:-Admin user}. ${ACCOUNT_C_EXTRA:-}
ACCT_C_EOF
fi

# Account D (guest)
if [[ -n "${ACCOUNT_D_USERNAME:-}" ]]; then
    cat >> "$GOAL_FILE" <<ACCT_D_EOF
- **Account D (Guest)**: Username \`${ACCOUNT_D_USERNAME}\`, Password \`${ACCOUNT_D_PASSWORD}\`
  ${ACCOUNT_D_NOTE:-Guest/limited user}. ${ACCOUNT_D_EXTRA:-}
ACCT_D_EOF
fi

# Auth flow
if [[ -n "${AUTH_LOGIN_ENDPOINT:-}" ]]; then
    cat >> "$GOAL_FILE" <<AUTH_EOF

## Authentication Flow
1. ${AUTH_LOGIN_METHOD:-POST} ${AUTH_LOGIN_ENDPOINT}
   Content-Type: ${AUTH_LOGIN_CONTENT_TYPE:-application/json}
   Body: ${AUTH_LOGIN_BODY_TEMPLATE:-{"username":"{{USER}}","password":"{{PASS}}"}}
   Token in response: ${AUTH_TOKEN_PATH:-$.token}
2. Use token: ${AUTH_HEADER_FORMAT:-Authorization: Bearer <token>}
3. Refresh: ${AUTH_REFRESH_ENDPOINT:-N/A}
4. Token expiry: ${AUTH_TOKEN_EXPIRY:-3600} seconds
AUTH_EOF
fi

# Proxy & constraints
cat >> "$GOAL_FILE" <<PROXY_EOF

## Proxy & Rate Limits
- ALL attack traffic through recording proxy: ${PROXY}
- Max ${RATE_LIMIT} req/s per host, use wait_for_lease() before each burst
- ${CONSTRAINTS}
PROXY_EOF

# Known endpoints
if [[ -n "${KNOWN_ENDPOINTS:-}" ]]; then
    cat >> "$GOAL_FILE" <<ENDP_EOF

## Known Endpoints
${KNOWN_ENDPOINTS}
ENDP_EOF
fi

# Known findings
if [[ -n "${KNOWN_FINDINGS:-}" ]]; then
    cat >> "$GOAL_FILE" <<FIND_EOF

## Known Findings (don't re-report)
${KNOWN_FINDINGS}
FIND_EOF
fi

# --- Append task-type-specific phases ---
echo "" >> "$GOAL_FILE"
echo "---" >> "$GOAL_FILE"
echo "" >> "$GOAL_FILE"

TEMPLATE_DIR="${SCRIPT_DIR}/goal-templates"

if [[ "$TASK_TYPE" == "custom" ]]; then
    CUSTOM_FILE="${SCRIPT_DIR}/custom-goal.txt"
    if [[ ! -f "$CUSTOM_FILE" ]]; then
        err "Custom goal file not found: $CUSTOM_FILE"
        err "Create custom-goal.txt with your phases and test cases"
        exit 1
    fi
    cat "$CUSTOM_FILE" >> "$GOAL_FILE"
else
    TEMPLATE_FILE="${TEMPLATE_DIR}/${TASK_TYPE}.txt"
    if [[ ! -f "$TEMPLATE_FILE" ]]; then
        err "Template not found: $TEMPLATE_FILE"
        err "Available types: auth, idor, injection, lfi, money, recon, api, full, custom"
        exit 1
    fi
    cat "$TEMPLATE_FILE" >> "$GOAL_FILE"
fi

# Replace remaining placeholders in the goal file
sed -i "s|{{PROXY}}|${PROXY}|g" "$GOAL_FILE"
sed -i "s|{{RATE_LIMIT}}|${RATE_LIMIT}|g" "$GOAL_FILE"
sed -i "s|{{CONSTRAINTS}}|${CONSTRAINTS}|g" "$GOAL_FILE"

GOAL_SIZE=$(wc -c < "$GOAL_FILE")
info "Goal file: ${GOAL_FILE} (${GOAL_SIZE} bytes)"

# --- Build domain arrays ---
IFS=',' read -ra DOMAINS <<< "$TARGET_DOMAINS"

# --- Transfer goal file to server ---
REMOTE_GOAL="/tmp/$(basename "$GOAL_FILE")"

info "Copying goal file to ARTEX server..."
scp -q "$GOAL_FILE" "${ARTEX_SSH}:${REMOTE_GOAL}"
ok "File copied to server"

info "Copying goal file into postgres container..."
ssh -q "$ARTEX_SSH" "sg docker -c 'docker cp ${REMOTE_GOAL} ${ARTEX_POSTGRES_CONTAINER}:${REMOTE_GOAL}'"
ok "File copied to postgres container"

# --- Helper: run SQL ---
run_sql() {
    ssh -q "$ARTEX_SSH" "sg docker -c 'docker exec ${ARTEX_POSTGRES_CONTAINER} psql -U ${ARTEX_DB_USER} -d ${ARTEX_DB_NAME} -t -A -c \"$1\"'"
}

# --- Create exploration ---
info "Creating exploration entry..."
EXPLORATION_ID=$(run_sql "INSERT INTO explorations (description, goal, status, round_no) VALUES ('${TASK_NAME}', pg_read_file('${REMOTE_GOAL}'), 'open', 0) RETURNING id;")
EXPLORATION_ID=$(echo "$EXPLORATION_ID" | tr -d '[:space:]')
ok "Exploration created: id=${EXPLORATION_ID}"

# --- Create task ---
info "Creating task..."
TASK_ID=$(run_sql "INSERT INTO tasks (exploration_id, category_id, goal, description, target_gate_opt_out, turbo) VALUES (${EXPLORATION_ID}, 1, pg_read_file('${REMOTE_GOAL}'), '${TASK_NAME}', true, true) RETURNING id;")
TASK_ID=$(echo "$TASK_ID" | tr -d '[:space:]')
ok "Task created: id=${TASK_ID}"

# --- Add scope ---
info "Adding scope entries..."
for DOMAIN in "${DOMAINS[@]}"; do
    DOMAIN=$(echo "$DOMAIN" | xargs)  # trim whitespace
    run_sql "INSERT INTO task_scope (task_id, kind, domain, approved_by_operator) VALUES (${TASK_ID}, 'subdomain', '${DOMAIN}', true);" > /dev/null
    ok "  Scope: ${DOMAIN}"
done

# --- Add credentials ---
info "Adding credentials..."
if [[ -n "${ACCOUNT_A_USERNAME:-}" ]]; then
    FIRST_DOMAIN=$(echo "${DOMAINS[0]}" | xargs)
    run_sql "INSERT INTO task_credentials (task_id, domain, username, password, source, note) VALUES (${TASK_ID}, '${FIRST_DOMAIN}', '${ACCOUNT_A_USERNAME}', '${ACCOUNT_A_PASSWORD}', 'user', '${ACCOUNT_A_NOTE:-Account A}');" > /dev/null
    ok "  Account A: ${ACCOUNT_A_USERNAME}"
fi
if [[ -n "${ACCOUNT_B_USERNAME:-}" ]]; then
    FIRST_DOMAIN=$(echo "${DOMAINS[0]}" | xargs)
    run_sql "INSERT INTO task_credentials (task_id, domain, username, password, source, note) VALUES (${TASK_ID}, '${FIRST_DOMAIN}', '${ACCOUNT_B_USERNAME}', '${ACCOUNT_B_PASSWORD}', 'user', '${ACCOUNT_B_NOTE:-Account B}');" > /dev/null
    ok "  Account B: ${ACCOUNT_B_USERNAME}"
fi
if [[ -n "${ACCOUNT_C_USERNAME:-}" ]]; then
    FIRST_DOMAIN=$(echo "${DOMAINS[0]}" | xargs)
    run_sql "INSERT INTO task_credentials (task_id, domain, username, password, source, note) VALUES (${TASK_ID}, '${FIRST_DOMAIN}', '${ACCOUNT_C_USERNAME}', '${ACCOUNT_C_PASSWORD}', 'user', '${ACCOUNT_C_NOTE:-Account C Admin}');" > /dev/null
    ok "  Account C: ${ACCOUNT_C_USERNAME}"
fi
if [[ -n "${ACCOUNT_D_USERNAME:-}" ]]; then
    FIRST_DOMAIN=$(echo "${DOMAINS[0]}" | xargs)
    run_sql "INSERT INTO task_credentials (task_id, domain, username, password, source, note) VALUES (${TASK_ID}, '${FIRST_DOMAIN}', '${ACCOUNT_D_USERNAME}', '${ACCOUNT_D_PASSWORD}', 'user', '${ACCOUNT_D_NOTE:-Account D Guest}');" > /dev/null
    ok "  Account D: ${ACCOUNT_D_USERNAME}"
fi

# --- Add intercept rules ---
info "Adding intercept rules..."
for DOMAIN in "${DOMAINS[@]}"; do
    DOMAIN=$(echo "$DOMAIN" | xargs)
    run_sql "INSERT INTO task_intercept_rules (task_id, enabled, action, kind, pattern) VALUES (${TASK_ID}, true, 'allow', 'exact_domain', '${DOMAIN}');" > /dev/null
    ok "  Rule: allow ${DOMAIN}"
done

# --- Summary ---
echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}  TASK CREATED SUCCESSFULLY${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""
echo -e "  Target:         ${CYAN}${TARGET_NAME}${NC}"
echo -e "  Task ID:        ${CYAN}${TASK_ID}${NC}"
echo -e "  Exploration ID: ${CYAN}${EXPLORATION_ID}${NC}"
echo -e "  Type:           ${CYAN}${TASK_TYPE}${NC}"
echo -e "  Name:           ${CYAN}${TASK_NAME}${NC}"
echo -e "  Domains:        ${CYAN}${TARGET_DOMAINS}${NC}"
echo -e "  Goal size:      ${CYAN}${GOAL_SIZE} bytes${NC}"
echo ""
echo -e "  ${YELLOW}Check ARTEX UI to confirm task is visible and running.${NC}"
echo ""

# --- Cleanup local temp ---
rm -f "$GOAL_FILE"
