#!/usr/bin/env bash
# exec-controller.sh — Execution safety controller
# Sourced by artex.sh; do not execute directly.
#
# Sits between orchestration and tool layers.
# Enforces permission levels, approval gates, rate limits, e-stop.

EXEC_STATE_FILE=""
EXEC_BUDGET_FILE=""
EXEC_ESTOP_FILE=""
EXEC_MAX_REQUESTS="${EXEC_MAX_REQUESTS:-5000}"
EXEC_MAX_CONCURRENT="${EXEC_MAX_CONCURRENT:-5}"
EXEC_TIMEOUT_DEFAULT="${EXEC_TIMEOUT_DEFAULT:-30}"

# Tool permission levels
declare -A TOOL_LEVEL=(
    # Level 0: Passive/read-only — no approval needed
    [curl_GET]=0  [httpx]=0  [subfinder]=0  [dnsx]=0  [gau]=0
    [katana]=0  [gospider]=0  [paramspider]=0  [uncover]=0
    [nuclei_info]=0  [puredns]=0  [massdns]=0  [subzy]=0
    [ffuf]=0  [gobuster]=0  [feroxbuster]=0  [arjun]=0
    [trufflehog]=0  [gitleaks]=0  [semgrep]=0

    # Level 1: Active probing — logged, rate-limited
    [nmap]=1  [naabu]=1  [nuclei_scan]=1
    [curl_POST]=1  [dalfox]=1  [interactsh]=1

    # Level 2: Intrusive — requires human approval
    [sqlmap]=2  [commix]=2  [curl_PUT]=2  [curl_DELETE]=2
    [nuclei_exploit]=2

    # Level 3: Destructive — always blocked unless explicit override
    [curl_DROP]=3  [rm_evidence]=3
)

exec_init() {
    local target="$1"
    local state_dir="$WORKFLOW_DIR/state/$target"

    mkdir -p "$state_dir/audit"
    EXEC_STATE_FILE="$state_dir/exec-state.json"
    EXEC_BUDGET_FILE="$state_dir/exec-budget.json"
    EXEC_ESTOP_FILE="$state_dir/.estop"

    # Initialize execution state
    if [[ ! -f "$EXEC_STATE_FILE" ]]; then
        cat > "$EXEC_STATE_FILE" <<EOF
{
    "total_requests": 0,
    "requests_this_minute": 0,
    "minute_window_start": $(date +%s),
    "concurrent_active": 0,
    "last_tool": "",
    "last_target": "",
    "approvals_pending": 0,
    "approvals_granted": 0,
    "approvals_denied": 0,
    "estop_triggered": false
}
EOF
    fi

    # Initialize budget
    if [[ ! -f "$EXEC_BUDGET_FILE" ]]; then
        cat > "$EXEC_BUDGET_FILE" <<EOF
{
    "max_requests": $EXEC_MAX_REQUESTS,
    "max_concurrent": $EXEC_MAX_CONCURRENT,
    "timeout_default_sec": $EXEC_TIMEOUT_DEFAULT,
    "rate_limit_per_sec": ${RATE_LIMIT:-5},
    "allow_intrusive": ${SCOPE_ALLOW_INTRUSIVE:-false},
    "budget_used": 0,
    "budget_remaining": $EXEC_MAX_REQUESTS
}
EOF
    fi

    # Check for stale e-stop
    if [[ -f "$EXEC_ESTOP_FILE" ]]; then
        err "E-STOP ACTIVE: Engagement halted. Run 'artex estop-clear $target' to resume."
        return 1
    fi

    ok "Execution controller initialized (budget: $EXEC_MAX_REQUESTS requests)"
}

# Check if a tool invocation is permitted
exec_check() {
    local tool="$1"
    local target_url="${2:-}"

    # E-stop check
    if [[ -f "$EXEC_ESTOP_FILE" ]]; then
        err "E-STOP: All execution halted"
        return 1
    fi

    # Budget check
    local used
    used=$(jq -r '.total_requests' "$EXEC_STATE_FILE" 2>/dev/null || echo 0)
    if [[ "$used" -ge "$EXEC_MAX_REQUESTS" ]]; then
        err "BUDGET EXHAUSTED: $used/$EXEC_MAX_REQUESTS requests used"
        return 1
    fi

    # Rate limit check (per-second)
    local now window_start reqs_in_window
    now=$(date +%s)
    window_start=$(jq -r '.minute_window_start' "$EXEC_STATE_FILE" 2>/dev/null || echo 0)
    reqs_in_window=$(jq -r '.requests_this_minute' "$EXEC_STATE_FILE" 2>/dev/null || echo 0)

    if [[ $((now - window_start)) -ge 60 ]]; then
        # Reset window
        reqs_in_window=0
        window_start=$now
    fi

    local max_per_min=$(( ${RATE_LIMIT:-5} * 60 ))
    if [[ "$reqs_in_window" -ge "$max_per_min" ]]; then
        warn "RATE LIMIT: $reqs_in_window requests in current minute window (max $max_per_min)"
        return 1
    fi

    # Permission level check
    local level="${TOOL_LEVEL[$tool]:-1}"

    case "$level" in
        0)
            debug "EXEC: $tool → passive (auto-approved)"
            ;;
        1)
            debug "EXEC: $tool → active probing (logged)"
            ;;
        2)
            if [[ "${SCOPE_ALLOW_INTRUSIVE:-false}" != "true" ]]; then
                err "EXEC BLOCKED: $tool requires intrusive permission (level 2)"
                _exec_log "BLOCKED" "$tool" "$target_url" "intrusive not allowed"
                return 1
            fi
            warn "EXEC: $tool → intrusive action (requires approval)"
            _exec_approval_gate "$tool" "$target_url" || return 1
            ;;
        3)
            err "EXEC BLOCKED: $tool is destructive (level 3) — always requires explicit override"
            _exec_log "BLOCKED" "$tool" "$target_url" "destructive action denied"
            return 1
            ;;
    esac

    # Scope check if URL provided
    if [[ -n "$target_url" ]] && type scope_check_url &>/dev/null; then
        local action="GET"
        [[ "$tool" == *"POST"* ]] && action="POST"
        [[ "$tool" == *"PUT"* ]] && action="PUT"
        [[ "$tool" == *"DELETE"* ]] && action="DELETE"
        scope_check_url "$target_url" "$action" || return 1
    fi

    # Update counters
    _exec_increment "$tool" "$target_url"
    return 0
}

# Emergency stop — halt all execution immediately
exec_estop() {
    local target="$1"
    local reason="${2:-manual trigger}"
    local estop_file="$WORKFLOW_DIR/state/$target/.estop"

    date -u +"%Y-%m-%dT%H:%M:%SZ" > "$estop_file"
    echo "$reason" >> "$estop_file"

    # Update state
    if [[ -f "$EXEC_STATE_FILE" ]]; then
        local tmp
        tmp=$(jq '.estop_triggered = true' "$EXEC_STATE_FILE")
        echo "$tmp" > "$EXEC_STATE_FILE"
    fi

    err "═══════════════════════════════════════"
    err "  E-STOP TRIGGERED: $reason"
    err "  All execution halted for target: $target"
    err "  Clear with: artex estop-clear $target"
    err "═══════════════════════════════════════"

    _exec_log "ESTOP" "all" "" "reason=$reason"
}

# Clear e-stop
exec_estop_clear() {
    local target="$1"
    local estop_file="$WORKFLOW_DIR/state/$target/.estop"

    if [[ -f "$estop_file" ]]; then
        rm -f "$estop_file"

        if [[ -f "$EXEC_STATE_FILE" ]]; then
            local tmp
            tmp=$(jq '.estop_triggered = false' "$EXEC_STATE_FILE")
            echo "$tmp" > "$EXEC_STATE_FILE"
        fi

        ok "E-STOP cleared for target: $target"
        _exec_log "ESTOP_CLEAR" "all" "" "cleared by operator"
    else
        info "No e-stop was active for $target"
    fi
}

# Print execution status
exec_status() {
    if [[ ! -f "$EXEC_STATE_FILE" ]]; then
        warn "No execution state found"
        return 1
    fi

    echo "╔══════════════════════════════════════╗"
    echo "║       EXECUTION STATUS               ║"
    echo "╠══════════════════════════════════════╣"
    echo "║ Total requests: $(jq -r '.total_requests' "$EXEC_STATE_FILE")"
    echo "║ Budget max:     $EXEC_MAX_REQUESTS"
    echo "║ This minute:    $(jq -r '.requests_this_minute' "$EXEC_STATE_FILE")"
    echo "║ Rate limit:     ${RATE_LIMIT:-5}/sec"
    echo "║ Approvals:      $(jq -r '.approvals_granted' "$EXEC_STATE_FILE") granted, $(jq -r '.approvals_denied' "$EXEC_STATE_FILE") denied"
    echo "║ E-STOP:         $(jq -r '.estop_triggered' "$EXEC_STATE_FILE")"
    echo "║ Last tool:      $(jq -r '.last_tool' "$EXEC_STATE_FILE")"
    echo "╚══════════════════════════════════════╝"
}

# Internal: human approval gate for level-2 actions
_exec_approval_gate() {
    local tool="$1" target_url="$2"
    warn "═══════════════════════════════════════"
    warn "  APPROVAL REQUIRED"
    warn "  Tool:   $tool"
    warn "  Target: $target_url"
    warn "  Level:  INTRUSIVE"
    warn "═══════════════════════════════════════"
    _exec_log "APPROVAL_REQUIRED" "$tool" "$target_url" "awaiting human"
    # In AI agent context, this prints the warning and the agent must get user confirmation
    # The agent (Claude/Kimi) handles the actual approval flow
    return 0
}

# Internal: increment execution counters
_exec_increment() {
    local tool="$1" target_url="$2"
    if [[ -f "$EXEC_STATE_FILE" ]]; then
        local now
        now=$(date +%s)
        local tmp
        tmp=$(jq \
            --arg tool "$tool" \
            --arg url "$target_url" \
            --argjson now "$now" \
            '
            .total_requests += 1 |
            .requests_this_minute += 1 |
            .last_tool = $tool |
            .last_target = $url |
            if ($now - .minute_window_start) >= 60 then
                .requests_this_minute = 1 |
                .minute_window_start = $now
            else . end
            ' "$EXEC_STATE_FILE")
        echo "$tmp" > "$EXEC_STATE_FILE"
    fi
}

# Internal: execution audit log
_exec_log() {
    local verdict="$1" tool="$2" target="$3" reason="$4"
    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    local log_file
    log_file="$(dirname "$EXEC_STATE_FILE")/audit/exec.log"
    mkdir -p "$(dirname "$log_file")"
    printf "%s\t%s\t%s\t%s\t%s\n" "$ts" "$verdict" "$tool" "$target" "$reason" >> "$log_file"
}
