#!/usr/bin/env bash
# audit.sh — Centralized observability & audit trail
# Sourced by artex.sh; do not execute directly.
#
# Provides: execution logs, decision logs, tool invocation audit,
# health checks, error tracking, trace IDs.

AUDIT_DIR=""
AUDIT_EXEC_LOG=""
AUDIT_DECISION_LOG=""
AUDIT_ERROR_LOG=""
AUDIT_HEALTH_LOG=""

audit_init() {
    local target="$1"
    AUDIT_DIR="$WORKFLOW_DIR/state/$target/audit"

    mkdir -p "$AUDIT_DIR"
    AUDIT_EXEC_LOG="$AUDIT_DIR/exec.log"
    AUDIT_DECISION_LOG="$AUDIT_DIR/decisions.log"
    AUDIT_ERROR_LOG="$AUDIT_DIR/errors.log"
    AUDIT_HEALTH_LOG="$AUDIT_DIR/health.log"

    ok "Audit system initialized at $AUDIT_DIR"
}

# Generate a trace ID for correlating related operations
audit_trace_id() {
    echo "tr-$(date +%s)-$(head -c 4 /dev/urandom | xxd -p)"
}

# Log a tool invocation
audit_tool() {
    local trace_id="$1"
    local tool="$2"
    local target="$3"
    local result="${4:-ok}"
    local duration_ms="${5:-0}"

    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    printf "%s\t%s\tTOOL\t%s\t%s\t%s\t%dms\n" \
        "$ts" "$trace_id" "$tool" "$target" "$result" "$duration_ms" \
        >> "$AUDIT_EXEC_LOG"
}

# Log an agent decision (phase transition, skill selection, etc.)
audit_decision() {
    local trace_id="$1"
    local decision="$2"
    local reason="$3"
    local context="${4:-}"

    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    printf "%s\t%s\tDECISION\t%s\t%s\t%s\n" \
        "$ts" "$trace_id" "$decision" "$reason" "$context" \
        >> "$AUDIT_DECISION_LOG"
}

# Log an error
audit_error() {
    local trace_id="$1"
    local component="$2"
    local error_msg="$3"
    local severity="${4:-ERROR}"

    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    printf "%s\t%s\t%s\t%s\t%s\n" \
        "$ts" "$trace_id" "$severity" "$component" "$error_msg" \
        >> "$AUDIT_ERROR_LOG"
}

# Health check: proxy chain
audit_health_proxy() {
    local trace_id="${1:-$(audit_trace_id)}"
    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    # Check mitmproxy
    local mitm_ok=false
    if curl -s --connect-timeout 2 --proxy http://127.0.0.1:8788 http://httpbin.org/ip &>/dev/null; then
        mitm_ok=true
    fi

    # Check Burp
    local burp_ok=false
    if curl -s --connect-timeout 2 http://127.0.0.1:8080 &>/dev/null; then
        burp_ok=true
    fi

    # Check Praetor API
    local praetor_ok=false
    if curl -s --connect-timeout 2 http://127.0.0.1:8111 &>/dev/null; then
        praetor_ok=true
    fi

    printf "%s\t%s\tHEALTH\tmitmproxy=%s\tburp=%s\tpraetor=%s\n" \
        "$ts" "$trace_id" "$mitm_ok" "$burp_ok" "$praetor_ok" \
        >> "$AUDIT_HEALTH_LOG"

    if [[ "$mitm_ok" == "true" && "$burp_ok" == "true" && "$praetor_ok" == "true" ]]; then
        ok "Proxy chain healthy: mitmproxy=$mitm_ok burp=$burp_ok praetor=$praetor_ok"
        return 0
    else
        warn "Proxy chain degraded: mitmproxy=$mitm_ok burp=$burp_ok praetor=$praetor_ok"
        return 1
    fi
}

# Health check: tools
audit_health_tools() {
    local trace_id="${1:-$(audit_trace_id)}"
    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    local failed=0

    for tool in httpx subfinder nuclei katana ffuf nmap; do
        if ! command -v "$tool" &>/dev/null; then
            printf "%s\t%s\tHEALTH\ttool_missing=%s\n" "$ts" "$trace_id" "$tool" >> "$AUDIT_HEALTH_LOG"
            warn "Tool not found: $tool"
            failed=$((failed + 1))
        fi
    done

    if [[ "$failed" -eq 0 ]]; then
        ok "Core tools healthy"
    else
        warn "$failed core tools missing"
    fi
    return "$failed"
}

# Print audit summary
audit_summary() {
    echo "╔══════════════════════════════════════╗"
    echo "║        AUDIT SUMMARY                 ║"
    echo "╠══════════════════════════════════════╣"

    if [[ -f "$AUDIT_EXEC_LOG" ]]; then
        echo "║ Tool invocations: $(wc -l < "$AUDIT_EXEC_LOG")"
        echo "║ Last tool:        $(tail -1 "$AUDIT_EXEC_LOG" | cut -f4)"
    else
        echo "║ Tool invocations: 0"
    fi

    if [[ -f "$AUDIT_DECISION_LOG" ]]; then
        echo "║ Decisions logged: $(wc -l < "$AUDIT_DECISION_LOG")"
    fi

    if [[ -f "$AUDIT_ERROR_LOG" ]]; then
        local err_count
        err_count=$(wc -l < "$AUDIT_ERROR_LOG")
        echo "║ Errors tracked:   $err_count"
        if [[ "$err_count" -gt 0 ]]; then
            echo "║ Last error:       $(tail -1 "$AUDIT_ERROR_LOG" | cut -f5 | head -c 50)"
        fi
    else
        echo "║ Errors tracked:   0"
    fi

    if [[ -f "$AUDIT_HEALTH_LOG" ]]; then
        echo "║ Health checks:    $(wc -l < "$AUDIT_HEALTH_LOG")"
        echo "║ Last health:      $(tail -1 "$AUDIT_HEALTH_LOG" | cut -f4-)"
    fi

    local total_size
    total_size=$(du -sh "$AUDIT_DIR" 2>/dev/null | cut -f1)
    echo "║ Audit log size:   ${total_size:-0}"
    echo "╚══════════════════════════════════════╝"
}

# Export audit trail for a date range (for compliance)
audit_export() {
    local output_file="$1"
    local from_date="${2:-1970-01-01}"
    local to_date="${3:-2099-12-31}"

    {
        echo "=== HUNTLOOP AUDIT EXPORT ==="
        echo "Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "Range: $from_date to $to_date"
        echo ""

        echo "--- TOOL INVOCATIONS ---"
        [[ -f "$AUDIT_EXEC_LOG" ]] && awk -v from="$from_date" -v to="$to_date" \
            '$1 >= from && $1 <= to' "$AUDIT_EXEC_LOG" || echo "(none)"
        echo ""

        echo "--- DECISIONS ---"
        [[ -f "$AUDIT_DECISION_LOG" ]] && awk -v from="$from_date" -v to="$to_date" \
            '$1 >= from && $1 <= to' "$AUDIT_DECISION_LOG" || echo "(none)"
        echo ""

        echo "--- ERRORS ---"
        [[ -f "$AUDIT_ERROR_LOG" ]] && awk -v from="$from_date" -v to="$to_date" \
            '$1 >= from && $1 <= to' "$AUDIT_ERROR_LOG" || echo "(none)"
        echo ""

        echo "--- HEALTH ---"
        [[ -f "$AUDIT_HEALTH_LOG" ]] && awk -v from="$from_date" -v to="$to_date" \
            '$1 >= from && $1 <= to' "$AUDIT_HEALTH_LOG" || echo "(none)"

    } > "$output_file"

    ok "Audit exported to $output_file"
}

# Tail live execution log
audit_tail() {
    local lines="${1:-20}"
    if [[ -f "$AUDIT_EXEC_LOG" ]]; then
        tail -n "$lines" "$AUDIT_EXEC_LOG"
    else
        info "No execution log yet"
    fi
}
