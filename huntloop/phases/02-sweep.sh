#!/usr/bin/env bash
# =============================================================================
# Phase 02 — Vulnerability Sweep
# =============================================================================
# 47-row coverage matrix: dispatches BB-Skills via skill-selector for every
# endpoint × vuln-class pair. Tracks coverage in the ledger.
# =============================================================================

SWEEP_VULNCLASSES=(
    sqli xss csrf ssrf idor lfi rce ssti xxe
    open_redirect cors clickjacking
    file_upload deserialization race_condition
    jwt_bypass oauth_bypass mfa_bypass session_fixation
    business_logic privilege_escalation
    graphql_abuse api_misconfig websocket
    cache_poisoning http_smuggling host_header
    crlf_injection command_injection ldap_injection
    nosql_injection xpath_injection
    subdomain_takeover
    information_disclosure
    broken_access_control
    mass_assignment parameter_pollution
    insecure_direct_object_reference
    server_side_template_injection
    xml_external_entity
    path_traversal
    unvalidated_redirect
    weak_crypto
    default_credentials
    verbose_errors
    rate_limiting_bypass
    account_takeover
    self_xss
    dos
)

phase_02_sweep() {
    local sdir
    sdir="$(state_dir)"
    info "Phase 02: Vulnerability Sweep starting..."

    local endpoints_file="$sdir/recon/all-endpoints.txt"
    if [[ ! -s "$endpoints_file" ]]; then
        warn "No endpoints found — run recon first"
        return 1
    fi

    # Initialize coverage ledger
    if type -t ledger_init &>/dev/null; then
        ledger_init
    fi

    # Seed ledger with all endpoints
    if type -t ledger_add_endpoints_from_file &>/dev/null; then
        ledger_add_endpoints_from_file "$endpoints_file"
    fi

    # Group endpoints by type for efficient dispatch
    _sweep_classify_endpoints "$sdir"

    # Dispatch skills per priority
    local priorities
    priorities="${ENGAGEMENT_PRIORITY:-auth,idor,injection,api,recon}"

    local IFS=','
    for task_type in $priorities; do
        _sweep_dispatch_task_type "$sdir" "$task_type"
    done
    unset IFS

    # Catch remaining untested classes
    _sweep_fill_gaps "$sdir"

    phase_02_summary "$sdir"
    ok "Phase 02: Vulnerability Sweep complete"
}

_sweep_classify_endpoints() {
    local sdir="$1"
    local endpoints_file="$sdir/recon/all-endpoints.txt"
    local out="$sdir/sweep"
    mkdir -p "$out"

    info "Classifying endpoints by type..."

    # API endpoints
    grep -iE '(/api/|/v[0-9]/|/graphql|/rest/)' "$endpoints_file" > "$out/api-endpoints.txt" 2>/dev/null || true

    # Auth endpoints
    grep -iE '(login|auth|oauth|token|session|signup|register|password|forgot)' "$endpoints_file" > "$out/auth-endpoints.txt" 2>/dev/null || true

    # File/upload endpoints
    grep -iE '(upload|file|import|export|download|attachment|media)' "$endpoints_file" > "$out/file-endpoints.txt" 2>/dev/null || true

    # Admin endpoints
    grep -iE '(admin|manage|dashboard|console|config|setting)' "$endpoints_file" > "$out/admin-endpoints.txt" 2>/dev/null || true

    # State-changing (POST/PUT/DELETE candidates)
    grep -iE '(create|update|delete|edit|modify|save|submit|add|remove|change)' "$endpoints_file" > "$out/state-changing.txt" 2>/dev/null || true

    ok "Endpoints classified"
}

_sweep_dispatch_task_type() {
    local sdir="$1"
    local task_type="$2"

    info "Dispatching task type: $task_type"

    # Use skill-selector to find matching skills
    local skills_list=""
    if type -t skill_selector_route &>/dev/null; then
        skills_list="$(skill_selector_route "$task_type" "${TECH_BACKEND:-unknown}" "${TECH_AUTH:-unknown}" "${TECH_WAF:-none}" "${TECH_API_STYLE:-rest}" 2>/dev/null)" || true
    fi

    if [[ -z "$skills_list" ]]; then
        warn "No skills matched for task type: $task_type"
        return
    fi

    # Create task entries
    local task_id
    task_id="$(state_add_task "$task_type" "Sweep: $task_type" "$skills_list" 2>/dev/null || echo "")"

    # Record dispatch
    local dispatch_file="$sdir/sweep/dispatch-${task_type}.json"
    jq -n \
        --arg type "$task_type" \
        --arg skills "$skills_list" \
        --arg task_id "${task_id:-pending}" \
        --arg status "dispatched" \
        '{task_type: $type, skills: ($skills | split(",")), task_id: $task_id, status: $status, dispatched_at: now | todate}' \
        > "$dispatch_file"

    ok "Dispatched $task_type → $(echo "$skills_list" | tr ',' '\n' | wc -l) skills"
}

_sweep_fill_gaps() {
    local sdir="$1"

    if ! type -t ledger_get_gaps &>/dev/null; then
        return
    fi

    info "Checking for untested coverage gaps..."
    local gaps
    gaps="$(ledger_get_gaps 2>/dev/null)" || return

    local gap_count
    gap_count="$(echo "$gaps" | jq 'length' 2>/dev/null || echo 0)"

    if [[ "$gap_count" -gt 0 ]]; then
        warn "$gap_count coverage gaps remain — will be addressed in next iteration"
        echo "$gaps" | jq '.' > "$sdir/sweep/remaining-gaps.json"
    else
        ok "Full coverage achieved!"
    fi
}

phase_02_summary() {
    local sdir="$1"
    echo ""
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║                  Sweep Summary                         ║"
    echo "╠══════════════════════════════════════════════════════════╣"

    local dispatched=0 skills_used=0
    if [[ -d "$sdir/sweep" ]]; then
        dispatched="$(ls "$sdir/sweep"/dispatch-*.json 2>/dev/null | wc -l)"
        skills_used="$(jq -r '.skills[]' "$sdir/sweep"/dispatch-*.json 2>/dev/null | sort -u | wc -l)"
    fi

    local coverage_pct="N/A"
    if type -t ledger_compute_summary &>/dev/null; then
        coverage_pct="$(ledger_compute_summary 2>/dev/null | jq -r '.coverage_pct // "N/A"')" || coverage_pct="N/A"
    fi

    printf "║  Task types dispatched: %-6s                         ║\n" "$dispatched"
    printf "║  Unique skills used:    %-6s                         ║\n" "$skills_used"
    printf "║  Coverage:              %-6s                         ║\n" "$coverage_pct%"
    echo "╚══════════════════════════════════════════════════════════╝"
}
