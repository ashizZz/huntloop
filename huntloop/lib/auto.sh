#!/usr/bin/env bash
# =============================================================================
# AUTO — Full autonomous pipeline orchestrator
# =============================================================================
# Wires every phase of the HuntLoop workflow into a single command:
#
#   Phase 1: Initialize state + load target config
#   Phase 2: Reconnaissance (tool scans + HexBrain intel + ARTEX facts)
#   Phase 3: Coverage ledger seed (register all discovered endpoints)
#   Phase 4: Autonomous loop (plan → deploy → monitor → analyze × N rounds)
#   Phase 5: Coverage ledger update (import findings into ledger)
#   Phase 6: Triage gate (evidence validation + severity floors)
#   Phase 7: Final reporting (coverage report + triaged findings)
#
# Usage: artex auto <target> [--max-rounds=N] [--dry-run] [--batch]
# =============================================================================

auto_run() {
    local start_ts
    start_ts="$(date +%s)"

    echo ""
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║        HuntLoop Autonomous Pipeline                     ║"
    echo "║        Target: $(printf '%-40s' "$TARGET_NAME")  ║"
    echo "║        Started: $(date -u +%Y-%m-%dT%H:%M:%SZ)                     ║"
    echo "╚══════════════════════════════════════════════════════════╝"
    echo ""

    # ─── Phase 1: Initialize ──────────────────────────────────────
    info "Phase 1/7 — Initializing state..."
    state_init "$TARGET_NAME"
    state_set_phase "auto_init"

    local sdir
    sdir="$(state_dir)"

    info "Target: $TARGET_NAME"
    info "Domains: ${TARGET_DOMAINS:-none}"
    info "Tech: backend=$TECH_BACKEND auth=$TECH_AUTH waf=${TECH_WAF:-none} api=$TECH_API_STYLE"
    info "Priority: ${ENGAGEMENT_PRIORITY:-auth,idor,injection,lfi,recon,api}"
    echo ""

    # ─── Phase 2: Reconnaissance ──────────────────────────────────
    info "Phase 2/7 — Reconnaissance..."
    state_set_phase "auto_recon"

    if type -t recon_run &>/dev/null; then
        recon_run || warn "Recon had errors (continuing with partial results)"
    else
        warn "Recon module not loaded — loading known endpoints only"
        # Seed endpoints from target.env
        if [[ -n "${KNOWN_ENDPOINTS:-}" ]]; then
            local ep_file="$sdir/endpoints.json"
            local eps="[]"
            while IFS= read -r ep; do
                ep="$(echo "$ep" | xargs)"
                [[ -z "$ep" ]] && continue
                eps="$(echo "$eps" | jq --arg e "$ep" '. + [$e]')"
            done <<< "$KNOWN_ENDPOINTS"
            echo "$eps" > "$ep_file"
            ok "Loaded $(echo "$eps" | jq 'length') known endpoints"
        fi
    fi

    # Count what recon found
    local endpoint_count=0
    if [[ -s "$sdir/endpoints.json" ]]; then
        endpoint_count="$(jq 'length' "$sdir/endpoints.json" 2>/dev/null || echo 0)"
    fi
    ok "Recon complete: $endpoint_count endpoints discovered"
    echo ""

    # ─── Phase 3: Seed Coverage Ledger ────────────────────────────
    info "Phase 3/7 — Seeding coverage ledger..."
    state_set_phase "auto_ledger_seed"

    if type -t ledger_init &>/dev/null; then
        ledger_init

        if [[ -s "$sdir/endpoints.json" ]]; then
            ledger_add_endpoints_from_file "$sdir/endpoints.json"
        fi

        # Also add known endpoints that may not have been in the JSON
        if [[ -n "${KNOWN_ENDPOINTS:-}" ]]; then
            while IFS= read -r ep; do
                ep="$(echo "$ep" | xargs)"
                [[ -z "$ep" ]] && continue
                ledger_add_endpoint "GET $ep" 2>/dev/null || true
            done <<< "$KNOWN_ENDPOINTS"
        fi

        local initial_pct
        initial_pct="$(ledger_compute_summary)"
        ok "Coverage ledger seeded: ${initial_pct}% completion (all untested)"
    else
        warn "Coverage ledger module not loaded"
    fi
    echo ""

    # ─── Phase 4: Autonomous Loop ─────────────────────────────────
    info "Phase 4/7 — Autonomous attack loop..."
    state_set_phase "auto_loop"

    if type -t loop_run &>/dev/null; then
        loop_run
    else
        warn "Loop module not available — running single plan→deploy→monitor→analyze cycle"
        auto_single_cycle
    fi
    echo ""

    # ─── Phase 5: Update Coverage Ledger with Findings ────────────
    info "Phase 5/7 — Updating coverage ledger with findings..."
    state_set_phase "auto_ledger_update"

    if type -t ledger_bulk_record_from_findings &>/dev/null; then
        ledger_bulk_record_from_findings
        local final_pct
        final_pct="$(ledger_compute_summary)"
        ok "Coverage: ${final_pct}%"
    fi
    echo ""

    # ─── Phase 6: Triage Gate ─────────────────────────────────────
    info "Phase 6/7 — Running triage gate..."
    state_set_phase "auto_triage"

    if type -t triage_run &>/dev/null; then
        triage_run || warn "Triage gate had issues"
    else
        warn "Triage gate module not loaded"
    fi
    echo ""

    # ─── Phase 7: Final Report ────────────────────────────────────
    info "Phase 7/7 — Final report..."
    state_set_phase "auto_complete"

    local end_ts
    end_ts="$(date +%s)"
    local duration=$(( end_ts - start_ts ))
    local duration_min=$(( duration / 60 ))

    auto_print_final_report "$duration_min"

    ok "Pipeline complete. State directory: $sdir"
    echo ""
    echo "Next steps:"
    echo "  Review triaged findings:  artex triage $TARGET_NAME"
    echo "  Coverage details:         artex coverage $TARGET_NAME"
    echo "  Export findings:          artex findings $TARGET_NAME --dedup"
    echo "  Partial coverage gaps:    jq '.endpoints | to_entries[] | .value | to_entries[] | select(.value.verdict == \"partial\")' $sdir/coverage-ledger.json"
}

auto_single_cycle() {
    # Fallback if loop.sh is not available
    if type -t plan_run &>/dev/null; then
        info "Planning..."
        plan_run || { warn "Plan failed"; return 1; }
    fi

    if type -t deploy_run &>/dev/null; then
        info "Deploying..."
        deploy_run || { warn "Deploy failed"; return 1; }
    fi

    if type -t monitor_watch &>/dev/null; then
        info "Monitoring..."
        monitor_watch
    fi

    if type -t analyze_run &>/dev/null; then
        info "Analyzing..."
        analyze_run || warn "Analysis failed"
    fi
}

auto_print_final_report() {
    local duration_min="$1"
    local sdir
    sdir="$(state_dir)"

    local total_findings=0 total_tasks=0
    [[ -s "$sdir/findings.json" ]] && total_findings="$(jq 'length' "$sdir/findings.json" 2>/dev/null || echo 0)"
    [[ -s "$sdir/tasks.json" ]] && total_tasks="$(jq 'length' "$sdir/tasks.json" 2>/dev/null || echo 0)"

    local rounds=0
    rounds="$(state_get '.current_round' 2>/dev/null || echo 0)"

    # Triage stats
    local triaged_pass=0 triaged_reject=0 triaged_needs=0
    if [[ -s "$sdir/triage-results.json" ]]; then
        triaged_pass="$(jq '.passed // 0' "$sdir/triage-results.json")"
        triaged_reject="$(jq '.rejected // 0' "$sdir/triage-results.json")"
        triaged_needs="$(jq '.needs_evidence // 0' "$sdir/triage-results.json")"
    fi

    # Coverage stats
    local coverage_pct=0
    if [[ -s "$sdir/coverage-ledger.json" ]]; then
        coverage_pct="$(jq '.summary.completion_pct // 0' "$sdir/coverage-ledger.json")"
    fi

    # Chain count
    local chain_count=0
    if [[ -s "$sdir/analysis.json" ]]; then
        chain_count="$(jq '.chains | length' "$sdir/analysis.json" 2>/dev/null || echo 0)"
    fi

    # Severity breakdown
    local crit=0 high=0 med=0 low=0
    if [[ -s "$sdir/findings.json" ]]; then
        crit="$(jq '[.[] | select(.severity == "critical")] | length' "$sdir/findings.json" 2>/dev/null || echo 0)"
        high="$(jq '[.[] | select(.severity == "high")] | length' "$sdir/findings.json" 2>/dev/null || echo 0)"
        med="$(jq '[.[] | select(.severity == "medium")] | length' "$sdir/findings.json" 2>/dev/null || echo 0)"
        low="$(jq '[.[] | select(.severity == "low")] | length' "$sdir/findings.json" 2>/dev/null || echo 0)"
    fi

    echo ""
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║           HuntLoop Autonomous Pipeline — Final Report       ║"
    echo "╠══════════════════════════════════════════════════════════════╣"
    printf "║  Target:     %-46s  ║\n" "$TARGET_NAME"
    printf "║  Duration:   %-3s minutes (%s rounds)                        ║\n" "$duration_min" "$rounds"
    printf "║  Tasks:      %-6s                                         ║\n" "$total_tasks"
    echo "╠──────────────────────────────────────────────────────────────╣"
    echo "║  FINDINGS                                                    ║"
    printf "║    Total:    %-6s                                         ║\n" "$total_findings"
    printf "║    Critical: %-4s  High: %-4s  Medium: %-4s  Low: %-4s      ║\n" "$crit" "$high" "$med" "$low"
    printf "║    Chains:   %-4s                                           ║\n" "$chain_count"
    echo "╠──────────────────────────────────────────────────────────────╣"
    echo "║  TRIAGE                                                      ║"
    printf "║    Passed:   %-4s  Rejected: %-4s  Needs Evidence: %-4s     ║\n" "$triaged_pass" "$triaged_reject" "$triaged_needs"
    echo "╠──────────────────────────────────────────────────────────────╣"
    echo "║  COVERAGE                                                    ║"
    printf "║    Completion: %-3s%%                                         ║\n" "$coverage_pct"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo ""

    # Print coverage ledger if available
    if type -t ledger_print_report &>/dev/null; then
        ledger_print_report
    fi

    # Warn about NEEDS-EVIDENCE findings
    if [[ "$triaged_needs" -gt 0 ]]; then
        warn "$triaged_needs finding(s) need additional evidence before submission"
        echo "  Review: jq '.results[] | select(.verdict == \"NEEDS-EVIDENCE\")' $sdir/triage-results.json"
    fi

    # Warn about partial coverage
    if type -t ledger_get_partials &>/dev/null; then
        local partial_count
        partial_count="$(ledger_get_partials | wc -l)"
        if [[ "$partial_count" -gt 0 ]]; then
            warn "$partial_count partial verdicts — these need prerequisite resolution"
        fi
    fi
}
