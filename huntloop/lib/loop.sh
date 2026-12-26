#!/usr/bin/env bash
# LOOP phase — autonomous cycling: plan → deploy → monitor → analyze → repeat

loop_run() {
    local max_rounds="${LOOP_MAX_ROUNDS:-5}"
    local min_coverage="${LOOP_MIN_COVERAGE:-85}"
    local stop_no_new="${LOOP_STOP_NO_NEW:-true}"

    info "Starting autonomous loop for: $TARGET_NAME"
    info "Max rounds: $max_rounds | Min coverage: ${min_coverage}% | Stop on no new: $stop_no_new"
    echo ""

    local round
    round="$(state_get '.current_round' 2>/dev/null || echo 0)"

    while [[ "$round" -lt "$max_rounds" ]]; do
        ((round++))
        state_increment_round

        echo ""
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        echo "  ROUND $round / $max_rounds"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        echo ""

        local findings_before=0
        if [[ -s "$(state_dir)/findings.json" ]]; then
            findings_before="$(jq 'length' "$(state_dir)/findings.json" 2>/dev/null || echo 0)"
        fi

        # Phase 1: Plan
        info "Round $round — Planning..."
        if ! plan_run; then
            warn "Plan phase failed in round $round"
            break
        fi

        # Check if plan has tasks
        local planned_count
        planned_count="$(jq '[.tasks[] | select(.status == "planned")] | length' "$(state_dir)/plan.json" 2>/dev/null || echo 0)"

        if [[ "$planned_count" -eq 0 ]]; then
            ok "No new tasks to deploy — all coverage gaps filled"
            break
        fi

        # Phase 2: Deploy
        info "Round $round — Deploying $planned_count tasks..."
        if ! deploy_run; then
            err "Deploy phase failed in round $round"
            break
        fi

        # Phase 3: Monitor (wait for completion)
        info "Round $round — Monitoring until tasks complete..."
        monitor_watch

        # Phase 4: Analyze
        info "Round $round — Analyzing results..."
        if ! analyze_run; then
            warn "Analysis phase failed in round $round"
            continue
        fi

        # Check stop conditions
        local findings_after
        findings_after="$(jq 'length' "$(state_dir)/findings.json" 2>/dev/null || echo 0)"
        local new_findings=$((findings_after - findings_before))

        info "Round $round results: +$new_findings new findings (total: $findings_after)"

        # Condition 1: Coverage threshold met
        local coverage_pct
        coverage_pct="$(jq '.coverage.coverage_percent' "$(state_dir)/analysis.json" 2>/dev/null || echo 0)"
        local high_gaps
        high_gaps="$(jq '[.gaps[] | select(.task_type != "verification")] | length' "$(state_dir)/analysis.json" 2>/dev/null || echo 0)"

        if [[ "$coverage_pct" -ge "$min_coverage" ]] && [[ "$high_gaps" -eq 0 ]]; then
            ok "Coverage target met: ${coverage_pct}% >= ${min_coverage}% with no gaps"
            break
        fi

        # Condition 2: No new findings
        if [[ "$stop_no_new" == "true" ]] && [[ "$new_findings" -eq 0 ]]; then
            warn "No new findings in round $round — stopping (diminishing returns)"
            break
        fi

        # Brief pause between rounds
        info "Pausing ${LOOP_ROUND_DELAY:-30}s before next round..."
        sleep "${LOOP_ROUND_DELAY:-30}"
    done

    echo ""
    loop_print_summary "$round" "$max_rounds"
}

loop_print_summary() {
    local completed_rounds="$1"
    local max_rounds="$2"

    local sdir
    sdir="$(state_dir)"

    local total_findings=0 total_tasks=0
    if [[ -s "$sdir/findings.json" ]]; then
        total_findings="$(jq 'length' "$sdir/findings.json" 2>/dev/null || echo 0)"
    fi
    if [[ -s "$sdir/tasks.json" ]]; then
        total_tasks="$(jq 'length' "$sdir/tasks.json" 2>/dev/null || echo 0)"
    fi

    local coverage_pct=0
    if [[ -s "$sdir/analysis.json" ]]; then
        coverage_pct="$(jq '.coverage.coverage_percent' "$sdir/analysis.json" 2>/dev/null || echo 0)"
    fi

    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║              Loop Complete                              ║"
    echo "╠══════════════════════════════════════════════════════════╣"
    printf "║  Target:     %-40s  ║\n" "$TARGET_NAME"
    printf "║  Rounds:     %-3s / %-3s                                  ║\n" "$completed_rounds" "$max_rounds"
    printf "║  Tasks:      %-6s                                     ║\n" "$total_tasks"
    printf "║  Findings:   %-6s                                     ║\n" "$total_findings"
    printf "║  Coverage:   %-3s%%                                      ║\n" "$coverage_pct"
    echo "╚══════════════════════════════════════════════════════════╝"
    echo ""

    if [[ -s "$sdir/analysis.json" ]]; then
        local gap_count
        gap_count="$(jq '.gaps | length' "$sdir/analysis.json")"
        local chain_count
        chain_count="$(jq '.chains | length' "$sdir/analysis.json")"

        if [[ "$gap_count" -gt 0 ]]; then
            warn "$gap_count coverage gaps remain"
            echo "  Run: artex loop $TARGET_NAME (or manually: artex plan → deploy → monitor → analyze)"
        fi

        if [[ "$chain_count" -gt 0 ]]; then
            info "$chain_count potential exploit chains identified"
            echo "  Review: artex analyze $TARGET_NAME"
        fi
    fi

    echo ""
    echo "Export findings: artex findings $TARGET_NAME"
    echo "Full report:    artex analyze $TARGET_NAME"
}
