#!/usr/bin/env bash
# =============================================================================
# Phase 08 — Iterate
# =============================================================================
# Analyzes coverage gaps, failed probes, and chain opportunities to decide
# what the next round should focus on. Implements "Feel → Expand → Repeat".
# =============================================================================

phase_08_iterate() {
    local sdir
    sdir="$(state_dir)"
    info "Phase 08: Iteration Analysis starting..."

    mkdir -p "$sdir/iterate"

    local round
    round="$(state_get '.current_round' 2>/dev/null || echo 1)"
    local next_round=$((round + 1))
    local max_rounds="${LOOP_MAX_ROUNDS:-3}"

    if [[ "$next_round" -gt "$max_rounds" ]]; then
        info "Maximum rounds reached ($max_rounds), no further iteration"
        echo '{"decision": "stop", "reason": "max_rounds_reached"}' > "$sdir/iterate/round-${round}-decision.json"
        return 0
    fi

    # Gather signals for next-round decisions
    local gaps=0 partials=0 probes=0 findings=0 coverage_pct=0

    # 1. Coverage gaps
    if type -t ledger_get_gaps &>/dev/null; then
        local gap_data
        gap_data="$(ledger_get_gaps 2>/dev/null)" || gap_data="[]"
        gaps="$(echo "$gap_data" | jq 'length')"
    fi

    # 2. Partial verdicts (need more evidence)
    if type -t ledger_get_partials &>/dev/null; then
        local partial_data
        partial_data="$(ledger_get_partials 2>/dev/null)" || partial_data="[]"
        partials="$(echo "$partial_data" | jq 'length')"
    fi

    # 3. Chain probes pending
    if [[ -s "$sdir/chains/probe-tasks.json" ]]; then
        probes="$(jq 'length' "$sdir/chains/probe-tasks.json")"
    fi

    # 4. Total findings
    if [[ -s "$sdir/findings.json" ]]; then
        findings="$(jq 'length' "$sdir/findings.json")"
    fi

    # 5. Coverage percentage
    if type -t ledger_compute_summary &>/dev/null; then
        coverage_pct="$(ledger_compute_summary 2>/dev/null | jq -r '.coverage_pct // 0')" || coverage_pct=0
    fi

    # Decision logic
    local decision="continue" reason="" next_focus="[]"

    if [[ "$coverage_pct" -ge 95 ]] && [[ "$probes" -eq 0 ]] && [[ "$partials" -eq 0 ]]; then
        decision="stop"
        reason="Coverage at ${coverage_pct}%, no pending probes or partials"
    elif [[ "$gaps" -eq 0 ]] && [[ "$probes" -eq 0 ]]; then
        decision="stop"
        reason="No coverage gaps and no chain probes remaining"
    else
        reason="Coverage at ${coverage_pct}%, ${gaps} gaps, ${partials} partials, ${probes} chain probes"

        # Prioritize next round focus
        if [[ "$probes" -gt 0 ]]; then
            next_focus="$(echo "$next_focus" | jq '. + ["chain_probes"]')"
        fi
        if [[ "$partials" -gt 0 ]]; then
            next_focus="$(echo "$next_focus" | jq '. + ["partial_evidence"]')"
        fi
        if [[ "$gaps" -gt 0 ]]; then
            next_focus="$(echo "$next_focus" | jq '. + ["coverage_gaps"]')"
        fi
    fi

    # Build next-round task list
    local next_tasks="[]"
    if [[ "$decision" == "continue" ]]; then
        next_tasks="$(_iterate_build_next_tasks "$sdir" "$next_focus")"
    fi

    # Save decision
    jq -n \
        --arg decision "$decision" \
        --arg reason "$reason" \
        --argjson round "$round" \
        --argjson next_round "$next_round" \
        --argjson gaps "$gaps" \
        --argjson partials "$partials" \
        --argjson probes "$probes" \
        --argjson findings "$findings" \
        --argjson coverage_pct "$coverage_pct" \
        --argjson next_focus "$next_focus" \
        --argjson next_tasks "$next_tasks" \
        '{
            decision: $decision,
            reason: $reason,
            current_round: $round,
            next_round: $next_round,
            stats: {gaps: $gaps, partials: $partials, probes: $probes, findings: $findings, coverage_pct: $coverage_pct},
            next_focus: $next_focus,
            next_tasks: $next_tasks,
            decided_at: now | todate
        }' > "$sdir/iterate/round-${round}-decision.json"

    # Advance round counter if continuing
    if [[ "$decision" == "continue" ]]; then
        state_set ".current_round" "$next_round" 2>/dev/null || true
        ok "Iteration decided: CONTINUE to round $next_round (${reason})"
    else
        ok "Iteration decided: STOP (${reason})"
    fi

    phase_08_summary "$sdir" "$decision" "$reason"
}

_iterate_build_next_tasks() {
    local sdir="$1"
    local focus_areas="$2"
    local tasks="[]"

    # From chain probes
    if echo "$focus_areas" | jq -e 'index("chain_probes")' &>/dev/null; then
        if [[ -s "$sdir/chains/probe-tasks.json" ]]; then
            local chain_tasks
            chain_tasks="$(jq '[.[] | {type: "chain_probe", task_type: .task_type, target: .probe_for, chain: .chain}]' "$sdir/chains/probe-tasks.json")"
            tasks="$(echo "$tasks" | jq --argjson ct "$chain_tasks" '. + $ct')"
        fi
    fi

    # From partial evidence
    if echo "$focus_areas" | jq -e 'index("partial_evidence")' &>/dev/null; then
        if type -t ledger_get_partials &>/dev/null; then
            local partial_tasks
            partial_tasks="$(ledger_get_partials 2>/dev/null | jq '[.[] | {type: "evidence_gather", endpoint: .endpoint, vulnclass: .vulnclass, notes: .notes}]')" || partial_tasks="[]"
            tasks="$(echo "$tasks" | jq --argjson pt "$partial_tasks" '. + $pt')"
        fi
    fi

    # From coverage gaps (sample top 20 to avoid explosion)
    if echo "$focus_areas" | jq -e 'index("coverage_gaps")' &>/dev/null; then
        if type -t ledger_get_gaps &>/dev/null; then
            local gap_tasks
            gap_tasks="$(ledger_get_gaps 2>/dev/null | jq '[.[:20] | .[] | {type: "coverage_fill", endpoint: .endpoint, vulnclass: .vulnclass}]')" || gap_tasks="[]"
            tasks="$(echo "$tasks" | jq --argjson gt "$gap_tasks" '. + $gt')"
        fi
    fi

    echo "$tasks"
}

phase_08_summary() {
    local sdir="$1"
    local decision="$2"
    local reason="$3"

    echo ""
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║                Iteration Decision                      ║"
    echo "╠══════════════════════════════════════════════════════════╣"

    if [[ "$decision" == "continue" ]]; then
        printf "║  Decision: %-43s ║\n" "CONTINUE"
    else
        printf "║  Decision: %-43s ║\n" "STOP"
    fi
    printf "║  Reason:   %-43s ║\n" "${reason:0:43}"

    local round
    round="$(state_get '.current_round' 2>/dev/null || echo "?")"
    printf "║  Round:    %-43s ║\n" "$round"

    echo "╚══════════════════════════════════════════════════════════╝"
}
