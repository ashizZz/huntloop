#!/usr/bin/env bash
# MONITOR phase — poll ARTEX task status and collect findings

monitor_run() {
    info "Monitoring tasks for: $TARGET_NAME"
    state_set_phase "monitor"

    if ! artex_test_conn; then
        err "Cannot connect to ARTEX server"
        return 2
    fi

    monitor_poll_all
    monitor_print_dashboard
}

monitor_watch() {
    info "Watching tasks for: $TARGET_NAME (poll every ${MONITOR_POLL_INTERVAL:-60}s)"
    state_set_phase "monitor"

    if ! artex_test_conn; then
        err "Cannot connect to ARTEX server"
        return 2
    fi

    local round=0
    local stuck_start=0
    local last_finding_count=0
    local stuck_threshold="${MONITOR_STUCK_THRESHOLD:-900}"

    while true; do
        ((round++))
        monitor_poll_all
        monitor_print_dashboard

        if monitor_check_completion; then
            ok "All tasks complete!"
            echo "Analyze with: artex analyze $TARGET_NAME"
            break
        fi

        local blockers
        blockers="$(monitor_detect_blockers)"
        if [[ -n "$blockers" ]]; then
            warn "Blockers detected:"
            echo "$blockers"
        fi

        # Stuck detection: if no new findings for MONITOR_STUCK_THRESHOLD seconds
        local current_findings=0
        if [[ -s "$(state_dir)/findings.json" ]]; then
            current_findings="$(jq 'length' "$(state_dir)/findings.json" 2>/dev/null || echo 0)"
        fi
        if [[ "$current_findings" -gt "$last_finding_count" ]]; then
            last_finding_count="$current_findings"
            stuck_start="$(date +%s)"
        elif [[ "$stuck_start" -gt 0 ]]; then
            local elapsed=$(( $(date +%s) - stuck_start ))
            if [[ "$elapsed" -ge "$stuck_threshold" ]]; then
                warn "Tasks appear stuck — no new findings for ${stuck_threshold}s"
                warn "Consider: artex analyze $TARGET_NAME"
                break
            fi
        else
            stuck_start="$(date +%s)"
        fi

        debug "Poll #$round — sleeping ${MONITOR_POLL_INTERVAL:-60}s..."
        sleep "${MONITOR_POLL_INTERVAL:-60}"
    done

    state_set_phase "monitor_done"
}

monitor_poll_all() {
    local tasks_file
    tasks_file="$(state_dir)/tasks.json"

    if [[ ! -s "$tasks_file" ]] || [[ "$(jq 'length' "$tasks_file" 2>/dev/null)" -eq 0 ]]; then
        # Try importing from ARTEX
        warn "No tasks in local state — polling ARTEX directly"
        monitor_poll_artex_direct
        return
    fi

    # Poll each task
    local task_ids
    task_ids="$(jq -r '.[].id' "$tasks_file" 2>/dev/null)"

    for tid in $task_ids; do
        monitor_poll_task "$tid"
    done

    # Collect all findings
    monitor_collect_findings
}

monitor_poll_task() {
    local task_id="$1"
    local result
    result="$(artex_sql "SELECT status, (SELECT count(*) FROM findings WHERE task_id=$task_id) as fc FROM tasks WHERE id=$task_id" 2>/dev/null)"

    if [[ -z "$result" ]]; then
        debug "Task $task_id: no response"
        return
    fi

    local status finding_count
    status="$(echo "$result" | cut -d'|' -f1 | xargs)"
    finding_count="$(echo "$result" | cut -d'|' -f2 | xargs)"

    # Update local state
    local tasks_file
    tasks_file="$(state_dir)/tasks.json"

    local tmp
    tmp="$(jq --argjson id "$task_id" --arg s "$status" --argjson fc "${finding_count:-0}" \
        '[ .[] | if .id == $id then .status = $s | .finding_count = $fc else . end ]' \
        "$tasks_file" 2>/dev/null)"

    if [[ -n "$tmp" ]]; then
        echo "$tmp" > "${tasks_file}.tmp"
        mv "${tasks_file}.tmp" "$tasks_file"
    fi
}

monitor_poll_artex_direct() {
    local result
    result="$(artex_sql "SELECT t.id, t.name, t.status, (SELECT count(*) FROM findings WHERE task_id=t.id) as fc FROM tasks t WHERE t.deleted_at IS NULL ORDER BY t.id" 2>/dev/null)"

    echo ""
    printf "%-5s %-40s %-10s %s\n" "ID" "Name" "Status" "Findings"
    echo "──────────────────────────────────────────────────────────────────"
    while IFS='|' read -r id name status fc; do
        [[ -z "$id" ]] && continue
        id="$(echo "$id" | xargs)"
        name="$(echo "$name" | xargs)"
        status="$(echo "$status" | xargs)"
        fc="$(echo "$fc" | xargs)"
        printf "%-5s %-40s %-10s %s\n" "$id" "${name:0:40}" "$status" "$fc"
    done <<< "$result"
    echo ""
}

monitor_collect_findings() {
    info "Collecting findings from ARTEX..."
    local findings_file
    findings_file="$(state_dir)/findings.json"

    local result
    result="$(artex_sql "SELECT json_agg(row_to_json(f)) FROM (SELECT f.id, f.task_id, f.vulnclass, f.name, f.severity, substring(f.summary, 1, 2000) as summary, f.verification_status, f.poe_level, f.created_at FROM findings f JOIN tasks t ON f.task_id = t.id WHERE t.deleted_at IS NULL ORDER BY f.id) f" 2>/dev/null)"

    if [[ -n "$result" && "$result" != "null" && "$result" != "" ]]; then
        echo "$result" > "${findings_file}.tmp"
        # Validate JSON
        if jq empty "${findings_file}.tmp" 2>/dev/null; then
            mv "${findings_file}.tmp" "$findings_file"
            local count
            count="$(jq 'length' "$findings_file")"
            ok "Collected $count findings"
        else
            rm -f "${findings_file}.tmp"
            warn "Invalid JSON from findings query"
        fi
    else
        debug "No findings returned"
    fi
}

monitor_print_dashboard() {
    local tasks_file findings_file
    tasks_file="$(state_dir)/tasks.json"
    findings_file="$(state_dir)/findings.json"

    local round
    round="$(state_get '.current_round' 2>/dev/null || echo 0)"

    echo ""
    echo "┌───────────────────────────────────────────────────────────┐"
    printf "│  ARTEX Monitor — %-15s │  Round %-3s  %s  │\n" "$TARGET_NAME" "$round" "$(date +%H:%M:%S)"
    echo "├───────────────────────────────────────────────────────────┤"

    if [[ -s "$tasks_file" ]] && [[ "$(jq 'length' "$tasks_file" 2>/dev/null)" -gt 0 ]]; then
        jq -r '.[] | "\(.id)|\(.name)|\(.status)|\(.finding_count // 0)"' "$tasks_file" 2>/dev/null | \
        while IFS='|' read -r id name status fc; do
            local icon
            case "$status" in
                running) icon="▶" ;;
                done)    icon="✓" ;;
                created) icon="○" ;;
                failed)  icon="✗" ;;
                paused)  icon="⏸" ;;
                *)       icon="?" ;;
            esac
            printf "│  %s Task %-3s %-28s %-8s %3s │\n" "$icon" "$id" "${name:0:28}" "$status" "$fc"
        done
    else
        echo "│  No tasks in local state                                  │"
    fi

    echo "├───────────────────────────────────────────────────────────┤"

    if [[ -s "$findings_file" ]] && [[ "$(jq 'length' "$findings_file" 2>/dev/null)" -gt 0 ]]; then
        local total crit high med low verified
        total="$(jq 'length' "$findings_file")"
        crit="$(jq '[.[] | select(.severity == "critical")] | length' "$findings_file")"
        high="$(jq '[.[] | select(.severity == "high")] | length' "$findings_file")"
        med="$(jq '[.[] | select(.severity == "medium")] | length' "$findings_file")"
        low="$(jq '[.[] | select(.severity == "low")] | length' "$findings_file")"
        verified="$(jq '[.[] | select(.verification_status == "verified")] | length' "$findings_file")"

        printf "│  Findings: %-4s (C:%-2s H:%-2s M:%-2s L:%-2s)  Verified: %-4s │\n" \
            "$total" "$crit" "$high" "$med" "$low" "$verified"
    else
        echo "│  Findings: 0                                              │"
    fi

    echo "└───────────────────────────────────────────────────────────┘"
    echo ""
}

monitor_check_completion() {
    local tasks_file
    tasks_file="$(state_dir)/tasks.json"

    if [[ ! -s "$tasks_file" ]]; then
        return 1
    fi

    local active
    active="$(jq '[.[] | select(.status == "running" or .status == "created")] | length' "$tasks_file" 2>/dev/null || echo 1)"

    [[ "$active" -eq 0 ]]
}

monitor_detect_blockers() {
    local tasks_file
    tasks_file="$(state_dir)/tasks.json"

    if [[ ! -s "$tasks_file" ]]; then
        return
    fi

    # Check for failed tasks
    jq -r '.[] | select(.status == "failed") | "FAILED: Task \(.id) — \(.name)"' "$tasks_file" 2>/dev/null

    # Check for tasks with 0 findings that are done
    jq -r '.[] | select(.status == "done" and (.finding_count // 0) == 0) | "ZERO FINDINGS: Task \(.id) — \(.name)"' "$tasks_file" 2>/dev/null
}
