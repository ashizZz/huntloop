#!/usr/bin/env bash
# PLAN phase — generate task plan from coverage gaps and intel

plan_run() {
    info "Generating attack plan for: $TARGET_NAME"
    state_set_phase "plan"

    local sdir
    sdir="$(state_dir)"
    local plan_file="$sdir/plan.json"
    local tasks=()

    plan_assess_coverage
    plan_select_tasks tasks
    plan_write_json tasks "$plan_file"

    local count
    count="$(jq '.tasks | length' "$plan_file")"
    ok "Plan generated: $count tasks → $plan_file"

    plan_show_summary "$plan_file"
    state_set_phase "plan_done"
}

plan_show() {
    local plan_file
    plan_file="$(state_dir)/plan.json"
    if [[ ! -s "$plan_file" ]] || [[ "$(jq '.tasks // empty | length' "$plan_file" 2>/dev/null)" == "0" ]]; then
        err "No plan found. Run: artex plan $TARGET_NAME"
        return 1
    fi
    plan_show_summary "$plan_file"
}

plan_assess_coverage() {
    local coverage_file
    coverage_file="$(state_dir)/coverage.json"
    local findings_file
    findings_file="$(state_dir)/findings.json"

    # Initialize coverage tracking
    local -A tested_classes=()

    if [[ -s "$findings_file" ]] && [[ "$(jq 'length' "$findings_file" 2>/dev/null)" -gt 0 ]]; then
        # Extract vulnclasses from existing findings
        while IFS= read -r vc; do
            [[ -n "$vc" ]] && tested_classes["$vc"]=1
        done < <(jq -r '.[].vulnclass // empty' "$findings_file" 2>/dev/null | sort -u)
        info "Coverage: ${#tested_classes[@]} vuln classes already tested"
    else
        info "No existing findings — full coverage needed"
    fi

    # Also check tasks.json for task types that ran
    local tasks_file
    tasks_file="$(state_dir)/tasks.json"
    if [[ -s "$tasks_file" ]] && [[ "$(jq 'length' "$tasks_file" 2>/dev/null)" -gt 0 ]]; then
        while IFS= read -r tt; do
            [[ -n "$tt" ]] && tested_classes["type:$tt"]=1
        done < <(jq -r '.[].type // empty' "$tasks_file" 2>/dev/null | sort -u)
    fi

    # Write coverage state
    local covered=()
    for k in "${!tested_classes[@]}"; do
        covered+=("\"$k\"")
    done
    local covered_json
    if [[ ${#covered[@]} -gt 0 ]]; then
        covered_json="[$(IFS=,; echo "${covered[*]}")]"
    else
        covered_json="[]"
    fi
    echo "{\"tested_classes\": $covered_json}" > "$(state_dir)/coverage.json"

    COVERED_CLASSES=("${!tested_classes[@]}")
}

plan_select_tasks() {
    local -n out_tasks=$1

    # Reprioritize based on nuclei scan findings if available
    local base_priority="${ENGAGEMENT_PRIORITY:-auth,idor,money,injection,lfi,recon,api}"
    local scan_d="$(state_dir)/scans"
    local nuclei_boost=""

    for nf in "$scan_d"/nuclei-*.json; do
        [[ -f "$nf" ]] || continue
        # Check for SQLi/injection indicators
        if jq -e '.results[]? | select(.name | test("sqli|injection|sql"; "i"))' "$nf" >/dev/null 2>&1; then
            nuclei_boost="injection,$nuclei_boost"
        fi
        # Check for misconfig indicators
        if jq -e '.results[]? | select(.name | test("misconfig|exposure|default"; "i"))' "$nf" >/dev/null 2>&1; then
            nuclei_boost="recon,$nuclei_boost"
        fi
        # Check for auth-related findings
        if jq -e '.results[]? | select(.name | test("auth|login|token|bypass"; "i"))' "$nf" >/dev/null 2>&1; then
            nuclei_boost="auth,$nuclei_boost"
        fi
    done

    if [[ -n "$nuclei_boost" ]]; then
        info "Nuclei findings boosted priority: ${nuclei_boost%,}"
        base_priority="${nuclei_boost}${base_priority}"
    fi

    # Parse engagement priority (deduplicated)
    local priority_order=()
    local -A seen_types=()
    IFS=',' read -ra raw_priority <<< "$base_priority"
    for t in "${raw_priority[@]}"; do
        t="$(echo "$t" | xargs)"
        if [[ -n "$t" && -z "${seen_types[$t]:-}" ]]; then
            priority_order+=("$t")
            seen_types["$t"]=1
        fi
    done

    local tasks_file
    tasks_file="$(state_dir)/tasks.json"

    local priority=1
    for task_type in "${priority_order[@]}"; do
        task_type="$(echo "$task_type" | xargs)"

        # Check if this type already ran
        local already_ran=false
        if [[ -s "$tasks_file" ]] && [[ "$(jq 'length' "$tasks_file" 2>/dev/null)" -gt 0 ]]; then
            local existing
            existing="$(jq -r --arg t "$task_type" '[.[] | select(.type == $t)] | length' "$tasks_file" 2>/dev/null || echo 0)"
            if [[ "$existing" -gt 0 ]]; then
                already_ran=true
            fi
        fi

        if [[ "$already_ran" == "true" ]]; then
            debug "Skipping $task_type — already has tasks"
            continue
        fi

        # Select skills for this task
        local skills
        skills="$(skills_select "$task_type" "${TECH_BACKEND:-unknown}" "${TECH_AUTH:-unknown}" "${TECH_WAF:-none}" "${TECH_API_STYLE:-rest}")"

        # Build task entry
        local task_name="${TARGET_NAME} ${task_type} test"
        local rationale="Coverage gap: no $task_type task deployed yet"

        out_tasks+=("$(jq -n \
            --argjson priority "$priority" \
            --arg type "$task_type" \
            --arg name "$task_name" \
            --arg rationale "$rationale" \
            --arg skills "$skills" \
            '{priority: $priority, type: $type, name: $name, rationale: $rationale, skills: $skills, status: "planned"}'
        )")

        ((priority++))
    done

    # Add deep-dive tasks from findings analysis
    plan_add_deepdives out_tasks "$priority"
}

plan_add_deepdives() {
    local -n dd_tasks=$1
    local start_priority=$2

    local analysis_file
    analysis_file="$(state_dir)/analysis.json"

    if [[ ! -s "$analysis_file" ]]; then
        return 0
    fi

    local gaps
    gaps="$(jq -r '.gaps[]? | .recommended_task // empty' "$analysis_file" 2>/dev/null)"

    local p=$start_priority
    while IFS= read -r gap_type; do
        [[ -z "$gap_type" ]] && continue
        local skills
        skills="$(skills_select "$gap_type" "${TECH_BACKEND:-unknown}" "${TECH_AUTH:-unknown}" "${TECH_WAF:-none}" "${TECH_API_STYLE:-rest}")"

        dd_tasks+=("$(jq -n \
            --argjson priority "$p" \
            --arg type "$gap_type" \
            --arg name "${TARGET_NAME} ${gap_type} deep-dive" \
            --arg rationale "Gap identified by analysis" \
            --arg skills "$skills" \
            '{priority: $priority, type: $type, name: $name, rationale: $rationale, skills: $skills, status: "planned"}'
        )")
        ((p++))
    done <<< "$gaps"
}

plan_write_json() {
    local -n w_tasks=$1
    local plan_file="$2"

    local tasks_json="[]"
    for t in "${w_tasks[@]}"; do
        tasks_json="$(echo "$tasks_json" | jq --argjson task "$t" '. + [$task]')"
    done

    jq -n \
        --arg target "$TARGET_NAME" \
        --arg created "$(timestamp)" \
        --arg backend "${TECH_BACKEND:-unknown}" \
        --arg auth "${TECH_AUTH:-unknown}" \
        --arg waf "${TECH_WAF:-none}" \
        --arg gateway "${TECH_GATEWAY:-none}" \
        --argjson tasks "$tasks_json" \
        '{
            target: $target,
            created_at: $created,
            tech_stack: {backend: $backend, auth: $auth, waf: $waf, gateway: $gateway},
            tasks: $tasks
        }' > "${plan_file}.tmp"
    mv "${plan_file}.tmp" "$plan_file"
}

plan_show_summary() {
    local plan_file="$1"
    echo ""
    echo "╔══════════════════════════════════════════════════╗"
    echo "║              Attack Plan                        ║"
    echo "╠══════════════════════════════════════════════════╣"

    jq -r '.tasks[] | "║  #\(.priority) [\(.type)] \(.name)"' "$plan_file" | while IFS= read -r line; do
        printf "%-50s ║\n" "$line"
    done

    echo "╠══════════════════════════════════════════════════╣"
    local count
    count="$(jq '.tasks | length' "$plan_file")"
    printf "║  Total: %-40s ║\n" "$count tasks planned"
    echo "╚══════════════════════════════════════════════════╝"
    echo ""
    echo "Deploy with: artex deploy $TARGET_NAME"
}
