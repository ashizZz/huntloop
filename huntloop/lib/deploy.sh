#!/usr/bin/env bash
# DEPLOY phase — create ARTEX tasks from plan

deploy_run() {
    info "Deploying tasks for: $TARGET_NAME"
    state_set_phase "deploy"

    local plan_file
    plan_file="$(state_dir)/plan.json"

    if [[ ! -s "$plan_file" ]]; then
        err "No plan found. Run: artex plan $TARGET_NAME"
        return 1
    fi

    local task_count
    task_count="$(jq '[.tasks[] | select(.status == "planned")] | length' "$plan_file")"

    if [[ "$task_count" -eq 0 ]]; then
        warn "No planned tasks to deploy (all may already be deployed)"
        return 0
    fi

    info "Deploying $task_count tasks..."

    # Test connection first
    if ! artex_test_conn; then
        err "Cannot connect to ARTEX server"
        return 2
    fi

    local deployed=0
    local i=0
    while [[ $i -lt $task_count ]]; do
        local task_json
        task_json="$(jq -r --argjson idx "$i" '[.tasks[] | select(.status == "planned")][$idx]' "$plan_file")"

        if [[ -z "$task_json" || "$task_json" == "null" ]]; then
            break
        fi

        local task_type task_name
        task_type="$(echo "$task_json" | jq -r '.type')"
        task_name="$(echo "$task_json" | jq -r '.name')"

        if deploy_single_task "$task_type" "$task_name"; then
            # Mark as deployed in plan
            jq --arg type "$task_type" '(.tasks[] | select(.type == $type and .status == "planned")) .status = "deployed"' \
                "$plan_file" > "${plan_file}.tmp" && mv "${plan_file}.tmp" "$plan_file"
            ((deployed++))
        else
            err "Failed to deploy: $task_name"
        fi

        ((i++))
    done

    ok "Deployed $deployed/$task_count tasks"
    state_set_phase "deployed"
    echo ""
    echo "Monitor with: artex monitor $TARGET_NAME --watch"
}

deploy_one() {
    local task_num="${DEPLOY_TASK_NUM:-1}"
    local plan_file
    plan_file="$(state_dir)/plan.json"

    if [[ ! -s "$plan_file" ]]; then
        err "No plan found. Run: artex plan $TARGET_NAME"
        return 1
    fi

    local task_json
    task_json="$(jq -r --argjson idx "$((task_num - 1))" '.tasks[$idx]' "$plan_file")"

    if [[ -z "$task_json" || "$task_json" == "null" ]]; then
        err "Task #$task_num not found in plan"
        return 1
    fi

    local task_type task_name
    task_type="$(echo "$task_json" | jq -r '.type')"
    task_name="$(echo "$task_json" | jq -r '.name')"

    if ! artex_test_conn; then
        err "Cannot connect to ARTEX server"
        return 2
    fi

    deploy_single_task "$task_type" "$task_name"
}

deploy_single_task() {
    local task_type="$1"
    local task_name="$2"

    info "Deploying: $task_name ($task_type)"

    # Step 1: Build goal file
    local goal_file
    goal_file="$(goal_build "$task_type" "$task_name")"

    if [[ ! -s "$goal_file" ]]; then
        err "Goal file empty or missing"
        return 1
    fi

    if [[ "${DRY_RUN:-0}" == "1" ]]; then
        info "[DRY RUN] Would deploy goal file: $goal_file"
        info "[DRY RUN] Goal size: $(wc -c < "$goal_file") bytes"
        return 0
    fi

    # Step 2: Transfer goal file to ARTEX server
    local goal_basename
    goal_basename="$(basename "$goal_file")"
    local remote_tmp="/tmp/${goal_basename}"

    info "Transferring goal file to ARTEX server..."
    artex_scp "$goal_file" "$remote_tmp" || { err "SCP failed"; return 1; }

    # Step 3: Copy into postgres container
    artex_docker_cp "$remote_tmp" "/var/lib/postgresql/data/${goal_basename}" || { err "Docker cp failed"; return 1; }

    # Step 4: Create exploration
    info "Creating exploration..."
    local exploration_id
    exploration_id="$(db_create_exploration "$goal_basename")"
    exploration_id="$(echo "$exploration_id" | tr -d '[:space:]')"

    if [[ -z "$exploration_id" ]] || ! [[ "$exploration_id" =~ ^[0-9]+$ ]]; then
        err "Failed to create exploration (got: '$exploration_id')"
        return 1
    fi
    debug "Exploration ID: $exploration_id"

    # Step 5: Create task
    info "Creating task..."
    local task_id
    task_id="$(db_create_task "$task_name" "$task_name" "$exploration_id" "$goal_basename")"
    task_id="$(echo "$task_id" | tr -d '[:space:]')"

    if [[ -z "$task_id" ]] || ! [[ "$task_id" =~ ^[0-9]+$ ]]; then
        err "Failed to create task (got: '$task_id')"
        return 1
    fi
    debug "Task ID: $task_id"

    # Step 6: Add scope
    info "Adding scope entries..."
    local domain
    for domain in $TARGET_DOMAINS; do
        db_add_scope "$task_id" "$domain" || warn "Failed to add scope: $domain"
    done

    # Step 7: Add credentials
    info "Adding credentials..."
    if [[ -n "${ACCOUNT_A_USERNAME:-}" ]]; then
        db_add_credentials "$task_id" "${TARGET_DOMAINS%% *}" \
            "$ACCOUNT_A_USERNAME" "$ACCOUNT_A_PASSWORD" \
            "${ACCOUNT_A_NOTE:-Account A}" || warn "Failed to add Account A creds"
    fi
    if [[ -n "${ACCOUNT_B_USERNAME:-}" ]]; then
        db_add_credentials "$task_id" "${TARGET_DOMAINS%% *}" \
            "$ACCOUNT_B_USERNAME" "$ACCOUNT_B_PASSWORD" \
            "${ACCOUNT_B_NOTE:-Account B}" || warn "Failed to add Account B creds"
    fi
    if [[ -n "${ACCOUNT_C_USERNAME:-}" ]]; then
        db_add_credentials "$task_id" "${TARGET_DOMAINS%% *}" \
            "$ACCOUNT_C_USERNAME" "$ACCOUNT_C_PASSWORD" \
            "${ACCOUNT_C_NOTE:-Account C}" || warn "Failed to add Account C creds"
    fi

    # Step 8: Add intercept rules
    info "Adding intercept rules..."
    for domain in $TARGET_DOMAINS; do
        db_add_intercept_rules "$task_id" "$domain" || warn "Failed to add intercept rule: $domain"
    done

    # Step 9: Record in state
    state_add_task "$(jq -n \
        --argjson id "$task_id" \
        --argjson eid "$exploration_id" \
        --arg type "$task_type" \
        --arg name "$task_name" \
        --arg status "created" \
        --arg created "$(timestamp)" \
        --arg goal_file "$goal_file" \
        '{id: $id, exploration_id: $eid, type: $type, name: $name, status: $status, created_at: $created, goal_file: $goal_file, finding_count: 0}'
    )"

    # Clean up remote temp file
    artex_ssh "rm -f '$remote_tmp'" 2>/dev/null || true

    ok "Task $task_id created: $task_name (exploration $exploration_id)"
    echo "  View at: https://${ARTEX_EC2_HOST#*@}/tasks/$task_id"

    return 0
}
