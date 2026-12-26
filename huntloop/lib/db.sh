#!/usr/bin/env bash
# db.sh — SQL query layer for ARTEX workflow
# Sourced by artex.sh; do not execute directly.
# All functions use artex_sql / artex_sql_csv from ssh.sh.

# --- Exploration management ---

db_create_exploration() {
    local goal_filename="$1"
    info "Creating exploration from goal file: $goal_filename"
    local result
    result="$(artex_sql "INSERT INTO explorations (description, goal, status, round_no) VALUES (pg_read_file('/var/lib/postgresql/data/$goal_filename'), pg_read_file('/var/lib/postgresql/data/$goal_filename'), 'open', 0) RETURNING id")"
    if [[ -z "$result" ]]; then
        err "Failed to create exploration"
        return 1
    fi
    ok "Created exploration: $result"
    echo "$result"
}

# --- Task management ---

db_create_task() {
    local name="$1" description="$2" exploration_id="$3"
    # Use goal_filename from the calling context for pg_read_file
    local goal_filename="${4:-}"
    info "Creating task: $name (exploration: $exploration_id)"
    local result
    result="$(artex_sql "INSERT INTO tasks (name, description, goal, exploration_id, category_id, target_gate_opt_out, turbo, status, task_mode, plan_quiet_mode, coverage_enabled) VALUES ('${name//\'/\'\'}', '${description//\'/\'\'}', pg_read_file('/var/lib/postgresql/data/$goal_filename'), $exploration_id, 1, true, true, 'created', 'goal', true, true) RETURNING id")"
    if [[ -z "$result" ]]; then
        err "Failed to create task"
        return 1
    fi
    ok "Created task: $result"
    echo "$result"
}

# --- Scope ---

db_add_scope() {
    local task_id="$1" domain="$2"
    info "Adding scope: task=$task_id domain=$domain"
    artex_sql "INSERT INTO task_scope (task_id, kind, domain, source, approved_by_operator) VALUES ($task_id, 'subdomain', '${domain//\'/\'\'}', 'manual', true)"
    ok "Scope added: $domain"
}

# --- Credentials ---

db_add_credentials() {
    local task_id="$1" domain="$2" username="$3" password="$4" note="${5:-}"
    info "Adding credentials: task=$task_id domain=$domain user=$username"
    artex_sql "INSERT INTO task_credentials (task_id, domain, username, password, note) VALUES ($task_id, '${domain//\'/\'\'}', '${username//\'/\'\'}', '${password//\'/\'\'}', '${note//\'/\'\'}')"
    ok "Credentials added for $domain"
}

# --- Intercept rules ---

db_add_intercept_rules() {
    local task_id="$1" domain="$2"
    info "Adding intercept rule: task=$task_id domain=$domain"
    artex_sql "INSERT INTO task_intercept_rules (task_id, enabled, action, kind, pattern) VALUES ($task_id, true, 'allow', 'domain_suffix', '${domain//\'/\'\'}')"
    ok "Intercept rule added: $domain"
}

# --- Task queries ---

db_get_tasks() {
    artex_sql "SELECT id, name, status, (SELECT count(*) FROM findings WHERE task_id=t.id) as finding_count FROM tasks t WHERE deleted_at IS NULL ORDER BY id"
}

db_get_task() {
    local id="$1"
    artex_sql "SELECT id, name, status, description, turbo, target_gate_opt_out, created_at, completed_at FROM tasks WHERE id=$id"
}

# --- Finding queries ---

db_get_findings() {
    local task_id="$1"
    artex_sql "SELECT id, vulnclass, name, severity, summary, verification_status FROM findings WHERE task_id=$task_id"
}

db_get_all_findings() {
    artex_sql "SELECT f.id, f.task_id, f.vulnclass, f.name, f.severity, f.summary, f.evidence, f.verification_status, f.poe_level FROM findings f JOIN tasks t ON f.task_id=t.id WHERE t.deleted_at IS NULL ORDER BY f.id"
}

db_get_all_findings_json() {
    artex_sql "SELECT json_agg(row_to_json(sub)) FROM (SELECT f.id, f.task_id, f.vulnclass, f.name, f.severity, f.summary, f.evidence, f.verification_status, f.poe_level FROM findings f JOIN tasks t ON f.task_id=t.id WHERE t.deleted_at IS NULL ORDER BY f.id) sub"
}

db_get_finding_counts() {
    artex_sql "SELECT severity, count(*) FROM findings f JOIN tasks t ON f.task_id=t.id WHERE t.deleted_at IS NULL GROUP BY severity"
}

db_count_findings() {
    artex_sql "SELECT count(*) FROM findings f JOIN tasks t ON f.task_id=t.id WHERE t.deleted_at IS NULL"
}

# --- Task status helpers ---

db_get_tasks_csv() {
    artex_sql_csv "SELECT id, name, status, (SELECT count(*) FROM findings WHERE task_id=t.id) as finding_count FROM tasks t WHERE deleted_at IS NULL ORDER BY id"
}

db_get_findings_csv() {
    local task_id="$1"
    artex_sql_csv "SELECT id, vulnclass, name, severity, summary, verification_status FROM findings WHERE task_id=$task_id"
}

db_get_all_findings_csv() {
    artex_sql_csv "SELECT f.id, f.task_id, f.vulnclass, f.name, f.severity, f.summary, f.evidence, f.verification_status, f.poe_level FROM findings f JOIN tasks t ON f.task_id=t.id WHERE t.deleted_at IS NULL ORDER BY f.id"
}

# --- Task lifecycle ---

db_start_task() {
    local task_id="$1"
    info "Starting task: $task_id"
    artex_sql "UPDATE tasks SET status='running' WHERE id=$task_id"
    ok "Task $task_id started"
}

db_complete_task() {
    local task_id="$1"
    info "Completing task: $task_id"
    artex_sql "UPDATE tasks SET status='completed', completed_at=now() WHERE id=$task_id"
    ok "Task $task_id completed"
}

db_get_task_status() {
    local task_id="$1"
    artex_sql "SELECT status FROM tasks WHERE id=$task_id"
}

# --- Upload goal file helper ---
# Uploads a local goal file to the postgres container's data directory
# so pg_read_file() can access it in INSERT statements.

db_upload_goal() {
    local local_file="$1" goal_filename="$2"
    local remote_tmp="/tmp/$goal_filename"
    info "Uploading goal file: $goal_filename"
    artex_scp "$local_file" "$remote_tmp"
    artex_docker_cp "$remote_tmp" "/var/lib/postgresql/data/$goal_filename"
    ok "Goal file uploaded to container: /var/lib/postgresql/data/$goal_filename"
}
