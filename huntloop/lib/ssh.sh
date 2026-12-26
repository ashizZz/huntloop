#!/usr/bin/env bash
# ssh.sh — SSH/Docker command wrappers for ARTEX workflow
# Sourced by artex.sh; do not execute directly.
# Requires: ARTEX_SSH_KEY, ARTEX_EC2_HOST, ARTEX_POSTGRES_CONTAINER, ARTEX_DB_USER, ARTEX_DB_NAME

# --- SSH wrapper ---

artex_ssh() {
    local cmd="$1"
    debug "SSH exec: $cmd"
    ssh -o StrictHostKeyChecking=accept-new \
        -i "$ARTEX_SSH_KEY" "$ARTEX_EC2_HOST" "$cmd"
}

# --- SQL execution via SSH + Docker ---
# CRITICAL: All docker commands must be wrapped with sg docker -c '...'

artex_sql() {
    local query="$1"
    debug "SQL exec: $query"
    artex_ssh "sg docker -c 'docker exec $ARTEX_POSTGRES_CONTAINER psql -U $ARTEX_DB_USER -d $ARTEX_DB_NAME -t -A -c \"$query\"'"
}

artex_sql_csv() {
    local query="$1"
    debug "SQL CSV exec: $query"
    artex_ssh "sg docker -c 'docker exec $ARTEX_POSTGRES_CONTAINER psql -U $ARTEX_DB_USER -d $ARTEX_DB_NAME -t -A -F, -c \"$query\"'"
}

# --- File transfer ---

artex_scp() {
    local local_path="$1" remote_path="$2"
    debug "SCP: $local_path -> $ARTEX_EC2_HOST:$remote_path"
    scp -i "$ARTEX_SSH_KEY" "$local_path" "${ARTEX_EC2_HOST}:${remote_path}"
}

artex_docker_cp() {
    local remote_path="$1" container_path="$2"
    debug "Docker CP: $remote_path -> $ARTEX_POSTGRES_CONTAINER:$container_path"
    artex_ssh "sg docker -c 'docker cp $remote_path $ARTEX_POSTGRES_CONTAINER:$container_path'"
}

# --- Connection test ---

artex_test_conn() {
    info "Testing SSH connection..."
    if ! artex_ssh 'echo ok' &>/dev/null; then
        err "SSH connection failed to $ARTEX_EC2_HOST"
        return 1
    fi
    ok "SSH connection OK"

    info "Testing Docker access..."
    if ! artex_ssh "sg docker -c 'docker ps --format {{.Names}}'" &>/dev/null; then
        err "Docker access failed (sg docker -c wrapper)"
        return 1
    fi
    ok "Docker access OK"

    info "Testing PostgreSQL..."
    local result
    result="$(artex_sql 'SELECT 1')"
    if [[ "$result" != "1" ]]; then
        err "PostgreSQL query failed (expected '1', got '$result')"
        return 1
    fi
    ok "PostgreSQL connection OK"
}
