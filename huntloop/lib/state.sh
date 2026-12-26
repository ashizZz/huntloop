#!/usr/bin/env bash
# state.sh — Local state management for ARTEX workflow
# Sourced by artex.sh; do not execute directly.
# State dir: $WORKFLOW_DIR/state/$TARGET_NAME/

# --- State directory ---

state_dir() {
    echo "$WORKFLOW_DIR/state/$TARGET_NAME"
}

# --- Initialization ---

state_init() {
    local target="$1"
    TARGET_NAME="$target"
    local sdir
    sdir="$(state_dir)"

    info "Initializing state for target: $target"

    ensure_dir "$sdir"
    ensure_dir "$sdir/intel"
    ensure_dir "$sdir/goals"
    ensure_dir "$sdir/scans"

    # Initialize state.json
    if [[ ! -f "$sdir/state.json" ]]; then
        atomic_write "$sdir/state.json" "$(cat <<EOF
{
  "target": "$target",
  "created_at": "$(timestamp)",
  "current_phase": "init",
  "current_round": 0,
  "tech_stack": {},
  "totals": {
    "tasks": 0,
    "findings": 0
  }
}
EOF
)"
    fi

    # Initialize empty JSON arrays/objects for tracking files
    for f in tasks.json findings.json; do
        [[ -f "$sdir/$f" ]] || atomic_write "$sdir/$f" '[]'
    done
    for f in coverage.json plan.json analysis.json; do
        [[ -f "$sdir/$f" ]] || atomic_write "$sdir/$f" '{}'
    done

    ok "State initialized: $sdir"
}

# --- State accessors ---

state_get() {
    local jq_path="$1"
    json_get "$(state_dir)/state.json" "$jq_path"
}

state_set() {
    local jq_path="$1" value="$2"
    json_set "$(state_dir)/state.json" "$jq_path" "$value"
}

# --- Task tracking ---

state_add_task() {
    local task_json="$1"
    local sdir
    sdir="$(state_dir)"
    local tasks_file="$sdir/tasks.json"
    local tmp="${tasks_file}.tmp"
    jq ". + [$task_json]" "$tasks_file" > "$tmp" && mv "$tmp" "$tasks_file"
    debug "Task added to state"
}

state_update_task() {
    local task_id="$1" jq_updates="$2"
    local sdir
    sdir="$(state_dir)"
    local tasks_file="$sdir/tasks.json"
    local tmp="${tasks_file}.tmp"
    jq "map(if .id == $task_id then . * $jq_updates else . end)" "$tasks_file" > "$tmp" && mv "$tmp" "$tasks_file"
    debug "Task $task_id updated in state"
}

state_get_active_tasks() {
    local sdir
    sdir="$(state_dir)"
    jq '.[] | select(.status=="running" or .status=="created")' "$sdir/tasks.json"
}

# --- Findings tracking ---

state_add_findings() {
    local findings_jsonl="$1"
    local sdir
    sdir="$(state_dir)"
    local findings_file="$sdir/findings.json"
    local tmp="${findings_file}.tmp"

    # Merge new findings, dedup by id
    jq -s '.[0] + [.[1][] | select(.id as $id | .[0] | map(.id) | index($id) | not)]' \
        "$findings_file" <(echo "$findings_jsonl") > "$tmp" && mv "$tmp" "$findings_file"
    debug "Findings merged into state"
}

# --- Phase management ---

state_set_phase() {
    local phase="$1"
    state_set '.current_phase' "\"$phase\""
    info "Phase set to: $phase"
}

state_increment_round() {
    local current
    current="$(state_get '.current_round')"
    local next=$(( current + 1 ))
    state_set '.current_round' "$next"
    info "Round incremented to: $next"
}

# --- Import external data ---

state_import() {
    local sdir
    sdir="$(state_dir)"
    local import_dir="${1:-$sdir/import}"

    if [[ ! -d "$import_dir" ]]; then
        err "Import directory not found: $import_dir"
        err "Place JSON files in: $import_dir"
        return 1
    fi

    local imported=0

    # Import findings
    for f in "$import_dir"/findings*.json; do
        [[ -f "$f" ]] || continue
        if jq empty "$f" 2>/dev/null; then
            state_add_findings "$(cat "$f")"
            ok "Imported findings from: $(basename "$f")"
            ((imported++))
        else
            warn "Invalid JSON, skipped: $(basename "$f")"
        fi
    done

    # Import endpoints
    for f in "$import_dir"/endpoints*.json "$import_dir"/urls*.json; do
        [[ -f "$f" ]] || continue
        if jq empty "$f" 2>/dev/null; then
            local ep_file="$sdir/endpoints.json"
            jq -s '.[0] + .[1] | unique' "$ep_file" "$f" > "${ep_file}.tmp" \
                && mv "${ep_file}.tmp" "$ep_file"
            ok "Imported endpoints from: $(basename "$f")"
            ((imported++))
        fi
    done

    # Import scan results
    for f in "$import_dir"/scan*.json "$import_dir"/nuclei*.json "$import_dir"/nmap*.json; do
        [[ -f "$f" ]] || continue
        cp "$f" "$sdir/scans/"
        ok "Imported scan data: $(basename "$f")"
        ((imported++))
    done

    if [[ "$imported" -eq 0 ]]; then
        warn "No importable files found in: $import_dir"
        echo "Supported: findings*.json, endpoints*.json, urls*.json, scan*.json, nuclei*.json, nmap*.json"
    else
        ok "Imported $imported files"
    fi
}
