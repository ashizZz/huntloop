#!/usr/bin/env bash
# evidence-vault.sh — Immutable evidence management with integrity hashes
# Sourced by artex.sh; do not execute directly.
#
# Every finding references its original evidence (request/response pairs,
# screenshots, proxy logs) with SHA-256 integrity verification.

EVIDENCE_DIR=""
EVIDENCE_INDEX=""

evidence_init() {
    local target="$1"
    EVIDENCE_DIR="$WORKFLOW_DIR/state/$target/evidence"
    EVIDENCE_INDEX="$EVIDENCE_DIR/index.json"

    mkdir -p "$EVIDENCE_DIR/http"
    mkdir -p "$EVIDENCE_DIR/screenshots"
    mkdir -p "$EVIDENCE_DIR/proxy"
    mkdir -p "$EVIDENCE_DIR/misc"

    if [[ ! -f "$EVIDENCE_INDEX" ]]; then
        cat > "$EVIDENCE_INDEX" <<EOF
{
    "target": "$target",
    "created": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
    "evidence_count": 0,
    "records": []
}
EOF
    fi

    ok "Evidence vault initialized at $EVIDENCE_DIR"
}

# Store an HTTP request/response pair as evidence
evidence_store_http() {
    local finding_id="$1"
    local request_file="$2"
    local response_file="$3"
    local description="${4:-}"

    local ts eid req_hash resp_hash
    ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    eid="ev-$(date +%s)-$(head -c 4 /dev/urandom | xxd -p)"

    # Copy and hash request
    local req_dest="$EVIDENCE_DIR/http/${eid}-request.txt"
    if [[ -f "$request_file" ]]; then
        cp "$request_file" "$req_dest"
        req_hash=$(sha256sum "$req_dest" | cut -d' ' -f1)
    else
        # Store inline content
        echo "$request_file" > "$req_dest"
        req_hash=$(sha256sum "$req_dest" | cut -d' ' -f1)
    fi

    # Copy and hash response
    local resp_dest="$EVIDENCE_DIR/http/${eid}-response.txt"
    if [[ -f "$response_file" ]]; then
        cp "$response_file" "$resp_dest"
        resp_hash=$(sha256sum "$resp_dest" | cut -d' ' -f1)
    else
        echo "$response_file" > "$resp_dest"
        resp_hash=$(sha256sum "$resp_dest" | cut -d' ' -f1)
    fi

    # Create evidence record
    local record
    record=$(jq -n \
        --arg eid "$eid" \
        --arg fid "$finding_id" \
        --arg ts "$ts" \
        --arg type "http" \
        --arg desc "$description" \
        --arg req_path "http/${eid}-request.txt" \
        --arg req_hash "$req_hash" \
        --arg resp_path "http/${eid}-response.txt" \
        --arg resp_hash "$resp_hash" \
        '{
            evidence_id: $eid,
            finding_id: $fid,
            timestamp: $ts,
            type: $type,
            description: $desc,
            files: [
                { path: $req_path, sha256: $req_hash, role: "request" },
                { path: $resp_path, sha256: $resp_hash, role: "response" }
            ],
            immutable: true
        }')

    _evidence_append "$record"
    ok "Evidence stored: $eid (finding: $finding_id)"
    echo "$eid"
}

# Store a screenshot as evidence
evidence_store_screenshot() {
    local finding_id="$1"
    local screenshot_file="$2"
    local description="${3:-screenshot}"

    local ts eid hash
    ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    eid="ev-$(date +%s)-$(head -c 4 /dev/urandom | xxd -p)"

    local ext="${screenshot_file##*.}"
    local dest="$EVIDENCE_DIR/screenshots/${eid}.${ext}"

    cp "$screenshot_file" "$dest"
    hash=$(sha256sum "$dest" | cut -d' ' -f1)

    local record
    record=$(jq -n \
        --arg eid "$eid" \
        --arg fid "$finding_id" \
        --arg ts "$ts" \
        --arg desc "$description" \
        --arg path "screenshots/${eid}.${ext}" \
        --arg hash "$hash" \
        '{
            evidence_id: $eid,
            finding_id: $fid,
            timestamp: $ts,
            type: "screenshot",
            description: $desc,
            files: [
                { path: $path, sha256: $hash, role: "screenshot" }
            ],
            immutable: true
        }')

    _evidence_append "$record"
    ok "Screenshot evidence stored: $eid"
    echo "$eid"
}

# Store raw proxy flow logs as evidence
evidence_store_proxy_flow() {
    local finding_id="$1"
    local flow_file="$2"
    local description="${3:-proxy capture}"

    local ts eid hash
    ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    eid="ev-$(date +%s)-$(head -c 4 /dev/urandom | xxd -p)"

    local dest="$EVIDENCE_DIR/proxy/${eid}-flow.txt"
    cp "$flow_file" "$dest"
    hash=$(sha256sum "$dest" | cut -d' ' -f1)

    local record
    record=$(jq -n \
        --arg eid "$eid" \
        --arg fid "$finding_id" \
        --arg ts "$ts" \
        --arg desc "$description" \
        --arg path "proxy/${eid}-flow.txt" \
        --arg hash "$hash" \
        '{
            evidence_id: $eid,
            finding_id: $fid,
            timestamp: $ts,
            type: "proxy_flow",
            description: $desc,
            files: [
                { path: $path, sha256: $hash, role: "proxy_capture" }
            ],
            immutable: true
        }')

    _evidence_append "$record"
    ok "Proxy flow evidence stored: $eid"
    echo "$eid"
}

# Store arbitrary file as evidence
evidence_store_file() {
    local finding_id="$1"
    local src_file="$2"
    local description="${3:-}"

    local ts eid hash
    ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    eid="ev-$(date +%s)-$(head -c 4 /dev/urandom | xxd -p)"

    local basename_f
    basename_f=$(basename "$src_file")
    local dest="$EVIDENCE_DIR/misc/${eid}-${basename_f}"
    cp "$src_file" "$dest"
    hash=$(sha256sum "$dest" | cut -d' ' -f1)

    local record
    record=$(jq -n \
        --arg eid "$eid" \
        --arg fid "$finding_id" \
        --arg ts "$ts" \
        --arg desc "$description" \
        --arg path "misc/${eid}-${basename_f}" \
        --arg hash "$hash" \
        '{
            evidence_id: $eid,
            finding_id: $fid,
            timestamp: $ts,
            type: "file",
            description: $desc,
            files: [
                { path: $path, sha256: $hash, role: "artifact" }
            ],
            immutable: true
        }')

    _evidence_append "$record"
    echo "$eid"
}

# Verify integrity of all evidence for a finding
evidence_verify() {
    local finding_id="${1:-}"
    local failures=0
    local checked=0

    local records
    if [[ -n "$finding_id" ]]; then
        records=$(jq -r ".records[] | select(.finding_id == \"$finding_id\")" "$EVIDENCE_INDEX")
    else
        records=$(jq -r '.records[]' "$EVIDENCE_INDEX")
    fi

    echo "$records" | jq -c '.files[]' 2>/dev/null | while IFS= read -r file_entry; do
        local path hash_expected hash_actual
        path=$(echo "$file_entry" | jq -r '.path')
        hash_expected=$(echo "$file_entry" | jq -r '.sha256')

        local full_path="$EVIDENCE_DIR/$path"
        if [[ ! -f "$full_path" ]]; then
            err "INTEGRITY FAIL: $path — file missing!"
            failures=$((failures + 1))
            continue
        fi

        hash_actual=$(sha256sum "$full_path" | cut -d' ' -f1)
        if [[ "$hash_actual" != "$hash_expected" ]]; then
            err "INTEGRITY FAIL: $path — hash mismatch!"
            err "  Expected: $hash_expected"
            err "  Actual:   $hash_actual"
            failures=$((failures + 1))
        else
            debug "INTEGRITY OK: $path"
        fi
        checked=$((checked + 1))
    done

    if [[ "$failures" -eq 0 ]]; then
        ok "Evidence integrity verified ($checked files checked)"
    else
        err "Evidence integrity failures: $failures"
    fi
    return "$failures"
}

# List evidence for a finding
evidence_list() {
    local finding_id="${1:-}"

    if [[ -n "$finding_id" ]]; then
        jq -r ".records[] | select(.finding_id == \"$finding_id\") | \"\(.evidence_id)\t\(.type)\t\(.timestamp)\t\(.description)\"" "$EVIDENCE_INDEX"
    else
        jq -r '.records[] | "\(.evidence_id)\t\(.finding_id)\t\(.type)\t\(.timestamp)"' "$EVIDENCE_INDEX"
    fi
}

# Evidence stats
evidence_stats() {
    echo "╔══════════════════════════════════════╗"
    echo "║        EVIDENCE VAULT                ║"
    echo "╠══════════════════════════════════════╣"
    echo "║ Total records: $(jq -r '.evidence_count' "$EVIDENCE_INDEX")"
    echo "║ HTTP pairs:    $(jq '[.records[] | select(.type=="http")] | length' "$EVIDENCE_INDEX")"
    echo "║ Screenshots:   $(jq '[.records[] | select(.type=="screenshot")] | length' "$EVIDENCE_INDEX")"
    echo "║ Proxy flows:   $(jq '[.records[] | select(.type=="proxy_flow")] | length' "$EVIDENCE_INDEX")"
    echo "║ Other files:   $(jq '[.records[] | select(.type=="file")] | length' "$EVIDENCE_INDEX")"
    echo "║ Disk usage:    $(du -sh "$EVIDENCE_DIR" 2>/dev/null | cut -f1)"
    echo "╚══════════════════════════════════════╝"
}

# Internal: append record to evidence index
_evidence_append() {
    local record="$1"
    local tmp
    tmp=$(jq \
        --argjson rec "$record" \
        '.records += [$rec] | .evidence_count += 1' \
        "$EVIDENCE_INDEX")
    echo "$tmp" > "$EVIDENCE_INDEX"
}
