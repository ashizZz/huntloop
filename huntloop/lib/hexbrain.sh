#!/usr/bin/env bash
# =============================================================================
# HexBrain API Client with Caching
# =============================================================================
# API: https://hexbrainai.com/api/v1/
# Auth: Bearer token via $HEXBRAIN_API_KEY
# All calls go DIRECT (no proxy).
# =============================================================================

# --- Defaults ---
HEXBRAIN_BASE_URL="${HEXBRAIN_BASE_URL:-https://hexbrainai.com/api/v1}"
HEXBRAIN_CACHE_TTL="${HEXBRAIN_CACHE_TTL:-3600}"        # seconds
HEXBRAIN_RATE_LIMIT_BUFFER="${HEXBRAIN_RATE_LIMIT_BUFFER:-5}"
HEXBRAIN_INTEL_DIR=""

# --- Logging ---
_hb_info()  { echo -e "\033[0;36m[HexBrain]\033[0m $*"; }
_hb_warn()  { echo -e "\033[1;33m[HexBrain]\033[0m $*" >&2; }
_hb_err()   { echo -e "\033[0;31m[HexBrain]\033[0m $*" >&2; }

# --- Init ---
hb_init() {
    if [[ -z "${HEXBRAIN_API_KEY:-}" ]]; then
        _hb_err "HEXBRAIN_API_KEY not set"
        return 1
    fi
    if [[ -z "$HEXBRAIN_INTEL_DIR" ]]; then
        HEXBRAIN_INTEL_DIR="$(state_dir)/intel"
    fi
    mkdir -p "$HEXBRAIN_INTEL_DIR"
}

# =============================================================================
# Cache Functions
# =============================================================================

hb_cache_key() {
    local endpoint="$1" params="$2"
    echo -n "${endpoint}:${params}" | md5sum | cut -d' ' -f1
}

hb_cache_get() {
    local key="$1"
    local cache_file="${HEXBRAIN_INTEL_DIR}/${key}.json"

    if [[ ! -f "$cache_file" ]]; then
        return 1
    fi

    local now file_mtime age
    now=$(date +%s)
    file_mtime=$(stat -c %Y "$cache_file" 2>/dev/null || stat -f %m "$cache_file" 2>/dev/null)
    age=$(( now - file_mtime ))

    if (( age > HEXBRAIN_CACHE_TTL )); then
        return 1
    fi

    cat "$cache_file"
    return 0
}

hb_cache_set() {
    local key="$1" data="$2"
    local cache_file="${HEXBRAIN_INTEL_DIR}/${key}.json"
    mkdir -p "$HEXBRAIN_INTEL_DIR"
    printf '%s' "$data" > "$cache_file"
}

# =============================================================================
# Rate Limit Handling
# =============================================================================

hb_check_rate() {
    local headers_file="$1"

    if [[ ! -f "$headers_file" ]]; then
        return 0
    fi

    local remaining reset_seconds
    remaining=$(grep -i '^ratelimit-remaining:' "$headers_file" | tr -d '\r' | awk '{print $2}')
    reset_seconds=$(grep -i '^ratelimit-reset:' "$headers_file" | tr -d '\r' | awk '{print $2}')

    if [[ -z "$remaining" ]]; then
        return 0
    fi

    if (( remaining < HEXBRAIN_RATE_LIMIT_BUFFER )); then
        local wait="${reset_seconds:-10}"
        _hb_warn "Rate limit low (${remaining} remaining). Sleeping ${wait}s..."
        sleep "$wait"
    fi
}

# =============================================================================
# Core API Caller
# =============================================================================

hb_call() {
    local endpoint="$1" json_body="$2"
    local url="${HEXBRAIN_BASE_URL}/${endpoint}"
    local headers_file
    headers_file=$(mktemp "${TMPDIR:-/tmp}/hb-headers-XXXXXX")

    local response
    response=$(curl -sS --noproxy '*' \
        -X POST \
        -H "Authorization: Bearer ${HEXBRAIN_API_KEY}" \
        -H "Content-Type: application/json" \
        -D "$headers_file" \
        -d "$json_body" \
        "$url" 2>/dev/null)

    local curl_rc=$?

    hb_check_rate "$headers_file"
    rm -f "$headers_file"

    if (( curl_rc != 0 )); then
        _hb_err "curl failed (rc=${curl_rc}) for ${endpoint}: ${response}"
        return 1
    fi

    # Check for API error in response
    local error_msg
    error_msg=$(echo "$response" | jq -r '.error // empty' 2>/dev/null)
    if [[ -n "$error_msg" ]]; then
        _hb_err "API error on ${endpoint}: ${error_msg}"
        return 1
    fi

    echo "$response"
}

# =============================================================================
# High-Level API Functions (with caching)
# =============================================================================

hb_find_payloads() {
    local topic="$1" limit="${2:-20}"
    local cache_key body cached

    cache_key=$(hb_cache_key "find_payloads" "${topic}:${limit}")
    cached=$(hb_cache_get "$cache_key") && { echo "$cached"; return 0; }

    body=$(printf '{"topic":"%s","limit":%d}' "$topic" "$limit")
    local result
    result=$(hb_call "find_payloads" "$body") || return 1

    hb_cache_set "$cache_key" "$result"
    echo "$result"
}

hb_find_bypasses() {
    local protection="$1" limit="${2:-20}"

    # Validate protection value
    case "$protection" in
        waf|csp|filter|ssrf|redirect|2fa|rate|csrf|cors|access|login|verify|upload|path|token|sandbox|fix|other) ;;
        *)
            _hb_err "Invalid protection value: ${protection}"
            _hb_err "Valid: waf csp filter ssrf redirect 2fa rate csrf cors access login verify upload path token sandbox fix other"
            return 1
            ;;
    esac

    local cache_key body cached
    cache_key=$(hb_cache_key "find_bypasses" "${protection}:${limit}")
    cached=$(hb_cache_get "$cache_key") && { echo "$cached"; return 0; }

    body=$(printf '{"protection":"%s","limit":%d}' "$protection" "$limit")
    local result
    result=$(hb_call "find_bypasses" "$body") || return 1

    hb_cache_set "$cache_key" "$result"
    echo "$result"
}

hb_search_reports() {
    local query="$1" limit="${2:-10}"
    local cache_key body cached

    cache_key=$(hb_cache_key "search_reports" "${query}:${limit}")
    cached=$(hb_cache_get "$cache_key") && { echo "$cached"; return 0; }

    body=$(printf '{"query":"%s","limit":%d}' "$query" "$limit")
    local result
    result=$(hb_call "search_reports" "$body") || return 1

    hb_cache_set "$cache_key" "$result"
    echo "$result"
}

hb_get_playbook() {
    local vuln_class="$1" limit="${2:-5}"
    local cache_key body cached

    cache_key=$(hb_cache_key "get_testing_playbook" "${vuln_class}:${limit}")
    cached=$(hb_cache_get "$cache_key") && { echo "$cached"; return 0; }

    body=$(printf '{"vulnerability_class":"%s","limit":%d}' "$vuln_class" "$limit")
    local result
    result=$(hb_call "get_testing_playbook" "$body") || return 1

    hb_cache_set "$cache_key" "$result"
    echo "$result"
}

# =============================================================================
# Convenience: Fetch Full Intel for a Tech Stack
# =============================================================================

hb_fetch_for_tech() {
    local tech_backend="$1" tech_auth="$2" tech_waf="$3"

    hb_init || return 1

    _hb_info "Fetching intel for stack: backend=${tech_backend} auth=${tech_auth} waf=${tech_waf}"

    # Payloads for the backend framework
    _hb_info "  Payloads: ${tech_backend}..."
    hb_find_payloads "$tech_backend" 20 > /dev/null

    # Payloads for the auth mechanism
    _hb_info "  Payloads: ${tech_auth}..."
    hb_find_payloads "$tech_auth" 20 > /dev/null

    # WAF bypasses if WAF is present
    if [[ "$tech_waf" != "none" && -n "$tech_waf" ]]; then
        _hb_info "  Bypasses: waf..."
        hb_find_bypasses "waf" 20 > /dev/null
    fi

    # Token bypasses for the auth type
    _hb_info "  Bypasses: token..."
    hb_find_bypasses "token" 20 > /dev/null

    # Playbook for Authentication
    _hb_info "  Playbook: Authentication..."
    hb_get_playbook "Authentication" 5 > /dev/null

    # Playbook for backend-specific vuln class
    local vuln_class
    case "$tech_backend" in
        spring*)    vuln_class="Spring Boot Misconfiguration" ;;
        django*)    vuln_class="Server-Side Template Injection" ;;
        laravel*)   vuln_class="PHP Deserialization" ;;
        express*)   vuln_class="Prototype Pollution" ;;
        nextjs*)    vuln_class="Server-Side Request Forgery" ;;
        aspnet*)    vuln_class="Insecure Deserialization" ;;
        fastapi*)   vuln_class="API Misconfiguration" ;;
        *)          vuln_class="Broken Access Control" ;;
    esac
    _hb_info "  Playbook: ${vuln_class}..."
    hb_get_playbook "$vuln_class" 5 > /dev/null

    # Reports for the framework
    _hb_info "  Reports: ${tech_backend}..."
    hb_search_reports "$tech_backend" 10 > /dev/null

    _hb_info "Intel fetch complete. Cached in ${HEXBRAIN_INTEL_DIR}/"
}
