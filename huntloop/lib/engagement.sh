#!/usr/bin/env bash
# =============================================================================
# Engagement — unified config loader for all engagement modes
# =============================================================================
# Supports 3 modes: bugbounty, redteam, wapt
# Loads from either engagement.json or legacy target.env
# =============================================================================

ENGAGEMENT_MODES=("bugbounty" "redteam" "wapt")

engagement_load() {
    local target="$1"
    local target_dir="targets/$target"

    if [[ ! -d "$target_dir" ]]; then
        err "Target directory not found: $target_dir"
        return 1
    fi

    # Prefer engagement.json, fall back to target.env
    if [[ -f "$target_dir/engagement.json" ]]; then
        _engagement_load_json "$target_dir/engagement.json"
    elif [[ -f "$target_dir/target.env" ]]; then
        _engagement_load_env "$target_dir/target.env"
    else
        err "No engagement.json or target.env found in $target_dir"
        return 1
    fi

    # Set mode-specific defaults
    _engagement_apply_mode_defaults
    ok "Engagement loaded: $TARGET_NAME (mode=$ENGAGEMENT_MODE)"
}

_engagement_load_json() {
    local json_file="$1"

    TARGET_NAME="$(jq -r '.target.name' "$json_file")"
    TARGET_DESCRIPTION="$(jq -r '.target.description // ""' "$json_file")"
    TARGET_DOMAINS="$(jq -r '.target.domains | join(" ")' "$json_file")"
    ALLOWED_DOMAINS="$(jq -r '.target.domains | join(",")' "$json_file")"
    OUT_OF_SCOPE="$(jq -r '.scope.exclude | join(",")' "$json_file" 2>/dev/null || echo "")"
    ENGAGEMENT_MODE="$(jq -r '.mode' "$json_file")"
    ENGAGEMENT_PLATFORM="$(jq -r '.platform // "none"' "$json_file")"

    # Tech stack
    TECH_BACKEND="$(jq -r '.tech.backend // "unknown"' "$json_file")"
    TECH_FRONTEND="$(jq -r '.tech.frontend // "unknown"' "$json_file")"
    TECH_AUTH="$(jq -r '.tech.auth // "unknown"' "$json_file")"
    TECH_WAF="$(jq -r '.tech.waf // "none"' "$json_file")"
    TECH_API_STYLE="$(jq -r '.tech.api_style // "rest"' "$json_file")"

    # Accounts
    ACCOUNT_A_USERNAME="$(jq -r '.accounts[0].username // ""' "$json_file")"
    ACCOUNT_A_PASSWORD="$(jq -r '.accounts[0].password // ""' "$json_file")"
    ACCOUNT_B_USERNAME="$(jq -r '.accounts[1].username // ""' "$json_file")"
    ACCOUNT_B_PASSWORD="$(jq -r '.accounts[1].password // ""' "$json_file")"

    # Auth
    AUTH_LOGIN_ENDPOINT="$(jq -r '.auth.login_endpoint // ""' "$json_file")"
    AUTH_LOGIN_METHOD="$(jq -r '.auth.login_method // "POST"' "$json_file")"
    AUTH_TOKEN_PATH="$(jq -r '.auth.token_path // ".access_token"' "$json_file")"
    AUTH_HEADER_FORMAT="$(jq -r '.auth.header_format // "Bearer {token}"' "$json_file")"

    # Constraints
    RATE_LIMIT="$(jq -r '.constraints.rate_limit // 5' "$json_file")"
    PROXY="$(jq -r '.constraints.proxy // "127.0.0.1:8788"' "$json_file")"
    CONSTRAINTS="$(jq -r '.constraints.rules // "READ-ONLY by default"' "$json_file")"

    # Priority
    ENGAGEMENT_PRIORITY="$(jq -r '.priority | join(",")' "$json_file" 2>/dev/null || echo "auth,idor,injection,api,recon")"

    # Known endpoints
    KNOWN_ENDPOINTS="$(jq -r '.endpoints[]' "$json_file" 2>/dev/null || echo "")"

    # Mode-specific config
    ENGAGEMENT_CONFIG="$(jq -c '.mode_config // {}' "$json_file")"
}

_engagement_load_env() {
    local env_file="$1"
    # shellcheck source=/dev/null
    source "$env_file"
    # Default mode if not set
    ENGAGEMENT_MODE="${ENGAGEMENT_MODE:-bugbounty}"
    ENGAGEMENT_PLATFORM="${ENGAGEMENT_PLATFORM:-none}"
    ENGAGEMENT_CONFIG="${ENGAGEMENT_CONFIG:-{}}"
}

_engagement_apply_mode_defaults() {
    case "${ENGAGEMENT_MODE:-bugbounty}" in
        bugbounty)
            TRIAGE_ENABLED="${TRIAGE_ENABLED:-true}"
            DEDUP_ENABLED="${DEDUP_ENABLED:-true}"
            CHAIN_BUILDING="${CHAIN_BUILDING:-true}"
            ADVERSARIAL_VERIFY="${ADVERSARIAL_VERIFY:-true}"
            REPORT_FORMAT="${REPORT_FORMAT:-platform}"
            AUTO_SUBMIT="${AUTO_SUBMIT:-false}"
            KILL_CHAIN_TRACKING="${KILL_CHAIN_TRACKING:-false}"
            OWASP_CHECKLIST="${OWASP_CHECKLIST:-false}"
            ;;
        redteam)
            TRIAGE_ENABLED="${TRIAGE_ENABLED:-false}"
            DEDUP_ENABLED="${DEDUP_ENABLED:-false}"
            CHAIN_BUILDING="${CHAIN_BUILDING:-true}"
            ADVERSARIAL_VERIFY="${ADVERSARIAL_VERIFY:-false}"
            REPORT_FORMAT="${REPORT_FORMAT:-narrative}"
            AUTO_SUBMIT="${AUTO_SUBMIT:-false}"
            KILL_CHAIN_TRACKING="${KILL_CHAIN_TRACKING:-true}"
            OWASP_CHECKLIST="${OWASP_CHECKLIST:-false}"
            ;;
        wapt)
            TRIAGE_ENABLED="${TRIAGE_ENABLED:-true}"
            DEDUP_ENABLED="${DEDUP_ENABLED:-true}"
            CHAIN_BUILDING="${CHAIN_BUILDING:-false}"
            ADVERSARIAL_VERIFY="${ADVERSARIAL_VERIFY:-false}"
            REPORT_FORMAT="${REPORT_FORMAT:-client}"
            AUTO_SUBMIT="${AUTO_SUBMIT:-false}"
            KILL_CHAIN_TRACKING="${KILL_CHAIN_TRACKING:-false}"
            OWASP_CHECKLIST="${OWASP_CHECKLIST:-true}"
            ;;
    esac
}

engagement_to_json() {
    local target="$1"
    local target_dir="targets/$target"
    local out="$target_dir/engagement.json"

    if [[ ! -f "$target_dir/target.env" ]]; then
        err "No target.env to convert"
        return 1
    fi

    # Load env first
    _engagement_load_env "$target_dir/target.env"

    # Build JSON
    jq -n \
        --arg name "$TARGET_NAME" \
        --arg desc "${TARGET_DESCRIPTION:-}" \
        --arg mode "${ENGAGEMENT_MODE:-bugbounty}" \
        --arg platform "${ENGAGEMENT_PLATFORM:-none}" \
        --arg backend "${TECH_BACKEND:-unknown}" \
        --arg frontend "${TECH_FRONTEND:-unknown}" \
        --arg auth "${TECH_AUTH:-unknown}" \
        --arg waf "${TECH_WAF:-none}" \
        --arg api "${TECH_API_STYLE:-rest}" \
        --arg a_user "${ACCOUNT_A_USERNAME:-}" \
        --arg a_pass "${ACCOUNT_A_PASSWORD:-}" \
        --arg a_note "${ACCOUNT_A_NOTE:-}" \
        --arg b_user "${ACCOUNT_B_USERNAME:-}" \
        --arg b_pass "${ACCOUNT_B_PASSWORD:-}" \
        --arg b_note "${ACCOUNT_B_NOTE:-}" \
        --arg login_ep "${AUTH_LOGIN_ENDPOINT:-}" \
        --arg login_method "${AUTH_LOGIN_METHOD:-POST}" \
        --arg token_path "${AUTH_TOKEN_PATH:-.access_token}" \
        --arg header_fmt "${AUTH_HEADER_FORMAT:-Bearer {token}}" \
        --argjson rate "${RATE_LIMIT:-5}" \
        --arg proxy "${PROXY:-127.0.0.1:8788}" \
        --arg constraints "${CONSTRAINTS:-}" \
        '{
            target: {
                name: $name,
                description: $desc,
                domains: ($ARGS.named.domains // []),
            },
            mode: $mode,
            platform: $platform,
            tech: {backend: $backend, frontend: $frontend, auth: $auth, waf: $waf, api_style: $api},
            accounts: [
                {username: $a_user, password: $a_pass, note: $a_note},
                {username: $b_user, password: $b_pass, note: $b_note}
            ],
            auth: {login_endpoint: $login_ep, login_method: $login_method, token_path: $token_path, header_format: $header_fmt},
            constraints: {rate_limit: $rate, proxy: $proxy, rules: $constraints},
            scope: {exclude: []},
            priority: [],
            endpoints: []
        }' | jq --argjson domains "$(echo "${TARGET_DOMAINS:-}" | tr ' ' '\n' | jq -R . | jq -s .)" \
              --argjson exclude "$(echo "${OUT_OF_SCOPE:-}" | tr ',' '\n' | jq -R 'select(length > 0)' | jq -s .)" \
              --argjson priority "$(echo "${ENGAGEMENT_PRIORITY:-auth,idor,injection}" | tr ',' '\n' | jq -R . | jq -s .)" \
              --argjson endpoints "$(echo "${KNOWN_ENDPOINTS:-}" | jq -R 'select(length > 0)' | jq -s .)" \
              '.target.domains = $domains | .scope.exclude = $exclude | .priority = $priority | .endpoints = $endpoints' \
        > "$out"

    ok "Converted target.env → $out"
}
