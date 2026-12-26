#!/usr/bin/env bash
# =============================================================================
# Phase 01 — Access & Authentication
# =============================================================================
# Auth flow automation, session management, CDP browser walk
# Output: state/access-{tokens,cookies,session-map}.json
# =============================================================================

phase_01_access() {
    local sdir
    sdir="$(state_dir)"
    info "Phase 01: Access & Authentication starting..."

    mkdir -p "$sdir/access"

    # 1. Authenticate all accounts
    _access_authenticate "$sdir"

    # 2. Map session handling
    _access_session_map "$sdir"

    # 3. CDP browser walk (discover UI-driven endpoints)
    _access_browser_walk "$sdir"

    # 4. API endpoint discovery from auth responses
    _access_api_discovery "$sdir"

    phase_01_summary "$sdir"
    ok "Phase 01: Access & Authentication complete"
}

_access_authenticate() {
    local sdir="$1"
    local out="$sdir/access/tokens.json"

    if [[ -s "$out" ]] && [[ "${FORCE_RERUN:-}" != "true" ]]; then
        info "Tokens already acquired, skipping"
        return
    fi

    info "Authenticating accounts..."
    local tokens="[]"

    # Account A
    if [[ -n "${ACCOUNT_A_USERNAME:-}" ]] && [[ -n "${AUTH_LOGIN_ENDPOINT:-}" ]]; then
        local token_a
        token_a="$(_auth_get_token "$ACCOUNT_A_USERNAME" "$ACCOUNT_A_PASSWORD" "account_a")"
        if [[ -n "$token_a" ]] && [[ "$token_a" != "null" ]]; then
            tokens="$(echo "$tokens" | jq --arg name "account_a" --arg user "$ACCOUNT_A_USERNAME" --arg token "$token_a" \
                '. + [{name: $name, username: $user, token: $token, obtained_at: now | todate}]')"
            ok "Account A authenticated: $ACCOUNT_A_USERNAME"
        else
            warn "Account A auth failed: $ACCOUNT_A_USERNAME"
        fi
    fi

    # Account B
    if [[ -n "${ACCOUNT_B_USERNAME:-}" ]] && [[ -n "${AUTH_LOGIN_ENDPOINT:-}" ]]; then
        local token_b
        token_b="$(_auth_get_token "$ACCOUNT_B_USERNAME" "$ACCOUNT_B_PASSWORD" "account_b")"
        if [[ -n "$token_b" ]] && [[ "$token_b" != "null" ]]; then
            tokens="$(echo "$tokens" | jq --arg name "account_b" --arg user "$ACCOUNT_B_USERNAME" --arg token "$token_b" \
                '. + [{name: $name, username: $user, token: $token, obtained_at: now | todate}]')"
            ok "Account B authenticated: $ACCOUNT_B_USERNAME"
        else
            warn "Account B auth failed: $ACCOUNT_B_USERNAME"
        fi
    fi

    echo "$tokens" | jq '.' > "$out"
}

_auth_get_token() {
    local username="$1"
    local password="$2"
    local label="$3"

    local login_url="$AUTH_LOGIN_ENDPOINT"
    local method="${AUTH_LOGIN_METHOD:-POST}"
    local token_path="${AUTH_TOKEN_PATH:-.access_token}"

    local response
    case "${TECH_AUTH:-basic}" in
        oauth2|oauth2-pkce)
            response="$(curl -sS -X "$method" "$login_url" \
                --max-time 15 \
                ${PROXY:+-x "http://$PROXY"} \
                -H 'Content-Type: application/x-www-form-urlencoded' \
                -d "grant_type=password&username=$username&password=$password" \
                2>/dev/null)" || return 1
            ;;
        *)
            response="$(curl -sS -X "$method" "$login_url" \
                --max-time 15 \
                ${PROXY:+-x "http://$PROXY"} \
                -H 'Content-Type: application/json' \
                -d "{\"username\":\"$username\",\"password\":\"$password\"}" \
                2>/dev/null)" || return 1
            ;;
    esac

    echo "$response" | jq -r "$token_path" 2>/dev/null
}

_access_session_map() {
    local sdir="$1"
    local out="$sdir/access/session-map.json"
    local tokens="$sdir/access/tokens.json"

    if [[ -s "$out" ]] && [[ "${FORCE_RERUN:-}" != "true" ]]; then
        info "Session map already built, skipping"
        return
    fi

    info "Mapping session handling..."
    local session_data="[]"

    if [[ -s "$tokens" ]]; then
        while IFS= read -r entry; do
            local name token
            name="$(echo "$entry" | jq -r '.name')"
            token="$(echo "$entry" | jq -r '.token')"

            # Test token validity
            local first_domain
            first_domain="$(echo "$TARGET_DOMAINS" | awk '{print $1}')"
            local header_val
            header_val="$(echo "${AUTH_HEADER_FORMAT:-Bearer {token}}" | sed "s/{token}/$token/")"

            local test_response
            test_response="$(curl -sS -o /dev/null -w '%{http_code}' \
                --max-time 10 \
                ${PROXY:+-x "http://$PROXY"} \
                -H "Authorization: $header_val" \
                "https://$first_domain/" 2>/dev/null)" || test_response="000"

            session_data="$(echo "$session_data" | jq \
                --arg name "$name" \
                --arg status_code "$test_response" \
                --arg header_format "${AUTH_HEADER_FORMAT:-Bearer {token}}" \
                '. + [{account: $name, status_code: ($status_code | tonumber), header_format: $header_format, valid: ($status_code == "200" or $status_code == "302")}]')"

        done < <(jq -c '.[]' "$tokens" 2>/dev/null)
    fi

    echo "$session_data" | jq '.' > "$out"
    ok "Session mapping done"
}

_access_browser_walk() {
    local sdir="$1"
    local out="$sdir/access/browser-endpoints.txt"

    if [[ -s "$out" ]] && [[ "${FORCE_RERUN:-}" != "true" ]]; then
        info "Browser walk already done, skipping"
        return
    fi

    if ! command -v chromium &>/dev/null && ! command -v chromium-browser &>/dev/null; then
        warn "Chromium not available, skipping browser walk"
        touch "$out"
        return
    fi

    info "CDP browser walk (discovering UI-driven endpoints)..."

    # Use katana with headless Chrome for JS-rendered content
    if command -v katana &>/dev/null; then
        local first_domain
        first_domain="$(echo "$TARGET_DOMAINS" | awk '{print $1}')"

        katana -u "https://$first_domain" -headless -d 3 -jc -kf \
            -ef css,png,jpg,gif,svg,woff,woff2,ttf,ico \
            -rl "${RATE_LIMIT:-5}" \
            ${PROXY:+-proxy "http://$PROXY"} \
            -silent -o "$out" 2>/dev/null || true
    fi

    local count=0
    [[ -s "$out" ]] && count="$(wc -l < "$out")"
    ok "Browser walk: $count endpoints"
}

_access_api_discovery() {
    local sdir="$1"
    local out="$sdir/access/api-endpoints.json"

    if [[ -s "$out" ]] && [[ "${FORCE_RERUN:-}" != "true" ]]; then
        info "API discovery already done, skipping"
        return
    fi

    info "Discovering API endpoints..."
    local api_endpoints="[]"

    for domain in $TARGET_DOMAINS; do
        # OpenAPI/Swagger
        for api_path in "swagger.json" "openapi.json" "v2/api-docs" "v3/api-docs" "api/swagger.json" ".well-known/openid-configuration"; do
            local url="https://$domain/$api_path"
            local body
            body="$(curl -sS --max-time 10 ${PROXY:+-x "http://$PROXY"} "$url" 2>/dev/null)" || continue
            if echo "$body" | jq '.' &>/dev/null 2>&1; then
                api_endpoints="$(echo "$api_endpoints" | jq \
                    --arg url "$url" --arg type "openapi" \
                    '. + [{url: $url, type: $type, found: true}]')"
                ok "Found API spec: $url"
            fi
        done

        # Spring Boot actuator
        if [[ "${TECH_BACKEND:-}" == "spring" ]]; then
            for act_path in "actuator" "actuator/mappings" "actuator/env" "actuator/health"; do
                local url="https://$domain/$act_path"
                local status
                status="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
                    ${PROXY:+-x "http://$PROXY"} "$url" 2>/dev/null)" || status="000"
                if [[ "$status" == "200" ]]; then
                    api_endpoints="$(echo "$api_endpoints" | jq \
                        --arg url "$url" --arg type "actuator" \
                        '. + [{url: $url, type: $type, found: true}]')"
                fi
            done
        fi
    done

    echo "$api_endpoints" | jq '.' > "$out"
    ok "API discovery done"
}

phase_01_summary() {
    local sdir="$1"
    echo ""
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║                 Access Summary                         ║"
    echo "╠══════════════════════════════════════════════════════════╣"

    local tokens=0 sessions=0 browser_eps=0 apis=0
    [[ -s "$sdir/access/tokens.json" ]] && tokens="$(jq 'length' "$sdir/access/tokens.json" 2>/dev/null || echo 0)"
    [[ -s "$sdir/access/session-map.json" ]] && sessions="$(jq '[.[] | select(.valid == true)] | length' "$sdir/access/session-map.json" 2>/dev/null || echo 0)"
    [[ -s "$sdir/access/browser-endpoints.txt" ]] && browser_eps="$(wc -l < "$sdir/access/browser-endpoints.txt")"
    [[ -s "$sdir/access/api-endpoints.json" ]] && apis="$(jq 'length' "$sdir/access/api-endpoints.json" 2>/dev/null || echo 0)"

    printf "║  Tokens acquired:   %-6s                             ║\n" "$tokens"
    printf "║  Valid sessions:    %-6s                             ║\n" "$sessions"
    printf "║  Browser endpoints: %-6s                             ║\n" "$browser_eps"
    printf "║  API specs found:   %-6s                             ║\n" "$apis"
    echo "╚══════════════════════════════════════════════════════════╝"
}
