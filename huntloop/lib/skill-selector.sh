#!/usr/bin/env bash
# =============================================================================
# ARTEX Automatic Skill Selector
# =============================================================================
# Selects BB-Skills based on task type and tech stack.
# Encodes the rules from skill-matrix.md.
# Skills are directory names from /home/ashiz/claude/BB-Skills/skills/
# =============================================================================

SKILLS_MAX="${SKILLS_MAX:-15}"

# =============================================================================
# Base skills by task type
# =============================================================================

skills_for_type() {
    local task_type="$1"
    case "$task_type" in
        auth)
            echo "hunt-auth-bypass hunt-session hunt-ato hunt-forgot-password hunt-mfa-bypass hunt-brute-force hunt-captcha-bypass"
            ;;
        idor)
            echo "hunt-idor hunt-api-misconfig hunt-business-logic hunt-graphql"
            ;;
        injection)
            echo "hunt-sqli hunt-xss hunt-ssti hunt-xxe hunt-rce hunt-nosqli hunt-lfi"
            ;;
        lfi)
            echo "hunt-lfi hunt-file-upload hunt-ssrf hunt-xxe"
            ;;
        money)
            echo "hunt-business-logic hunt-race-condition hunt-idor hunt-brute-force"
            ;;
        recon)
            echo "hunt-subdomain hunt-shadow-api hunt-source-leak hunt-api-misconfig hunt-misc"
            ;;
        api)
            echo "hunt-api-misconfig hunt-cors hunt-graphql hunt-host-header hunt-csrf"
            ;;
        full)
            echo "hunt-auth-bypass hunt-idor hunt-api-misconfig hunt-misc hunt-business-logic hunt-brute-force hunt-session"
            ;;
        *)
            echo "hunt-auth-bypass hunt-idor hunt-api-misconfig hunt-misc hunt-session"
            ;;
    esac
}

# =============================================================================
# Additional skills by backend technology
# =============================================================================

skills_for_tech() {
    local tech_backend="$1"
    case "$tech_backend" in
        spring*)
            echo "hunt-springboot hunt-deserialization hunt-ssti"
            ;;
        django*)
            echo "hunt-ssti hunt-csrf"
            ;;
        laravel*)
            echo "hunt-laravel hunt-deserialization"
            ;;
        express*)
            echo "hunt-nodejs hunt-ssti hunt-deserialization"
            ;;
        nextjs*)
            echo "hunt-nextjs hunt-spa-api"
            ;;
        aspnet*)
            echo "hunt-aspnet hunt-deserialization"
            ;;
        fastapi*)
            echo "hunt-ssti"
            ;;
        *)
            echo ""
            ;;
    esac
}

# =============================================================================
# Additional skills by auth mechanism
# =============================================================================

skills_for_auth() {
    local tech_auth="$1"
    case "$tech_auth" in
        jwt*)
            echo "hunt-jwt-crypto"
            ;;
        paseto*)
            echo "hunt-auth-bypass hunt-session"
            ;;
        session-cookie*|session_cookie*|cookie*)
            echo "hunt-session hunt-csrf"
            ;;
        oauth2*|oauth*)
            echo "hunt-oauth hunt-csrf"
            ;;
        api-key*|api_key*|apikey*)
            echo "hunt-api-misconfig"
            ;;
        *)
            echo ""
            ;;
    esac
}

# =============================================================================
# Additional skills by WAF
# =============================================================================

skills_for_waf() {
    local tech_waf="$1"
    case "$tech_waf" in
        f5*|bigip*|big-ip*)
            echo "hunt-lfi"
            ;;
        cloudflare*|cf)
            echo "hunt-cache-poison"
            ;;
        aws-waf*|aws_waf*|awswaf*)
            echo "hunt-api-misconfig"
            ;;
        *)
            echo ""
            ;;
    esac
}

# =============================================================================
# Additional skills by API style
# =============================================================================

skills_for_api() {
    local tech_api_style="$1"
    case "$tech_api_style" in
        graphql*)
            echo "hunt-graphql hunt-fintech-graphql"
            ;;
        grpc*)
            echo "hunt-grpc"
            ;;
        rest*)
            echo ""
            ;;
        *)
            echo ""
            ;;
    esac
}

# =============================================================================
# Main selector: combines all sources, deduplicates, limits
# =============================================================================

skills_select() {
    local task_type="${1:-full}"
    local tech_backend="${2:-unknown}"
    local tech_auth="${3:-bearer}"
    local tech_waf="${4:-none}"
    local tech_api_style="${5:-rest}"

    local all_skills=""

    # 1. Base skills for the task type
    all_skills+=" $(skills_for_type "$task_type")"

    # 2. Tech-specific skills
    all_skills+=" $(skills_for_tech "$tech_backend")"

    # 3. Auth-specific skills
    all_skills+=" $(skills_for_auth "$tech_auth")"

    # 4. WAF-specific skills
    all_skills+=" $(skills_for_waf "$tech_waf")"

    # 5. API-style-specific skills
    all_skills+=" $(skills_for_api "$tech_api_style")"

    # 6. Universal always-include
    all_skills+=" hunt-misc triage-validation"

    # 7. Deduplicate and sort
    local unique
    unique=$(echo "$all_skills" | tr ' ' '\n' | grep -v '^$' | sort -u | tr '\n' ' ')

    # 8. Limit to max
    local count limited
    count=$(echo "$unique" | wc -w)
    if (( count > SKILLS_MAX )); then
        limited=$(echo "$unique" | tr ' ' '\n' | grep -v '^$' | head -n "$SKILLS_MAX" | tr '\n' ' ')
        echo "$limited"
    else
        echo "$unique"
    fi
}
