#!/usr/bin/env bash
# scope-guard.sh — Scope enforcement & authorization validation
# Sourced by artex.sh; do not execute directly.
#
# Every tool invocation is checked against the approved engagement scope.
# Deny-by-default: if not explicitly in scope, it's blocked.

SCOPE_GUARD_LOG="${WORKFLOW_DIR}/state/${TARGET_NAME:-unknown}/audit/scope.log"

# --- Scope Registry (populated from target.env) ---
declare -a SCOPE_ALLOWED_DOMAINS=()
declare -a SCOPE_ALLOWED_IPS=()
declare -a SCOPE_ALLOWED_PORTS=()
declare -a SCOPE_DENIED_DOMAINS=()
declare -a SCOPE_DENIED_IPS=()
SCOPE_EXPIRY=""
SCOPE_ROE_FILE=""

scope_init() {
    local target="$1"
    local tenv="$WORKFLOW_DIR/targets/$target/target.env"

    if [[ ! -f "$tenv" ]]; then
        err "scope_init: target.env not found for '$target'"
        return 1
    fi

    source "$tenv"

    # Build allowed domains from TARGET_HOSTS
    if [[ -n "${TARGET_HOSTS:-}" ]]; then
        if [[ "$(declare -p TARGET_HOSTS 2>/dev/null)" =~ "declare -a" ]]; then
            SCOPE_ALLOWED_DOMAINS=("${TARGET_HOSTS[@]}")
        else
            IFS=',' read -ra SCOPE_ALLOWED_DOMAINS <<< "$TARGET_HOSTS"
        fi
    fi
    [[ -n "${TARGET_DOMAIN:-}" ]] && SCOPE_ALLOWED_DOMAINS+=("$TARGET_DOMAIN")

    # Build allowed IPs
    if [[ "$(declare -p INFRA_IPS 2>/dev/null)" =~ "declare -a" ]]; then
        SCOPE_ALLOWED_IPS=("${INFRA_IPS[@]}")
    fi

    # Default allowed ports (HTTP/HTTPS + common web)
    SCOPE_ALLOWED_PORTS=(80 443 8080 8443 8888 3000 5000 8000 8111)

    # Explicit denials (third-party infra, CDN control planes, etc.)
    SCOPE_DENIED_DOMAINS=(
        "cloudflare.com" "aws.amazon.com" "console.cloud.google.com"
        "azure.microsoft.com" "github.com" "gitlab.com"
        "atlassian.net"  # unless explicitly in scope
    )

    # Authorization expiry
    SCOPE_EXPIRY="${SCOPE_EXPIRY:-}"

    # Rules of engagement file
    SCOPE_ROE_FILE="$WORKFLOW_DIR/targets/$target/roe.md"

    # Ensure audit dir
    local audit_dir="$WORKFLOW_DIR/state/$target/audit"
    mkdir -p "$audit_dir"
    SCOPE_GUARD_LOG="$audit_dir/scope.log"

    ok "Scope guard initialized: ${#SCOPE_ALLOWED_DOMAINS[@]} domains, ${#SCOPE_ALLOWED_IPS[@]} IPs"
}

# Check if authorization has expired
scope_check_expiry() {
    if [[ -n "$SCOPE_EXPIRY" ]]; then
        local now expiry
        now=$(date +%s)
        expiry=$(date -d "$SCOPE_EXPIRY" +%s 2>/dev/null || echo 0)
        if [[ "$now" -gt "$expiry" && "$expiry" -gt 0 ]]; then
            err "SCOPE EXPIRED: Authorization ended $SCOPE_EXPIRY"
            _scope_log "BLOCKED" "EXPIRED" "Authorization expired $SCOPE_EXPIRY"
            return 1
        fi
    fi
    return 0
}

# Validate a URL against scope — MUST be called before any HTTP request
scope_check_url() {
    local url="$1"
    local action="${2:-GET}"

    scope_check_expiry || return 1

    # Extract domain from URL
    local domain
    domain=$(echo "$url" | sed -E 's|^https?://||' | sed -E 's|[:/].*||' | tr '[:upper:]' '[:lower:]')

    if [[ -z "$domain" ]]; then
        err "SCOPE: Cannot parse domain from: $url"
        _scope_log "BLOCKED" "$url" "unparseable domain"
        return 1
    fi

    # Check explicit denials first
    for denied in "${SCOPE_DENIED_DOMAINS[@]}"; do
        if [[ "$domain" == *"$denied"* ]]; then
            err "SCOPE DENIED: $domain matches deny-list ($denied)"
            _scope_log "DENIED" "$url" "matches deny-list: $denied"
            return 1
        fi
    done

    # Check allowed domains
    local allowed=false
    for ok_domain in "${SCOPE_ALLOWED_DOMAINS[@]}"; do
        ok_domain=$(echo "$ok_domain" | tr '[:upper:]' '[:lower:]')
        if [[ "$domain" == "$ok_domain" || "$domain" == *".$ok_domain" ]]; then
            allowed=true
            break
        fi
    done

    if [[ "$allowed" != "true" ]]; then
        err "SCOPE BLOCKED: $domain is NOT in scope"
        _scope_log "BLOCKED" "$url" "domain not in allowed list"
        return 1
    fi

    # Check intrusive actions
    if [[ "$SCOPE_ALLOW_INTRUSIVE" == "false" ]]; then
        case "$action" in
            PUT|DELETE|PATCH|DROP)
                err "SCOPE: Intrusive action '$action' blocked (allow_intrusive=false)"
                _scope_log "BLOCKED" "$url" "intrusive action $action denied"
                return 1
                ;;
        esac
    fi

    _scope_log "ALLOWED" "$url" "action=$action domain=$domain"
    return 0
}

# Validate an IP against scope
scope_check_ip() {
    local ip="$1"
    local allowed=false

    scope_check_expiry || return 1

    # RFC1918 and loopback always blocked (unless explicitly in scope)
    if [[ "$ip" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.) ]]; then
        for ok_ip in "${SCOPE_ALLOWED_IPS[@]}"; do
            [[ "$ip" == "$ok_ip" ]] && { allowed=true; break; }
        done
        if [[ "$allowed" != "true" ]]; then
            err "SCOPE: Private/loopback IP $ip not in scope"
            _scope_log "BLOCKED" "$ip" "private IP not in scope"
            return 1
        fi
    fi

    for ok_ip in "${SCOPE_ALLOWED_IPS[@]}"; do
        [[ "$ip" == "$ok_ip" ]] && { allowed=true; break; }
    done

    # Also resolve against allowed domains
    if [[ "$allowed" != "true" ]]; then
        for domain in "${SCOPE_ALLOWED_DOMAINS[@]}"; do
            local resolved
            resolved=$(dig +short "$domain" A 2>/dev/null | head -1)
            if [[ "$resolved" == "$ip" ]]; then
                allowed=true
                break
            fi
        done
    fi

    if [[ "$allowed" != "true" ]]; then
        warn "SCOPE: IP $ip not explicitly in scope (may need manual review)"
        _scope_log "WARN" "$ip" "IP not in explicit scope"
        return 1
    fi

    _scope_log "ALLOWED" "$ip" "in scope"
    return 0
}

# Validate a port
scope_check_port() {
    local port="$1"
    for ok_port in "${SCOPE_ALLOWED_PORTS[@]}"; do
        [[ "$port" == "$ok_port" ]] && return 0
    done
    warn "SCOPE: Port $port not in default allowed list"
    _scope_log "WARN" "port:$port" "non-standard port"
    return 1
}

# Print current scope summary
scope_summary() {
    echo "╔══════════════════════════════════════╗"
    echo "║         ENGAGEMENT SCOPE             ║"
    echo "╠══════════════════════════════════════╣"
    echo "║ Domains: ${#SCOPE_ALLOWED_DOMAINS[@]}"
    for d in "${SCOPE_ALLOWED_DOMAINS[@]}"; do
        echo "║   ✓ $d"
    done
    echo "║ IPs: ${#SCOPE_ALLOWED_IPS[@]}"
    for ip in "${SCOPE_ALLOWED_IPS[@]}"; do
        echo "║   ✓ $ip"
    done
    echo "║ Intrusive: ${SCOPE_ALLOW_INTRUSIVE:-false}"
    echo "║ Expiry: ${SCOPE_EXPIRY:-none set}"
    echo "║ ROE: ${SCOPE_ROE_FILE}"
    echo "╚══════════════════════════════════════╝"
}

# Internal: append to scope audit log
_scope_log() {
    local verdict="$1" target="$2" reason="$3"
    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    mkdir -p "$(dirname "$SCOPE_GUARD_LOG")"
    printf "%s\t%s\t%s\t%s\n" "$ts" "$verdict" "$target" "$reason" >> "$SCOPE_GUARD_LOG"
}
