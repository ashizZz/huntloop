#!/usr/bin/env bash
# secrets.sh — Secrets & data protection layer
# Sourced by artex.sh; do not execute directly.
#
# Manages: encrypted secrets at rest, credential redaction in logs,
# per-engagement credential isolation, captured token handling.

SECRETS_DIR=""
SECRETS_KEYFILE=""
SECRETS_STORE=""

secrets_init() {
    local target="$1"
    SECRETS_DIR="$WORKFLOW_DIR/state/$target/.secrets"
    SECRETS_KEYFILE="$SECRETS_DIR/.keyfile"
    SECRETS_STORE="$SECRETS_DIR/vault.enc"

    mkdir -p "$SECRETS_DIR"
    chmod 700 "$SECRETS_DIR"

    # Generate per-engagement encryption key if not exists
    if [[ ! -f "$SECRETS_KEYFILE" ]]; then
        openssl rand -base64 32 > "$SECRETS_KEYFILE"
        chmod 600 "$SECRETS_KEYFILE"
    fi

    # Initialize encrypted store if not exists
    if [[ ! -f "$SECRETS_STORE" ]]; then
        echo '{}' | _secrets_encrypt > "$SECRETS_STORE"
    fi

    ok "Secrets vault initialized (per-engagement isolation)"
}

# Store a secret (encrypted at rest)
secrets_set() {
    local key="$1"
    local value="$2"

    local plaintext
    plaintext=$(_secrets_decrypt)
    local updated
    updated=$(echo "$plaintext" | jq --arg k "$key" --arg v "$value" '.[$k] = $v')
    echo "$updated" | _secrets_encrypt > "$SECRETS_STORE"

    ok "Secret stored: $key"
}

# Retrieve a secret
secrets_get() {
    local key="$1"
    _secrets_decrypt | jq -r --arg k "$key" '.[$k] // empty'
}

# Delete a secret
secrets_delete() {
    local key="$1"
    local plaintext
    plaintext=$(_secrets_decrypt)
    local updated
    updated=$(echo "$plaintext" | jq --arg k "$key" 'del(.[$k])')
    echo "$updated" | _secrets_encrypt > "$SECRETS_STORE"
    ok "Secret deleted: $key"
}

# List secret keys (not values)
secrets_list() {
    _secrets_decrypt | jq -r 'keys[]'
}

# Store captured authentication tokens (isolated per engagement)
secrets_store_token() {
    local token_name="$1"
    local token_value="$2"
    local token_type="${3:-bearer}"
    local expiry="${4:-}"

    local record
    record=$(jq -n \
        --arg v "$token_value" \
        --arg t "$token_type" \
        --arg e "$expiry" \
        --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        '{ value: $v, type: $t, expiry: $e, captured_at: $ts }')

    secrets_set "token:$token_name" "$record"
}

# Retrieve a stored token
secrets_get_token() {
    local token_name="$1"
    local record
    record=$(secrets_get "token:$token_name")
    if [[ -n "$record" ]]; then
        echo "$record" | jq -r '.value'
    fi
}

# Redact sensitive values from a string (for log output)
secrets_redact() {
    local input="$1"
    local output="$input"

    # Redact known secret patterns
    # Bearer tokens
    output=$(echo "$output" | sed -E 's/(Bearer\s+)[A-Za-z0-9._-]{20,}/\1[REDACTED]/gi')
    # API keys (hex strings 32+ chars)
    output=$(echo "$output" | sed -E 's/([Kk]ey[=:]\s*)[0-9a-fA-F]{32,}/\1[REDACTED]/g')
    # JWT tokens
    output=$(echo "$output" | sed -E 's/(eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.)[A-Za-z0-9_-]+/\1[REDACTED]/g')
    # Session cookies
    output=$(echo "$output" | sed -E 's/(session[=:]\s*)[A-Za-z0-9%+/=-]{20,}/\1[REDACTED]/gi')
    # Passwords in URLs
    output=$(echo "$output" | sed -E 's/(password[=])[^&]+/\1[REDACTED]/gi')
    # Authorization headers
    output=$(echo "$output" | sed -E 's/(Authorization:\s*)(Basic|Digest)\s+[A-Za-z0-9+/=]+/\1\2 [REDACTED]/gi')

    # Redact stored secrets from vault
    while IFS= read -r key; do
        local val
        val=$(secrets_get "$key")
        if [[ -n "$val" && ${#val} -gt 8 ]]; then
            output=$(echo "$output" | sed "s|$val|[REDACTED:$key]|g")
        fi
    done < <(secrets_list 2>/dev/null)

    echo "$output"
}

# Redact a file in-place (for evidence/logs before export)
secrets_redact_file() {
    local file="$1"
    if [[ ! -f "$file" ]]; then
        warn "secrets_redact_file: file not found: $file"
        return 1
    fi
    local content
    content=$(cat "$file")
    local redacted
    redacted=$(secrets_redact "$content")
    echo "$redacted" > "$file"
    ok "Redacted secrets in: $file"
}

# Rotate a secret (store new, keep old as backup)
secrets_rotate() {
    local key="$1"
    local new_value="$2"

    local old_value
    old_value=$(secrets_get "$key")

    if [[ -n "$old_value" ]]; then
        secrets_set "${key}:prev:$(date +%s)" "$old_value"
    fi

    secrets_set "$key" "$new_value"
    ok "Secret rotated: $key"
}

# Check for credential leaks in a file
secrets_scan_file() {
    local file="$1"
    local leaks=0

    if [[ ! -f "$file" ]]; then
        return 0
    fi

    # Check for common secret patterns
    if grep -qiE '(api[_-]?key|secret|password|token|bearer)\s*[=:]\s*[A-Za-z0-9+/=]{16,}' "$file"; then
        warn "Potential credential leak in: $file"
        leaks=$((leaks + 1))
    fi

    # Check against stored secrets
    while IFS= read -r key; do
        local val
        val=$(secrets_get "$key")
        if [[ -n "$val" && ${#val} -gt 8 ]] && grep -qF "$val" "$file" 2>/dev/null; then
            warn "Stored secret '$key' found in: $file"
            leaks=$((leaks + 1))
        fi
    done < <(secrets_list 2>/dev/null)

    return "$leaks"
}

# Secure cleanup of temporary credentials
secrets_cleanup_temp() {
    local pattern="${1:-token:temp:*}"
    while IFS= read -r key; do
        if [[ "$key" == $pattern ]]; then
            secrets_delete "$key"
        fi
    done < <(secrets_list 2>/dev/null)
    ok "Temporary credentials cleaned up"
}

# Print vault status (no values)
secrets_status() {
    echo "╔══════════════════════════════════════╗"
    echo "║        SECRETS VAULT                 ║"
    echo "╠══════════════════════════════════════╣"
    echo "║ Stored keys:    $(secrets_list 2>/dev/null | wc -l)"
    echo "║ Tokens:         $(secrets_list 2>/dev/null | grep -c '^token:' || echo 0)"
    echo "║ API keys:       $(secrets_list 2>/dev/null | grep -c '^api:' || echo 0)"
    echo "║ Encrypted:      yes (AES-256-CBC)"
    echo "║ Isolation:      per-engagement"
    echo "║ Key file:       $SECRETS_KEYFILE"
    echo "╚══════════════════════════════════════╝"
}

# Internal: encrypt stdin to stdout using per-engagement key
_secrets_encrypt() {
    openssl enc -aes-256-cbc -pbkdf2 -pass "file:$SECRETS_KEYFILE" 2>/dev/null
}

# Internal: decrypt store to stdout
_secrets_decrypt() {
    if [[ -f "$SECRETS_STORE" ]]; then
        openssl enc -d -aes-256-cbc -pbkdf2 -pass "file:$SECRETS_KEYFILE" < "$SECRETS_STORE" 2>/dev/null
    else
        echo '{}'
    fi
}
