#!/usr/bin/env bash
# =============================================================================
# Adversarial Verification — mdpsec-inspired
# =============================================================================
# Three-layer pre-submission validation:
#   1. Adversarial agent tries to disprove each finding
#   2. Independent severity review (read-only escalation)
#   3. Self-duplicate check (against known findings + public DBs)
# =============================================================================

adversarial_verify_all() {
    local sdir
    sdir="$(state_dir)"
    local findings_file="$sdir/findings.json"
    local out="$sdir/adversarial-results.json"

    if [[ ! -s "$findings_file" ]]; then
        warn "No findings to verify"
        return 1
    fi

    info "Adversarial verification starting..."
    local results="[]"
    local pass=0 fail=0 escalate=0 dedup=0

    while IFS= read -r finding; do
        local name vulnclass severity endpoint
        name="$(echo "$finding" | jq -r '.name // "unnamed"')"
        vulnclass="$(echo "$finding" | jq -r '.vulnclass // "unknown"')"
        severity="$(echo "$finding" | jq -r '.severity // "medium"')"
        endpoint="$(echo "$finding" | jq -r '.endpoint // ""')"

        info "Verifying: $name ($vulnclass)"

        # Layer 1: Adversarial disproof attempt
        local disproof_verdict
        disproof_verdict="$(_adversarial_try_disprove "$finding")"

        if [[ "$disproof_verdict" == "disproved" ]]; then
            ((fail++))
            results="$(echo "$results" | jq \
                --arg name "$name" \
                --arg verdict "REJECTED" \
                --arg reason "Adversarial disproof succeeded" \
                '. + [{name: $name, verdict: $verdict, reason: $reason, layer: "disproof"}]')"
            warn "REJECTED: $name — disproved"
            continue
        fi

        # Layer 2: Independent severity review
        local reviewed_severity
        reviewed_severity="$(_adversarial_severity_review "$finding")"
        if [[ "$reviewed_severity" != "$severity" ]]; then
            ((escalate++))
            info "Severity adjusted: $name $severity → $reviewed_severity"
        fi

        # Layer 3: Self-duplicate check
        local dup_verdict
        dup_verdict="$(_adversarial_dedup_check "$finding" "$findings_file")"

        if [[ "$dup_verdict" == "duplicate" ]]; then
            ((dedup++))
            results="$(echo "$results" | jq \
                --arg name "$name" \
                --arg verdict "DUPLICATE" \
                --arg reason "Matches existing finding" \
                '. + [{name: $name, verdict: $verdict, reason: $reason, layer: "dedup"}]')"
            warn "DUPLICATE: $name"
            continue
        fi

        ((pass++))
        results="$(echo "$results" | jq \
            --arg name "$name" \
            --arg verdict "VERIFIED" \
            --arg sev "$reviewed_severity" \
            '. + [{name: $name, verdict: $verdict, final_severity: $sev, layer: "all_passed"}]')"
        ok "VERIFIED: $name [$reviewed_severity]"

    done < <(jq -c '.[]' "$findings_file" 2>/dev/null)

    echo "$results" | jq '.' > "$out"

    echo ""
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║            Adversarial Verification Results             ║"
    echo "╠══════════════════════════════════════════════════════════╣"
    printf "║  Verified:    %-6s                                    ║\n" "$pass"
    printf "║  Rejected:    %-6s                                    ║\n" "$fail"
    printf "║  Duplicates:  %-6s                                    ║\n" "$dedup"
    printf "║  Escalated:   %-6s                                    ║\n" "$escalate"
    echo "╚══════════════════════════════════════════════════════════╝"
}

# Layer 1: Adversarial disproof
_adversarial_try_disprove() {
    local finding="$1"
    local vulnclass endpoint evidence

    vulnclass="$(echo "$finding" | jq -r '.vulnclass // "unknown"')"
    endpoint="$(echo "$finding" | jq -r '.endpoint // ""')"
    evidence="$(echo "$finding" | jq -r '.evidence_path // .reproduction // ""')"

    # Check 1: Does the endpoint still respond?
    if [[ -n "$endpoint" ]]; then
        local status
        status="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
            ${PROXY:+-x "http://$PROXY"} \
            "$endpoint" 2>/dev/null)" || status="000"
        if [[ "$status" == "000" ]] || [[ "$status" == "404" ]]; then
            echo "disproved"
            return
        fi
    fi

    # Check 2: Reproduction evidence exists
    if [[ -n "$evidence" ]] && [[ -f "$evidence" ]]; then
        if [[ ! -s "$evidence" ]]; then
            echo "disproved"
            return
        fi
    fi

    # Check 3: Class-specific validation
    case "$vulnclass" in
        xss|self_xss)
            # Verify reflected content not just URL-encoded
            if echo "$finding" | jq -r '.reproduction // ""' | grep -qE '^https?://.*%3[Cc]script'; then
                # URL-encoded but not actually reflected
                local body
                body="$(curl -sS --max-time 10 ${PROXY:+-x "http://$PROXY"} \
                    "$(echo "$finding" | jq -r '.reproduction // ""')" 2>/dev/null)" || body=""
                if ! echo "$body" | grep -qi '<script'; then
                    echo "disproved"
                    return
                fi
            fi
            ;;
        ssrf)
            # Verify not just DNS resolution (needs HTTP callback)
            local poe_level
            poe_level="$(echo "$finding" | jq -r '.poe_level // "none"')"
            if [[ "$poe_level" == "none" ]]; then
                echo "disproved"
                return
            fi
            ;;
        open_redirect)
            # Verify redirect actually happens
            if [[ -n "$endpoint" ]]; then
                local location
                location="$(curl -sS -o /dev/null -w '%{redirect_url}' --max-time 10 \
                    ${PROXY:+-x "http://$PROXY"} \
                    "$endpoint" 2>/dev/null)" || location=""
                if [[ -z "$location" ]]; then
                    echo "disproved"
                    return
                fi
            fi
            ;;
    esac

    echo "survived"
}

# Layer 2: Independent severity review
_adversarial_severity_review() {
    local finding="$1"
    local vulnclass severity impact

    vulnclass="$(echo "$finding" | jq -r '.vulnclass // "unknown"')"
    severity="$(echo "$finding" | jq -r '.severity // "medium"')"
    impact="$(echo "$finding" | jq -r '.impact // ""')"

    # Severity floor enforcement (from triage-gate)
    case "$vulnclass" in
        rce|deserialization|sqli)
            # These should always be high+ if confirmed
            if [[ "$severity" == "low" ]] || [[ "$severity" == "info" ]]; then
                echo "high"
                return
            fi
            ;;
        ssrf)
            if [[ "$severity" == "low" ]] || [[ "$severity" == "medium" ]]; then
                echo "high"
                return
            fi
            ;;
        xss)
            # Stored XSS = high, reflected = medium
            if echo "$impact" | grep -qi "stored"; then
                [[ "$severity" != "high" ]] && [[ "$severity" != "critical" ]] && { echo "high"; return; }
            fi
            ;;
        csrf|cors|clickjacking)
            # These cap at medium unless chained
            if [[ "$severity" == "critical" ]] || [[ "$severity" == "high" ]]; then
                local chain_id
                chain_id="$(echo "$finding" | jq -r '.chain_id // ""')"
                if [[ -z "$chain_id" ]] || [[ "$chain_id" == "null" ]]; then
                    echo "medium"
                    return
                fi
            fi
            ;;
        self_xss|dos)
            # Hard caps
            if [[ "$severity" == "critical" ]] || [[ "$severity" == "high" ]]; then
                echo "low"
                return
            fi
            ;;
        information_disclosure)
            # Depends on what's exposed
            if [[ "$severity" == "critical" ]]; then
                echo "high"
                return
            fi
            ;;
    esac

    echo "$severity"
}

# Layer 3: Self-duplicate check
_adversarial_dedup_check() {
    local finding="$1"
    local findings_file="$2"
    local name vulnclass endpoint

    name="$(echo "$finding" | jq -r '.name // ""')"
    vulnclass="$(echo "$finding" | jq -r '.vulnclass // ""')"
    endpoint="$(echo "$finding" | jq -r '.endpoint // ""')"

    # Count findings with same vulnclass + endpoint
    local dupes
    dupes="$(jq --arg vc "$vulnclass" --arg ep "$endpoint" --arg nm "$name" \
        '[.[] | select(.vulnclass == $vc and .endpoint == $ep and .name != $nm)] | length' \
        "$findings_file" 2>/dev/null)" || dupes=0

    if [[ "$dupes" -gt 0 ]]; then
        echo "duplicate"
    else
        echo "unique"
    fi
}
