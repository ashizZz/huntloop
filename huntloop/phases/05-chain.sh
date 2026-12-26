#!/usr/bin/env bash
# =============================================================================
# Phase 05 — Chain Building & Escalation
# =============================================================================
# A→B signal table from WORKFLOW.md Phase 6: auto-chains individual findings
# into multi-step attack chains for higher-impact reports.
# =============================================================================

# Signal table: if finding A exists, probe for B
# Format: "trigger_class:target_class:chain_name:severity_boost"
CHAIN_SIGNALS=(
    "open_redirect:ssrf:redirect-to-ssrf:high"
    "open_redirect:oauth_bypass:redirect-to-oauth-steal:critical"
    "ssrf:lfi:ssrf-to-lfi:critical"
    "ssrf:rce:ssrf-to-rce:critical"
    "sqli:rce:sqli-to-rce:critical"
    "sqli:lfi:sqli-to-file-read:high"
    "xss:csrf:xss-to-csrf:high"
    "xss:account_takeover:xss-to-ato:critical"
    "xss:session_fixation:xss-to-session-steal:high"
    "csrf:privilege_escalation:csrf-to-privesc:high"
    "idor:information_disclosure:idor-chain-data-leak:high"
    "idor:privilege_escalation:idor-to-privesc:critical"
    "file_upload:rce:upload-to-rce:critical"
    "file_upload:xss:upload-to-stored-xss:high"
    "ssti:rce:ssti-to-rce:critical"
    "deserialization:rce:deser-to-rce:critical"
    "jwt_bypass:privilege_escalation:jwt-to-privesc:critical"
    "oauth_bypass:account_takeover:oauth-to-ato:critical"
    "cors:information_disclosure:cors-data-steal:high"
    "cache_poisoning:xss:cache-to-xss:high"
    "http_smuggling:privilege_escalation:smuggle-to-privesc:critical"
    "host_header:ssrf:host-header-ssrf:high"
    "path_traversal:lfi:traversal-to-lfi:high"
    "mass_assignment:privilege_escalation:mass-assign-privesc:critical"
    "graphql_abuse:information_disclosure:graphql-introspection-leak:medium"
    "race_condition:privilege_escalation:race-to-privesc:high"
    "rate_limiting_bypass:account_takeover:brute-force-ato:high"
    "default_credentials:rce:default-creds-to-rce:critical"
)

phase_05_chain() {
    local sdir
    sdir="$(state_dir)"
    info "Phase 05: Chain Building starting..."

    mkdir -p "$sdir/chains"

    local findings_file="$sdir/findings.json"
    if [[ ! -s "$findings_file" ]]; then
        warn "No findings to chain — run sweep first"
        return 1
    fi

    # Get existing finding vuln classes
    local found_classes
    found_classes="$(jq -r '.[].vulnclass' "$findings_file" 2>/dev/null | sort -u)"

    if [[ -z "$found_classes" ]]; then
        info "No findings with vulnclass tags to chain"
        return
    fi

    local chains="[]"
    local chain_count=0

    # Check each signal
    for signal in "${CHAIN_SIGNALS[@]}"; do
        IFS=':' read -r trigger target chain_name severity <<< "$signal"

        # Does trigger class exist in findings?
        if echo "$found_classes" | grep -qw "$trigger"; then
            # Get the trigger findings
            local trigger_findings
            trigger_findings="$(jq -c "[.[] | select(.vulnclass == \"$trigger\")]" "$findings_file" 2>/dev/null)"
            local trigger_count
            trigger_count="$(echo "$trigger_findings" | jq 'length')"

            if [[ "$trigger_count" -gt 0 ]]; then
                # Check if target class also exists (already proven)
                if echo "$found_classes" | grep -qw "$target"; then
                    # Both ends confirmed — build chain
                    local trigger_ids target_ids
                    trigger_ids="$(echo "$trigger_findings" | jq '[.[].id // .[].name]')"
                    target_ids="$(jq -c "[.[] | select(.vulnclass == \"$target\") | .id // .name]" "$findings_file" 2>/dev/null)"

                    chains="$(echo "$chains" | jq \
                        --arg name "$chain_name" \
                        --arg pattern "${trigger}→${target}" \
                        --arg severity "$severity" \
                        --argjson trigger_ids "$trigger_ids" \
                        --argjson target_ids "$target_ids" \
                        '. + [{
                            name: $name,
                            pattern: $pattern,
                            severity: $severity,
                            trigger_findings: $trigger_ids,
                            target_findings: $target_ids,
                            status: "confirmed",
                            built_at: now | todate
                        }]')"
                    ((chain_count++))
                    ok "Chain confirmed: $chain_name ($trigger → $target) [${severity}]"
                else
                    # Trigger exists but target not yet found — flag for probing
                    chains="$(echo "$chains" | jq \
                        --arg name "$chain_name" \
                        --arg pattern "${trigger}→${target}" \
                        --arg severity "$severity" \
                        --arg target "$target" \
                        '. + [{
                            name: $name,
                            pattern: $pattern,
                            severity: $severity,
                            status: "probe_needed",
                            probe_target: $target,
                            built_at: now | todate
                        }]')"
                    info "Chain signal: $chain_name — need to probe for $target"
                fi
            fi
        fi
    done

    echo "$chains" | jq '.' > "$sdir/chains/chains.json"

    # Generate probe tasks for unconfirmed chains
    _chain_generate_probes "$sdir"

    phase_05_summary "$sdir"
    ok "Phase 05: Chain Building complete"
}

_chain_generate_probes() {
    local sdir="$1"
    local chains_file="$sdir/chains/chains.json"
    local probes_file="$sdir/chains/probe-tasks.json"

    local probes
    probes="$(jq '[.[] | select(.status == "probe_needed")]' "$chains_file" 2>/dev/null)"
    local probe_count
    probe_count="$(echo "$probes" | jq 'length')"

    if [[ "$probe_count" -eq 0 ]]; then
        info "No chain probes needed"
        return
    fi

    info "Generating $probe_count probe tasks..."

    local tasks="[]"
    while IFS= read -r probe; do
        local target_class chain_name
        target_class="$(echo "$probe" | jq -r '.probe_target')"
        chain_name="$(echo "$probe" | jq -r '.name')"

        # Map vuln class to task type for skill-selector
        local task_type
        task_type="$(_chain_class_to_task "$target_class")"

        tasks="$(echo "$tasks" | jq \
            --arg chain "$chain_name" \
            --arg target "$target_class" \
            --arg task_type "$task_type" \
            '. + [{chain: $chain, probe_for: $target, task_type: $task_type}]')"

    done < <(echo "$probes" | jq -c '.[]')

    echo "$tasks" | jq '.' > "$probes_file"
    ok "$probe_count chain probe tasks generated"
}

_chain_class_to_task() {
    local vulnclass="$1"
    case "$vulnclass" in
        sqli|nosql_injection|ldap_injection|xpath_injection) echo "injection" ;;
        xss|self_xss|dom_xss) echo "xss" ;;
        ssrf) echo "ssrf" ;;
        csrf|clickjacking) echo "csrf" ;;
        idor|broken_access_control|insecure_direct_object_reference) echo "idor" ;;
        lfi|path_traversal) echo "lfi" ;;
        rce|command_injection|deserialization|ssti) echo "rce" ;;
        file_upload) echo "file_upload" ;;
        oauth_bypass|jwt_bypass|mfa_bypass|session_fixation|account_takeover) echo "auth" ;;
        privilege_escalation|mass_assignment) echo "auth" ;;
        api_misconfig|graphql_abuse) echo "api" ;;
        *) echo "full" ;;
    esac
}

phase_05_summary() {
    local sdir="$1"
    echo ""
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║                  Chain Summary                         ║"
    echo "╠══════════════════════════════════════════════════════════╣"

    local confirmed=0 probes=0 total=0
    if [[ -s "$sdir/chains/chains.json" ]]; then
        total="$(jq 'length' "$sdir/chains/chains.json")"
        confirmed="$(jq '[.[] | select(.status == "confirmed")] | length' "$sdir/chains/chains.json")"
        probes="$(jq '[.[] | select(.status == "probe_needed")] | length' "$sdir/chains/chains.json")"
    fi

    printf "║  Chains confirmed:     %-6s                          ║\n" "$confirmed"
    printf "║  Probes needed:        %-6s                          ║\n" "$probes"
    printf "║  Total chain signals:  %-6s                          ║\n" "$total"
    echo "╚══════════════════════════════════════════════════════════╝"
}
