#!/usr/bin/env bash
# =============================================================================
# Triage Gate — evidence-based finding validation before reporting
# =============================================================================
# Implements:
# 1. 7-Question Validation Gate (from WORKFLOW.md Phase 7)
# 2. Severity Floors per vuln class (mdpsec-inspired)
# 3. Delivery Realism checks
# 4. Prerequisite verification
# 5. Duplicate detection
# =============================================================================

# Severity floors: minimum severity to pass triage per vuln class
declare -A TRIAGE_SEVERITY_FLOORS=(
    [ssrf]="high"
    [session_fixation]="medium"
    [login_csrf]="medium"
    [csrf]="medium"
    [information_disclosure]="medium"
    [open_redirect]="medium"
    [clickjacking]="medium"
    [cors]="medium"
    [rate_limiting]="low"
    [missing_header]="reject"
    [self_xss]="reject"
    [dos]="reject"
    [tabnabbing]="low"
)

SEVERITY_ORDER=("critical" "high" "medium" "low" "info")

_severity_rank() {
    local sev="$1"
    case "$sev" in
        critical) echo 5 ;;
        high)     echo 4 ;;
        medium)   echo 3 ;;
        low)      echo 2 ;;
        info)     echo 1 ;;
        *)        echo 0 ;;
    esac
}

_severity_meets_floor() {
    local actual="$1" floor="$2"
    [[ "$floor" == "reject" ]] && return 1
    local actual_rank floor_rank
    actual_rank="$(_severity_rank "$actual")"
    floor_rank="$(_severity_rank "$floor")"
    [[ "$actual_rank" -ge "$floor_rank" ]]
}

# =============================================================================
# Main Triage Function
# =============================================================================

triage_run() {
    info "Running triage gate for: $TARGET_NAME"

    local sdir
    sdir="$(state_dir)"
    local findings_file="$sdir/findings.json"
    local triage_file="$sdir/triage-results.json"

    if [[ ! -s "$findings_file" ]] || [[ "$(jq 'length' "$findings_file" 2>/dev/null)" -eq 0 ]]; then
        warn "No findings to triage"
        return 1
    fi

    local total passed rejected needs_evidence
    total="$(jq 'length' "$findings_file")"
    passed=0
    rejected=0
    needs_evidence=0

    local results="[]"

    local i=0
    while [[ "$i" -lt "$total" ]]; do
        local finding
        finding="$(jq ".[$i]" "$findings_file")"
        local fid fname fsev fvc
        fid="$(echo "$finding" | jq -r '.id // "unknown"')"
        fname="$(echo "$finding" | jq -r '.name // "unnamed"')"
        fsev="$(echo "$finding" | jq -r '.severity // "info"')"
        fvc="$(echo "$finding" | jq -r '.vulnclass // "unknown"')"

        local verdict reasons
        reasons="[]"
        verdict="PASS"

        # Gate 1: Severity floor check
        local floor="${TRIAGE_SEVERITY_FLOORS[$fvc]:-}"
        if [[ -n "$floor" ]]; then
            if [[ "$floor" == "reject" ]]; then
                verdict="REJECTED"
                reasons="$(echo "$reasons" | jq '. + ["Vuln class permanently rejected: '"$fvc"'"]')"
            elif ! _severity_meets_floor "$fsev" "$floor"; then
                verdict="REJECTED"
                reasons="$(echo "$reasons" | jq '. + ["Severity '"$fsev"' below floor '"$floor"' for '"$fvc"'"]')"
            fi
        fi

        # Gate 2: Evidence binding check
        if [[ "$verdict" == "PASS" ]]; then
            local has_poe
            has_poe="$(echo "$finding" | jq -r '.poe_level // "none"')"
            if [[ "$has_poe" == "none" || "$has_poe" == "null" ]]; then
                verdict="NEEDS-EVIDENCE"
                reasons="$(echo "$reasons" | jq '. + ["No proof-of-evidence level set"]')"
            fi
        fi

        # Gate 3: Duplicate check against existing findings
        if [[ "$verdict" == "PASS" ]]; then
            local dup_count
            dup_count="$(jq --arg vc "$fvc" --arg name "$fname" --argjson idx "$i" \
                '[to_entries[] | select(.key != $idx) | .value | select(.vulnclass == $vc and .name == $name)] | length' \
                "$findings_file" 2>/dev/null || echo 0)"
            if [[ "$dup_count" -gt 0 ]]; then
                verdict="REJECTED"
                reasons="$(echo "$reasons" | jq '. + ["Duplicate: '"$dup_count"' existing finding(s) with same class+name"]')"
            fi
        fi

        # Gate 4: 7-Question validation (from WORKFLOW.md)
        if [[ "$verdict" == "PASS" ]]; then
            local q_results
            q_results="$(triage_7_questions "$finding")"
            local q_failures
            q_failures="$(echo "$q_results" | jq '[.[] | select(.pass == false)] | length')"
            if [[ "$q_failures" -gt 0 ]]; then
                local failed_qs
                failed_qs="$(echo "$q_results" | jq -r '[.[] | select(.pass == false) | .question] | join("; ")')"
                if [[ "$q_failures" -gt 2 ]]; then
                    verdict="REJECTED"
                else
                    verdict="NEEDS-EVIDENCE"
                fi
                reasons="$(echo "$reasons" | jq --arg qs "$failed_qs" '. + ["Failed questions: " + $qs]')"
            fi
        fi

        # Gate 5: Delivery realism
        if [[ "$verdict" == "PASS" ]]; then
            local delivery
            delivery="$(echo "$finding" | jq -r '.delivery_realism // "unknown"')"
            if [[ "$delivery" == "devtools_only" ]]; then
                verdict="NEEDS-EVIDENCE"
                reasons="$(echo "$reasons" | jq '. + ["DevTools-only delivery — must show attacker can cause same input via normal path"]')"
            fi
        fi

        # Gate 6: Prerequisite verification
        if [[ "$verdict" == "PASS" ]]; then
            local prereqs
            prereqs="$(echo "$finding" | jq -r '.prerequisites // empty')"
            if [[ -n "$prereqs" && "$prereqs" != "null" ]]; then
                local unverified
                unverified="$(echo "$prereqs" | jq '[.[] | select(.acquisition_path == null or .acquisition_path == "")] | length' 2>/dev/null || echo 0)"
                if [[ "$unverified" -gt 0 ]]; then
                    verdict="NEEDS-EVIDENCE"
                    reasons="$(echo "$reasons" | jq --argjson n "$unverified" '. + [($n | tostring) + " prerequisite(s) missing acquisition path"]')"
                fi
            fi
        fi

        # Record result
        results="$(echo "$results" | jq --arg id "$fid" --arg name "$fname" \
            --arg sev "$fsev" --arg vc "$fvc" --arg v "$verdict" --argjson r "$reasons" \
            '. + [{id: $id, name: $name, severity: $sev, vulnclass: $vc, verdict: $v, reasons: $r}]')"

        case "$verdict" in
            PASS)           ((passed++)) ;;
            REJECTED)       ((rejected++)) ;;
            NEEDS-EVIDENCE) ((needs_evidence++)) ;;
        esac

        ((i++))
    done

    # Write triage results
    jq -n \
        --arg target "$TARGET_NAME" \
        --arg triaged_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --argjson total "$total" \
        --argjson passed "$passed" \
        --argjson rejected "$rejected" \
        --argjson needs_evidence "$needs_evidence" \
        --argjson results "$results" \
        '{target: $target, triaged_at: $triaged_at, total: $total, passed: $passed, rejected: $rejected, needs_evidence: $needs_evidence, results: $results}' \
        > "${triage_file}.tmp"
    mv "${triage_file}.tmp" "$triage_file"

    triage_print_report "$triage_file"
    ok "Triage complete → $triage_file"
}

# =============================================================================
# 7-Question Validation Gate (WORKFLOW.md Phase 7)
# =============================================================================

triage_7_questions() {
    local finding="$1"
    local results="[]"

    # Q1: Real Impact — does this affect confidentiality, integrity, or availability?
    local impact
    impact="$(echo "$finding" | jq -r '.impact // ""')"
    local q1_pass=true
    [[ -z "$impact" || "$impact" == "null" ]] && q1_pass=false
    results="$(echo "$results" | jq --argjson p "$q1_pass" '. + [{question: "Real impact on CIA triad?", pass: $p}]')"

    # Q2: Reproducible — can someone else reproduce this?
    local steps
    steps="$(echo "$finding" | jq -r '.reproduction_steps // ""')"
    local q2_pass=true
    [[ -z "$steps" || "$steps" == "null" ]] && q2_pass=false
    results="$(echo "$results" | jq --argjson p "$q2_pass" '. + [{question: "Reproducible by third party?", pass: $p}]')"

    # Q3: Not a duplicate — is this unique?
    local q3_pass=true
    results="$(echo "$results" | jq --argjson p "$q3_pass" '. + [{question: "Not a known duplicate?", pass: $p}]')"

    # Q4: In scope — is the affected component in scope?
    local url
    url="$(echo "$finding" | jq -r '.url // .endpoint // ""')"
    local q4_pass=true
    if [[ -n "$url" && -n "${ALLOWED_DOMAINS:-}" ]]; then
        local domain_match=false
        for d in ${ALLOWED_DOMAINS//,/ }; do
            echo "$url" | grep -qi "$d" && domain_match=true && break
        done
        [[ "$domain_match" == "false" ]] && q4_pass=false
    fi
    results="$(echo "$results" | jq --argjson p "$q4_pass" '. + [{question: "In scope?", pass: $p}]')"

    # Q5: Evidence quality — is the PoE level adequate for the severity?
    local poe_level
    poe_level="$(echo "$finding" | jq -r '.poe_level // "none"')"
    local severity
    severity="$(echo "$finding" | jq -r '.severity // "info"')"
    local q5_pass=true
    if [[ "$severity" == "critical" || "$severity" == "high" ]] && [[ "$poe_level" != "manual" && "$poe_level" != "verified" ]]; then
        q5_pass=false
    fi
    results="$(echo "$results" | jq --argjson p "$q5_pass" '. + [{question: "Evidence quality matches severity?", pass: $p}]')"

    # Q6: Realistic attacker model — could an attacker actually exploit this?
    local q6_pass=true
    local prereq_count
    prereq_count="$(echo "$finding" | jq '[.prerequisites // [] | .[] | select(.acquisition_path == null)] | length' 2>/dev/null || echo 0)"
    [[ "$prereq_count" -gt 0 ]] && q6_pass=false
    results="$(echo "$results" | jq --argjson p "$q6_pass" '. + [{question: "Realistic attacker model?", pass: $p}]')"

    # Q7: Not already fixed — is this still exploitable?
    local status
    status="$(echo "$finding" | jq -r '.verification_status // "unverified"')"
    local q7_pass=true
    [[ "$status" == "fixed" || "$status" == "not_applicable" ]] && q7_pass=false
    results="$(echo "$results" | jq --argjson p "$q7_pass" '. + [{question: "Still exploitable (not fixed)?", pass: $p}]')"

    echo "$results"
}

# =============================================================================
# Report
# =============================================================================

triage_print_report() {
    local triage_file="$1"

    echo ""
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║              Triage Gate Report                         ║"
    echo "╠══════════════════════════════════════════════════════════╣"
    printf "║  Total: %-6s  PASS: %-4s  REJECT: %-4s  NEEDS: %-4s   ║\n" \
        "$(jq '.total' "$triage_file")" \
        "$(jq '.passed' "$triage_file")" \
        "$(jq '.rejected' "$triage_file")" \
        "$(jq '.needs_evidence' "$triage_file")"
    echo "╠──────────────────────────────────────────────────────────╣"

    echo "║  PASSED Findings:                                       ║"
    jq -r '.results[] | select(.verdict == "PASS") | "║    [\(.severity)] \(.name)"' "$triage_file" 2>/dev/null | \
        while IFS= read -r line; do printf "%-58s║\n" "$line"; done

    local needs
    needs="$(jq '.needs_evidence' "$triage_file")"
    if [[ "$needs" -gt 0 ]]; then
        echo "╠──────────────────────────────────────────────────────────╣"
        echo "║  NEEDS EVIDENCE:                                        ║"
        jq -r '.results[] | select(.verdict == "NEEDS-EVIDENCE") | "║    [\(.severity)] \(.name): \(.reasons[0] // "")"' "$triage_file" 2>/dev/null | \
            while IFS= read -r line; do printf "%-58s║\n" "$line"; done
    fi

    local rej
    rej="$(jq '.rejected' "$triage_file")"
    if [[ "$rej" -gt 0 ]]; then
        echo "╠──────────────────────────────────────────────────────────╣"
        echo "║  REJECTED:                                              ║"
        jq -r '.results[] | select(.verdict == "REJECTED") | "║    \(.name): \(.reasons[0] // "")"' "$triage_file" 2>/dev/null | \
            while IFS= read -r line; do printf "%-58s║\n" "$line"; done
    fi

    echo "╚══════════════════════════════════════════════════════════╝"
    echo ""

    if [[ "$needs" -gt 0 ]]; then
        warn "$needs finding(s) need additional evidence before submission"
    fi
}
