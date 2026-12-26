#!/usr/bin/env bash
# =============================================================================
# Report Generation — Multi-format output
# =============================================================================
# Generates reports in platform-specific formats:
#   - platform: HackerOne / Bugcrowd / Intigriti style
#   - client: Professional WAPT report (PDF-ready markdown)
#   - narrative: Red team engagement narrative
#   - json: Machine-readable findings export
# =============================================================================

# Bugcrowd VRT → CVSS severity mapping
declare -A CVSS_MAP=(
    [critical]="9.0-10.0"
    [high]="7.0-8.9"
    [medium]="4.0-6.9"
    [low]="0.1-3.9"
    [info]="0.0"
)

# Bugcrowd VRT category mapping
declare -A VRT_MAP=(
    [sqli]="Server-Side Injection > SQL Injection"
    [xss]="Cross-Site Scripting (XSS) > Reflected"
    [csrf]="Broken Authentication and Session Management > Cross-Site Request Forgery"
    [ssrf]="Server-Side Injection > SSRF"
    [idor]="Broken Access Control > IDOR"
    [lfi]="Server-Side Injection > File Inclusion > Local"
    [rce]="Server-Side Injection > Remote Code Execution"
    [ssti]="Server-Side Injection > Template Injection"
    [xxe]="Server-Side Injection > XML External Entity"
    [open_redirect]="Unvalidated Redirects and Forwards > Open Redirect"
    [cors]="Server Security Misconfiguration > CORS"
    [file_upload]="Broken Access Control > Unrestricted File Upload"
    [jwt_bypass]="Broken Authentication and Session Management > JWT"
    [oauth_bypass]="Broken Authentication and Session Management > OAuth"
    [deserialization]="Server-Side Injection > Deserialization"
    [information_disclosure]="Sensitive Data Exposure > Visible Detailed Error Page"
    [privilege_escalation]="Broken Access Control > Privilege Escalation"
    [race_condition]="Application-Level Denial of Service > Race Condition"
    [account_takeover]="Broken Authentication and Session Management > Account Takeover"
    [business_logic]="Application/Business Logic Errors"
)

report_generate() {
    local format="${1:-${REPORT_FORMAT:-platform}}"
    local sdir
    sdir="$(state_dir)"

    info "Generating report (format: $format)..."

    case "$format" in
        platform|hackerone|bugcrowd|intigriti)
            _report_platform "$sdir" "$format"
            ;;
        client|wapt)
            _report_client "$sdir"
            ;;
        narrative|redteam)
            _report_narrative "$sdir"
            ;;
        json)
            _report_json "$sdir"
            ;;
        *)
            err "Unknown report format: $format (available: platform, client, narrative, json)"
            return 1
            ;;
    esac
}

_report_platform() {
    local sdir="$1"
    local platform="$2"
    local findings_file="$sdir/findings.json"
    local adversarial_file="$sdir/adversarial-results.json"
    local out_dir="$sdir/reports"
    mkdir -p "$out_dir"

    if [[ ! -s "$findings_file" ]]; then
        warn "No findings to report"
        return
    fi

    # Only include verified findings
    local verified_findings
    if [[ -s "$adversarial_file" ]]; then
        local verified_names
        verified_names="$(jq -r '[.[] | select(.verdict == "VERIFIED")] | .[].name' "$adversarial_file" 2>/dev/null)"
        verified_findings="$(jq -c "[.[] | select(.name as \$n | \"$verified_names\" | contains(\$n))]" "$findings_file" 2>/dev/null)" || verified_findings="$(cat "$findings_file")"
    else
        verified_findings="$(cat "$findings_file")"
    fi

    local count
    count="$(echo "$verified_findings" | jq 'length')"

    info "Generating $count platform reports..."

    local i=0
    while IFS= read -r finding; do
        ((i++))
        local name vulnclass severity endpoint impact reproduction
        name="$(echo "$finding" | jq -r '.name // "Untitled Finding"')"
        vulnclass="$(echo "$finding" | jq -r '.vulnclass // "unknown"')"
        severity="$(echo "$finding" | jq -r '.severity // "medium"')"
        endpoint="$(echo "$finding" | jq -r '.endpoint // ""')"
        impact="$(echo "$finding" | jq -r '.impact // "No impact description"')"
        reproduction="$(echo "$finding" | jq -r '.reproduction // "No reproduction steps"')"

        local vrt="${VRT_MAP[$vulnclass]:-Application/Business Logic Errors}"
        local cvss="${CVSS_MAP[$severity]:-4.0-6.9}"
        local safe_name
        safe_name="$(echo "$name" | tr ' /' '-_' | tr '[:upper:]' '[:lower:]')"

        cat > "$out_dir/finding-${i}-${safe_name}.md" <<REPORT
# $name

**Severity:** $severity (CVSS: $cvss)
**Vulnerability Type:** $vrt
**Endpoint:** $endpoint

## Summary

$impact

## Steps to Reproduce

$reproduction

## Impact

An attacker could exploit this vulnerability to $impact.

## Affected Endpoint

\`$endpoint\`

## Evidence

$(if [[ -n "$(echo "$finding" | jq -r '.evidence_path // ""')" ]]; then
    echo "See attached evidence file: $(echo "$finding" | jq -r '.evidence_path')"
else
    echo "Evidence captured during automated testing."
fi)

## Suggested Fix

$(case "$vulnclass" in
    sqli) echo "Use parameterized queries / prepared statements. Validate and sanitize all user input." ;;
    xss) echo "Implement proper output encoding. Use Content-Security-Policy headers. Sanitize HTML input." ;;
    csrf) echo "Implement anti-CSRF tokens. Validate Origin/Referer headers." ;;
    ssrf) echo "Whitelist allowed URLs/domains. Block internal IP ranges. Use network-level controls." ;;
    idor) echo "Implement proper authorization checks. Use indirect object references." ;;
    *) echo "Apply appropriate security controls for this vulnerability class." ;;
esac)

---
*Generated by HuntLoop v2 — $(date -u +%Y-%m-%dT%H:%M:%SZ)*
*Finding ID: ${i}*
REPORT

    done < <(echo "$verified_findings" | jq -c '.[]')

    ok "Generated $i platform reports in $out_dir/"
}

_report_client() {
    local sdir="$1"
    local findings_file="$sdir/findings.json"
    local out="$sdir/reports/wapt-report.md"
    mkdir -p "$sdir/reports"

    local target="${TARGET_NAME:-Unknown}"
    local date_str
    date_str="$(date -u +%Y-%m-%d)"

    cat > "$out" <<HEADER
# Web Application Penetration Test Report

| Field | Value |
|-------|-------|
| **Target** | $target |
| **Date** | $date_str |
| **Methodology** | OWASP Testing Guide v4.2 + Custom |
| **Engagement Mode** | ${ENGAGEMENT_MODE:-wapt} |

---

## Executive Summary

This report presents the findings of a web application penetration test conducted against **$target**. The assessment covered authentication, authorization, injection, session management, and business logic testing.

HEADER

    # Severity summary
    if [[ -s "$findings_file" ]]; then
        local critical high medium low info_sev
        critical="$(jq '[.[] | select(.severity == "critical")] | length' "$findings_file")"
        high="$(jq '[.[] | select(.severity == "high")] | length' "$findings_file")"
        medium="$(jq '[.[] | select(.severity == "medium")] | length' "$findings_file")"
        low="$(jq '[.[] | select(.severity == "low")] | length' "$findings_file")"
        info_sev="$(jq '[.[] | select(.severity == "info")] | length' "$findings_file")"

        cat >> "$out" <<SUMMARY
### Finding Summary

| Severity | Count |
|----------|-------|
| Critical | $critical |
| High | $high |
| Medium | $medium |
| Low | $low |
| Info | $info_sev |
| **Total** | **$((critical + high + medium + low + info_sev))** |

---

## Detailed Findings

SUMMARY

        local i=0
        while IFS= read -r finding; do
            ((i++))
            local name severity endpoint impact reproduction
            name="$(echo "$finding" | jq -r '.name // "Untitled"')"
            severity="$(echo "$finding" | jq -r '.severity // "medium"')"
            endpoint="$(echo "$finding" | jq -r '.endpoint // "N/A"')"
            impact="$(echo "$finding" | jq -r '.impact // "N/A"')"
            reproduction="$(echo "$finding" | jq -r '.reproduction // "N/A"')"

            cat >> "$out" <<FINDING
### $i. $name

| Field | Detail |
|-------|--------|
| **Severity** | $severity |
| **Endpoint** | \`$endpoint\` |
| **CVSS** | ${CVSS_MAP[$severity]:-N/A} |

**Description:** $impact

**Reproduction Steps:**

$reproduction

**Remediation:** Apply appropriate security controls.

---

FINDING
        done < <(jq -c '.[] | sort_by(.severity)' "$findings_file" 2>/dev/null || jq -c '.[]' "$findings_file")
    fi

    # Coverage section
    cat >> "$out" <<COVERAGE

## Test Coverage

COVERAGE

    if type -t ledger_compute_summary &>/dev/null; then
        local summary
        summary="$(ledger_compute_summary 2>/dev/null)" || summary="{}"
        local cov_pct
        cov_pct="$(echo "$summary" | jq -r '.coverage_pct // "N/A"')"
        echo "Coverage: **${cov_pct}%** of endpoint × vulnerability class matrix tested." >> "$out"
    fi

    cat >> "$out" <<FOOTER

---

## Methodology

Testing followed the OWASP Testing Guide v4.2 supplemented by HuntLoop's automated coverage matrix. The assessment included:

1. Reconnaissance and endpoint discovery
2. Authentication and session testing
3. Authorization and access control testing
4. Input validation (injection, XSS, SSRF)
5. Business logic testing
6. Chain discovery and exploitation

---

*Report generated by HuntLoop v2 — $date_str*
FOOTER

    ok "Client WAPT report generated: $out"
}

_report_narrative() {
    local sdir="$1"
    local out="$sdir/reports/redteam-narrative.md"
    mkdir -p "$sdir/reports"

    local target="${TARGET_NAME:-Unknown}"

    cat > "$out" <<NARRATIVE
# Red Team Engagement Report — $target

**Date:** $(date -u +%Y-%m-%d)
**Objective:** Identify attack paths that could lead to compromise

---

## Attack Timeline

NARRATIVE

    # Build timeline from task completion order
    if [[ -s "$sdir/tasks.json" ]]; then
        local i=0
        while IFS= read -r task; do
            ((i++))
            local task_type goal status
            task_type="$(echo "$task" | jq -r '.task_type // "unknown"')"
            goal="$(echo "$task" | jq -r '.goal // ""')"
            status="$(echo "$task" | jq -r '.status // "pending"')"

            printf "### Phase %d: %s\n\n" "$i" "$task_type" >> "$out"
            printf "**Status:** %s\n" "$status" >> "$out"
            printf "**Objective:** %s\n\n" "$goal" >> "$out"
        done < <(jq -c '.[]' "$sdir/tasks.json" 2>/dev/null)
    fi

    # Attack chains
    if [[ -s "$sdir/chains/chains.json" ]]; then
        cat >> "$out" <<CHAINS

## Kill Chains Discovered

CHAINS
        while IFS= read -r chain; do
            local chain_name pattern severity status
            chain_name="$(echo "$chain" | jq -r '.name')"
            pattern="$(echo "$chain" | jq -r '.pattern')"
            severity="$(echo "$chain" | jq -r '.severity')"
            status="$(echo "$chain" | jq -r '.status')"

            printf "- **%s** (%s) — %s [%s]\n" "$chain_name" "$pattern" "$severity" "$status" >> "$out"
        done < <(jq -c '.[]' "$sdir/chains/chains.json" 2>/dev/null)
    fi

    cat >> "$out" <<FOOTER

---

## Recommendations

Prioritize remediation of critical and high-severity findings. Chain vulnerabilities represent the highest risk as they demonstrate realistic attack paths.

---

*Red Team Report — HuntLoop v2 — $(date -u +%Y-%m-%d)*
FOOTER

    ok "Red team narrative generated: $out"
}

_report_json() {
    local sdir="$1"
    local out="$sdir/reports/findings-export.json"
    mkdir -p "$sdir/reports"

    jq -n \
        --arg target "${TARGET_NAME:-unknown}" \
        --arg mode "${ENGAGEMENT_MODE:-bugbounty}" \
        --arg date "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --slurpfile findings "$sdir/findings.json" \
        --slurpfile chains "$sdir/chains/chains.json" \
        '{
            meta: {target: $target, mode: $mode, generated_at: $date, generator: "HuntLoop v2"},
            findings: $findings[0],
            chains: $chains[0],
            stats: {
                total_findings: ($findings[0] | length),
                total_chains: ($chains[0] | length),
                by_severity: ($findings[0] | group_by(.severity) | map({(.[0].severity): length}) | add)
            }
        }' > "$out" 2>/dev/null || {
        # Fallback if chains file doesn't exist
        jq -n \
            --arg target "${TARGET_NAME:-unknown}" \
            --arg mode "${ENGAGEMENT_MODE:-bugbounty}" \
            --arg date "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
            --slurpfile findings "$sdir/findings.json" \
            '{
                meta: {target: $target, mode: $mode, generated_at: $date, generator: "HuntLoop v2"},
                findings: $findings[0],
                chains: [],
                stats: {total_findings: ($findings[0] | length)}
            }' > "$out"
    }

    ok "JSON export generated: $out"
}
