#!/usr/bin/env bash
# ANALYZE phase — dedup, gap detection, chain identification, recommendations

analyze_run() {
    info "Analyzing findings for: $TARGET_NAME"
    state_set_phase "analyze"

    local sdir
    sdir="$(state_dir)"
    local analysis_file="$sdir/analysis.json"

    # Merge scan findings first
    analyze_merge_scan_findings "$sdir"

    if [[ ! -s "$sdir/findings.json" ]] || [[ "$(jq 'length' "$sdir/findings.json" 2>/dev/null)" -eq 0 ]]; then
        warn "No findings to analyze. Run: artex monitor $TARGET_NAME"
        return 1
    fi

    local findings_file="$sdir/findings.json"
    local total
    total="$(jq 'length' "$findings_file")"
    info "Analyzing $total findings..."

    local dedup_result severity_result coverage_result gaps chains

    dedup_result="$(analyze_dedup "$findings_file")"
    severity_result="$(analyze_severity_validation "$findings_file")"
    coverage_result="$(analyze_coverage "$findings_file")"
    gaps="$(analyze_gaps "$findings_file")"
    chains="$(analyze_chains "$findings_file")"

    # Build analysis output
    jq -n \
        --arg target "$TARGET_NAME" \
        --arg analyzed_at "$(timestamp)" \
        --argjson total "$total" \
        --argjson dedup "$dedup_result" \
        --argjson severity "$severity_result" \
        --argjson coverage "$coverage_result" \
        --argjson gaps "$gaps" \
        --argjson chains "$chains" \
        '{
            target: $target,
            analyzed_at: $analyzed_at,
            total_findings: $total,
            dedup: $dedup,
            severity_validation: $severity,
            coverage: $coverage,
            gaps: $gaps,
            chains: $chains
        }' > "${analysis_file}.tmp"
    mv "${analysis_file}.tmp" "$analysis_file"

    analyze_print_report "$analysis_file"
    state_set_phase "analyze_done"
    ok "Analysis complete → $analysis_file"
}

analyze_merge_scan_findings() {
    local sdir="$1"
    local scan_d="$sdir/scans"
    local findings_file="$sdir/findings.json"

    if [[ ! -d "$scan_d" ]]; then
        return 0
    fi

    local merged=0

    # Merge nuclei findings
    for nf in "$scan_d"/nuclei-*.json; do
        [[ -f "$nf" ]] || continue
        local scan_findings
        scan_findings="$(jq '[.results[]? | select(.type == "finding") | {
            id: ("scan-nuclei-" + (.template_id // .name // "unknown") + "-" + (now | tostring)),
            task_id: 0,
            vulnclass: (.tags[0] // "misconfiguration"),
            name: .name,
            severity: .severity,
            summary: ((.detail // "") + " URL: " + (.url // "")),
            verification_status: "scan_detected",
            poe_level: "tool",
            source: "nuclei",
            created_at: (.timestamp // now | todate)
        }]' "$nf" 2>/dev/null)"

        if [[ -n "$scan_findings" && "$scan_findings" != "[]" ]]; then
            jq -s '.[0] + [.[1][] | select(.id as $id | .[0] | map(.id // "") | index($id) | not)]' \
                "$findings_file" <(echo "$scan_findings") > "${findings_file}.tmp" \
                && mv "${findings_file}.tmp" "$findings_file"
            ((merged++))
        fi
    done

    # Merge dalfox findings
    for df in "$scan_d"/dalfox-*.json; do
        [[ -f "$df" ]] || continue
        local xss_findings
        xss_findings="$(jq '[.results[]? | select(.type == "finding") | {
            id: ("scan-dalfox-" + (.url // "unknown") + "-" + (now | tostring)),
            task_id: 0,
            vulnclass: "xss",
            name: .name,
            severity: .severity,
            summary: ((.detail // "") + " Payload: " + (.payload // "")),
            verification_status: "scan_detected",
            poe_level: "tool",
            source: "dalfox",
            created_at: (now | todate)
        }]' "$df" 2>/dev/null)"

        if [[ -n "$xss_findings" && "$xss_findings" != "[]" ]]; then
            jq -s '.[0] + .[1]' "$findings_file" <(echo "$xss_findings") > "${findings_file}.tmp" \
                && mv "${findings_file}.tmp" "$findings_file"
            ((merged++))
        fi
    done

    # Merge sqlmap findings
    for sf in "$scan_d"/sqlmap-*.json; do
        [[ -f "$sf" ]] || continue
        local sqli_findings
        sqli_findings="$(jq '[.results[]? | select(.type == "finding") | {
            id: ("scan-sqlmap-" + (.detail // "unknown") + "-" + (now | tostring)),
            task_id: 0,
            vulnclass: "sql_injection",
            name: .name,
            severity: .severity,
            summary: .detail,
            verification_status: "scan_detected",
            poe_level: "tool",
            source: "sqlmap",
            created_at: (now | todate)
        }]' "$sf" 2>/dev/null)"

        if [[ -n "$sqli_findings" && "$sqli_findings" != "[]" ]]; then
            jq -s '.[0] + .[1]' "$findings_file" <(echo "$sqli_findings") > "${findings_file}.tmp" \
                && mv "${findings_file}.tmp" "$findings_file"
            ((merged++))
        fi
    done

    if [[ "$merged" -gt 0 ]]; then
        ok "Merged findings from $merged scan files"
    fi
}

analyze_dedup() {
    local findings_file="$1"

    # Group by vulnclass+name and find duplicates
    local unique_count dup_count
    unique_count="$(jq '[.[] | {key: "\(.vulnclass)|\(.name)"}] | unique_by(.key) | length' "$findings_file")"
    dup_count="$(jq --argjson uc "$unique_count" 'length - $uc' "$findings_file")"

    jq -n \
        --argjson unique "$unique_count" \
        --argjson duplicates "$dup_count" \
        '{unique_findings: $unique, duplicates: $duplicates}'
}

analyze_severity_validation() {
    local findings_file="$1"

    local crit high med low info_count
    crit="$(jq '[.[] | select(.severity == "critical")] | length' "$findings_file")"
    high="$(jq '[.[] | select(.severity == "high")] | length' "$findings_file")"
    med="$(jq '[.[] | select(.severity == "medium")] | length' "$findings_file")"
    low="$(jq '[.[] | select(.severity == "low")] | length' "$findings_file")"
    info_count="$(jq '[.[] | select(.severity == "info" or .severity == "informational")] | length' "$findings_file")"

    local verified unverified
    verified="$(jq '[.[] | select(.verification_status == "verified")] | length' "$findings_file")"
    unverified="$(jq '[.[] | select(.verification_status != "verified")] | length' "$findings_file")"

    jq -n \
        --argjson critical "$crit" \
        --argjson high "$high" \
        --argjson medium "$med" \
        --argjson low "$low" \
        --argjson info "$info_count" \
        --argjson verified "$verified" \
        --argjson unverified "$unverified" \
        '{critical: $critical, high: $high, medium: $medium, low: $low, info: $info, verified: $verified, unverified: $unverified}'
}

analyze_coverage() {
    local findings_file="$1"

    # Extract unique vulnclasses tested
    local vulnclasses
    vulnclasses="$(jq '[.[].vulnclass] | unique' "$findings_file")"

    local vc_count
    vc_count="$(echo "$vulnclasses" | jq 'length')"

    # Define expected vulnclass categories
    local expected_classes='["authentication","authorization","injection","xss","ssrf","idor","session","configuration","information_disclosure","business_logic","race_condition","file_upload","lfi","xxe","csrf"]'
    local expected_count
    expected_count="$(echo "$expected_classes" | jq 'length')"

    # Calculate rough coverage percentage
    local coverage_pct=0
    if [[ "$expected_count" -gt 0 ]]; then
        coverage_pct="$(echo "scale=0; ($vc_count * 100) / $expected_count" | bc 2>/dev/null || echo 0)"
    fi

    jq -n \
        --argjson tested_classes "$vulnclasses" \
        --argjson tested_count "$vc_count" \
        --argjson expected_count "$expected_count" \
        --argjson coverage_pct "$coverage_pct" \
        '{tested_classes: $tested_classes, tested_count: $tested_count, expected_count: $expected_count, coverage_percent: $coverage_pct}'
}

analyze_gaps() {
    local findings_file="$1"

    local tested_types
    tested_types="$(jq -r '[.[].vulnclass] | unique | .[]' "$findings_file" | tr '[:upper:]' '[:lower:]')"

    local gaps="[]"
    local all_types=("auth" "idor" "injection" "lfi" "money" "recon" "api")
    local type_to_vulnclass
    declare -A type_to_vulnclass=(
        [auth]="authentication session"
        [idor]="authorization idor"
        [injection]="injection xss sqli ssti"
        [lfi]="lfi ssrf file_inclusion"
        [money]="race_condition business_logic"
        [recon]="information_disclosure configuration"
        [api]="api_misconfig cors jwt"
    )

    for task_type in "${all_types[@]}"; do
        local expected_vcs="${type_to_vulnclass[$task_type]}"
        local found=false

        for vc in $expected_vcs; do
            if echo "$tested_types" | grep -qi "$vc"; then
                found=true
                break
            fi
        done

        if [[ "$found" == "false" ]]; then
            gaps="$(echo "$gaps" | jq --arg type "$task_type" --arg reason "No findings in $task_type category" \
                '. + [{task_type: $type, reason: $reason, recommended_task: $type}]')"
        fi
    done

    # Check for unverified findings that need deeper testing
    local unverified_high
    unverified_high="$(jq '[.[] | select(.verification_status != "verified" and (.severity == "critical" or .severity == "high"))] | length' "$findings_file")"

    if [[ "$unverified_high" -gt 0 ]]; then
        gaps="$(echo "$gaps" | jq --argjson count "$unverified_high" \
            '. + [{task_type: "verification", reason: ($count | tostring) + " high/critical findings unverified", recommended_task: "full"}]')"
    fi

    echo "$gaps"
}

analyze_chains() {
    local findings_file="$1"

    local chains="[]"

    # Check for auth bypass + IDOR chain
    local has_auth has_idor
    has_auth="$(jq '[.[] | select(.vulnclass | test("auth|session"; "i"))] | length' "$findings_file")"
    has_idor="$(jq '[.[] | select(.vulnclass | test("idor|authorization"; "i"))] | length' "$findings_file")"

    if [[ "$has_auth" -gt 0 ]] && [[ "$has_idor" -gt 0 ]]; then
        chains="$(echo "$chains" | jq '. + [{
            name: "Auth Bypass + IDOR",
            description: "Authentication weakness combined with IDOR could allow unauthorized data access",
            severity: "critical",
            components: ["authentication", "idor"]
        }]')"
    fi

    # Check for info disclosure + credential chain
    local has_info has_cred
    has_info="$(jq '[.[] | select(.vulnclass | test("info|disclosure|leak"; "i"))] | length' "$findings_file")"
    has_cred="$(jq '[.[] | select(.vulnclass | test("credential|password|token|key"; "i"))] | length' "$findings_file")"

    if [[ "$has_info" -gt 0 ]] && [[ "$has_cred" -gt 0 ]]; then
        chains="$(echo "$chains" | jq '. + [{
            name: "Info Disclosure + Credential Leak",
            description: "Information disclosure exposing credentials enables lateral movement",
            severity: "critical",
            components: ["information_disclosure", "credentials"]
        }]')"
    fi

    # Check for race condition + financial endpoint chain
    local has_race has_financial
    has_race="$(jq '[.[] | select(.vulnclass | test("race|concurrent"; "i"))] | length' "$findings_file")"
    has_financial="$(jq '[.[] | select(.name | test("money|payment|transfer|balance|wallet"; "i"))] | length' "$findings_file")"

    if [[ "$has_race" -gt 0 ]] && [[ "$has_financial" -gt 0 ]]; then
        chains="$(echo "$chains" | jq '. + [{
            name: "Race Condition + Financial",
            description: "Race condition on financial endpoints could enable double-spend",
            severity: "critical",
            components: ["race_condition", "financial"]
        }]')"
    fi

    # Check for SSRF + internal service chain
    local has_ssrf
    has_ssrf="$(jq '[.[] | select(.vulnclass | test("ssrf"; "i"))] | length' "$findings_file")"

    if [[ "$has_ssrf" -gt 0 ]]; then
        chains="$(echo "$chains" | jq '. + [{
            name: "SSRF to Internal Services",
            description: "SSRF findings could be chained to access internal services or cloud metadata",
            severity: "high",
            components: ["ssrf"]
        }]')"
    fi

    echo "$chains"
}

analyze_print_report() {
    local analysis_file="$1"
    echo ""
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║                 Analysis Report                        ║"
    echo "╠══════════════════════════════════════════════════════════╣"

    local total unique dups
    total="$(jq '.total_findings' "$analysis_file")"
    unique="$(jq '.dedup.unique_findings' "$analysis_file")"
    dups="$(jq '.dedup.duplicates' "$analysis_file")"
    printf "║  Total: %-6s  Unique: %-6s  Duplicates: %-6s    ║\n" "$total" "$unique" "$dups"

    echo "╠──────────────────────────────────────────────────────────╣"
    echo "║  Severity Breakdown                                     ║"
    printf "║  Critical: %-4s  High: %-4s  Medium: %-4s  Low: %-4s   ║\n" \
        "$(jq '.severity_validation.critical' "$analysis_file")" \
        "$(jq '.severity_validation.high' "$analysis_file")" \
        "$(jq '.severity_validation.medium' "$analysis_file")" \
        "$(jq '.severity_validation.low' "$analysis_file")"
    printf "║  Verified: %-4s  Unverified: %-4s                      ║\n" \
        "$(jq '.severity_validation.verified' "$analysis_file")" \
        "$(jq '.severity_validation.unverified' "$analysis_file")"

    echo "╠──────────────────────────────────────────────────────────╣"
    local cov_pct
    cov_pct="$(jq '.coverage.coverage_percent' "$analysis_file")"
    printf "║  Coverage: %-3s%%                                        ║\n" "$cov_pct"

    echo "╠──────────────────────────────────────────────────────────╣"
    echo "║  Gaps                                                   ║"
    jq -r '.gaps[] | "║    - \(.task_type): \(.reason)"' "$analysis_file" 2>/dev/null | \
        while IFS= read -r line; do
            printf "%-58s║\n" "$line"
        done

    local chain_count
    chain_count="$(jq '.chains | length' "$analysis_file")"
    if [[ "$chain_count" -gt 0 ]]; then
        echo "╠──────────────────────────────────────────────────────────╣"
        echo "║  Exploit Chains                                         ║"
        jq -r '.chains[] | "║    [\(.severity)] \(.name)"' "$analysis_file" 2>/dev/null | \
            while IFS= read -r line; do
                printf "%-58s║\n" "$line"
            done
    fi

    echo "╚══════════════════════════════════════════════════════════╝"
    echo ""

    local gap_count
    gap_count="$(jq '.gaps | length' "$analysis_file")"
    if [[ "$gap_count" -gt 0 ]]; then
        echo "Gaps found — run: artex loop $TARGET_NAME"
    else
        ok "Full coverage achieved!"
    fi
}
