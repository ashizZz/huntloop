#!/usr/bin/env bash
# =============================================================================
# Coverage Ledger — mechanical endpoint×vulnclass verdict tracking
# =============================================================================
# Every endpoint gets a verdict for every applicable vuln class.
# Verdicts: confirmed | dead | partial | skipped
# Each verdict MUST bind to evidence (request hash or finding ID).
# Completion is calculated mechanically, never self-attested.
# =============================================================================

COVERAGE_VULN_CLASSES=(
    "authentication" "authorization" "injection" "xss" "ssrf" "idor"
    "session" "configuration" "information_disclosure" "business_logic"
    "race_condition" "file_upload" "lfi" "xxe" "csrf" "cors"
    "mass_assignment" "rate_limiting" "api_misconfig" "deserialization"
)

COVERAGE_VERDICTS=("confirmed" "dead" "partial" "skipped")

# Sink rules: which vuln classes apply to which endpoint shape
# Returns 1 if the class is applicable, 0 if not
_ledger_class_applicable() {
    local endpoint="$1" vuln_class="$2"
    local method path
    method="$(echo "$endpoint" | cut -d' ' -f1 | tr '[:lower:]' '[:upper:]')"
    path="$(echo "$endpoint" | cut -d' ' -f2-)"

    case "$vuln_class" in
        csrf)
            # CSRF only applies to state-changing methods
            [[ "$method" =~ ^(POST|PUT|PATCH|DELETE)$ ]] && return 0 || return 1 ;;
        file_upload)
            # File upload only if endpoint accepts multipart or file params
            echo "$path" | grep -qiE "upload|file|import|attach|avatar|image" && return 0 || return 1 ;;
        race_condition|business_logic)
            # Only on state-changing endpoints
            [[ "$method" =~ ^(POST|PUT|PATCH|DELETE)$ ]] && return 0 || return 1 ;;
        mass_assignment)
            # Only on write endpoints
            [[ "$method" =~ ^(POST|PUT|PATCH)$ ]] && return 0 || return 1 ;;
        xxe)
            # Only if endpoint accepts XML
            return 1 ;; # Default skip — set to 0 if XML content-type detected
        deserialization)
            # Only if Java/PHP/.NET backend with serialized input
            return 1 ;; # Default skip
        *)
            # All other classes apply to all endpoints by default
            return 0 ;;
    esac
}

ledger_init() {
    local sdir
    sdir="$(state_dir)"
    local ledger_file="$sdir/coverage-ledger.json"

    if [[ -s "$ledger_file" ]]; then
        debug "Coverage ledger already exists"
        return 0
    fi

    echo '{"endpoints":{},"summary":{"total_cells":0,"confirmed":0,"dead":0,"partial":0,"skipped":0,"untested":0,"completion_pct":0}}' \
        > "$ledger_file"
    ok "Coverage ledger initialized → $ledger_file"
}

ledger_add_endpoint() {
    local endpoint="$1"
    local sdir
    sdir="$(state_dir)"
    local ledger_file="$sdir/coverage-ledger.json"

    ledger_init

    local existing
    existing="$(jq -r --arg ep "$endpoint" '.endpoints[$ep] // empty' "$ledger_file")"
    if [[ -n "$existing" ]]; then
        debug "Endpoint already in ledger: $endpoint"
        return 0
    fi

    local applicable_classes="[]"
    for vc in "${COVERAGE_VULN_CLASSES[@]}"; do
        if _ledger_class_applicable "$endpoint" "$vc"; then
            applicable_classes="$(echo "$applicable_classes" | jq --arg vc "$vc" '. + [$vc]')"
        fi
    done

    local cells="{}"
    for vc in $(echo "$applicable_classes" | jq -r '.[]'); do
        cells="$(echo "$cells" | jq --arg vc "$vc" '. + {($vc): {"verdict": "untested", "evidence": null, "notes": ""}}')"
    done

    jq --arg ep "$endpoint" --argjson cells "$cells" \
        '.endpoints[$ep] = $cells' "$ledger_file" > "${ledger_file}.tmp" \
        && mv "${ledger_file}.tmp" "$ledger_file"

    local cell_count
    cell_count="$(echo "$cells" | jq 'length')"
    debug "Added endpoint: $endpoint ($cell_count applicable classes)"
}

ledger_add_endpoints_from_file() {
    local ep_file="$1"
    if [[ ! -s "$ep_file" ]]; then
        warn "No endpoints file: $ep_file"
        return 1
    fi

    local count=0
    while IFS= read -r ep; do
        ep="$(echo "$ep" | xargs)"
        [[ -z "$ep" || "$ep" == "#"* ]] && continue
        # If no HTTP method prefix, default to GET
        if ! echo "$ep" | grep -qE '^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) '; then
            ep="GET $ep"
        fi
        ledger_add_endpoint "$ep"
        ((count++))
    done < <(jq -r '.[]' "$ep_file" 2>/dev/null || cat "$ep_file")

    ok "Added $count endpoints to coverage ledger"
}

ledger_record_verdict() {
    local endpoint="$1" vuln_class="$2" verdict="$3" evidence="$4" notes="${5:-}"
    local sdir
    sdir="$(state_dir)"
    local ledger_file="$sdir/coverage-ledger.json"

    # Validate verdict
    local valid=false
    for v in "${COVERAGE_VERDICTS[@]}"; do
        [[ "$verdict" == "$v" ]] && valid=true && break
    done
    if [[ "$valid" != "true" ]]; then
        err "Invalid verdict: $verdict (must be one of: ${COVERAGE_VERDICTS[*]})"
        return 1
    fi

    # Evidence is mandatory for all verdicts
    if [[ -z "$evidence" ]]; then
        err "Evidence is required for every verdict (confirmed/dead/partial/skipped)"
        return 1
    fi

    # Partial verdict requires a notes field explaining the gap
    if [[ "$verdict" == "partial" && -z "$notes" ]]; then
        err "Partial verdict requires notes explaining what's missing"
        return 1
    fi

    jq --arg ep "$endpoint" --arg vc "$vuln_class" --arg v "$verdict" \
        --arg ev "$evidence" --arg n "$notes" --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        'if .endpoints[$ep][$vc] then
            .endpoints[$ep][$vc] = {verdict: $v, evidence: $ev, notes: $n, recorded_at: $ts}
        else
            .endpoints[$ep][$vc] = {verdict: $v, evidence: $ev, notes: $n, recorded_at: $ts}
        end' "$ledger_file" > "${ledger_file}.tmp" \
        && mv "${ledger_file}.tmp" "$ledger_file"

    debug "Recorded: $endpoint × $vuln_class = $verdict"
}

ledger_bulk_record_from_findings() {
    local sdir
    sdir="$(state_dir)"
    local findings_file="$sdir/findings.json"
    local ledger_file="$sdir/coverage-ledger.json"

    if [[ ! -s "$findings_file" ]]; then
        return 0
    fi

    local count=0
    while IFS=$'\t' read -r vc name ep evidence_id; do
        [[ -z "$vc" || -z "$ep" ]] && continue
        # Normalize endpoint
        if ! echo "$ep" | grep -qE '^(GET|POST|PUT|PATCH|DELETE) '; then
            ep="GET $ep"
        fi
        ledger_record_verdict "$ep" "$vc" "confirmed" "finding:${evidence_id}" "$name" 2>/dev/null || true
        ((count++))
    done < <(jq -r '.[] | [.vulnclass, .name, (.url // .endpoint // "unknown"), (.id // "noid")] | @tsv' "$findings_file" 2>/dev/null)

    ok "Imported $count findings into coverage ledger"
}

ledger_compute_summary() {
    local sdir
    sdir="$(state_dir)"
    local ledger_file="$sdir/coverage-ledger.json"

    local total=0 confirmed=0 dead=0 partial=0 skipped=0 untested=0

    while IFS=$'\t' read -r verdict count; do
        case "$verdict" in
            confirmed)  confirmed=$count ;;
            dead)       dead=$count ;;
            partial)    partial=$count ;;
            skipped)    skipped=$count ;;
            untested)   untested=$count ;;
        esac
        total=$((total + count))
    done < <(jq -r '[.endpoints | to_entries[] | .value | to_entries[] | .value.verdict] | group_by(.) | map({verdict: .[0], count: length}) | .[] | [.verdict, .count] | @tsv' "$ledger_file" 2>/dev/null)

    local testable=$((total - skipped))
    local tested=$((confirmed + dead + partial))
    local completion_pct=0
    if [[ "$testable" -gt 0 ]]; then
        completion_pct=$(( (tested * 100) / testable ))
    fi

    jq --argjson total "$total" --argjson confirmed "$confirmed" --argjson dead "$dead" \
        --argjson partial "$partial" --argjson skipped "$skipped" --argjson untested "$untested" \
        --argjson pct "$completion_pct" \
        '.summary = {total_cells: $total, confirmed: $confirmed, dead: $dead, partial: $partial, skipped: $skipped, untested: $untested, completion_pct: $pct}' \
        "$ledger_file" > "${ledger_file}.tmp" \
        && mv "${ledger_file}.tmp" "$ledger_file"

    echo "$completion_pct"
}

ledger_get_gaps() {
    local sdir
    sdir="$(state_dir)"
    local ledger_file="$sdir/coverage-ledger.json"

    jq -r '.endpoints | to_entries[] | .key as $ep | .value | to_entries[] | select(.value.verdict == "untested" or .value.verdict == "partial") | [$ep, .key, .value.verdict, (.value.notes // "")] | @tsv' "$ledger_file" 2>/dev/null
}

ledger_get_partials() {
    local sdir
    sdir="$(state_dir)"
    local ledger_file="$sdir/coverage-ledger.json"

    jq -r '.endpoints | to_entries[] | .key as $ep | .value | to_entries[] | select(.value.verdict == "partial") | [$ep, .key, .value.notes] | @tsv' "$ledger_file" 2>/dev/null
}

ledger_print_report() {
    local sdir
    sdir="$(state_dir)"
    local ledger_file="$sdir/coverage-ledger.json"

    ledger_compute_summary > /dev/null

    local summary
    summary="$(jq '.summary' "$ledger_file")"

    echo ""
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║              Coverage Ledger Report                     ║"
    echo "╠══════════════════════════════════════════════════════════╣"
    printf "║  Endpoints: %-6s                                      ║\n" "$(jq '.endpoints | length' "$ledger_file")"
    printf "║  Total cells: %-6s                                    ║\n" "$(echo "$summary" | jq '.total_cells')"
    echo "╠──────────────────────────────────────────────────────────╣"
    printf "║  Confirmed: %-6s  Dead: %-6s  Partial: %-6s         ║\n" \
        "$(echo "$summary" | jq '.confirmed')" \
        "$(echo "$summary" | jq '.dead')" \
        "$(echo "$summary" | jq '.partial')"
    printf "║  Skipped: %-6s    Untested: %-6s                     ║\n" \
        "$(echo "$summary" | jq '.skipped')" \
        "$(echo "$summary" | jq '.untested')"
    echo "╠──────────────────────────────────────────────────────────╣"
    printf "║  Completion: %-3s%%                                       ║\n" "$(echo "$summary" | jq '.completion_pct')"
    echo "╚══════════════════════════════════════════════════════════╝"
    echo ""

    local gap_count
    gap_count="$(ledger_get_gaps | wc -l)"
    if [[ "$gap_count" -gt 0 ]]; then
        warn "$gap_count untested/partial cells remain"
        echo "  Top gaps:"
        ledger_get_gaps | head -10 | while IFS=$'\t' read -r ep vc verdict notes; do
            printf "    %-40s × %-20s [%s] %s\n" "$ep" "$vc" "$verdict" "$notes"
        done
    else
        ok "Full coverage achieved!"
    fi
}
