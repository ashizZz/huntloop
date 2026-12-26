#!/usr/bin/env bash
# RECON phase — full reconnaissance pipeline
# 1. Config endpoints → 2. Tool scans → 3. HexBrain intel → 4. ARTEX facts → 5. Summary

recon_run() {
    local target="$TARGET_NAME"
    info "Starting recon for target: $target"
    state_set_phase "recon"

    local sdir
    sdir="$(state_dir)"
    local primary_domain="${TARGET_DOMAINS%% *}"

    # Step 1: Parse known endpoints from config
    recon_load_endpoints

    # Step 2: Ensure tools are available
    if type -t tools_ensure &>/dev/null; then
        tools_ensure
    fi

    # Step 3: Run tool-based reconnaissance
    if type -t tool_run_single &>/dev/null; then
        recon_run_subdomain_enum "$primary_domain"
        recon_run_port_scan "$primary_domain"
        recon_run_http_probe
        recon_run_crawl "$primary_domain"
        recon_run_fuzz "$primary_domain"
        recon_run_nuclei_scan "$primary_domain"
        recon_merge_endpoints
    else
        debug "tools module not loaded — skipping tool scans"
    fi

    # Step 4: HexBrain intelligence
    recon_fetch_hexbrain_intel

    # Step 5: ARTEX facts
    recon_pull_artex_facts

    # Step 6: Summary
    recon_summarize

    state_set_phase "recon_done"
    ok "Recon complete for $target"
}

# --- Step 1: Config Endpoints ---

recon_load_endpoints() {
    info "Parsing known endpoints from config..."
    local endpoints_file
    endpoints_file="$(state_dir)/endpoints.json"

    if [[ -n "${KNOWN_ENDPOINTS:-}" ]]; then
        local eps=()
        while IFS= read -r line; do
            line="$(echo "$line" | xargs)"
            [[ -n "$line" ]] && eps+=("$line")
        done <<< "$KNOWN_ENDPOINTS"

        printf '%s\n' "${eps[@]}" | jq -R -s 'split("\n") | map(select(length > 0))' \
            > "${endpoints_file}.tmp"
        mv "${endpoints_file}.tmp" "$endpoints_file"
        ok "Loaded ${#eps[@]} endpoints from config"
    else
        echo '[]' > "$endpoints_file"
        warn "No KNOWN_ENDPOINTS in config"
    fi
}

# --- Step 3: Tool-based Recon ---

recon_run_subdomain_enum() {
    local domain="$1"
    if ! check_cmd subfinder; then
        debug "subfinder not available — skipping subdomain enumeration"
        return 0
    fi

    local result
    result="$(tool_run_subfinder "$domain")" || { warn "subfinder failed"; return 0; }

    # Store subdomains list for other tools
    if [[ -s "$result" ]]; then
        jq -r '.results[]? | .value // empty' "$result" > "$(scan_dir)/subdomains.txt" 2>/dev/null
    fi
}

recon_run_port_scan() {
    local domain="$1"
    if ! check_cmd naabu; then
        debug "naabu not available — skipping port scan"
        return 0
    fi

    tool_run_naabu "$domain" || { warn "naabu failed"; return 0; }
}

recon_run_http_probe() {
    local input_file="$(scan_dir)/subdomains.txt"

    # If no subdomains file, create one from TARGET_DOMAINS
    if [[ ! -s "$input_file" ]]; then
        input_file="$(mktemp)"
        for d in $TARGET_DOMAINS; do
            echo "$d"
        done > "$input_file"
    fi

    if ! check_cmd httpx; then
        debug "httpx not available — skipping HTTP probe"
        return 0
    fi

    tool_run_httpx "$input_file" || { warn "httpx failed"; return 0; }
}

recon_run_crawl() {
    local domain="$1"
    local primary_url="https://${domain}"

    # Katana crawl
    if check_cmd katana; then
        tool_run_katana "$primary_url" || warn "katana failed"
    else
        debug "katana not available — skipping crawl"
    fi

    # GAU historical URLs
    if check_cmd gau; then
        tool_run_gau "$domain" || warn "gau failed"
    else
        debug "gau not available — skipping historical URL collection"
    fi
}

recon_run_fuzz() {
    local domain="$1"
    local primary_url="https://${domain}${API_BASE_PATH:-}"

    if ! check_cmd ffuf; then
        debug "ffuf not available — skipping directory fuzzing"
        return 0
    fi

    local wordlist="${FFUF_WORDLIST:-/usr/share/wordlists/dirb/common.txt}"
    if [[ ! -f "$wordlist" ]]; then
        warn "ffuf wordlist not found: $wordlist — skipping"
        return 0
    fi

    tool_run_ffuf "$primary_url" || { warn "ffuf failed"; return 0; }
}

recon_run_nuclei_scan() {
    local domain="$1"
    local primary_url="https://${domain}"

    if ! check_cmd nuclei; then
        debug "nuclei not available — skipping vulnerability scan"
        return 0
    fi

    tool_run_nuclei "$primary_url" || { warn "nuclei failed"; return 0; }
}

# --- Merge all discovered endpoints ---

recon_merge_endpoints() {
    info "Merging discovered endpoints..."
    local sdir
    sdir="$(state_dir)"
    local ep_file="$sdir/endpoints.json"
    local scan_d
    scan_d="$(scan_dir)"
    local merged
    merged="$(mktemp)"

    # Start with known endpoints
    cp "$ep_file" "$merged"

    # Extract URLs from each scan result
    for scan_file in "$scan_d"/*.json; do
        [[ -f "$scan_file" ]] || continue
        local urls
        urls="$(jq -r '.results[]? | .url // .value // empty' "$scan_file" 2>/dev/null | sort -u)" || continue
        if [[ -n "$urls" ]]; then
            # Merge new URLs into endpoints array
            echo "$urls" | jq -R -s 'split("\n") | map(select(length > 0))' > "${merged}.new"
            jq -s '.[0] + .[1] | unique' "$merged" "${merged}.new" > "${merged}.tmp" \
                && mv "${merged}.tmp" "$merged"
            rm -f "${merged}.new"
        fi
    done

    mv "$merged" "$ep_file"
    local total
    total="$(jq 'length' "$ep_file" 2>/dev/null || echo 0)"
    ok "Merged endpoints: $total total"
}

# --- HexBrain Intelligence ---

recon_fetch_hexbrain_intel() {
    info "Fetching HexBrain intelligence for tech stack..."
    local tech="${TECH_BACKEND:-unknown}"
    local auth="${TECH_AUTH:-unknown}"
    local waf="${TECH_WAF:-none}"

    local topics_fetched=0

    # Payloads for backend framework
    if [[ "$tech" != "unknown" ]]; then
        local topic_map
        case "$tech" in
            spring)  topic_map="Spring Boot Actuator" ;;
            django)  topic_map="Django Debug" ;;
            laravel) topic_map="Laravel Debug" ;;
            express) topic_map="Node.js" ;;
            nextjs)  topic_map="Next.js" ;;
            *)       topic_map="" ;;
        esac
        if [[ -n "$topic_map" ]]; then
            hb_find_payloads "$topic_map" 20 && ((topics_fetched++)) || true
        fi
    fi

    # Payloads for auth mechanism
    case "$auth" in
        jwt|paseto) hb_find_payloads "Authentication Bypass" 20 && ((topics_fetched++)) || true ;;
        oauth2)     hb_find_payloads "OAuth Misconfiguration" 20 && ((topics_fetched++)) || true ;;
    esac

    # WAF bypasses
    if [[ "$waf" != "none" && "$waf" != "unknown" ]]; then
        hb_find_bypasses "waf" 20 && ((topics_fetched++)) || true
    fi

    # Token bypasses
    hb_find_bypasses "token" 20 && ((topics_fetched++)) || true

    # Core playbooks
    hb_get_playbook "Authentication" 5 && ((topics_fetched++)) || true
    hb_get_playbook "IDOR" 5 && ((topics_fetched++)) || true
    hb_get_playbook "Misconfiguration" 5 && ((topics_fetched++)) || true

    # Reports for the tech stack
    if [[ "$tech" != "unknown" ]]; then
        hb_search_reports "$tech security bypass" 10 && ((topics_fetched++)) || true
    fi

    ok "Fetched $topics_fetched HexBrain intelligence topics"
}

# --- ARTEX Facts ---

recon_pull_artex_facts() {
    info "Checking ARTEX for existing recon data..."
    local tasks_json
    tasks_json="$(state_dir)/tasks.json"

    if [[ ! -s "$tasks_json" ]] || [[ "$(jq 'length' "$tasks_json" 2>/dev/null)" == "0" ]]; then
        debug "No existing tasks in state — skipping ARTEX fact pull"
        return 0
    fi

    local recon_facts
    recon_facts="$(artex_sql "SELECT count(*) FROM exploration_nodes en JOIN explorations e ON en.exploration_id = e.id JOIN tasks t ON t.exploration_id = e.id WHERE en.kind = 'fact' AND en.state = 'confirmed' AND t.deleted_at IS NULL" 2>/dev/null || echo "0")"
    recon_facts="$(echo "$recon_facts" | tr -d '[:space:]')"

    if [[ "$recon_facts" -gt 0 ]] 2>/dev/null; then
        ok "Found $recon_facts confirmed facts in ARTEX explorations"
    else
        debug "No confirmed facts found in ARTEX"
    fi
}

# --- Summary ---

recon_summarize() {
    local sdir
    sdir="$(state_dir)"
    local ep_count
    ep_count="$(jq 'length' "$sdir/endpoints.json" 2>/dev/null || echo 0)"
    local intel_count
    intel_count="$(find "$sdir/intel" -name '*.json' -type f 2>/dev/null | wc -l)"
    local intel_size
    intel_size="$(du -sh "$sdir/intel" 2>/dev/null | cut -f1 || echo "0")"
    local scan_count=0
    local scan_findings=0
    if [[ -d "$sdir/scans" ]]; then
        scan_count="$(find "$sdir/scans" -name '*.json' -type f 2>/dev/null | wc -l)"
        scan_findings="$(find "$sdir/scans" -name '*.json' -exec jq '.results | length' {} \; 2>/dev/null | paste -sd+ | bc 2>/dev/null || echo 0)"
    fi

    echo ""
    echo "╔══════════════════════════════════════════════════╗"
    echo "║              Recon Summary                       ║"
    echo "╠══════════════════════════════════════════════════╣"
    printf "║  Target:       %-32s ║\n" "$TARGET_NAME"
    printf "║  Endpoints:    %-32s ║\n" "$ep_count"
    printf "║  Scan files:   %-32s ║\n" "$scan_count"
    printf "║  Scan results: %-32s ║\n" "$scan_findings"
    printf "║  Intel files:  %-32s ║\n" "$intel_count"
    printf "║  Intel size:   %-32s ║\n" "$intel_size"
    printf "║  Tech:   %-38s ║\n" "${TECH_BACKEND:-?}/${TECH_AUTH:-?}/${TECH_WAF:-?}"
    echo "╚══════════════════════════════════════════════════╝"
    echo ""

    # Update state with tech stack
    local state_file
    state_file="$(state_dir)/state.json"
    local tmp
    tmp="$(jq --arg b "${TECH_BACKEND:-unknown}" --arg a "${TECH_AUTH:-unknown}" \
        --arg w "${TECH_WAF:-none}" --arg g "${TECH_GATEWAY:-none}" --arg s "${TECH_API_STYLE:-rest}" \
        '.tech_stack = {backend: $b, auth: $a, waf: $w, gateway: $g, api_style: $s}' "$state_file")"
    printf '%s' "$tmp" > "${state_file}.tmp" && mv "${state_file}.tmp" "$state_file"
}
