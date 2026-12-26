#!/usr/bin/env bash
# =============================================================================
# Phase 00 — Reconnaissance
# =============================================================================
# subfinder → httpx → nuclei exposure → JS analysis → source-leak → endpoint enum
# Output: state/recon-{subdomains,live-hosts,endpoints,js-files,technologies}.json
# =============================================================================

phase_00_recon() {
    local sdir
    sdir="$(state_dir)"
    info "Phase 00: Reconnaissance starting..."

    mkdir -p "$sdir/recon"

    # 1. Subdomain enumeration
    _recon_subdomains "$sdir"

    # 2. Live host probing
    _recon_live_hosts "$sdir"

    # 3. Technology fingerprinting
    _recon_technologies "$sdir"

    # 4. Endpoint discovery (crawl + JS + wayback)
    _recon_endpoints "$sdir"

    # 5. JS file extraction + analysis
    _recon_js_analysis "$sdir"

    # 6. Nuclei exposure scan
    _recon_nuclei_exposure "$sdir"

    # 7. Source leak check
    _recon_source_leaks "$sdir"

    # Merge all endpoints into a single file
    _recon_merge_endpoints "$sdir"

    phase_00_summary "$sdir"
    ok "Phase 00: Reconnaissance complete"
}

_recon_subdomains() {
    local sdir="$1"
    local out="$sdir/recon/subdomains.txt"

    if [[ -s "$out" ]] && [[ "${FORCE_RERUN:-}" != "true" ]]; then
        info "Subdomains already collected ($(wc -l < "$out") entries), skipping"
        return
    fi

    info "Enumerating subdomains..."
    local domains_file
    domains_file="$(mktemp)"
    echo "$TARGET_DOMAINS" | tr ' ' '\n' > "$domains_file"

    if command -v subfinder &>/dev/null; then
        subfinder -dL "$domains_file" -silent -o "$out" 2>/dev/null || true
    fi

    # Add known domains
    echo "$TARGET_DOMAINS" | tr ' ' '\n' >> "$out"
    sort -u "$out" -o "$out"
    rm -f "$domains_file"

    ok "Subdomains: $(wc -l < "$out") found"
}

_recon_live_hosts() {
    local sdir="$1"
    local out="$sdir/recon/live-hosts.json"
    local subs="$sdir/recon/subdomains.txt"

    if [[ -s "$out" ]] && [[ "${FORCE_RERUN:-}" != "true" ]]; then
        info "Live hosts already probed, skipping"
        return
    fi

    if [[ ! -s "$subs" ]]; then
        echo "$TARGET_DOMAINS" | tr ' ' '\n' > "$subs"
    fi

    info "Probing live hosts..."
    if command -v httpx &>/dev/null; then
        httpx -l "$subs" -silent -json -follow-redirects \
            -status-code -content-length -title -tech-detect \
            -rate-limit "${RATE_LIMIT:-5}" \
            ${PROXY:+-proxy "http://$PROXY"} \
            -o "$out" 2>/dev/null || true
    fi

    local count=0
    [[ -s "$out" ]] && count="$(wc -l < "$out")"
    ok "Live hosts: $count responsive"
}

_recon_technologies() {
    local sdir="$1"
    local out="$sdir/recon/technologies.json"
    local hosts="$sdir/recon/live-hosts.json"

    if [[ -s "$out" ]] && [[ "${FORCE_RERUN:-}" != "true" ]]; then
        info "Technologies already fingerprinted, skipping"
        return
    fi

    info "Fingerprinting technologies..."
    if [[ -s "$hosts" ]]; then
        jq -r '[.url, .tech // []] | @tsv' "$hosts" 2>/dev/null | \
            jq -R -s 'split("\n") | map(select(length > 0)) | map(split("\t") | {url: .[0], tech: .[1]})' \
            > "$out" 2>/dev/null || echo "[]" > "$out"
    else
        echo "[]" > "$out"
    fi

    ok "Technology fingerprinting done"
}

_recon_endpoints() {
    local sdir="$1"
    local out="$sdir/recon/endpoints-crawled.txt"
    local hosts="$sdir/recon/live-hosts.json"

    if [[ -s "$out" ]] && [[ "${FORCE_RERUN:-}" != "true" ]]; then
        info "Endpoints already crawled, skipping"
        return
    fi

    info "Crawling endpoints..."
    local urls_file
    urls_file="$(mktemp)"

    # Extract URLs from live hosts
    if [[ -s "$hosts" ]]; then
        jq -r '.url // empty' "$hosts" > "$urls_file" 2>/dev/null
    else
        echo "$TARGET_DOMAINS" | tr ' ' '\n' | sed 's|^|https://|' > "$urls_file"
    fi

    # Katana crawl
    if command -v katana &>/dev/null; then
        katana -list "$urls_file" -silent -d 3 -jc -kf -ef css,png,jpg,gif,svg,woff,woff2,ttf \
            -rl "${RATE_LIMIT:-5}" \
            ${PROXY:+-proxy "http://$PROXY"} \
            -o "$out" 2>/dev/null || true
    fi

    # GAU (wayback machine + other archives)
    if command -v gau &>/dev/null; then
        local gau_out
        gau_out="$(mktemp)"
        while IFS= read -r domain; do
            gau --threads 2 "$domain" 2>/dev/null || true
        done < <(echo "$TARGET_DOMAINS" | tr ' ' '\n') > "$gau_out"
        [[ -s "$gau_out" ]] && cat "$gau_out" >> "$out"
        rm -f "$gau_out"
    fi

    sort -u "$out" -o "$out" 2>/dev/null || true
    rm -f "$urls_file"

    local count=0
    [[ -s "$out" ]] && count="$(wc -l < "$out")"
    ok "Endpoints: $count discovered"
}

_recon_js_analysis() {
    local sdir="$1"
    local out="$sdir/recon/js-files.txt"
    local endpoints="$sdir/recon/endpoints-crawled.txt"

    if [[ -s "$out" ]] && [[ "${FORCE_RERUN:-}" != "true" ]]; then
        info "JS files already extracted, skipping"
        return
    fi

    info "Extracting JS files..."
    if [[ -s "$endpoints" ]]; then
        grep -iE '\.js(\?|$)' "$endpoints" | sort -u > "$out" 2>/dev/null || true
    fi

    # Also from known endpoints
    if [[ -n "${KNOWN_ENDPOINTS:-}" ]]; then
        echo "$KNOWN_ENDPOINTS" | tr ' ' '\n' | grep -iE '\.js(\?|$)' >> "$out" 2>/dev/null || true
    fi

    sort -u "$out" -o "$out" 2>/dev/null || true

    local count=0
    [[ -s "$out" ]] && count="$(wc -l < "$out")"
    ok "JS files: $count found"
}

_recon_nuclei_exposure() {
    local sdir="$1"
    local out="$sdir/recon/nuclei-exposure.json"
    local hosts="$sdir/recon/live-hosts.json"

    if [[ -s "$out" ]] && [[ "${FORCE_RERUN:-}" != "true" ]]; then
        info "Nuclei exposure scan already done, skipping"
        return
    fi

    info "Running nuclei exposure scan..."
    local urls_file
    urls_file="$(mktemp)"

    if [[ -s "$hosts" ]]; then
        jq -r '.url // empty' "$hosts" > "$urls_file" 2>/dev/null
    else
        echo "$TARGET_DOMAINS" | tr ' ' '\n' | sed 's|^|https://|' > "$urls_file"
    fi

    if command -v nuclei &>/dev/null; then
        nuclei -l "$urls_file" -t exposures/ -t misconfiguration/ \
            -severity low,medium,high,critical \
            -rl "${RATE_LIMIT:-5}" \
            ${PROXY:+-proxy "http://$PROXY"} \
            -json -o "$out" 2>/dev/null || true
    fi

    rm -f "$urls_file"

    local count=0
    [[ -s "$out" ]] && count="$(wc -l < "$out")"
    ok "Nuclei exposure: $count findings"
}

_recon_source_leaks() {
    local sdir="$1"
    local out="$sdir/recon/source-leaks.json"

    if [[ -s "$out" ]] && [[ "${FORCE_RERUN:-}" != "true" ]]; then
        info "Source leak check already done, skipping"
        return
    fi

    info "Checking for source leaks..."
    local results=()
    local leak_paths=(
        ".git/HEAD" ".git/config" ".env" ".env.local" ".env.production"
        "config.json" "package.json" "composer.json"
        ".svn/entries" "WEB-INF/web.xml" "web.config"
        "swagger.json" "openapi.json" "api-docs" "swagger-ui.html"
        "graphql" ".well-known/openid-configuration"
        "actuator" "actuator/health" "actuator/env" "actuator/mappings"
        "debug" "trace" "server-status" "server-info"
    )

    for domain in $TARGET_DOMAINS; do
        for path in "${leak_paths[@]}"; do
            local url="https://$domain/$path"
            local status
            status="$(curl -sS -o /dev/null -w '%{http_code}' \
                --max-time 5 \
                ${PROXY:+-x "http://$PROXY"} \
                "$url" 2>/dev/null)" || status="000"
            if [[ "$status" == "200" ]] || [[ "$status" == "301" ]] || [[ "$status" == "302" ]]; then
                results+=("{\"url\":\"$url\",\"status\":$status}")
            fi
        done
    done

    printf '%s\n' "${results[@]}" | jq -s '.' > "$out" 2>/dev/null || echo "[]" > "$out"

    local count="${#results[@]}"
    ok "Source leaks: $count potential exposures"
}

_recon_merge_endpoints() {
    local sdir="$1"
    local out="$sdir/recon/all-endpoints.txt"

    info "Merging all endpoints..."
    {
        [[ -s "$sdir/recon/endpoints-crawled.txt" ]] && cat "$sdir/recon/endpoints-crawled.txt"
        if [[ -n "${KNOWN_ENDPOINTS:-}" ]]; then
            echo "$KNOWN_ENDPOINTS" | tr ' ' '\n'
        fi
        # Extract from nuclei findings
        [[ -s "$sdir/recon/nuclei-exposure.json" ]] && \
            jq -r '.matched // .host // empty' "$sdir/recon/nuclei-exposure.json" 2>/dev/null
    } | sort -u > "$out" 2>/dev/null || true

    local count=0
    [[ -s "$out" ]] && count="$(wc -l < "$out")"
    ok "Total unique endpoints: $count"
}

phase_00_summary() {
    local sdir="$1"
    echo ""
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║                   Recon Summary                        ║"
    echo "╠══════════════════════════════════════════════════════════╣"

    local subs=0 hosts=0 endpoints=0 js=0 nuclei=0 leaks=0
    [[ -s "$sdir/recon/subdomains.txt" ]] && subs="$(wc -l < "$sdir/recon/subdomains.txt")"
    [[ -s "$sdir/recon/live-hosts.json" ]] && hosts="$(wc -l < "$sdir/recon/live-hosts.json")"
    [[ -s "$sdir/recon/all-endpoints.txt" ]] && endpoints="$(wc -l < "$sdir/recon/all-endpoints.txt")"
    [[ -s "$sdir/recon/js-files.txt" ]] && js="$(wc -l < "$sdir/recon/js-files.txt")"
    [[ -s "$sdir/recon/nuclei-exposure.json" ]] && nuclei="$(wc -l < "$sdir/recon/nuclei-exposure.json")"
    [[ -s "$sdir/recon/source-leaks.json" ]] && leaks="$(jq 'length' "$sdir/recon/source-leaks.json" 2>/dev/null || echo 0)"

    printf "║  Subdomains:     %-6s                                ║\n" "$subs"
    printf "║  Live hosts:     %-6s                                ║\n" "$hosts"
    printf "║  Endpoints:      %-6s                                ║\n" "$endpoints"
    printf "║  JS files:       %-6s                                ║\n" "$js"
    printf "║  Nuclei hits:    %-6s                                ║\n" "$nuclei"
    printf "║  Source leaks:   %-6s                                ║\n" "$leaks"
    echo "╚══════════════════════════════════════════════════════════╝"
}
