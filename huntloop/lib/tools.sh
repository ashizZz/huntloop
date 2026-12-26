#!/usr/bin/env bash
# tools.sh — Third-party tool management: registry, auto-install, execution wrappers
# All tools run LOCALLY. Results go to state/<target>/scans/

# --- Tool Registry ---

declare -A TOOL_INSTALL_CMD=(
    [nuclei]="go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    [httpx]="go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
    [subfinder]="go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    [naabu]="go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
    [katana]="go install github.com/projectdiscovery/katana/cmd/katana@latest"
    [gau]="go install github.com/lc/gau/v2/cmd/gau@latest"
    [dalfox]="go install github.com/hahwul/dalfox/v2@latest"
    [ffuf]="go install github.com/ffuf/ffuf/v2@latest"
    [sqlmap]="pip3 install sqlmap"
    [nmap]="sudo apt-get install -y nmap"
)

TOOL_LIST="nuclei httpx subfinder naabu katana gau ffuf nmap sqlmap dalfox"

# --- Tool Status ---

tools_check() {
    local missing=()
    local installed=()
    for tool in $TOOL_LIST; do
        if check_cmd "$tool"; then
            installed+=("$tool")
        else
            missing+=("$tool")
        fi
    done
    TOOLS_INSTALLED=("${installed[@]}")
    TOOLS_MISSING=("${missing[@]}")
}

tools_status() {
    tools_check
    echo ""
    echo "┌──────────────────────────────────────────────────┐"
    echo "│  HuntLoop — Tool Status                         │"
    echo "├──────────────────────────────────────────────────┤"
    for tool in $TOOL_LIST; do
        local status version
        if check_cmd "$tool"; then
            version="$("$tool" --version 2>/dev/null | head -1 | tr -d '\n' || echo "?")"
            printf "│  ✓ %-12s %-32s │\n" "$tool" "${version:0:32}"
        else
            printf "│  ✗ %-12s %-32s │\n" "$tool" "(not installed)"
        fi
    done
    echo "└──────────────────────────────────────────────────┘"
    echo ""
    if [[ ${#TOOLS_MISSING[@]} -gt 0 ]]; then
        echo "Install missing: artex tools install"
    fi
}

# --- Auto-Install ---

tools_install() {
    tools_check
    if [[ ${#TOOLS_MISSING[@]} -eq 0 ]]; then
        ok "All tools already installed"
        return 0
    fi

    info "Installing ${#TOOLS_MISSING[@]} missing tools: ${TOOLS_MISSING[*]}"

    local failed=()
    for tool in "${TOOLS_MISSING[@]}"; do
        local cmd="${TOOL_INSTALL_CMD[$tool]:-}"
        if [[ -z "$cmd" ]]; then
            warn "No install command for: $tool"
            failed+=("$tool")
            continue
        fi

        info "Installing $tool..."
        if eval "$cmd" 2>&1 | tail -3; then
            if check_cmd "$tool"; then
                ok "Installed: $tool"
            else
                # Go tools may need PATH update
                if [[ "$cmd" == go\ install* ]]; then
                    export PATH="$PATH:$(go env GOPATH 2>/dev/null)/bin:$HOME/go/bin"
                    if check_cmd "$tool"; then
                        ok "Installed: $tool (added GOPATH/bin to PATH)"
                    else
                        warn "Install ran but $tool not found in PATH"
                        failed+=("$tool")
                    fi
                else
                    warn "Install ran but $tool not found"
                    failed+=("$tool")
                fi
            fi
        else
            err "Failed to install: $tool"
            failed+=("$tool")
        fi
    done

    if [[ ${#failed[@]} -gt 0 ]]; then
        warn "Failed to install: ${failed[*]}"
        return 1
    fi
    ok "All tools installed successfully"
}

tools_ensure() {
    tools_check
    if [[ ${#TOOLS_MISSING[@]} -gt 0 ]]; then
        warn "Missing tools: ${TOOLS_MISSING[*]}"
        if [[ "${DRY_RUN:-0}" == "1" ]]; then
            info "[DRY RUN] Would install: ${TOOLS_MISSING[*]}"
            return 0
        fi
        tools_install
    fi
}

# --- Scan Output Directory ---

scan_dir() {
    local sdir
    sdir="$(state_dir)/scans"
    ensure_dir "$sdir"
    echo "$sdir"
}

scan_output() {
    local tool="$1"
    echo "$(scan_dir)/${tool}-$(date +%Y%m%d-%H%M%S).json"
}

# --- Normalized Output Format ---
# All tool wrappers write JSON: {"tool":"X","timestamp":"T","target":"D","results":[...]}

_scan_wrap() {
    local tool="$1" target="$2" results_file="$3" output_file="$4"
    jq -n \
        --arg tool "$tool" \
        --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --arg target "$target" \
        --slurpfile results "$results_file" \
        '{tool: $tool, timestamp: $ts, target: $target, results: $results[0]}' \
        > "$output_file" 2>/dev/null
}

# --- Tool Execution Wrappers ---

tool_run_subfinder() {
    local domain="$1"
    local output
    output="$(scan_output subfinder)"
    local raw
    raw="$(mktemp)"

    info "Running subfinder on: $domain"
    subfinder -d "$domain" -silent \
        ${SUBFINDER_ALL:+-all} \
        -o "$raw" 2>/dev/null

    local count
    count="$(wc -l < "$raw" 2>/dev/null || echo 0)"

    # Normalize to JSON
    jq -R -s 'split("\n") | map(select(length > 0)) | map({type: "subdomain", value: .})' \
        "$raw" > "${raw}.json"
    _scan_wrap "subfinder" "$domain" "${raw}.json" "$output"

    rm -f "$raw" "${raw}.json"
    ok "subfinder: $count subdomains → $(basename "$output")"
    echo "$output"
}

tool_run_httpx() {
    local input_file="$1"
    local output
    output="$(scan_output httpx)"
    local raw
    raw="$(mktemp)"

    info "Running httpx probe..."
    httpx -l "$input_file" -silent \
        -status-code -title -tech-detect \
        -threads "${HTTPX_THREADS:-50}" \
        -json -o "$raw" 2>/dev/null

    local count
    count="$(wc -l < "$raw" 2>/dev/null || echo 0)"

    # Normalize: httpx JSON output is JSONL
    jq -s 'map({type: "live_host", url: .url, status_code: .status_code, title: .title, technologies: (.tech // [])})' \
        "$raw" > "${raw}.norm"
    _scan_wrap "httpx" "$(head -1 "$input_file")" "${raw}.norm" "$output"

    rm -f "$raw" "${raw}.norm"
    ok "httpx: $count live hosts → $(basename "$output")"
    echo "$output"
}

tool_run_naabu() {
    local domain="$1"
    local output
    output="$(scan_output naabu)"
    local raw
    raw="$(mktemp)"

    info "Running naabu port scan on: $domain"
    naabu -host "$domain" -silent \
        -top-ports "${NAABU_TOP_PORTS:-1000}" \
        -rate "${NAABU_RATE:-1000}" \
        -json -o "$raw" 2>/dev/null

    local count
    count="$(wc -l < "$raw" 2>/dev/null || echo 0)"

    jq -s 'map({type: "open_port", host: .host, port: .port, protocol: (.protocol // "tcp")})' \
        "$raw" > "${raw}.norm"
    _scan_wrap "naabu" "$domain" "${raw}.norm" "$output"

    rm -f "$raw" "${raw}.norm"
    ok "naabu: $count open ports → $(basename "$output")"
    echo "$output"
}

tool_run_nuclei() {
    local target="$1"
    local output
    output="$(scan_output nuclei)"
    local raw
    raw="$(mktemp)"

    local templates="${NUCLEI_TEMPLATES:-cves,exposures,misconfiguration,default-logins}"
    local severity="${NUCLEI_SEVERITY:-critical,high,medium}"

    info "Running nuclei scan on: $target"
    nuclei -u "$target" -silent \
        -tags "$templates" \
        -severity "$severity" \
        -rate-limit "${NUCLEI_RATE_LIMIT:-100}" \
        -concurrency "${NUCLEI_CONCURRENCY:-25}" \
        -json -o "$raw" 2>/dev/null

    local count
    count="$(wc -l < "$raw" 2>/dev/null || echo 0)"

    # Normalize nuclei JSONL to findings
    jq -s 'map({
        type: "finding",
        name: (.info.name // .templateID // "unknown"),
        severity: (.info.severity // "unknown"),
        url: (.matched // .host // ""),
        template_id: (.templateID // ""),
        detail: (.info.description // ""),
        tags: (.info.tags // [])
    })' "$raw" > "${raw}.norm"
    _scan_wrap "nuclei" "$target" "${raw}.norm" "$output"

    rm -f "$raw" "${raw}.norm"
    ok "nuclei: $count findings → $(basename "$output")"
    echo "$output"
}

tool_run_katana() {
    local target="$1"
    local output
    output="$(scan_output katana)"
    local raw
    raw="$(mktemp)"

    info "Running katana crawl on: $target"
    katana -u "$target" -silent \
        -depth "${KATANA_DEPTH:-3}" \
        ${KATANA_JS_CRAWL:+-js-crawl} \
        -json -o "$raw" 2>/dev/null

    local count
    count="$(wc -l < "$raw" 2>/dev/null || echo 0)"

    jq -s 'map({type: "endpoint", url: (.request.endpoint // .endpoint // .url // ""), method: (.request.method // "GET"), source: (.request.source // "")})' \
        "$raw" > "${raw}.norm"
    _scan_wrap "katana" "$target" "${raw}.norm" "$output"

    rm -f "$raw" "${raw}.norm"
    ok "katana: $count endpoints → $(basename "$output")"
    echo "$output"
}

tool_run_gau() {
    local domain="$1"
    local output
    output="$(scan_output gau)"
    local raw
    raw="$(mktemp)"

    info "Running gau on: $domain"
    echo "$domain" | gau --threads 5 \
        --providers "${GAU_PROVIDERS:-wayback,commoncrawl,otx}" \
        > "$raw" 2>/dev/null

    local count
    count="$(wc -l < "$raw" 2>/dev/null || echo 0)"

    jq -R -s 'split("\n") | map(select(length > 0)) | map({type: "endpoint", url: ., source: "gau"})' \
        "$raw" > "${raw}.norm"
    _scan_wrap "gau" "$domain" "${raw}.norm" "$output"

    rm -f "$raw" "${raw}.norm"
    ok "gau: $count historical URLs → $(basename "$output")"
    echo "$output"
}

tool_run_ffuf() {
    local target_url="$1"
    local output
    output="$(scan_output ffuf)"
    local raw
    raw="$(mktemp)"

    local wordlist="${FFUF_WORDLIST:-/usr/share/wordlists/dirb/common.txt}"
    if [[ ! -f "$wordlist" ]]; then
        warn "ffuf wordlist not found: $wordlist"
        return 1
    fi

    info "Running ffuf on: $target_url"
    ffuf -u "${target_url}/FUZZ" -w "$wordlist" -silent \
        -t "${FFUF_THREADS:-40}" \
        -mc 200,201,301,302,307,401,403,405 \
        -o "$raw" -of json 2>/dev/null

    local count=0
    if [[ -s "$raw" ]]; then
        count="$(jq '.results | length' "$raw" 2>/dev/null || echo 0)"
        jq '.results | map({type: "endpoint", url: .url, status: .status, length: .length, words: .words})' \
            "$raw" > "${raw}.norm"
    else
        echo '[]' > "${raw}.norm"
    fi
    _scan_wrap "ffuf" "$target_url" "${raw}.norm" "$output"

    rm -f "$raw" "${raw}.norm"
    ok "ffuf: $count paths → $(basename "$output")"
    echo "$output"
}

tool_run_nmap() {
    local target="$1"
    local output
    output="$(scan_output nmap)"
    local raw
    raw="$(mktemp).xml"

    info "Running nmap on: $target"
    nmap ${NMAP_FLAGS:--sV -sC --top-ports 1000} \
        -oX "$raw" "$target" > /dev/null 2>&1

    # Parse XML to JSON using a simple awk/grep approach
    local json_raw
    json_raw="$(mktemp)"

    # Extract open ports from nmap XML
    grep -oP 'portid="\K[^"]+' "$raw" 2>/dev/null | while read -r port; do
        local proto service
        proto="$(grep -oP "portid=\"${port}\".*?protocol=\"\K[^\"]*" "$raw" 2>/dev/null | head -1 || echo "tcp")"
        service="$(grep -oP "portid=\"${port}\".*?<service name=\"\K[^\"]*" "$raw" 2>/dev/null | head -1 || echo "unknown")"
        printf '{"type":"service","port":%s,"protocol":"%s","service":"%s"}\n' "$port" "$proto" "$service"
    done | jq -s '.' > "$json_raw"

    _scan_wrap "nmap" "$target" "$json_raw" "$output"

    rm -f "$raw" "$json_raw"
    local count
    count="$(jq '.results | length' "$output" 2>/dev/null || echo 0)"
    ok "nmap: $count services → $(basename "$output")"
    echo "$output"
}

tool_run_sqlmap() {
    local target_url="$1"
    local output
    output="$(scan_output sqlmap)"
    local raw_dir
    raw_dir="$(mktemp -d)"

    info "Running sqlmap on: $target_url"
    sqlmap -u "$target_url" \
        --batch \
        --level="${SQLMAP_LEVEL:-3}" \
        --risk="${SQLMAP_RISK:-2}" \
        --output-dir="$raw_dir" \
        --forms --crawl=2 \
        2>/dev/null | tail -5

    # Parse sqlmap output directory for results
    local results="[]"
    if find "$raw_dir" -name "*.csv" -o -name "log" 2>/dev/null | grep -q .; then
        results="$(find "$raw_dir" -name "log" -exec grep -l "is vulnerable" {} \; 2>/dev/null | \
            while read -r log; do
                grep "is vulnerable" "$log" | head -5 | \
                    jq -R '{type: "finding", name: "SQL Injection", severity: "high", detail: .}'
            done | jq -s '.' 2>/dev/null || echo '[]')"
    fi

    local json_raw
    json_raw="$(mktemp)"
    echo "$results" > "$json_raw"
    _scan_wrap "sqlmap" "$target_url" "$json_raw" "$output"

    rm -rf "$raw_dir" "$json_raw"
    local count
    count="$(jq '.results | length' "$output" 2>/dev/null || echo 0)"
    ok "sqlmap: $count findings → $(basename "$output")"
    echo "$output"
}

tool_run_dalfox() {
    local target_url="$1"
    local output
    output="$(scan_output dalfox)"
    local raw
    raw="$(mktemp)"

    info "Running dalfox on: $target_url"
    dalfox url "$target_url" \
        --silence \
        --worker "${DALFOX_WORKERS:-10}" \
        ${DALFOX_BLIND_URL:+--blind "$DALFOX_BLIND_URL"} \
        --format json \
        -o "$raw" 2>/dev/null

    local count
    count="$(wc -l < "$raw" 2>/dev/null || echo 0)"

    jq -s 'map({type: "finding", name: "XSS", severity: (.severity // "medium"), url: (.data // ""), detail: (.message // ""), payload: (.payload // "")})' \
        "$raw" > "${raw}.norm"
    _scan_wrap "dalfox" "$target_url" "${raw}.norm" "$output"

    rm -f "$raw" "${raw}.norm"
    ok "dalfox: $count findings → $(basename "$output")"
    echo "$output"
}

# --- Aggregate: Run specific tool or all ---

tool_run_single() {
    local tool="$1" target="$2"
    if ! check_cmd "$tool"; then
        err "$tool is not installed. Run: artex tools install"
        return 1
    fi
    case "$tool" in
        subfinder) tool_run_subfinder "$target" ;;
        httpx)
            # httpx needs a file input; create temp from target
            local tmp; tmp="$(mktemp)"; echo "$target" > "$tmp"
            tool_run_httpx "$tmp"; rm -f "$tmp" ;;
        naabu)     tool_run_naabu "$target" ;;
        nuclei)    tool_run_nuclei "$target" ;;
        katana)    tool_run_katana "$target" ;;
        gau)       tool_run_gau "$target" ;;
        ffuf)      tool_run_ffuf "$target" ;;
        nmap)      tool_run_nmap "$target" ;;
        sqlmap)    tool_run_sqlmap "$target" ;;
        dalfox)    tool_run_dalfox "$target" ;;
        *) err "Unknown tool: $tool"; return 1 ;;
    esac
}
