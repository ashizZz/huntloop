#!/usr/bin/env bash
# Goal assembly — builds goal text files with HexBrain enrichment

goal_build() {
    local task_type="$1"
    local task_name="${2:-$TARGET_NAME $task_type task}"
    local goal_file
    goal_file="$(state_dir)/goals/task-$(date +%s)-${task_type}.txt"

    info "Assembling goal for: $task_name ($task_type)"

    > "$goal_file"

    goal_write_header "$goal_file"
    goal_write_credentials "$goal_file"
    goal_write_auth_flow "$goal_file"
    goal_write_proxy_constraints "$goal_file"
    goal_write_endpoints "$goal_file"
    goal_write_scan_findings "$goal_file" "$task_type"
    goal_write_exclusions "$goal_file"
    goal_append_template "$goal_file" "$task_type"
    goal_inject_hexbrain "$goal_file" "$task_type"
    goal_inject_skills "$goal_file" "$task_type"
    goal_replace_placeholders "$goal_file"

    local size
    size="$(wc -c < "$goal_file")"
    ok "Goal assembled: $goal_file ($(numfmt --to=iec "$size" 2>/dev/null || echo "${size}B"))"
    echo "$goal_file"
}

goal_write_header() {
    local f="$1"
    cat >> "$f" <<EOF
## Target
- **Host(s)**: ${TARGET_DOMAINS}
- **Base path**: ${API_BASE_PATH:-/api}
- **Tech stack**: ${TECH_BACKEND:-unknown}, ${TECH_AUTH:-unknown} auth, ${TECH_WAF:-none} WAF, ${TECH_GATEWAY:-none} gateway

EOF
}

goal_write_credentials() {
    local f="$1"
    echo "## Credentials" >> "$f"

    if [[ -n "${ACCOUNT_A_USERNAME:-}" ]]; then
        cat >> "$f" <<EOF
- **Account A**: Username \`${ACCOUNT_A_USERNAME}\`, Password \`${ACCOUNT_A_PASSWORD}\`
  ${ACCOUNT_A_NOTE:-Primary account}. DeviceID: ${ACCOUNT_A_DEVICE_ID:-none}
  Password Base64: ${ACCOUNT_A_PASSWORD_B64:-}
EOF
    fi

    if [[ -n "${ACCOUNT_B_USERNAME:-}" ]]; then
        cat >> "$f" <<EOF
- **Account B**: Username \`${ACCOUNT_B_USERNAME}\`, Password \`${ACCOUNT_B_PASSWORD}\`
  ${ACCOUNT_B_NOTE:-Secondary account}. DeviceID: ${ACCOUNT_B_DEVICE_ID:-none}
  Password Base64: ${ACCOUNT_B_PASSWORD_B64:-}
EOF
    fi

    if [[ -n "${ACCOUNT_C_USERNAME:-}" ]]; then
        cat >> "$f" <<EOF
- **Account C**: Username \`${ACCOUNT_C_USERNAME}\`, Password \`${ACCOUNT_C_PASSWORD}\`
  ${ACCOUNT_C_NOTE:-Third account}.
EOF
    fi

    echo "" >> "$f"
}

goal_write_auth_flow() {
    local f="$1"
    if [[ -n "${AUTH_LOGIN_ENDPOINT:-}" ]]; then
        cat >> "$f" <<EOF
## Authentication Flow
1. ${AUTH_LOGIN_METHOD:-POST} ${AUTH_LOGIN_ENDPOINT}
   Content-Type: ${AUTH_LOGIN_CONTENT_TYPE:-application/json}
   Body: ${AUTH_LOGIN_BODY_TEMPLATE:-}
   Token in response: ${AUTH_TOKEN_PATH:-.accessToken}
2. Use token: ${AUTH_HEADER_FORMAT:-Bearer {token}}
3. Refresh: ${AUTH_REFRESH_ENDPOINT:-N/A}
4. Logout: ${AUTH_LOGOUT_ENDPOINT:-N/A}

EOF
    fi
}

goal_write_proxy_constraints() {
    local f="$1"
    cat >> "$f" <<EOF
## Proxy & Rate Limits
- ALL attack traffic through recording proxy: ${PROXY:-127.0.0.1:8788}
- Max ${RATE_LIMIT:-5} req/s per host, use wait_for_lease() before each burst
- ${CONSTRAINTS:-Stop at proof-of-concept, never exceed scope.}

EOF
}

goal_write_endpoints() {
    local f="$1"
    local ep_file
    ep_file="$(state_dir)/endpoints.json"

    if [[ -s "$ep_file" ]] && [[ "$(jq 'length' "$ep_file" 2>/dev/null)" -gt 0 ]]; then
        echo "## Known Endpoints" >> "$f"
        jq -r '.[]' "$ep_file" >> "$f"
        echo "" >> "$f"
    fi
}

goal_write_exclusions() {
    local f="$1"
    local findings_file
    findings_file="$(state_dir)/findings.json"

    if [[ -s "$findings_file" ]] && [[ "$(jq 'length' "$findings_file" 2>/dev/null)" -gt 0 ]]; then
        local count
        count="$(jq 'length' "$findings_file")"
        echo "## Known Findings (do NOT re-report these)" >> "$f"
        echo "There are $count existing findings. Key ones to avoid duplicating:" >> "$f"
        echo "" >> "$f"
        # List high/critical findings and a sample of medium
        jq -r '.[] | select(.severity == "critical" or .severity == "high") | "- [\(.severity)] \(.vulnclass): \(.name)"' \
            "$findings_file" >> "$f" 2>/dev/null || true
        jq -r '[.[] | select(.severity == "medium")] | .[0:10][] | "- [medium] \(.vulnclass): \(.name)"' \
            "$findings_file" >> "$f" 2>/dev/null || true
        echo "" >> "$f"
    fi
}

goal_append_template() {
    local f="$1"
    local task_type="$2"
    local template_file="${WORKFLOW_DIR}/${TEMPLATES_DIR}/goal-templates/${task_type}.txt"

    if [[ "$task_type" == "custom" ]]; then
        if [[ -s "$(state_dir)/custom-goal.txt" ]]; then
            cat "$(state_dir)/custom-goal.txt" >> "$f"
        else
            warn "Custom task type but no custom-goal.txt found in state dir"
        fi
    elif [[ -f "$template_file" ]]; then
        echo "" >> "$f"
        cat "$template_file" >> "$f"
        debug "Appended template: $template_file"
    else
        err "Goal template not found: $template_file"
        return 1
    fi
}

goal_inject_hexbrain() {
    local f="$1"
    local task_type="$2"
    local intel_dir
    intel_dir="$(state_dir)/intel"

    local intel_count
    intel_count="$(find "$intel_dir" -name '*.json' -type f 2>/dev/null | wc -l)"

    if [[ "$intel_count" -eq 0 ]]; then
        debug "No HexBrain intel cached — skipping enrichment"
        return 0
    fi

    echo "" >> "$f"
    echo "## HexBrain Intelligence" >> "$f"
    echo "" >> "$f"

    # Inject payloads relevant to this task type
    local payload_topics=()
    case "$task_type" in
        auth)      payload_topics=("Authentication Bypass" "Account Takeover") ;;
        idor)      payload_topics=("IDOR" "Mass Assignment") ;;
        injection) payload_topics=("SQL Injection" "XSS" "SSTI" "XXE") ;;
        lfi)       payload_topics=("Directory Traversal" "File Inclusion" "SSRF") ;;
        money)     payload_topics=("Race Condition" "Business Logic") ;;
        recon)     payload_topics=("Misconfiguration" "Information Disclosure") ;;
        api)       payload_topics=("API" "CORS" "JWT") ;;
        full)      payload_topics=("Authentication Bypass" "IDOR" "SQL Injection" "SSRF") ;;
    esac

    # Find and inject cached intel
    for topic in "${payload_topics[@]}"; do
        local cache_files
        cache_files="$(find "$intel_dir" -name '*.json' -exec grep -l "$topic" {} \; 2>/dev/null | head -3)"
        for cf in $cache_files; do
            [[ -z "$cf" ]] && continue
            echo "### Intelligence: $topic" >> "$f"
            # Extract key payloads/techniques (first 500 chars of relevant data)
            jq -r 'if type == "object" then
                (.results // .data // .payloads // .reports // .) |
                if type == "array" then .[0:3][] |
                    if type == "object" then (.title // .name // .payload // tostring)[0:200]
                    else tostring[0:200] end
                elif type == "string" then .[0:500]
                else tostring[0:500] end
            else tostring[0:500] end' "$cf" 2>/dev/null >> "$f" || true
            echo "" >> "$f"
        done
    done

    # Inject WAF bypass intel if WAF is present
    if [[ "${TECH_WAF:-none}" != "none" && "${TECH_WAF:-none}" != "unknown" ]]; then
        local waf_files
        waf_files="$(find "$intel_dir" -name '*waf*' -o -name '*bypass*' 2>/dev/null | head -2)"
        for wf in $waf_files; do
            [[ -z "$wf" ]] && continue
            echo "### WAF Bypass Techniques (${TECH_WAF})" >> "$f"
            jq -r 'if type == "object" then
                (.results // .data // .) |
                if type == "array" then .[0:5][] | tostring[0:200]
                else tostring[0:300] end
            else tostring[0:300] end' "$wf" 2>/dev/null >> "$f" || true
            echo "" >> "$f"
        done
    fi
}

goal_write_scan_findings() {
    local f="$1"
    local task_type="$2"
    local scan_d
    scan_d="$(state_dir)/scans"

    if [[ ! -d "$scan_d" ]] || [[ -z "$(ls "$scan_d"/*.json 2>/dev/null)" ]]; then
        return 0
    fi

    echo "" >> "$f"
    echo "## Local Recon Findings" >> "$f"
    echo "" >> "$f"

    # Nuclei findings relevant to this task
    for nf in "$scan_d"/nuclei-*.json; do
        [[ -f "$nf" ]] || continue
        local relevant
        case "$task_type" in
            injection) relevant="sqli|xss|injection|ssti" ;;
            auth)      relevant="auth|login|token|session|bypass" ;;
            idor)      relevant="idor|access|privilege|insecure" ;;
            lfi)       relevant="lfi|traversal|inclusion|ssrf" ;;
            money)     relevant="race|logic|business" ;;
            recon)     relevant="." ;;
            api)       relevant="api|cors|jwt|misconfig" ;;
            *)         relevant="." ;;
        esac
        local matches
        matches="$(jq -r --arg re "$relevant" \
            '.results[]? | select((.name // "") | test($re; "i")) | "- [\(.severity)] \(.name): \(.url // "")"' \
            "$nf" 2>/dev/null | head -15)"
        if [[ -n "$matches" ]]; then
            echo "### Nuclei Scan Results" >> "$f"
            echo "$matches" >> "$f"
            echo "" >> "$f"
        fi
    done

    # Discovered endpoints not in original config
    local ep_file="$(state_dir)/endpoints.json"
    local config_count="${#KNOWN_ENDPOINTS:-0}"
    local total
    total="$(jq 'length' "$ep_file" 2>/dev/null || echo 0)"
    if [[ "$total" -gt 0 ]]; then
        local discovered
        discovered="$(jq -r '.[]' "$ep_file" 2>/dev/null | tail -20)"
        if [[ -n "$discovered" ]]; then
            echo "### Discovered Endpoints (from tool scans)" >> "$f"
            echo "$discovered" | head -20 >> "$f"
            echo "" >> "$f"
        fi
    fi

    # Port scan results
    for pf in "$scan_d"/nmap-*.json "$scan_d"/naabu-*.json; do
        [[ -f "$pf" ]] || continue
        local services
        services="$(jq -r '.results[]? | "\(.port // .host):\(.service // .protocol // "tcp")"' "$pf" 2>/dev/null | head -10)"
        if [[ -n "$services" ]]; then
            echo "### Open Ports/Services" >> "$f"
            echo "$services" >> "$f"
            echo "" >> "$f"
            break
        fi
    done
}

goal_inject_skills() {
    local f="$1"
    local task_type="$2"

    # Read skills from plan if available
    local plan_file
    plan_file="$(state_dir)/plan.json"
    if [[ ! -s "$plan_file" ]]; then
        return 0
    fi

    local skills
    skills="$(jq -r --arg t "$task_type" '.tasks[]? | select(.type == $t) | .skills // empty' "$plan_file" 2>/dev/null)"
    if [[ -n "$skills" && "$skills" != "null" ]]; then
        echo "" >> "$f"
        echo "## Recommended Skills" >> "$f"
        echo "Use these ARTEX skills for this task:" >> "$f"
        echo "$skills" | tr ',' '\n' | while read -r skill; do
            skill="$(echo "$skill" | xargs)"
            [[ -n "$skill" ]] && echo "- $skill"
        done >> "$f"
        echo "" >> "$f"
    fi
}

goal_replace_placeholders() {
    local f="$1"
    sed -i \
        -e "s|{{PROXY}}|${PROXY:-127.0.0.1:8788}|g" \
        -e "s|{{RATE_LIMIT}}|${RATE_LIMIT:-5}|g" \
        -e "s|{{CONSTRAINTS}}|${CONSTRAINTS:-}|g" \
        -e "s|{{TARGET_DOMAINS}}|${TARGET_DOMAINS:-}|g" \
        -e "s|{{API_BASE_PATH}}|${API_BASE_PATH:-/api}|g" \
        -e "s|{{TECH_BACKEND}}|${TECH_BACKEND:-unknown}|g" \
        -e "s|{{TECH_AUTH}}|${TECH_AUTH:-unknown}|g" \
        -e "s|{{TECH_WAF}}|${TECH_WAF:-none}|g" \
        -e "s|{{TECH_GATEWAY}}|${TECH_GATEWAY:-none}|g" \
        "$f"
}
