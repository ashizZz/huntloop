#!/usr/bin/env bash
# skill-resolver.sh — Maps huntloop skill names to actual disk paths
# Usage: bash skill-resolver.sh <skill-name>
#   Returns the full path to the SKILL.md file
# Usage: bash skill-resolver.sh --list
#   Lists all mappings
# Usage: bash skill-resolver.sh --read <skill-name>
#   Prints the skill file contents

SKILLS_DIR="${SKILLS_DIR:-$(dirname "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")")/../skills}"

declare -A SKILL_MAP=(
    # --- Hunt skills (Claude Code name → disk directory) ---
    ["hunt-sqli"]="sql-injection"
    ["hunt-xss"]="xss"
    ["hunt-idor"]="access-control-idor"
    ["hunt-ssrf"]="ssrf"
    ["hunt-ssti"]="ssti"
    ["hunt-rce"]="command-injection"
    ["hunt-xxe"]="xxe"
    ["hunt-lfi"]="path-traversal-lfi-rfi"
    ["hunt-csrf"]="csrf"
    ["hunt-cors"]="cors-misconfiguration"
    ["hunt-jwt-crypto"]="jwt"
    ["hunt-oauth"]="oauth"
    ["hunt-ato"]="account-takeover"
    ["hunt-auth-bypass"]="authentication-flow-bypass"
    ["hunt-brute-force"]="rate-limit-bypass"
    ["hunt-business-logic"]="business-logic-chaining"
    ["hunt-cache-poison"]="web-cache-poisoning"
    ["hunt-captcha-bypass"]="captcha-bypass"
    ["hunt-cicd"]="ci-cd-supply-chain"
    ["hunt-clickjacking"]="clickjacking"
    ["hunt-cloud-misconfig"]="cloud-bucket-enum"
    ["hunt-crypto"]="insecure-randomness"
    ["hunt-deserialization"]="insecure-deserialization"
    ["hunt-dom"]="dom-clobbering"
    ["hunt-exceptional-conditions"]="exceptional-conditions"
    ["hunt-file-upload"]="file-upload-vulnerabilities"
    ["hunt-forgot-password"]="password-reset-poisoning"
    ["hunt-graphql"]="graphql"
    ["hunt-grpc"]="grpc-pentest"
    ["hunt-host-header"]="http-host-header-injection"
    ["hunt-html-injection"]="content-spoofing"
    ["hunt-http-smuggling"]="http-request-smuggling"
    ["hunt-k8s"]="cloud-bucket-enum"
    ["hunt-laravel"]="path-confusion"
    ["hunt-ldap"]="ldap-injection"
    ["hunt-llm-ai"]="llm-ai-security"
    ["hunt-mfa-bypass"]="mfa-bypass"
    ["hunt-misc"]="security-misconfiguration"
    ["hunt-nextjs"]="path-confusion"
    ["hunt-nodejs"]="prototype-pollution"
    ["hunt-nosqli"]="nosql-injection"
    ["hunt-ntlm-info"]="information-disclosure"
    ["hunt-open-redirect"]="open-redirect"
    ["hunt-race-condition"]="race-conditions"
    ["hunt-rag-vector"]="ai-llm-app-attack"
    ["hunt-saml"]="saml-sso"
    ["hunt-session"]="session-fixation-hijack"
    ["hunt-shadow-api"]="shadow-api-discovery"
    ["hunt-sharepoint"]="information-disclosure"
    ["hunt-source-leak"]="source-code-exposure"
    ["hunt-spa-api"]="api-security"
    ["hunt-springboot"]="api-gateway-security"
    ["hunt-subdomain"]="subdomain-takeover"
    ["hunt-tls-network"]="tls-ssl-audit"
    ["hunt-websocket"]="websocket-security"
    ["hunt-aspnet"]="edge-infrastructure-security"
    ["hunt-api-misconfig"]="api-abuse"
    ["hunt-fintech-graphql"]="fintech-idor"

    # --- Direct-name skills (same name on disk) ---
    ["auth-session-oauth"]="auth-session-oauth"
    ["authentication-flow-bypass"]="authentication-flow-bypass"
    ["waf-bypass"]="waf-bypass"
    ["evidence-processing"]="evidence-processing"
    ["triage-validation"]="triage-validation"
    ["report-writing"]="reporting"
    ["reporting"]="reporting"
    ["bugcrowd-reporting"]="src-acceptance"
    ["redteam-report-template"]="rea"
    ["pentest-verification"]="pentest-verification"
    ["business-logic-chaining"]="business-logic-chaining"
    ["attack-surface-recon"]="attack-surface-recon"
    ["api-recon"]="api-recon"
    ["web2-recon"]="recon-surface-mapping"
    ["recon-surface-mapping"]="recon-surface-mapping"
    ["hexbrain-intel"]="hexbrain-intel"
    ["otp-bypass"]="otp-bypass"
    ["mpin-bypass"]="mpin-bypass"
    ["fintech-payment-logic"]="fintech-payment-logic"
    ["transaction-integrity"]="transaction-integrity"
    ["web-cache-poisoning"]="web-cache-poisoning"
    ["http-request-smuggling"]="http-request-smuggling"
    ["cloud-metadata-ssrf"]="cloud-metadata-ssrf"
    ["browser-client-security"]="browser-client-security"
    ["websocket-security"]="websocket-security"
    ["race-conditions"]="race-conditions"
    ["file-upload-vulnerabilities"]="file-upload-vulnerabilities"
    ["nuclei-scan"]="nuclei-scan"
    ["vapt-methodology"]="vapt-methodology"
    ["web-attack-methods"]="web-attack-methods"
    ["web-app-penetration-testing"]="web-app-penetration-testing"
    ["owasp-top-10-testing"]="owasp-top-10-testing"
    ["endpoint-coverage-sweep"]="endpoint-coverage-sweep"
    ["finding-evidence"]="finding-evidence"
    ["pentest-output-standards"]="pentest-output-standards"
    ["forbidden-bypass"]="forbidden-bypass"
    ["csp-bypass"]="csp-bypass"
    ["rate-limit-bypass"]="rate-limit-bypass"
)

resolve_skill() {
    local name="$1"
    local dir_name="${SKILL_MAP[$name]:-$name}"
    local path="$SKILLS_DIR/$dir_name/SKILL.md"
    if [[ -f "$path" ]]; then
        echo "$path"
    else
        echo "ERROR: Skill not found: $name (tried: $path)" >&2
        return 1
    fi
}

case "${1:-}" in
    --list)
        for key in $(echo "${!SKILL_MAP[@]}" | tr ' ' '\n' | sort); do
            val="${SKILL_MAP[$key]}"
            path="$SKILLS_DIR/$val/SKILL.md"
            if [[ -f "$path" ]]; then
                printf "  %-35s → %s ✓\n" "$key" "$val"
            else
                printf "  %-35s → %s ✗\n" "$key" "$val"
            fi
        done
        ;;
    --read)
        path=$(resolve_skill "${2:-}") && cat "$path"
        ;;
    --help|-h|"")
        echo "Usage:"
        echo "  skill-resolver.sh <name>        Print path to skill file"
        echo "  skill-resolver.sh --read <name>  Print skill contents"
        echo "  skill-resolver.sh --list         List all mappings"
        ;;
    *)
        resolve_skill "$1"
        ;;
esac
