#!/usr/bin/env bash
set -euo pipefail

# artex.sh — HuntLoop VAPT Orchestrator
# Main CLI entry point for penetration testing workflow automation.

# --- Resolve WORKFLOW_DIR (follow symlinks) ---
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
WORKFLOW_DIR="$(dirname "$SCRIPT_PATH")"
export WORKFLOW_DIR

# --- Source config files ---
if [[ -f "$WORKFLOW_DIR/config/artex.conf" ]]; then
    # shellcheck disable=SC1091
    source "$WORKFLOW_DIR/config/artex.conf"
fi
if [[ -f "$WORKFLOW_DIR/config/hexbrain.conf" ]]; then
    # shellcheck disable=SC1091
    source "$WORKFLOW_DIR/config/hexbrain.conf"
fi
if [[ -f "$WORKFLOW_DIR/config/tools.conf" ]]; then
    # shellcheck disable=SC1091
    source "$WORKFLOW_DIR/config/tools.conf"
fi

# --- Resolve relative config paths ---
if [[ -n "${TEMPLATES_DIR:-}" && "${TEMPLATES_DIR:0:1}" != "/" ]]; then
    TEMPLATES_DIR="$(cd "$WORKFLOW_DIR/$TEMPLATES_DIR" 2>/dev/null && pwd)" || TEMPLATES_DIR="$WORKFLOW_DIR/$TEMPLATES_DIR"
fi

# --- Source library modules ---
# Core foundation (order matters: common first, then ssh, state, db)
source "$WORKFLOW_DIR/lib/common.sh"
source "$WORKFLOW_DIR/lib/ssh.sh"
source "$WORKFLOW_DIR/lib/state.sh"
source "$WORKFLOW_DIR/lib/db.sh"

# Higher-level modules (sourced if present)
for _mod in scope-guard exec-controller evidence-vault audit secrets tools hexbrain skill-selector goal-builder coverage-ledger triage-gate engagement adversarial report-gen recon plan deploy monitor analyze loop auto; do
    if [[ -f "$WORKFLOW_DIR/lib/${_mod}.sh" ]]; then
        source "$WORKFLOW_DIR/lib/${_mod}.sh"
    fi
done
# Phase runners (sourced if present)
for _phase in 00-recon 01-access 02-sweep 05-chain 08-iterate; do
    if [[ -f "$WORKFLOW_DIR/phases/${_phase}.sh" ]]; then
        source "$WORKFLOW_DIR/phases/${_phase}.sh"
    fi
done
unset _phase
unset _mod

# --- Parse arguments ---
COMMAND="${1:-help}"
TARGET_NAME="${2:-}"
shift 2 2>/dev/null || shift $# 2>/dev/null

# --- Parse flags ---
DRY_RUN=0
WATCH=0
TASK_ID=""
SHOW=0
SEVERITY=""
DEDUP=0
MAX_ROUNDS=""
BATCH=0
INTERVAL=""
SCAN_TOOL=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)    DRY_RUN=1 ;;
        --verbose)    VERBOSE=1 ;;
        --watch)      WATCH=1 ;;
        --task=*)     TASK_ID="${1#--task=}" ;;
        --show)       SHOW=1 ;;
        --severity=*) SEVERITY="${1#--severity=}" ;;
        --dedup)      DEDUP=1 ;;
        --max-rounds=*) MAX_ROUNDS="${1#--max-rounds=}" ;;
        --batch)      BATCH=1 ;;
        --interval=*) INTERVAL="${1#--interval=}" ;;
        --tool=*)     SCAN_TOOL="${1#--tool=}" ;;
        *)            warn "Unknown flag: $1" ;;
    esac
    shift
done

export VERBOSE DRY_RUN

# --- Validate required commands ---
require_cmd jq
require_cmd ssh
require_cmd curl

# --- Load target config ---
if [[ -n "$TARGET_NAME" && "$COMMAND" != "init" && "$COMMAND" != "help" ]]; then
    TARGET_ENV="$WORKFLOW_DIR/targets/$TARGET_NAME/target.env"
    if [[ ! -f "$TARGET_ENV" ]]; then
        err "Target config not found: $TARGET_ENV"
        err "Run 'artex init $TARGET_NAME' to create a new target."
        exit 1
    fi
    # shellcheck disable=SC1090
    source "$TARGET_ENV"
    debug "Loaded target config: $TARGET_ENV"
fi

# --- Usage ---
usage() {
    cat <<'USAGE'
HuntLoop — VAPT Orchestrator
==============================

Usage: artex <command> <target> [flags]

Commands:
  init        Initialize a new target (creates state + config from template)
  recon       Run reconnaissance phase (includes tool scans + HexBrain intel)
  scan        Run specific tool scan (--tool=X) or all recon tools
  tools       List tool status (installed/missing/version)
  plan        Generate attack plan (--show to display existing plan)
  deploy      Deploy tasks to ARTEX (--task=N for single task)
  monitor     Monitor running tasks (--watch for continuous)
  analyze     Analyze findings and coverage
  loop        Run full recon -> plan -> deploy -> monitor -> analyze cycle
  auto        Full autonomous pipeline: recon → loop → triage → coverage report
  triage      Run triage gate on all findings (evidence validation + severity floors)
  coverage    Print coverage ledger report (endpoint × vulnclass matrix)
  engage      Load engagement config (auto-detects engagement.json or target.env)
  convert     Convert target.env → engagement.json
  status      Show current workflow status
  findings    List all findings (--severity=X to filter, --dedup to deduplicate)
  import      Import external data into state
  estop       Emergency stop — halt all execution for a target
  estop-clear Clear emergency stop for a target
  evidence    Evidence vault status and verification (--show to verify integrity)
  audit       Show audit trail summary
  secrets     Secrets vault status
  health      Run health checks (proxy, tools)
  help        Show this help message

Flags:
  --dry-run       Show what would be done without executing
  --verbose       Enable debug output
  --watch         Continuous monitoring mode (with monitor)
  --task=N        Target a specific task ID (with deploy)
  --show          Display existing data instead of generating (with plan)
  --severity=X    Filter by severity: critical, high, medium, low (with findings)
  --dedup         Deduplicate findings by vulnerability class (with findings)
  --max-rounds=N  Maximum iteration rounds (with loop)
  --batch         Batch mode — no interactive prompts
  --interval=N    Polling interval in seconds (with monitor --watch)

Examples:
  artex init myapp
  artex recon myapp --verbose
  artex plan myapp --show
  artex deploy myapp --task=42
  artex monitor myapp --watch --interval=30
  artex findings myapp --severity=high --dedup
  artex loop myapp --max-rounds=3 --batch

Configuration:
  config/artex.conf          ARTEX server connection settings
  config/hexbrain.conf       HexBrain AI analysis settings
  targets/<name>/target.env  Per-target scope and credentials

USAGE
}

# --- Inline commands (status, findings, import) ---
status_show() {
    local sdir
    sdir="$(state_dir)"
    local phase
    phase="$(state_get '.current_phase' 2>/dev/null || echo "none")"
    local round
    round="$(state_get '.current_round' 2>/dev/null || echo 0)"
    local task_count=0 finding_count=0
    [[ -s "$sdir/tasks.json" ]] && task_count="$(jq 'length' "$sdir/tasks.json" 2>/dev/null || echo 0)"
    [[ -s "$sdir/findings.json" ]] && finding_count="$(jq 'length' "$sdir/findings.json" 2>/dev/null || echo 0)"

    echo ""
    printf "Target:   %s\n" "$TARGET_NAME"
    printf "Phase:    %s\n" "$phase"
    printf "Round:    %s\n" "$round"
    printf "Tasks:    %s\n" "$task_count"
    printf "Findings: %s\n" "$finding_count"
    printf "State:    %s\n" "$sdir"
    echo ""
}

findings_list() {
    local findings_file
    findings_file="$(state_dir)/findings.json"
    if [[ ! -s "$findings_file" ]] || [[ "$(jq 'length' "$findings_file" 2>/dev/null)" -eq 0 ]]; then
        warn "No findings. Run: artex monitor $TARGET_NAME"
        return 1
    fi
    local filter="."
    if [[ -n "${SEVERITY:-}" ]]; then
        filter="[.[] | select(.severity == \"$SEVERITY\")]"
    fi
    if [[ "${DEDUP:-0}" == "1" ]]; then
        filter="$filter | unique_by(.vulnclass + .name)"
    fi
    jq -r "$filter | .[] | \"[\(.severity // \"?\")]\t\(.vulnclass // \"?\")\t\(.name // \"?\")\"" "$findings_file" | \
        column -t -s $'\t'
    echo ""
    local count
    count="$(jq "$filter | length" "$findings_file")"
    echo "Total: $count findings"
}

# --- Command dispatch ---
case "$COMMAND" in
    init)
        if [[ -z "$TARGET_NAME" ]]; then
            err "Usage: artex init <target_name>"
            exit 1
        fi
        state_init "$TARGET_NAME"
        # Copy template to targets dir if it doesn't exist
        TARGET_DIR="$WORKFLOW_DIR/targets/$TARGET_NAME"
        if [[ ! -d "$TARGET_DIR" ]]; then
            ensure_dir "$TARGET_DIR"
            if [[ -d "$WORKFLOW_DIR/targets/_template" ]]; then
                cp -r "$WORKFLOW_DIR/targets/_template/." "$TARGET_DIR/"
                ok "Target directory created from template: $TARGET_DIR"
            fi
        else
            info "Target directory already exists: $TARGET_DIR"
        fi
        ok "Target '$TARGET_NAME' initialized. Edit: targets/$TARGET_NAME/target.env"
        ;;
    tools)
        if type -t tools_status &>/dev/null; then
            if [[ "$TARGET_NAME" == "install" ]]; then
                tools_install
            else
                tools_status
            fi
        else
            err "tools module not loaded"
            exit 1
        fi
        ;;
    scan)
        if type -t tool_run_single &>/dev/null; then
            tools_ensure
            _primary_domain="${TARGET_DOMAINS%% *}"
            if [[ -n "$SCAN_TOOL" ]]; then
                tool_run_single "$SCAN_TOOL" "$_primary_domain"
            else
                info "Running all recon tools on: $_primary_domain"
                for t in subfinder httpx naabu nuclei katana gau ffuf nmap; do
                    if check_cmd "$t"; then
                        tool_run_single "$t" "$_primary_domain" || warn "$t failed"
                    else
                        warn "$t not installed — skipping"
                    fi
                done
                ok "All scans complete. Results in: $(state_dir)/scans/"
            fi
        else
            err "tools module not loaded"
            exit 1
        fi
        ;;
    recon)
        if type -t recon_run &>/dev/null; then
            recon_run
        else
            err "recon module not loaded"
            exit 1
        fi
        ;;
    plan)
        if [[ "$SHOW" == "1" ]]; then
            if type -t plan_show &>/dev/null; then
                plan_show
            else
                err "plan module not loaded"
                exit 1
            fi
        else
            if type -t plan_run &>/dev/null; then
                plan_run
            else
                err "plan module not loaded"
                exit 1
            fi
        fi
        ;;
    deploy)
        if [[ -n "$TASK_ID" ]]; then
            DEPLOY_TASK_NUM="$TASK_ID"
            if type -t deploy_one &>/dev/null; then
                deploy_one
            else
                err "deploy module not loaded"
                exit 1
            fi
        else
            if type -t deploy_run &>/dev/null; then
                deploy_run
            else
                err "deploy module not loaded"
                exit 1
            fi
        fi
        ;;
    monitor)
        if [[ "$WATCH" == "1" ]]; then
            if type -t monitor_watch &>/dev/null; then
                [[ -n "$INTERVAL" ]] && MONITOR_POLL_INTERVAL="$INTERVAL"
                monitor_watch
            else
                err "monitor module not loaded"
                exit 1
            fi
        else
            if type -t monitor_run &>/dev/null; then
                monitor_run
            else
                err "monitor module not loaded"
                exit 1
            fi
        fi
        ;;
    analyze)
        if type -t analyze_run &>/dev/null; then
            analyze_run
        else
            err "analyze module not loaded"
            exit 1
        fi
        ;;
    loop)
        if type -t loop_run &>/dev/null; then
            [[ -n "$MAX_ROUNDS" ]] && LOOP_MAX_ROUNDS="$MAX_ROUNDS"
            loop_run
        else
            err "loop module not loaded"
            exit 1
        fi
        ;;
    status)
        if type -t status_show &>/dev/null; then
            status_show
        else
            err "status module not loaded"
            exit 1
        fi
        ;;
    findings)
        if type -t findings_list &>/dev/null; then
            findings_list
        else
            err "findings module not loaded"
            exit 1
        fi
        ;;
    import)
        if type -t state_import &>/dev/null; then
            state_import
        else
            err "import module not loaded"
            exit 1
        fi
        ;;
    auto)
        if type -t auto_run &>/dev/null; then
            [[ -n "$MAX_ROUNDS" ]] && LOOP_MAX_ROUNDS="$MAX_ROUNDS"
            auto_run
        else
            err "auto module not loaded"
            exit 1
        fi
        ;;
    triage)
        if type -t triage_run &>/dev/null; then
            triage_run
        else
            err "triage-gate module not loaded"
            exit 1
        fi
        ;;
    coverage)
        if type -t ledger_print_report &>/dev/null; then
            ledger_print_report
        else
            err "coverage-ledger module not loaded"
            exit 1
        fi
        ;;
    engage)
        if type -t engagement_load &>/dev/null; then
            engagement_load "$TARGET_NAME"
            info "Mode: $ENGAGEMENT_MODE | Platform: ${ENGAGEMENT_PLATFORM:-none}"
            info "Triage: $TRIAGE_ENABLED | Dedup: $DEDUP_ENABLED | Chains: $CHAIN_BUILDING"
            info "Report format: $REPORT_FORMAT"
        else
            err "engagement module not loaded"
            exit 1
        fi
        ;;
    convert)
        if type -t engagement_to_json &>/dev/null; then
            engagement_to_json "$TARGET_NAME"
        else
            err "engagement module not loaded"
            exit 1
        fi
        ;;
    phase)
        local phase_num="${3:-}"
        case "$phase_num" in
            00|recon)   type -t phase_00_recon &>/dev/null && phase_00_recon || err "Phase 00 not loaded" ;;
            01|access)  type -t phase_01_access &>/dev/null && phase_01_access || err "Phase 01 not loaded" ;;
            02|sweep)   type -t phase_02_sweep &>/dev/null && phase_02_sweep || err "Phase 02 not loaded" ;;
            05|chain)   type -t phase_05_chain &>/dev/null && phase_05_chain || err "Phase 05 not loaded" ;;
            08|iterate) type -t phase_08_iterate &>/dev/null && phase_08_iterate || err "Phase 08 not loaded" ;;
            *) err "Unknown phase: $phase_num (available: 00, 01, 02, 05, 08)" ;;
        esac
        ;;
    verify)
        if type -t adversarial_verify_all &>/dev/null; then
            adversarial_verify_all
        else
            err "adversarial module not loaded"
            exit 1
        fi
        ;;
    report)
        if type -t report_generate &>/dev/null; then
            report_generate "${3:-}"
        else
            err "report-gen module not loaded"
            exit 1
        fi
        ;;
    estop)
        if type -t exec_estop &>/dev/null; then
            exec_estop "$TARGET_NAME" "${3:-manual trigger}"
        else
            err "exec-controller module not loaded"; exit 1
        fi
        ;;
    estop-clear)
        if type -t exec_estop_clear &>/dev/null; then
            exec_estop_clear "$TARGET_NAME"
        else
            err "exec-controller module not loaded"; exit 1
        fi
        ;;
    evidence)
        if type -t evidence_init &>/dev/null; then
            evidence_init "$TARGET_NAME"
            if [[ "$SHOW" == "1" ]]; then
                evidence_verify
            else
                evidence_stats
            fi
        else
            err "evidence-vault module not loaded"; exit 1
        fi
        ;;
    audit)
        if type -t audit_init &>/dev/null; then
            audit_init "$TARGET_NAME"
            audit_summary
        else
            err "audit module not loaded"; exit 1
        fi
        ;;
    secrets)
        if type -t secrets_init &>/dev/null; then
            secrets_init "$TARGET_NAME"
            secrets_status
        else
            err "secrets module not loaded"; exit 1
        fi
        ;;
    health)
        if type -t audit_init &>/dev/null; then
            audit_init "$TARGET_NAME"
            audit_health_proxy
            audit_health_tools
        else
            err "audit module not loaded"; exit 1
        fi
        ;;
    help|--help|-h)
        usage
        ;;
    *)
        err "Unknown command: $COMMAND"
        echo
        usage
        exit 1
        ;;
esac
