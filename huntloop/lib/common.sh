#!/usr/bin/env bash
# common.sh — Shared utilities for ARTEX workflow
# Sourced by artex.sh; do not execute directly.

VERBOSE="${VERBOSE:-0}"

# --- Colored output ---
_color_reset='\033[0m'
_color_blue='\033[1;34m'
_color_green='\033[1;32m'
_color_yellow='\033[1;33m'
_color_red='\033[1;31m'
_color_cyan='\033[1;36m'

info()  { printf "${_color_blue}[*]${_color_reset} %s\n" "$*"; }
ok()    { printf "${_color_green}[+]${_color_reset} %s\n" "$*"; }
warn()  { printf "${_color_yellow}[!]${_color_reset} %s\n" "$*" >&2; }
err()   { printf "${_color_red}[-]${_color_reset} %s\n" "$*" >&2; }
debug() { [[ "$VERBOSE" == "1" ]] && printf "${_color_cyan}[?]${_color_reset} %s\n" "$*" || true; }

# --- JSON helpers (require jq) ---

json_get() {
    local file="$1" jq_path="$2"
    if [[ ! -f "$file" ]]; then
        err "json_get: file not found: $file"
        return 1
    fi
    jq -r "$jq_path" "$file"
}

json_set() {
    local file="$1" jq_path="$2" value="$3"
    if [[ ! -f "$file" ]]; then
        err "json_set: file not found: $file"
        return 1
    fi
    local tmp="${file}.tmp"
    jq "$jq_path = $value" "$file" > "$tmp" && mv "$tmp" "$file"
}

json_merge() {
    local file="$1" json_string="$2"
    if [[ ! -f "$file" ]]; then
        err "json_merge: file not found: $file"
        return 1
    fi
    local tmp="${file}.tmp"
    jq ". * $json_string" "$file" > "$tmp" && mv "$tmp" "$file"
}

# --- Filesystem helpers ---

ensure_dir() {
    local path="$1"
    if [[ ! -d "$path" ]]; then
        mkdir -p "$path"
        debug "Created directory: $path"
    fi
}

atomic_write() {
    local file="$1" content="$2"
    local dir
    dir="$(dirname "$file")"
    ensure_dir "$dir"
    local tmp="${file}.tmp"
    printf '%s' "$content" > "$tmp" && mv "$tmp" "$file"
}

# --- Timestamp ---

timestamp() {
    date -u '+%Y-%m-%dT%H:%M:%SZ'
}

# --- Dependency check ---

require_cmd() {
    local cmd="$1"
    if ! command -v "$cmd" &>/dev/null; then
        err "Required command not found: $cmd"
        err "Please install '$cmd' and try again."
        return 1
    fi
    debug "Found command: $cmd ($(command -v "$cmd"))"
}

check_cmd() {
    command -v "$1" &>/dev/null
}

cmd_version() {
    local cmd="$1"
    if check_cmd "$cmd"; then
        "$cmd" --version 2>/dev/null | head -1
    fi
}
