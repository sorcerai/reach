#!/usr/bin/env bash
# Reach MicroVM & Sandbox Instant Lifecycle Engine (Nuke & Restart)
# Supports OrbStack microVMs (sub-second CoW clones) and Docker sandboxes.

set -euo pipefail

GOLDEN_VM="${MICROVM_GOLDEN_VM:-reach-golden}"
SOURCE_VM="${MICROVM_SOURCE_VM:-reach-lab}"
GOLDEN_IMAGE="${MICROVM_GOLDEN_IMAGE:-reach:golden}"
BASE_IMAGE="${MICROVM_BASE_IMAGE:-reach:latest}"
MODE="${MICROVM_MODE:-auto}"
REACH_EXECUTION_PROFILE="${REACH_EXECUTION_PROFILE-legacy}"
FPSS_NETWORK="${REACH_FPSS_DOCKER_NETWORK:-none}"
# Ownership label on containers this script creates (same key as reach-cli DockerConfig::MANAGED).
LABEL_KEY="reach.sandbox"
LABEL_VAL="true"
# Per-start token so cleanup after a failed docker run can never touch a container this call did not create.
INV_KEY="reach.sandbox.invocation"

# Styling (real escape bytes so messages print via printf and backend text is never re-interpreted)
BOLD=$'\033[1m'
GREEN=$'\033[0;32m'
RED=$'\033[0;31m'
YELLOW=$'\033[0;33m'
BLUE=$'\033[0;34m'
PURPLE=$'\033[0;35m'
CYAN=$'\033[0;36m'
NC=$'\033[0m'

log() { printf '%s\n' "${CYAN}▶${NC} $1"; }
success() { printf '%s\n' "${GREEN}✔${NC} $1"; }
warn() { printf '%s\n' "${YELLOW}▲${NC} $1"; }
error() { printf '%s\n' "${RED}✖${NC} $1" >&2; }

# Refuse to destroy the golden template or source VM, on any backend.
guard_protected_name() {
    case "$1" in
        "$GOLDEN_VM"|"$SOURCE_VM")
            error "Refusing to destroy protected name [$1] (golden template / source VM)."
            exit 1
            ;;
    esac
}

# Echo present|absent|error for a literal whole-line match of $1 in stdin (a match error is not absence).
line_presence() {
    local rc=0
    grep -Fqx -- "$1" || rc=$?
    case "$rc" in 0) echo present ;; 1) echo absent ;; *) echo error ;; esac
}

# Bound and sanitize captured backend output for diagnostics: strip ANSI escapes and
# control characters, join lines, cap at $1 (default 300) characters.
sanitize_diag() {
    sed -E $'s/\033\\[[0-9;?]*[A-Za-z]//g' | tr '\n\t' '  ' | tr -d '\000-\037\177' | tr -s ' ' | cut -c1-"${1:-300}"
}

# Run "$@" with stdout in RUN_OUT and stderr bounded/sanitized in RUN_ERR; returns the command's status.
run_capture() {
    local err_file rc
    err_file="$(mktemp "${TMPDIR:-/tmp}/microvm.XXXXXX")"
    RUN_OUT="$("$@" 2>"$err_file")"; rc=$?
    RUN_ERR="$(sanitize_diag < "$err_file")"
    rm -f "$err_file"
    return "$rc"
}

# Remove the instance this start invocation just created: $1 delete fn, $2 name, $3 backend ID
# (so a same-name replacement is never touched). Then exit non-zero.
rollback_created() {
    local del_fn="$1" name="$2" id="$3"
    error "Start of [${name}] failed; rolling back the instance created by this invocation..."
    "$del_fn" "$name" "$id" || error "ROLLBACK INCOMPLETE for [${name}]: remove it manually."
    exit 1
}

detect_mode() {
    if [ "$MODE" != "auto" ]; then
        echo "$MODE"
        return
    fi

    if command -v orbctl >/dev/null 2>&1; then
        echo "orb"
    elif command -v docker >/dev/null 2>&1; then
        echo "docker"
    else
        error "Neither orbctl nor docker found on system."
        exit 1
    fi
}

case "$REACH_EXECUTION_PROFILE" in
    legacy) RESOLVED_MODE="$(detect_mode)" ;;
    fpss-tier1)
        if [ -n "${REACH_FPSS_LIFECYCLE_HOOK:-}" ] &&
            { [ "${REACH_FPSS_ALLOW_TEST_HOOK:-}" != 1 ] || [[ "$REACH_FPSS_LIFECYCLE_HOOK" != /* ]]; }; then
            error "invalid_test_lifecycle_hook"
            exit 1
        fi
        # No auto-selection or fallback to a different runtime.
        case "$MODE" in
            docker|docker-isolated) RESOLVED_MODE=docker ;;
            orb) RESOLVED_MODE=orb ;;
            *) error "unknown_backend: select MICROVM_MODE=docker or orb explicitly"; exit 1 ;;
        esac
        ;;
    *) error "Unknown execution profile"; exit 1 ;;
esac

strict_admission() {
    local scripts local_id verdict backend="$RESOLVED_MODE"
    scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if [ "$backend" = docker ]; then backend=docker-isolated; fi
    if ! verdict="$("$scripts/fpss_admission.sh" \
        --policy "${REACH_FPSS_POLICY_FILE-$scripts/../config/fpss/edge-policy.json}" \
        --backend "$backend" --digest "${REACH_FPSS_DIGEST:-}")"; then
        printf '%s\n' "$verdict"
        exit 1
    fi
    if ! [[ "$verdict" == '{"admitted":true,'* ]]; then
        error "invalid_admission_verdict"
        exit 1
    fi

    # orbctl clones by mutable name. Even a qualified policy cannot pin that
    # operation to the verified template with this adapter.
    if [ "$backend" = orb ]; then
        error "immutable_orb_clone_unavailable"
        exit 1
    fi
    GOLDEN_IMAGE="$REACH_FPSS_DIGEST"
    if ! local_id="$(docker image inspect --format '{{.Id}}' "$GOLDEN_IMAGE" 2>/dev/null)" ||
        [ "$local_id" != "$GOLDEN_IMAGE" ]; then
        error "local_image_digest_mismatch"
        exit 1
    fi
    FPSS_EVIDENCE_REF="$(python3 -I -c 'import json, sys; print(json.load(sys.stdin)["containment_evidence_ref"])' <<< "$verdict")"
    printf '%s\n' "$verdict"
}

# Host-only hook. "revoke NAME REASON [ID]" owns local termination, including
# during broker outages. Register with --replace verifies before retiring the old ID.
fpss_lifecycle() {
    if [ -n "${REACH_FPSS_LIFECYCLE_HOOK:-}" ]; then
        "$REACH_FPSS_LIFECYCLE_HOOK" "$@"
    else
        reach fpss "$@"
    fi
}

fpss_cleanup() {
    if [ -n "${FPSS_STARTING_ID:-}" ]; then
        # Fence cleanup to this exact container, even after a concurrent reset.
        if ! fpss_lifecycle revoke "$FPSS_STARTING_NAME" startup_failed "$FPSS_STARTING_ID"; then
            docker rm -f "$FPSS_STARTING_ID" >/dev/null 2>&1 || error "local cleanup unconfirmed"
        fi
    fi
    rmdir "$DOCKER_CONFIG"
}

# Time helper in milliseconds
get_time_ms() {
    python3 -c "import time; print(int(time.time() * 1000))"
}

# ═══════════════════════════════════════════════════════════
# ORBSTACK MICROVM ENGINE
# ═══════════════════════════════════════════════════════════

orb_golden_init() {
    local force="${1:-false}"
    log "Initializing OrbStack Golden MicroVM template [${BOLD}${GOLDEN_VM}${NC}]..."

    if orb_machine_exists "$GOLDEN_VM"; then
        if [ "$force" = true ]; then
            log "Force requested. Nuking existing golden template..."
            orbctl delete -f "$GOLDEN_VM"
        else
            success "Golden template [${GOLDEN_VM}] already exists and is ready."
            # Ensure it is stopped so cloning is immediate and safe
            local state
            state="$(orbctl info "$GOLDEN_VM" 2>/dev/null | { grep -E '^State:' || true; } | awk '{print $2}')"
            if [ "$state" = "running" ]; then
                log "Stopping golden template to lock clean state..."
                orbctl stop "$GOLDEN_VM"
            fi
            return 0
        fi
    fi

    # Verify source machine exists
    if ! orb_machine_exists "$SOURCE_VM"; then
        error "Source VM [${SOURCE_VM}] not found. Cannot clone golden template."
        error "Available machines: $(orbctl list -q | tr '\n' ' ')"
        exit 1
    fi

    log "Cloning from [${SOURCE_VM}] to create golden template [${GOLDEN_VM}]..."
    local t0 t1 duration
    t0=$(get_time_ms)
    orbctl clone "$SOURCE_VM" "$GOLDEN_VM"
    # Ensure golden is stopped
    orbctl stop "$GOLDEN_VM" 2>/dev/null || true
    t1=$(get_time_ms)
    duration=$((t1 - t0))

    success "Golden template [${GOLDEN_VM}] created in ${BOLD}${duration}ms${NC}."
}

# Echo present|absent|error for machine $1 (error = OrbStack could not be queried).
orb_presence() {
    local names
    if ! names="$(orbctl list -q 2>/dev/null)"; then echo error; return 0; fi
    printf '%s\n' "$names" | line_presence "$1"
}

orb_machine_exists() { [ "$(orb_presence "$1")" = present ]; }

orb_get_ip() {
    local name="$1"
    orbctl info "$name" 2>/dev/null | { grep -E '^IPv4:' || true; } | awk '{print $2}'
}

orb_spawn() {
    local name="$1"
    guard_protected_name "$name"
    log "Spawning fresh microVM instance [${BOLD}${name}${NC}] from [${GOLDEN_VM}]..."

    # Replace only an existing instance through the guarded nuke; refuse when OrbStack cannot be queried.
    case "$(orb_presence "$name")" in
        present) warn "Instance [${name}] already exists. Nuking first..."; orb_nuke "$name" ;;
        error) error "Cannot query OrbStack; refusing to spawn over [${name}]."; exit 1 ;;
    esac

    # Ensure golden template exists
    if ! orb_machine_exists "$GOLDEN_VM"; then
        orb_golden_init
    fi

    local t0 t_clone t_start t1 d_clone d_start d_total
    t0=$(get_time_ms)

    # 1. Sub-second APFS CoW clone
    orbctl clone "$GOLDEN_VM" "$name"
    t_clone=$(get_time_ms)
    d_clone=$((t_clone - t0))

    # Record the clone's OrbStack ID: every later rollback must re-prove it before deleting.
    local vm_id=""
    for _ in {1..10}; do vm_id="$(orb_vm_id "$name")" && [ -n "$vm_id" ] && break; sleep 0.1; done
    if [ -z "$vm_id" ]; then
        error "Cannot read the OrbStack ID of the freshly cloned [${name}]; leaving it in place rather than delete unverified. Remove it manually."
        exit 1
    fi

    # 2. Instant boot (from here on, a failed start rolls back only this clone). Stderr is captured
    #    so a noisy failure prints bounded and literal, and never skips the rollback.
    if ! run_capture orbctl start "$name"; then
        error "orbctl start failed for [${name}]: ${RUN_ERR:-(no stderr)}"
        rollback_created orb_delete_verified "$name" "$vm_id"
    fi
    if [ -n "$RUN_ERR" ]; then warn "orbctl start: ${RUN_ERR}"; fi
    t_start=$(get_time_ms)
    d_start=$((t_start - t_clone))
    d_total=$((t_start - t0))

    # 3. Resolve dedicated IP address
    local ip=""
    for _ in {1..30}; do
        # A failing 'orbctl info' (pipefail) must enter the retry, not abort and leak the VM.
        ip="$(orb_get_ip "$name")" || ip=""
        if [ -n "$ip" ]; then break; fi
        sleep 0.1
    done

    if [ -z "$ip" ]; then
        error "Failed to acquire IP for [${name}]."
        rollback_created orb_delete_verified "$name" "$vm_id"
    fi

    local novnc_url="http://${ip}:6080/vnc.html?autoconnect=1&resize=remote"
    local health_url="http://${ip}:8400/health"

    success "MicroVM [${BOLD}${name}${NC}] spawned in ${BOLD}${d_total}ms${NC} (clone: ${d_clone}ms, start: ${d_start}ms)!"
    printf '%s\n' "  ${PURPLE}•${NC} IPv4:       ${BOLD}${ip}${NC}"
    printf '%s\n' "  ${PURPLE}•${NC} noVNC:      ${BLUE}${novnc_url}${NC}"
    printf '%s\n' "  ${PURPLE}•${NC} Supervisor: ${BLUE}${health_url}${NC}"

    # Perform healthcheck
    orb_healthcheck "$name" "$ip" || rollback_created orb_delete_verified "$name" "$vm_id"
}

orb_healthcheck() {
    local name="$1"
    local ip="${2:-}"
    if [ -z "$ip" ]; then
        ip="$(orb_get_ip "$name")"
    fi

    if [ -z "$ip" ]; then
        error "Could not resolve IP for [${name}]."
        return 1
    fi

    log "Running healthcheck on [${name}] (${ip})..."

    local healthy=false
    local attempts=0
    local max_attempts=25
    local health_resp=""

    while [ $attempts -lt $max_attempts ]; do
        attempts=$((attempts + 1))
        # Check supervisor health JSON
        health_resp="$(curl -s --connect-timeout 1 "http://${ip}:8400/health" 2>/dev/null || true)"
        if echo "$health_resp" | grep -q '"status":"healthy"'; then
            # Check noVNC HTTP 200
            local vnc_resp
            vnc_resp="$(curl -sI --connect-timeout 1 "http://${ip}:6080/vnc.html" 2>/dev/null | head -n 1 || true)"
            if echo "$vnc_resp" | grep -q '200 OK'; then
                healthy=true
                break
            fi
        fi
        sleep 0.2
    done

    if [ "$healthy" = true ]; then
        success "Healthcheck PASSED for [${name}] in $((attempts * 200))ms! (Supervisor + noVNC active)"
        return 0
    else
        error "Healthcheck FAILED for [${name}] after ${max_attempts} attempts. Last /health: $(printf '%s' "${health_resp:-(no response)}" | sanitize_diag 120)"
        return 1
    fi
}

# Echo the OrbStack machine ID ('orbctl info' ULID) of machine $1; empty when it cannot be read.
orb_vm_id() {
    orbctl info "$1" 2>/dev/null | { grep -E '^ID:' || true; } | awk '{print $2}'
}

# Delete machine $1 only while its OrbStack ID is still $2, so a same-name replacement is never
# touched. Returns 0 only when the name is confirmed gone afterwards.
orb_delete_verified() {
    local name="$1" want="$2" now
    case "$(orb_presence "$name")" in
        absent) return 0 ;;
        error) error "Cannot query OrbStack; refusing to delete [${name}]."; return 1 ;;
    esac
    now="$(orb_vm_id "$name")"
    if [ -z "$now" ]; then
        error "Cannot read the OrbStack ID of [${name}]; refusing to delete it unverified."
        return 1
    fi
    if [ "$now" != "$want" ]; then
        error "Refusing to delete [${name}]: its OrbStack ID ${now} is a replacement for this operation's clone ${want}."
        return 1
    fi
    log "Nuking microVM instance [${BOLD}${name}${NC}] (${now})..."

    local t0 t1 duration rm_err
    t0=$(get_time_ms)
    rm_err="$(orbctl delete -f "$name" 2>&1 >/dev/null | sanitize_diag)" || true
    t1=$(get_time_ms)
    duration=$((t1 - t0))

    # Confirm absence; an unqueryable backend is not proof of removal.
    case "$(orb_presence "$name")" in
        absent) success "MicroVM [${BOLD}${name}${NC}] (${now}) obliterated in ${BOLD}${duration}ms${NC} (verified absent)." ;;
        present) error "MicroVM [${name}] (${now}) still exists after 'orbctl delete -f'${rm_err:+: ${rm_err}}"; return 1 ;;
        *) error "Cannot verify removal of [${name}]: OrbStack query failed${rm_err:+: ${rm_err}}"; return 1 ;;
    esac
}

orb_nuke() {
    local name="$1" id
    guard_protected_name "$name"
    case "$(orb_presence "$name")" in
        absent) success "MicroVM [${name}] already absent (verified)."; return 0 ;;
        error) error "Cannot query OrbStack; refusing to touch [${name}]."; exit 1 ;;
    esac
    id="$(orb_vm_id "$name")"
    if [ -z "$id" ]; then
        error "Cannot read the OrbStack ID of [${name}]; refusing to delete it unverified."
        exit 1
    fi
    orb_delete_verified "$name" "$id"
}

orb_reset() {
    local name="$1"
    log "Executing instant RESET on [${BOLD}${name}${NC}]..."
    local t0 t1 duration
    t0=$(get_time_ms)

    orb_nuke "$name"
    orb_spawn "$name"

    t1=$(get_time_ms)
    duration=$((t1 - t0))
    success "Instant RESET of [${BOLD}${name}${NC}] completed in ${BOLD}${duration}ms${NC}!"
}

orb_list() {
    log "Listing Reach MicroVMs:"
    orbctl list | grep -E 'reach' || true
}

orb_exec() {
    local name="$1"
    shift
    orb -m "$name" "$@"
}

# ═══════════════════════════════════════════════════════════
# DOCKER SANDBOX ENGINE (INSIDE REACH-LAB OR LOCAL)
# ═══════════════════════════════════════════════════════════

# Print the local image ID for ref $1, or empty when the tag is absent; fail when the daemon cannot be queried.
docker_image_id() {
    local id
    id="$(docker image inspect -f '{{.Id}}' "$1" 2>/dev/null)" && { echo "$id"; return 0; }
    docker ps -q >/dev/null 2>&1
}

docker_golden_init() {
    local force="${1:-false}"
    log "Initializing Docker Golden image [${BOLD}${GOLDEN_IMAGE}${NC}]..."

    local base_id golden_id
    base_id="$(docker_image_id "$BASE_IMAGE")" || { error "Cannot query Docker daemon."; exit 1; }
    if [ -z "$base_id" ]; then
        error "Base image [${BASE_IMAGE}] not found."
        exit 1
    fi
    golden_id="$(docker_image_id "$GOLDEN_IMAGE")" || { error "Cannot query Docker daemon."; exit 1; }

    # Golden is a tag of base: stale once its ID differs. Retag by ID so a concurrent
    # rebuild of the base tag cannot slip in unverified content.
    if [ "$force" != true ] && [ "$golden_id" = "$base_id" ]; then
        success "Golden Docker image [${GOLDEN_IMAGE}] already exists and matches base (${base_id:7:12})."
        return 0
    fi
    if [ -n "$golden_id" ] && [ "$force" != true ]; then
        warn "Golden Docker image [${GOLDEN_IMAGE}] is stale (${golden_id:7:12}); retagging to base (${base_id:7:12})."
    fi

    docker tag "$base_id" "$GOLDEN_IMAGE"
    success "Tagged base (${base_id:7:12}) as golden template [${GOLDEN_IMAGE}]."
}

find_available_port() {
    local start_port="$1"
    python3 -c "
import socket, sys
port = int(sys.argv[1])
while port < 65535:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(('127.0.0.1', port))
        s.close()
        print(port)
        break
    except OSError:
        port += 1
" "$start_port"
}

docker_spawn() {
    local name="$1"
    guard_protected_name "$name"
    local vnc_port="${2:-}"
    local novnc_port="${3:-}"
    local health_port="${4:-}"
    local -a run_args=()
    if [ "$REACH_EXECUTION_PROFILE" = fpss-tier1 ]; then
        run_args+=(--env=REACH_EXECUTION_PROFILE=fpss-tier1 --pull=never "--network=$FPSS_NETWORK" --cap-drop=ALL --security-opt=no-new-privileges:true)
    else
        run_args+=(--name "$name")
        vnc_port="${vnc_port:-$(find_available_port 5900)}"
        novnc_port="${novnc_port:-$(find_available_port 6080)}"
        health_port="${health_port:-$(find_available_port 8400)}"
        run_args+=(-p "127.0.0.1:${vnc_port}:5900"
                   -p "127.0.0.1:${novnc_port}:6080"
                   -p "127.0.0.1:${health_port}:8400")
    fi
    log "Spawning fresh Docker sandbox [${BOLD}${name}${NC}]..."

    if [ "$REACH_EXECUTION_PROFILE" = legacy ]; then
        # Replace only a Reach-owned container through the guarded nuke; refuse when Docker cannot be queried.
        case "$(docker_presence "$name")" in
            present) warn "Container [${name}] already exists. Nuking first..."; docker_nuke "$name" ;;
            error) error "Cannot query Docker daemon; refusing to spawn over [${name}]."; exit 1 ;;
        esac
        docker_golden_init
    fi

    local t0 t1 duration inv cid
    t0=$(get_time_ms)
    inv="$$-${t0}"   # binds any cleanup to what this call creates

    run_args+=(--label "${LABEL_KEY}=${LABEL_VAL}" --label "${INV_KEY}=${inv}")
    if [ "$REACH_EXECUTION_PROFILE" = legacy ]; then
        # Startup stderr is captured so it is printed bounded and literal, never through echo -e.
        if ! run_capture docker run -d "${run_args[@]}" "$GOLDEN_IMAGE"; then
            error "docker run failed for [${name}]: ${RUN_ERR:-(no stderr)}"
            docker_reclaim_failed_start "$name" "$inv"
        fi
        cid="$RUN_OUT"
        if [ -n "$RUN_ERR" ]; then warn "docker run: ${RUN_ERR}"; fi
    else
        # Stage under a Docker-generated name so an invalid candidate never
        # displaces the running instance. Cleanup is fenced to the staged ID.
        local reason=replacement
        if [ "$CMD" = reset ]; then reason=reset; fi
        cid="$(docker create "${run_args[@]}" "$GOLDEN_IMAGE")"
        [[ "$cid" =~ ^[0-9a-f]{64}$ ]] || { error "invalid_container_id"; exit 1; }
        FPSS_STARTING_NAME="$name"
        FPSS_STARTING_ID="$cid"
        fpss_lifecycle register "$name" "$cid" "$FPSS_EVIDENCE_REF" --replace "$reason"
        docker rename "$cid" "$name"
        docker start "$cid" >/dev/null
    fi

    t1=$(get_time_ms)
    duration=$((t1 - t0))

    local novnc_url="http://localhost:${novnc_port}/vnc.html?autoconnect=1&resize=remote"
    local health_url="http://localhost:${health_port}/health"

    success "Docker sandbox [${BOLD}${name}${NC}] spawned in ${BOLD}${duration}ms${NC}!"
    printf '%s\n' "  ${PURPLE}•${NC} Container:   ${BOLD}${cid:0:12}${NC}"
    if [ "$REACH_EXECUTION_PROFILE" = legacy ]; then
        printf '%s\n' "  ${PURPLE}•${NC} noVNC:       ${BLUE}${novnc_url}${NC}"
        printf '%s\n' "  ${PURPLE}•${NC} Supervisor:  ${BLUE}${health_url}${NC}"
        # Health rollback removes exactly the container this call created (immutable ID), never by name.
        docker_healthcheck "$name" "$health_port" "$novnc_port" || docker_rollback_id "$cid" "$name"
    else
        docker_healthcheck "${FPSS_STARTING_ID:-$name}" "$health_port" "$novnc_port"
        FPSS_STARTING_ID=""
    fi
}

docker_healthcheck() {
    local name="$1"
    local health_port="${2:-}"
    local novnc_port="${3:-}"
    local -a probe=(curl)

    if [ "$REACH_EXECUTION_PROFILE" = fpss-tier1 ]; then
        probe=(docker exec "$name" curl)
        health_port=8400
        novnc_port=6080
    fi
    if [ -z "$health_port" ]; then
        health_port="$(docker port "$name" 8400/tcp 2>/dev/null | head -n 1 | awk -F: '{print $NF}' || true)"
        if [ -z "$health_port" ]; then health_port="8400"; fi
    fi
    if [ -z "$novnc_port" ]; then
        novnc_port="$(docker port "$name" 6080/tcp 2>/dev/null | head -n 1 | awk -F: '{print $NF}' || true)"
        if [ -z "$novnc_port" ]; then novnc_port="6080"; fi
    fi

    log "Running healthcheck on [${name}] (ports: ${health_port}/${novnc_port})..."

    local healthy=false
    local attempts=0
    local max_attempts=25
    local health_resp=""

    while [ $attempts -lt $max_attempts ]; do
        attempts=$((attempts + 1))
        health_resp="$("${probe[@]}" -s --connect-timeout 1 "http://127.0.0.1:${health_port}/health" 2>/dev/null || true)"
        if echo "$health_resp" | grep -q '"status":"healthy"'; then
            local vnc_resp
            vnc_resp="$("${probe[@]}" -sI --connect-timeout 1 "http://127.0.0.1:${novnc_port}/vnc.html" 2>/dev/null | head -n 1 || true)"
            if echo "$vnc_resp" | grep -q '200 OK'; then
                healthy=true
                break
            fi
        fi
        sleep 0.2
    done

    if [ "$healthy" = true ]; then
        success "Healthcheck PASSED for [${name}]! (Supervisor + noVNC active)"
        return 0
    else
        error "Healthcheck FAILED for [${name}] after ${max_attempts} attempts. Last /health: $(printf '%s' "${health_resp:-(no response)}" | sanitize_diag 120)"
        return 1
    fi
}

# Echo present|absent|error for container name $1 (error = Docker daemon could not be queried).
docker_presence() {
    local names
    if ! names="$(docker ps -a --format '{{.Names}}' 2>/dev/null)"; then echo error; return 0; fi
    printf '%s\n' "$names" | line_presence "$1"
}

# Echo present|absent|error for immutable container ID $1.
docker_id_presence() {
    local ids
    if ! ids="$(docker ps -aq --no-trunc 2>/dev/null)"; then echo error; return 0; fi
    printf '%s\n' "$ids" | line_presence "$1"
}

# Echo the immutable ID of container $1 only when Docker reports that exact name with the Reach
# label (and invocation token $2 when given). Exact-name lookup wins over ID-prefix resolution,
# so nothing is ever removed by a prefix. Refusal prints why and fails.
docker_owned_id() {
    local name="$1" want_inv="${2:-}" id reported label inv=""
    # Each field is inspected on its own (never split from one raw line) and labels are compared in
    # Go-quoted form, so a value like 'true|other' or 'true<newline>' never passes as exactly "true".
    id="$(docker inspect -f '{{.Id}}' "$name" 2>/dev/null)" || id=""
    if ! [[ "$id" =~ ^[0-9a-f]{64}$ ]]; then
        error "Cannot inspect [${name}] by exact name (invalid or missing container ID); refusing to remove."
        return 1
    fi
    reported="$(docker inspect -f '{{.Name}}' "$id" 2>/dev/null)" || reported=""
    label="$(docker inspect -f "{{ printf \"%q\" (index .Config.Labels \"${LABEL_KEY}\") }}" "$id" 2>/dev/null)" || label=""
    if [ -n "$want_inv" ]; then
        inv="$(docker inspect -f "{{ printf \"%q\" (index .Config.Labels \"${INV_KEY}\") }}" "$id" 2>/dev/null)" || inv=""
    fi
    if [ "$reported" != "/$name" ]; then
        error "Cannot inspect [${name}] by exact name (Docker reported '${reported:-nothing}'); refusing to remove."
        return 1
    fi
    if [ "$label" != "\"${LABEL_VAL}\"" ]; then
        error "Refusing to remove [${name}]: not owned by Reach (missing label ${LABEL_KEY}=${LABEL_VAL})."
        return 1
    fi
    if [ -n "$want_inv" ] && [ "$inv" != "\"$want_inv\"" ]; then
        error "Refusing to remove [${name}]: it was created by another invocation (token '${inv:-none}'), not this one."
        return 1
    fi
    echo "$id"
}

docker_nuke() {
    local name="$1" cid rm_err
    guard_protected_name "$name"
    # Confirmed absent: nothing to remove, and never let an ID or ID prefix reach 'docker rm'.
    case "$(docker_presence "$name")" in
        absent) success "Docker sandbox [${name}] already absent (verified)."; return 0 ;;
        error) error "Cannot query Docker daemon; refusing to touch [${name}]."; exit 1 ;;
    esac
    cid="$(docker_owned_id "$name")" || exit 1
    log "Nuking Docker sandbox [${BOLD}${name}${NC}] (${cid:0:12})..."

    local t0 t1 duration
    t0=$(get_time_ms)
    rm_err="$(docker rm -f "$cid" 2>&1 >/dev/null | sanitize_diag)" || true
    t1=$(get_time_ms)
    duration=$((t1 - t0))

    # Confirm the inspected container is gone (by ID, so a rename cannot hide it) and the name is
    # free; an unqueryable daemon is not proof of removal.
    case "$(docker_id_presence "$cid")" in
        absent) ;;
        present) error "Docker sandbox [${name}] (${cid:0:12}) still exists after 'docker rm -f'${rm_err:+: ${rm_err}}"; return 1 ;;
        *) error "Cannot verify removal of [${name}]: Docker daemon query failed${rm_err:+: ${rm_err}}"; return 1 ;;
    esac
    case "$(docker_presence "$name")" in
        absent) success "Docker sandbox [${BOLD}${name}${NC}] (${cid:0:12}) nuked in ${BOLD}${duration}ms${NC} (verified absent)." ;;
        present) error "Container (${cid:0:12}) was removed but the name [${name}] is still in use${rm_err:+: ${rm_err}}"; return 1 ;;
        *) error "Cannot verify that the name [${name}] is free: Docker daemon query failed${rm_err:+: ${rm_err}}"; return 1 ;;
    esac
}

# Remove the container with immutable ID $1 (name $2) that this invocation created, prove it is
# gone, then exit non-zero. Only ever called on a failed start.
docker_rollback_id() {
    local cid="$1" name="$2" rm_err
    error "Start of [${name}] failed; rolling back the container created by this invocation (${cid:0:12})..."
    rm_err="$(docker rm -f "$cid" 2>&1 >/dev/null | sanitize_diag)" || true
    case "$(docker_id_presence "$cid")" in
        absent) success "Rolled back [${name}] (${cid:0:12}, verified absent)." ;;
        present) error "Rollback of [${name}] failed: ${cid:0:12} still exists${rm_err:+: ${rm_err}}"; error "ROLLBACK INCOMPLETE for [${name}]: remove it manually." ;;
        *) error "Cannot verify rollback of [${name}]: Docker daemon query failed${rm_err:+: ${rm_err}}"; error "ROLLBACK INCOMPLETE for [${name}]: remove it manually." ;;
    esac
    exit 1
}

# A failed 'docker run' returned no ID, so creation is unproven: reclaim the name holder only if it
# carries this invocation's token; a competing Reach container is left alone. Always exits non-zero.
docker_reclaim_failed_start() {
    local name="$1" inv="$2" cid
    if [ "$(docker_presence "$name")" = present ] && cid="$(docker_owned_id "$name" "$inv")"; then
        docker_rollback_id "$cid" "$name"
    fi
    exit 1
}

docker_reset() {
    local name="$1"
    log "Resetting Docker sandbox [${BOLD}${name}${NC}]..."
    local t0 t1 duration
    t0=$(get_time_ms)

    local vnc_port=""
    local novnc_port=""
    local health_port=""
    if [ "$REACH_EXECUTION_PROFILE" = legacy ] && [ "$(docker_presence "$name")" = present ]; then
        vnc_port="$(docker port "$name" 5900/tcp 2>/dev/null | head -n 1 | awk -F: '{print $NF}' || true)"
        novnc_port="$(docker port "$name" 6080/tcp 2>/dev/null | head -n 1 | awk -F: '{print $NF}' || true)"
        health_port="$(docker port "$name" 8400/tcp 2>/dev/null | head -n 1 | awk -F: '{print $NF}' || true)"
    fi

    if [ "$REACH_EXECUTION_PROFILE" = legacy ]; then
        docker_nuke "$name"
    fi
    docker_spawn "$name" "$vnc_port" "$novnc_port" "$health_port"

    t1=$(get_time_ms)
    duration=$((t1 - t0))
    success "Docker sandbox [${BOLD}${name}${NC}] reset completed in ${BOLD}${duration}ms${NC}!"
}

docker_list() {
    log "Listing Reach Docker Sandboxes:"
    docker ps --filter "ancestor=${GOLDEN_IMAGE}" --filter "ancestor=${BASE_IMAGE}"
}

docker_exec() {
    local name="$1"
    shift
    docker exec -it "$name" "$@"
}

# ═══════════════════════════════════════════════════════════
# CLI DISPATCH
# ═══════════════════════════════════════════════════════════

usage() {
    cat << EOF
${BOLD}Reach MicroVM & Sandbox Lifecycle Engine${NC}
Mode: ${BOLD}${RESOLVED_MODE}${NC} (Use MICROVM_MODE=orb|docker to override)

${BOLD}Usage:${NC}
  $(basename "$0") golden-init [--force]          Initialize the pristine golden template
  $(basename "$0") spawn <instance-name>         Instant clone and start (<2s)
  $(basename "$0") fork <instance-name>          Alias for spawn
  $(basename "$0") healthcheck <instance-name>   Verify supervisor /health & noVNC
  $(basename "$0") nuke <instance-name>          Instantly destroy instance without residue
  $(basename "$0") reset <instance-name>         Nuke and immediately spawn a fresh pristine copy
  $(basename "$0") list                          List active instances
  $(basename "$0") exec <instance-name> <cmd...> Run command inside instance
  $(basename "$0") vnc <instance-name>           Show or open live stream URL

${BOLD}Examples:${NC}
  ./scripts/microvm.sh golden-init
  ./scripts/microvm.sh spawn agent-42
  ./scripts/microvm.sh healthcheck agent-42
  ./scripts/microvm.sh reset agent-42
  ./scripts/microvm.sh nuke agent-42
EOF
    exit 1
}

CMD="${1:-help}"
shift || true
FPSS_STARTING_ID=""

if [ "$REACH_EXECUTION_PROFILE" = fpss-tier1 ]; then
    if [ "$CMD" != list ] && ! [[ ${1:-} =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]]; then
        error "Invalid instance name"
        exit 1
    fi
    if [ "$RESOLVED_MODE" = docker ]; then
        # Use the local daemon without inheriting Docker CLI proxy credentials.
        unset DOCKER_HOST DOCKER_CONTEXT
        DOCKER_CONFIG="$(mktemp -d)"
        export DOCKER_CONFIG
        trap fpss_cleanup EXIT
    fi
    case "$CMD" in
        spawn|fork|reset)
            # Verify replacement before inspecting or deleting an instance.
            strict_admission
            ;;
        nuke)
            fpss_lifecycle revoke "$1" destroy
            exit 0
            ;;
        golden-init|exec|vnc)
            error "Command unavailable in fpss-tier1"
            exit 1
            ;;
    esac
fi

case "$CMD" in
    golden-init)
        FORCE=false
        if [ "${1:-}" = "--force" ]; then FORCE=true; fi
        if [ "$RESOLVED_MODE" = "orb" ]; then
            orb_golden_init "$FORCE"
        else
            docker_golden_init "$FORCE"
        fi
        ;;
    spawn|fork)
        NAME="${1:-}"
        if [ -z "$NAME" ]; then error "Instance name required."; usage; fi
        if [ "$RESOLVED_MODE" = "orb" ]; then
            orb_spawn "$NAME"
        else
            docker_spawn "$NAME" "${2:-}" "${3:-}" "${4:-}"
        fi
        ;;
    healthcheck)
        NAME="${1:-}"
        if [ -z "$NAME" ]; then error "Instance name required."; usage; fi
        if [ "$RESOLVED_MODE" = "orb" ]; then
            orb_healthcheck "$NAME"
        else
            docker_healthcheck "$NAME"
        fi
        ;;
    nuke)
        NAME="${1:-}"
        if [ -z "$NAME" ]; then error "Instance name required."; usage; fi
        if [ "$RESOLVED_MODE" = "orb" ]; then
            orb_nuke "$NAME"
        else
            docker_nuke "$NAME"
        fi
        ;;
    reset)
        NAME="${1:-}"
        if [ -z "$NAME" ]; then error "Instance name required."; usage; fi
        if [ "$RESOLVED_MODE" = "orb" ]; then
            orb_reset "$NAME"
        else
            docker_reset "$NAME"
        fi
        ;;
    list)
        if [ "$RESOLVED_MODE" = "orb" ]; then
            orb_list
        else
            docker_list
        fi
        ;;
    exec)
        NAME="${1:-}"
        shift || true
        if [ -z "$NAME" ]; then error "Instance name required."; usage; fi
        if [ "$RESOLVED_MODE" = "orb" ]; then
            orb_exec "$NAME" "$@"
        else
            docker_exec "$NAME" "$@"
        fi
        ;;
    vnc)
        NAME="${1:-}"
        if [ -z "$NAME" ]; then error "Instance name required."; usage; fi
        if [ "$RESOLVED_MODE" = "orb" ]; then
            IP="$(orb_get_ip "$NAME")"
            echo "http://${IP}:6080/vnc.html?autoconnect=1&resize=remote"
        else
            echo "http://localhost:6080/vnc.html?autoconnect=1&resize=remote"
        fi
        ;;
    *)
        usage
        ;;
esac
