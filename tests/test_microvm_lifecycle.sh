#!/usr/bin/env bash
# Test & Verification Suite for Reach MicroVM and Sandbox Lifecycle Engine
# Section 0 runs against fake docker/orbctl/curl/sleep binaries and never touches real
# containers or VMs. Sections 1-2 drive real backends and only run when explicitly
# opted in on a disposable backend (MICROVM_TEST_REAL=1).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
MICROVM="$REPO_DIR/scripts/microvm.sh"
ADMISSION="$REPO_DIR/scripts/fpss_admission.sh"
TESTS_RUN=0

BOLD='\033[1m'
GREEN='\033[0;32m'
RED='\033[0;31m'
CYAN='\033[0;36m'
NC='\033[0m'

pass() { echo -e "${GREEN}✔ [PASS]${NC} $1"; }
fail() { echo -e "${RED}✖ [FAIL]${NC} $1" >&2; exit 1; }
info() { echo -e "${CYAN}▶ [TEST]${NC} $1"; }

get_time_ms() {
    python3 -c "import time; print(int(time.time() * 1000))"
}

echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
echo -e "${BOLD}Reach MicroVM & Sandbox Lifecycle Verification Suite${NC}"
echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"

# Check script exists and is executable
if [ ! -x "$MICROVM" ]; then
    fail "$MICROVM is not executable"
fi
pass "Lifecycle script found and executable"

[ -x "$ADMISSION" ] || fail "Missing executable admission gate"
bash -n "$MICROVM"
bash -n "$ADMISSION"
if verdict="$(REACH_EXECUTION_PROFILE=fpss-tier1 MICROVM_MODE=docker \
    REACH_FPSS_POLICY_FILE=/dev/null "$MICROVM" spawn "reach-denied-$$")"; then
    fail "Strict startup accepted a missing policy"
fi
[[ "$verdict" == *'"reason_code":"missing_policy"'* ]] || fail "Missing admission denial"
pass "Shell syntax and strict admission integration"

# ═══════════════════════════════════════════════════════════
# 0. MOCK BACKEND GUARD TESTS (always run; fake docker/orbctl/curl/sleep on PATH)
# ═══════════════════════════════════════════════════════════
info "Running mock-backend guard tests (no real containers or OrbStack VMs are touched)..."
MOCK_DIR="$(mktemp -d)"
trap 'rm -rf "$MOCK_DIR"' EXIT
MOCK_BIN="$MOCK_DIR/bin"
export MOCK_STATE="$MOCK_DIR/state"
mkdir -p "$MOCK_BIN" "$MOCK_STATE/docker/containers" "$MOCK_STATE/docker/tags" "$MOCK_STATE/orb" "$MOCK_STATE/markers"

# Docker mock. State: containers/<name> = three lines: 64-hex id, reach.sandbox label (empty =
# foreign), invocation token; tags/<ref> = image ID. Like the real daemon, rm resolves an exact
# name first, then an ID prefix, and inspect answers one field per --format. Markers: docker-down,
# docker-rm-fail, docker-rm-rename (renames the container, then fails), docker-run-fail (creates
# ours, then fails with noisy stderr), docker-run-conflict (a competitor wins the name race).
cat > "$MOCK_BIN/docker" <<'EOF'
#!/usr/bin/env bash
S="$MOCK_STATE/docker"; M="$MOCK_STATE/markers"
fail() { echo "docker: $*" >&2; exit 1; }
if [ -e "$M/docker-down" ]; then fail "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"; fi
sub="$1"; shift
echo "$sub $*" >> "$S/calls.log"
create() { local n=$(( $(cat "$S/next" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$S/next"; printf '%s\n%s\n%s\n' "$(printf '%064x' "$n")" "${2:-}" "${3:-}" > "$S/containers/$1"; }
fields() { { read -r id; read -r l; read -r i; } < "$1"; }
case "$sub" in
    ps) if [[ "$*" == *q* ]]; then for c in "$S/containers"/*; do [ -f "$c" ] && head -n1 "$c"; done
        else for c in "$S/containers"/*; do [ -f "$c" ] && basename "$c"; done; fi; exit 0 ;;
    image) ref="${@: -1}"; [ -f "$S/tags/$ref" ] && cat "$S/tags/$ref" || fail "No such image: $ref" ;;
    inspect) t="${@: -1}"; f="$S/containers/$t"
        if [ ! -f "$f" ]; then for c in "$S/containers"/*; do [ -f "$c" ] && [[ "$(head -n1 "$c")" == "$t"* ]] && f="$c" && break; done; fi
        [ -f "$f" ] || fail "No such object: $t"; fields "$f"
        case "$2" in
            '{{.Id}}') echo "$id" ;;
            '{{.Name}}') echo "/$(basename "$f")" ;;
            *'reach.sandbox.invocation'*) [ -n "$i" ] && printf '"%s"\n' "$i" || echo '""' ;;
            *'reach.sandbox'*) [ -n "$l" ] && printf '"%s"\n' "$l" || echo '""' ;;
            *) fail "unsupported template: $2" ;;
        esac; exit 0 ;;
    rm) t="${@: -1}"
        f="$S/containers/$t"
        if [ ! -f "$f" ]; then for c in "$S/containers"/*; do [ -f "$c" ] && [[ "$(head -n1 "$c")" == "$t"* ]] && f="$c" && break; done; fi
        [ -f "$f" ] || fail "Error: No such container: $t"
        if [ -e "$M/docker-rm-rename" ]; then mv -f "$f" "${f}-renamed"; fail "Error response from daemon: removal of $t failed after it was renamed"; fi
        [ ! -e "$M/docker-rm-fail" ] || fail "$(printf '\033[31msimulated rm failure for %s\033[0m %s' "$t" "$(head -c 1000 /dev/zero | tr '\0' x)")"
        rm -f "$f"; echo "$t" ;;
    tag) printf '%s' "$1" > "$S/tags/$2" ;;
    run) n=""; l=""; i=""; while [ $# -gt 0 ]; do case "$1" in --name) n="$2"; shift ;; --label) case "${2%%=*}" in reach.sandbox) l="${2#*=}" ;; reach.sandbox.invocation) i="${2#*=}" ;; esac; shift ;; esac; shift; done
        if [ -e "$M/docker-run-conflict" ]; then create "$n" true other-invocation; fail "Error response from daemon: Conflict. The container name \"/$n\" is already in use by container \"$n\"."; fi
        if [ -e "$M/docker-run-fail" ]; then create "$n" "$l" "$i"; fail "$(printf '\033[31mError response from daemon: driver failed programming external connectivity\033[0m literal \\033[32m and \\n stay text %s' "$(head -c 2000 /dev/zero | tr '\0' x)")"; fi
        create "$n" "$l" "$i"; head -n1 "$S/containers/$n" ;;
    __create) create "$@" ;;
    __swap) rm -f "$S/containers/$1"; create "$1" true other-invocation ;;
    port) echo "0.0.0.0:${2%/*}" ;;
    *) fail "unsupported: $sub $*" ;;
esac
EOF

# orbctl mock: orb/<name>/id holds the machine's OrbStack ID (ULID-shaped). Markers: orb-down,
# orb-delete-fail, orb-no-ip (info omits IPv4), orb-no-id (info omits ID), orb-start-fail (start
# fails with noisy stderr), orb-info-fail (number of leading post-start 'info' calls that fail).
cat > "$MOCK_BIN/orbctl" <<'EOF'
#!/usr/bin/env bash
S="$MOCK_STATE/orb"; M="$MOCK_STATE/markers"
fail() { echo "orbctl: $*" >&2; exit 1; }
if [ -e "$M/orb-down" ]; then fail "OrbStack is not running"; fi
newid() { local n=$(( $(cat "$S/next" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$S/next"; printf '01MOCK%018X' "$n"; }
case "$1" in
    list) for m in "$S"/*/; do [ -d "$m" ] && basename "$m"; done; exit 0 ;;
    info) if [ -f "$S/$2/started" ] && [ -f "$M/orb-info-fail" ] && [ "$(cat "$M/orb-info-fail")" -gt 0 ]; then echo $(( $(cat "$M/orb-info-fail") - 1 )) > "$M/orb-info-fail"; fail "transient info failure"; fi
        [ -d "$S/$2" ] || fail "no such machine: $2"
        [ -e "$M/orb-no-id" ] || echo "ID: $(cat "$S/$2/id")"; echo "Name: $2"; echo "State: running"; [ -e "$M/orb-no-ip" ] || echo "IPv4: 127.0.0.1"; exit 0 ;;
    clone) [ -d "$S/$2" ] || fail "no such machine: $2"; [ -d "$S/$3" ] && fail "already exists: $3"; mkdir -p "$S/$3"; newid > "$S/$3/id" ;;
    start) [ -d "$S/$2" ] || fail "no such machine: $2"; [ ! -e "$M/orb-start-fail" ] || fail "$(printf '\033[31mError: failed to start %s\033[0m %s' "$2" "$(head -c 1000 /dev/zero | tr '\0' z)")"; touch "$S/$2/started" ;;
    stop) [ -d "$S/$2" ] || fail "no such machine: $2" ;;
    delete) n="${@: -1}"; [ ! -e "$M/orb-delete-fail" ] || fail "simulated delete failure for $n"; rm -rf "$S/$n" ;;
    __create) mkdir -p "$S/$2"; newid > "$S/$2/id" ;;
    __swap) rm -rf "$S/$2"; mkdir -p "$S/$2"; newid > "$S/$2/id" ;;
    *) fail "unsupported: $*" ;;
esac
EOF

# curl mock: healthy / unhealthy (ANSI + padding, to exercise diagnostics) / no response.
# Marker swap-on-health (a container name) / orb-swap-on-health (a VM name): a competing Reach
# invocation replaces that container / machine under the same name on the first health probe.
cat > "$MOCK_BIN/curl" <<'EOF'
#!/usr/bin/env bash
M="$MOCK_STATE/markers"
if [ -f "$M/swap-on-health" ]; then n="$(cat "$M/swap-on-health")"; rm -f "$M/swap-on-health"; "$(dirname "$0")/docker" __swap "$n"; fi
if [ -f "$M/orb-swap-on-health" ]; then n="$(cat "$M/orb-swap-on-health")"; rm -f "$M/orb-swap-on-health"; "$(dirname "$0")/orbctl" __swap "$n"; fi
if [ -e "$M/healthy" ]; then
    case "$*" in *-sI*) echo "HTTP/1.1 200 OK" ;; *) echo '{"status":"healthy"}' ;; esac
elif [ -e "$M/unhealthy" ]; then
    case "$*" in *-sI*) exit 7 ;; esac
    printf '\033[32m{"status":"starting"}\033[0m %s\n' "$(head -c 500 /dev/zero | tr '\0' y)"
else
    exit 7
fi
EOF
printf '#!/usr/bin/env bash\nexit 0\n' > "$MOCK_BIN/sleep"
chmod +x "$MOCK_BIN"/*

run() { # <mode> <args...>: run microvm.sh against the mocks; output in OUT, status in RC
    local mode="$1"; shift
    set +e
    OUT="$(PATH="$MOCK_BIN:$PATH" MICROVM_MODE="$mode" "$MICROVM" "$@" 2>&1)"; RC=$?
    set -e
}
expect() { # <desc> <0|nonzero> <ERE that must appear in OUT>
    local rc_ok=false
    if [ "$2" = 0 ]; then [ "$RC" -eq 0 ] && rc_ok=true; else [ "$RC" -ne 0 ] && rc_ok=true; fi
    if [ "$rc_ok" = true ] && grep -qE -- "$3" <<<"$OUT"; then pass "$1"
    else printf '%s\n' "$OUT" >&2; fail "$1 (rc=$RC, wanted $2 matching /$3/)"; fi
}
refuse() { # <desc> <ERE that must NOT appear in OUT> (grep error = test failure, never a pass)
    local rc=0
    grep -qE -- "$2" <<<"$OUT" || rc=$?
    if [ "$rc" -eq 1 ]; then pass "$1"; else printf '%s\n' "$OUT" >&2; fail "$1 (pattern found or grep error, rc=$rc)"; fi
}
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi; }
mock_container() { "$MOCK_BIN/docker" __create "$1" "${2:-}" "${3:-}"; } # $2 empty = foreign, $3 = invocation token
mock_field() { sed -n "${2}p" "$MOCK_STATE/docker/containers/$1"; } # 1=id 2=label 3=invocation token
calls_reset() { : > "$MOCK_STATE/docker/calls.log"; }
mock_vm() { "$MOCK_BIN/orbctl" __create "$1"; }
mock_vm_id() { cat "$MOCK_STATE/orb/$1/id"; }
mock_tag() { printf '%s' "$2" > "$MOCK_STATE/docker/tags/$1"; }
has() { [ -e "$MOCK_STATE/$1" ]; }
marker() { touch "$MOCK_STATE/markers/$1"; }
unmarker() { rm -f "$MOCK_STATE/markers/$1"; }

# --- Docker: protected / foreign refusal ---
mock_container reach-golden true; mock_container reach-lab true; mock_container foreign
run docker nuke reach-golden;  expect "docker: nuke refuses protected golden name" nonzero "Refusing to destroy protected name \[reach-golden\]"
run docker nuke reach-lab;     expect "docker: nuke refuses protected source name" nonzero "protected name \[reach-lab\]"
run docker nuke foreign;       expect "docker: nuke refuses foreign (unlabeled) container" nonzero "Refusing to remove \[foreign\]: not owned by Reach"
run docker spawn foreign;      expect "docker: spawn refuses to pre-delete a foreign container" nonzero "Refusing to remove \[foreign\]"
check "foreign container left untouched" 'has docker/containers/foreign && [ -z "$(mock_field foreign 2)" ]'
check "protected containers left untouched" 'has docker/containers/reach-golden && has docker/containers/reach-lab'
refuse "no container was created or nuked during refusals" "spawned|nuked in"

# --- F1: an ID or ID prefix can never bypass the name-based ownership/protected checks ---
calls_reset
run docker nuke "$(mock_field foreign 1 | cut -c1-12)";      expect "docker: nuke by foreign ID prefix is treated as an absent name" 0 "already absent"
run docker nuke "$(mock_field reach-golden 1 | cut -c1-12)";  expect "docker: nuke by protected ID prefix is treated as an absent name" 0 "already absent"
check "foreign and protected containers survive ID-prefix nukes" 'has docker/containers/foreign && has docker/containers/reach-golden'
check "confirmed absence never reaches docker rm" '! grep -qE "^rm " "$MOCK_STATE/docker/calls.log"'

# --- F5: names are matched literally, never as regexes ---
mock_container axb true; mock_vm axb
run docker nuke a.b;     expect "docker: 'a.b' does not regex-match container 'axb'" 0 "already absent"
check "container axb survives nuke of a.b" 'has docker/containers/axb'
run orb nuke a.b;        expect "orb: 'a.b' does not regex-match VM 'axb'" 0 "already absent"
check "VM axb survives nuke of a.b" 'has orb/axb'
rm -f "$MOCK_STATE/docker/containers/axb"; rm -rf "$MOCK_STATE/orb/axb"

# --- Docker: owned replace, free names, labels, reset ---
marker healthy
mock_tag reach:latest sha256:aaaaaaaaaaaa
mock_container mine true
run docker spawn mine;  expect "docker: spawn replaces a reach-owned container" 0 "Nuking first"; expect "docker: replacement container is healthy" 0 "spawned"
check "new container carries reach.sandbox=true label" '[ "$(mock_field mine 2)" = true ]'
check "new container carries an invocation token" '[ -n "$(mock_field mine 3)" ]'
run docker spawn fresh; expect "docker: genuinely free name spawns" 0 "spawned"; refuse "free name: no pre-delete" "Nuking first"
check "free-name container carries the label" '[ "$(mock_field fresh 2)" = true ]'
run docker reset mine;  expect "docker: reset composes guarded nuke + spawn" 0 "reset completed"

# --- Docker: verified absence vs daemon query failure ---
run docker nuke ghost;  expect "docker: nuke of absent container is idempotent success" 0 "already absent"
marker docker-down
run docker nuke mine;   expect "docker: daemon down is a query failure, not absence" nonzero "Cannot query Docker daemon"
run docker spawn fresh; expect "docker: spawn refuses when daemon is down" nonzero "Cannot query Docker daemon"
run docker golden-init; expect "docker: golden-init refuses when daemon is down" nonzero "Cannot query Docker daemon"
check "container kept while daemon unreachable" 'has docker/containers/mine'
unmarker docker-down
printf '#!/usr/bin/env bash\nexit 2\n' > "$MOCK_BIN/grep"; chmod +x "$MOCK_BIN/grep"
run docker nuke ghost;  expect "docker: a grep failure is a query error, never absence" nonzero "Cannot query Docker daemon"
rm -f "$MOCK_BIN/grep"

# --- Docker: cleanup failure with bounded, sanitized diagnostics ---
mock_container stuck true; marker docker-rm-fail
run docker nuke stuck;  expect "docker: failed rm reports still-exists with its cause" nonzero "still exists.*simulated rm failure"
check "stuck container still present" 'has docker/containers/stuck'
refuse "diagnostics strip ANSI escapes (mock emits ESC[31m)" $'\033\[3[12]m'
refuse "diagnostics are bounded" "$(printf 'x%.0s' {1..400})"
unmarker docker-rm-fail

# --- Docker: stale golden tag ---
mock_tag reach:latest sha256:aaaaaaaaaaaa; mock_tag reach:golden sha256:bbbbbbbbbbbb
run docker golden-init; expect "docker: stale golden tag is detected" 0 "is stale"
check "stale golden retagged to the base image ID" '[ "$(cat "$MOCK_STATE/docker/tags/reach:golden")" = sha256:aaaaaaaaaaaa ]'
run docker golden-init; expect "docker: fresh golden tag is left alone" 0 "matches base"
rm -f "$MOCK_STATE/docker/tags/reach:latest"
run docker golden-init; expect "docker: missing base image is reported" nonzero "Base image \[reach:latest\] not found"
mock_tag reach:latest sha256:aaaaaaaaaaaa

# --- Docker: roll back only resources this start created ---
mock_container bystander
unmarker healthy; marker unhealthy
run docker spawn rb;    expect "docker: failed healthcheck rolls back its own container" nonzero "rolling back"
expect "docker: health failure includes a last-status diagnostic" nonzero 'Last /health: \{"status":"starting"\}'
check "rolled-back container removed" '! has docker/containers/rb'
check "bystander container untouched by rollback" 'has docker/containers/bystander'
refuse "health diagnostics strip ANSI escapes (mock emits ESC[32m)" $'\033\[3[12]m'
refuse "health diagnostics are bounded" "$(printf 'y%.0s' {1..150})"
marker docker-rm-fail
run docker spawn rb2;   expect "docker: rollback failure is reported, not swallowed" nonzero "ROLLBACK INCOMPLETE"
check "unremovable container left in place" 'has docker/containers/rb2'
unmarker docker-rm-fail
rm -f "$MOCK_STATE/docker/containers/rb2"

# --- F2: cleanup is bound to this invocation's container ID / token, never to the name ---
# A competing Reach container takes the name while we health-check: rollback removes only ours.
printf 'hswap' > "$MOCK_STATE/markers/swap-on-health"
run docker spawn hswap; expect "docker: health rollback is bound to this invocation's container ID" nonzero "rolling back"
check "competing same-name Reach container survives health rollback" '[ "$(mock_field hswap 3)" = other-invocation ]'
refuse "health rollback never nukes by name" "Nuking Docker sandbox"
rm -f "$MOCK_STATE/docker/containers/hswap"
# docker run loses a name race: creation is unproven, so the winner must not be deleted.
marker docker-run-conflict
run docker spawn comp;  expect "docker: failed run reports the name conflict" nonzero "docker run failed"
expect "docker: failed run refuses to delete another invocation's container" nonzero "created by another invocation"
check "competing Reach container survives a failed same-name run" '[ "$(mock_field comp 3)" = other-invocation ]'
refuse "failed run never nukes by name" "Nuking Docker sandbox"
unmarker docker-run-conflict; rm -f "$MOCK_STATE/docker/containers/comp"
# docker run creates ours then fails (port conflict): reclaimed by ID because the token matches.
marker docker-run-fail
run docker spawn rf;    expect "docker: failed docker run exits non-zero with its stderr" nonzero "docker run failed.*driver failed programming"
check "container left behind by a failed run is reclaimed by ID" '! has docker/containers/rf'
refuse "startup stderr: real ANSI stripped (mock emits ESC[31m)" $'\033\[3[12]m'
refuse "startup stderr is bounded" "$(printf 'x%.0s' {1..400})"
expect "startup stderr is printed literally, not echo -e interpreted" nonzero 'literal \\033\[32m and \\n stay text'
unmarker docker-run-fail

# --- F2 (round 2): labels are compared exactly; 'true|other' is not ownership ---
mock_container pipelabel 'true|other'; calls_reset
run docker nuke pipelabel; expect "docker: label 'true|other' is not treated as reach.sandbox=true" nonzero "not owned by Reach"
check "container with a non-exact label survives" 'has docker/containers/pipelabel'
check "non-exact label never reaches docker rm" '! grep -qE "^rm " "$MOCK_STATE/docker/calls.log"'

# --- F3 (round 2): nuke verifies the inspected ID too, so a rename cannot hide a survivor ---
mock_container renamed true; marker docker-rm-rename
run docker nuke renamed; expect "docker: renamed survivor is reported although the name is free" nonzero "still exists"
check "renamed survivor still present (not falsely reported absent)" 'has docker/containers/renamed-renamed'
refuse "no false success while the inspected ID survives" "verified absent"
unmarker docker-rm-rename; rm -f "$MOCK_STATE/docker/containers/renamed-renamed"

# --- OrbStack: protected names, verified absence, query failure, cleanup failure ---
mock_vm reach-golden; mock_vm reach-lab; mock_vm vm1; mock_vm vm2; mock_vm vm3
run orb nuke reach-golden; expect "orb: nuke refuses protected golden name" nonzero "protected name \[reach-golden\]"
run orb spawn reach-lab;   expect "orb: spawn refuses protected source name" nonzero "protected name \[reach-lab\]"
check "protected VMs left untouched" 'has orb/reach-golden && has orb/reach-lab'
run orb nuke vm1;         expect "orb: nuke verifies absence" 0 "verified absent"
check "nuke removed the VM" '! has orb/vm1'
run orb nuke vm1;         expect "orb: nuke of absent VM is idempotent success" 0 "already absent"
marker orb-down
run orb nuke vm2;         expect "orb: OrbStack down is a query failure, not absence" nonzero "Cannot query OrbStack"
check "VM kept while OrbStack unreachable" 'has orb/vm2'
unmarker orb-down
marker orb-delete-fail
run orb nuke vm3;         expect "orb: failed delete reports still-exists" nonzero "still exists.*simulated delete failure"
check "undeletable VM left in place" 'has orb/vm3'
unmarker orb-delete-fail

# --- OrbStack: spawn health + rollback of only this invocation's clone ---
marker healthy
run orb spawn o1;         expect "orb: spawn from golden is healthy" 0 "spawned"

# --- F3 (round 1): a nonzero 'orbctl info' after start retries instead of aborting ---
printf 2 > "$MOCK_STATE/markers/orb-info-fail"
run orb spawn flaky;     expect "orb: transient 'orbctl info' failures are retried" 0 "spawned"
check "VM survives transient info failures" 'has orb/flaky'
printf 999 > "$MOCK_STATE/markers/orb-info-fail"
run orb spawn leaky;     expect "orb: persistent 'orbctl info' failure enters rollback" nonzero "Failed to acquire IP"
expect "orb: rollback that cannot re-prove the clone's ID refuses to delete unverified" nonzero "refusing to delete it unverified"
check "clone left in place and reported, never deleted unverified" 'has orb/leaky'
rm -rf "$MOCK_STATE/orb/leaky"; rm -f "$MOCK_STATE/markers/orb-info-fail"

# --- F1 (round 2): OrbStack rollback re-proves the clone's ID before 'orbctl delete -f' ---
marker orb-no-id
run orb spawn noid;     expect "orb: unreadable clone ID is reported, clone left for manual removal" nonzero "Cannot read the OrbStack ID of the freshly cloned \[noid\]"
check "clone with unreadable ID is not deleted" 'has orb/noid'
unmarker orb-no-id; rm -rf "$MOCK_STATE/orb/noid"

# --- F4 (round 2): noisy 'orbctl start' failure is bounded and still rolls back ---
marker orb-start-fail
run orb spawn noisy;    expect "orb: failed orbctl start is reported and rolled back" nonzero "orbctl start failed for \[noisy\]"
check "VM from failed start was rolled back" '! has orb/noisy'
refuse "orbctl start stderr: real ANSI stripped (mock emits ESC[31m)" $'\033\[3[12]m'
refuse "orbctl start stderr is bounded" "$(printf 'z%.0s' {1..400})"
unmarker orb-start-fail
run orb spawn o1;         expect "orb: spawn over an existing non-protected VM pre-deletes it" 0 "Nuking first"
unmarker healthy; marker orb-no-ip
run orb spawn o2;         expect "orb: no IP rolls back the clone" nonzero "rolling back"
check "rolled-back clone removed" '! has orb/o2'
check "earlier VM untouched by rollback" 'has orb/o1'
unmarker orb-no-ip; marker unhealthy
run orb spawn o3;         expect "orb: failed healthcheck rolls back the clone with diagnostics" nonzero 'Last /health: \{"status":"starting"\}'
check "unhealthy clone removed" '! has orb/o3'
marker orb-delete-fail
run orb spawn o4;         expect "orb: rollback failure is reported" nonzero "ROLLBACK INCOMPLETE"
check "unremovable clone left in place" 'has orb/o4'
unmarker orb-delete-fail

# --- F1 (round 2): a same-name replacement VM is never deleted by rollback ---
printf 'sample' > "$MOCK_STATE/markers/orb-swap-on-health"
run orb spawn sample;  expect "orb: rollback refuses to delete a same-name replacement" nonzero "Refusing to delete \[sample\].*is a replacement"
check "replacement VM survives rollback" 'has orb/sample'
expect "orb: refused rollback is reported as incomplete" nonzero "ROLLBACK INCOMPLETE"
rm -rf "$MOCK_STATE/orb/sample"; unmarker unhealthy

pass "All mock-backend guard tests passed"

# ═══════════════════════════════════════════════════════════
# 1. ORBSTACK MICROVM VERIFICATION (disposable backend only: MICROVM_TEST_REAL=1)
# ═══════════════════════════════════════════════════════════
RUN_REAL="${MICROVM_TEST_REAL:-0}"
if [ "$RUN_REAL" = 1 ] && command -v orbctl >/dev/null 2>&1; then
    export MICROVM_MODE=orb
    info "Running OrbStack MicroVM lifecycle tests..."
    TEST_VM="reach-test-verify-$$"

    # Step 1: Golden init
    info "Testing golden-init..."
    "$MICROVM" golden-init
    pass "golden-init completed successfully"

    # Step 2: Spawn
    info "Testing spawn ($TEST_VM)..."
    t0=$(get_time_ms)
    "$MICROVM" spawn "$TEST_VM"
    t1=$(get_time_ms)
    spawn_time=$((t1 - t0))
    echo "Total spawn + healthcheck elapsed: ${spawn_time}ms"
    if [ "$spawn_time" -gt 5000 ]; then
        fail "Spawn took longer than 5000ms ($spawn_time ms)"
    fi
    pass "spawn completed and healthy in ${spawn_time}ms"

    # Step 3: Healthcheck
    info "Testing standalone healthcheck..."
    "$MICROVM" healthcheck "$TEST_VM"
    pass "healthcheck returned healthy (supervisor + noVNC)"

    # Step 4: Dirty state injection
    info "Injecting dirty state into microVM..."
    "$MICROVM" exec "$TEST_VM" touch /tmp/reach_dirty_marker.txt
    if ! "$MICROVM" exec "$TEST_VM" test -f /tmp/reach_dirty_marker.txt; then
        fail "Failed to inject dirty state"
    fi
    pass "Dirty state injected (/tmp/reach_dirty_marker.txt)"

    # Step 5: Reset
    info "Testing instant reset..."
    t0=$(get_time_ms)
    "$MICROVM" reset "$TEST_VM"
    t1=$(get_time_ms)
    reset_time=$((t1 - t0))
    echo "Total reset elapsed: ${reset_time}ms"
    pass "reset completed in ${reset_time}ms"

    # Step 6: Verify dirty state was purged (pristine golden template restored)
    info "Verifying dirty state was completely purged..."
    if "$MICROVM" exec "$TEST_VM" test -f /tmp/reach_dirty_marker.txt; then
        fail "Dirty state persisted across reset! Pristine isolation failed."
    fi
    pass "Dirty state was completely wiped; golden template restored pristine"

    # Step 7: Nuke
    info "Testing nuke..."
    t0=$(get_time_ms)
    "$MICROVM" nuke "$TEST_VM"
    t1=$(get_time_ms)
    nuke_time=$((t1 - t0))
    echo "Total nuke elapsed: ${nuke_time}ms"
    if orbctl list -q 2>/dev/null | grep -Fqx -- "$TEST_VM"; then
        fail "Instance $TEST_VM still exists after nuke!"
    fi
    pass "nuke succeeded in ${nuke_time}ms with zero residue"
    TESTS_RUN=$((TESTS_RUN + 1))
else
    echo "Real OrbStack lifecycle test skipped (requires MICROVM_TEST_REAL=1 on a disposable backend)."
fi

# ═══════════════════════════════════════════════════════════
# 2. DOCKER SANDBOX VERIFICATION (disposable backend only: MICROVM_TEST_REAL=1)
# ═══════════════════════════════════════════════════════════
RUN_DOCKER=false
if [ "$RUN_REAL" = 1 ] && command -v docker >/dev/null 2>&1; then
    if docker image inspect reach:latest >/dev/null 2>&1; then
        RUN_DOCKER=true
    fi
fi

if [ "$RUN_DOCKER" = true ]; then
    info "Running Docker Sandbox lifecycle tests..."
    TEST_CONTAINER="reach-test-docker-$$"

    # Step 1: Golden init
    info "Testing Docker golden-init..."
    MICROVM_MODE=docker "$MICROVM" golden-init
    pass "Docker golden-init completed"

    # Step 2: Spawn
    info "Testing Docker spawn ($TEST_CONTAINER)..."
    t0=$(get_time_ms)
    MICROVM_MODE=docker "$MICROVM" spawn "$TEST_CONTAINER"
    t1=$(get_time_ms)
    spawn_time=$((t1 - t0))
    echo "Total Docker spawn + healthcheck elapsed: ${spawn_time}ms"
    pass "Docker spawn completed in ${spawn_time}ms"

    # Step 3: Healthcheck
    info "Testing Docker healthcheck..."
    MICROVM_MODE=docker "$MICROVM" healthcheck "$TEST_CONTAINER"
    pass "Docker healthcheck returned healthy"

    # Step 4: Inject dirty marker
    info "Injecting dirty state into Docker container..."
    docker exec "$TEST_CONTAINER" touch /tmp/docker_dirty_marker.txt
    if ! docker exec "$TEST_CONTAINER" test -f /tmp/docker_dirty_marker.txt; then
        fail "Failed to inject dirty state into container"
    fi
    pass "Dirty state injected"

    # Step 5: Reset
    info "Testing Docker reset..."
    t0=$(get_time_ms)
    MICROVM_MODE=docker "$MICROVM" reset "$TEST_CONTAINER"
    t1=$(get_time_ms)
    reset_time=$((t1 - t0))
    echo "Total Docker reset elapsed: ${reset_time}ms"
    pass "Docker reset completed in ${reset_time}ms"

    # Step 6: Verify dirty state purged
    info "Verifying dirty state was purged..."
    if docker exec "$TEST_CONTAINER" test -f /tmp/docker_dirty_marker.txt; then
        fail "Dirty state persisted across container reset!"
    fi
    pass "Docker container restored pristine from golden image"

    # Step 7: Nuke
    info "Testing Docker nuke..."
    t0=$(get_time_ms)
    MICROVM_MODE=docker "$MICROVM" nuke "$TEST_CONTAINER"
    t1=$(get_time_ms)
    nuke_time=$((t1 - t0))
    echo "Total Docker nuke elapsed: ${nuke_time}ms"
    if docker ps -a --format '{{.Names}}' | grep -Fqx -- "$TEST_CONTAINER"; then
        fail "Container $TEST_CONTAINER still exists after nuke!"
    fi
    pass "Docker container nuked in ${nuke_time}ms"
    TESTS_RUN=$((TESTS_RUN + 1))
else
    echo "Real Docker sandbox lifecycle test skipped (requires MICROVM_TEST_REAL=1 and reach:latest on a disposable backend)."
fi

if [ "$TESTS_RUN" -eq 0 ]; then
    if [ "${REQUIRE_BACKEND:-0}" = 1 ]; then
        fail "REQUIRE_BACKEND=1 but zero backends exercised"
    fi
    echo "WARNING: zero backends exercised. Lifecycle tests skipped." >&2
    exit 0
fi

echo "Backends exercised: $TESTS_RUN"
echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}${BOLD}ALL MICROVM & SANDBOX LIFECYCLE TESTS PASSED!${NC}"
echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
