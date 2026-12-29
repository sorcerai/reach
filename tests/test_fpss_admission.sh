#!/usr/bin/env bash
# Synthetic host reports and recording CLI doubles only. No daemon required.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Construct a closed PATH for the zero-backend test, then add only stubs.
mkdir "$work/bin" "$work/stubs"
for tool in bash dirname python3 grep mktemp rmdir head mkdir rm cat chmod basename mv sed tr cut touch env sleep true false awk id; do
    ln -s "$(command -v "$tool")" "$work/bin/$tool"
done
cat > "$work/stubs/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >> "$CALLS"
case "$1" in
    ps|rm|rename) exit 0 ;;
    image) echo "${LOCAL_ID:-$REACH_FPSS_DIGEST}" ;;
    run) echo synthetic-container ;;
    create) printf '%064d\n' 1 ;;
    start) exit "${START_STATUS:-0}" ;;
    exec) shift 2; exec "$@" ;;
    *) exit 77 ;;
esac
STUB
cat > "$work/stubs/lifecycle" <<'STUB'
#!/usr/bin/env bash
echo "lifecycle $*" >> "$CALLS"
if [ "$1" = register ]; then exit "${REGISTER_STATUS:-0}"; fi
exit "${REVOKE_STATUS:-0}"
STUB
cat > "$work/stubs/orbctl" <<'STUB'
#!/usr/bin/env bash
echo orbctl >> "$CALLS"
exit 77
STUB
cat > "$work/stubs/curl" <<'STUB'
#!/usr/bin/env bash
case "$1" in
    -s) echo '{"status":"healthy"}' ;;
    -sI) echo 'HTTP/1.1 200 OK' ;;
    *) exit 77 ;;
esac
STUB
chmod +x "$work"/stubs/*

python3 -I - "$ROOT" "$work" <<'PY'
import copy
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import sys

root, work = map(Path, sys.argv[1:])
gate = root / "scripts/fpss_admission.sh"
launcher = root / "scripts/microvm.sh"
lifecycle = root / "tests/test_microvm_lifecycle.sh"
default = root / "config/fpss/edge-policy.json"
policy = work / "policy.json"
evidence = work / "evidence.json"
calls = work / "calls"
base = json.loads(default.read_text())
image = base["approved_digests"]["synthetic-test-only"]
env = dict(PATH=f"{work}/stubs:{work}/bin", HOME=str(work), CALLS=str(calls),
           MICROVM_MODE="docker", REACH_EXECUTION_PROFILE="fpss-tier1",
           REACH_FPSS_ALLOW_TEST_HOOK="1", REACH_FPSS_LIFECYCLE_HOOK=str(work / "stubs/lifecycle"),
           REACH_FPSS_POLICY_FILE=str(policy), REACH_FPSS_DIGEST=image,
           REACH_FPSS_EGRESS_EVIDENCE=str(evidence))
report = dict(backend="docker-isolated", digest=image, network="none",
              host_enforced=True, mounts_enforced=True, host_integration_disabled=True,
              egress=dict(base["egress"], allowed_destinations=[]),
              expires_at=(datetime.datetime.now(datetime.timezone.utc)
                          + datetime.timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"))


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def fingerprint(obj):
    return "sha256:" + hashlib.sha256(canonical(obj).encode()).hexdigest()


def enroll(data, **changes):
    # Only this temporary policy trusts the synthetic host report.
    p = dict(base, approved_evidence_digests=[fingerprint(data)], **changes)
    policy.write_text(json.dumps(p, indent=2))
    evidence.write_text(json.dumps(data, indent=2))
    return p


def run(argv, success, **changes):
    calls.write_text("")
    result = subprocess.run(argv, env=dict(env, **changes), capture_output=True,
                            text=True, timeout=30)
    assert (result.returncode == 0) == success, (argv, result)
    return result.stdout + result.stderr


def check(reason, *extra, backend="docker-isolated", digest=image, **changes):
    admitted = reason == "admitted"
    output = run([gate, "--backend", backend, "--digest", digest, *extra],
                 admitted, **changes)
    result = json.loads(output)
    assert output == canonical(result) + "\n", output
    assert result["reason_code"] == reason and result["admitted"] is admitted, result
    if admitted:
        assert result["policy_digest"] == fingerprint(json.loads(policy.read_text()))
        assert result["containment_evidence_ref"] == fingerprint(json.loads(evidence.read_text()))
    else:
        assert result["containment_evidence_ref"] is None


check("missing_policy")
policy.write_text("{")
check("invalid_policy")
policy.write_text('{"profile":"other",' + default.read_text().lstrip()[1:])
check("invalid_policy")
for changes in [dict(profile="legacy"), dict(schema_version=True),
                dict(egress=dict(base["egress"], ipv6_enforced=False)),
                dict(egress=dict(base["egress"], allowed_destinations=["*"])),
                dict(docker_network="host")]:
    enroll(report, **changes)
    check("invalid_policy")
enroll(report)
check("unknown_backend", backend="unknown")
check("unqualified_backend", backend="orb")
for value in ("", "reach:golden", "sha256:" + "b"*64, "sha256:" + "A"*64):
    check("unattested_digest", digest=value)
print("PASS policy, backend qualification and immutable digest checks")

for mount in ["/var/run/docker.sock", "~/.reach/vault", "~/.ssh:/keys:ro",
              "~/Library/Application Support/Google/Chrome/Default",
              "~/.config/google-chrome", "/tmp,~/.aws", "/"]:
    check("disallowed_mount", "--mounts", mount)
for key in ["REACH_VAULT_KEY", "OPENAI_API_KEY", "VNC_PASSWORD", "OAUTH_SYNTHETIC",
            "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS"]:
    check("disallowed_guest_env", "--guest-env", key)
check("invalid_arguments", "--mounts", "/run", "--mounts", "")
print("PASS host mounts, management sockets and guest credential exclusions")

check("missing_egress_evidence", REACH_FPSS_EGRESS_EVIDENCE="")
evidence.write_text("{")
check("invalid_egress_evidence")
for key in ("ipv4_enforced", "ipv6_enforced", "dns_enforced", "allowed_destinations"):
    bad = copy.deepcopy(report)
    del bad["egress"][key]
    enroll(bad)
    check("incomplete_egress_evidence")
for changes in [dict(default_policy="allow"), dict(dns_enforced=1),
                dict(ipv6_enforced=False), dict(allowed_destinations=["0.0.0.0/0"]),
                dict(allowed_destinations=["https://other.invalid"])]:
    enroll(dict(report, egress=dict(report["egress"], **changes)))
    check("incomplete_egress_evidence")
for changes in [dict(host_enforced=False), dict(mounts_enforced=False),
                dict(host_integration_disabled=False), dict(backend="orb"),
                dict(network="host"), dict(digest="sha256:" + "b"*64)]:
    enroll(dict(report, **changes))
    check("incomplete_egress_evidence")
enroll(dict(report, expires_at="2000-01-01T00:00:00Z"))
check("expired_egress_evidence")
enroll(report)
check("unverified_egress_evidence", "--policy", default)
check("unapproved_network", REACH_FPSS_DOCKER_NETWORK="host")
check("admitted", "--policy", policy, "--egress-evidence", evidence)
print("PASS pinned host evidence, IPv4/IPv6/DNS, broker isolation and canonical verdict")


def denied(cmd, reason, **changes):
    output = run([launcher, cmd, "synthetic"], False, **changes)
    assert reason in output and not calls.read_text(), (output, calls.read_text())
    assert '"admitted":true' not in output, output


for cmd in ("spawn", "fork", "reset"):
    denied(cmd, "missing_policy", REACH_FPSS_POLICY_FILE=str(work / "absent"))
    denied(cmd, "unqualified_backend", MICROVM_MODE="orb")
for cmd in ("spawn", "reset", "nuke"):
    denied(cmd, "invalid_test_lifecycle_hook", REACH_FPSS_ALLOW_TEST_HOOK="")
    denied(cmd, "invalid_test_lifecycle_hook", REACH_FPSS_ALLOW_TEST_HOOK="true")
    denied(cmd, "invalid_test_lifecycle_hook", REACH_FPSS_LIFECYCLE_HOOK="lifecycle")
print("PASS lifecycle hook requires explicit test opt-in and absolute path")
denied("spawn", "unknown_backend", MICROVM_MODE="auto")
denied("spawn", "Unknown execution profile", REACH_EXECUTION_PROFILE="fpss-typo")
denied("spawn", "disallowed_guest_env", REACH_FPSS_GUEST_ENV="REACH_VAULT_KEY")
denied("spawn", "disallowed_mount", REACH_FPSS_MOUNTS="/var/run/docker.sock")
denied("spawn", "unapproved_network", REACH_FPSS_DOCKER_NETWORK="bridge")
enroll(dict(report, backend="orb", network=None, egress=base["egress"]),
       allowed_backends=["orb"])
check("admitted", backend="orb")
denied("spawn", "immutable_orb_clone_unavailable", MICROVM_MODE="orb")
print("PASS strict spawn, fork and reset deny before backend access")


def launch(**changes):
    run([launcher, "spawn", "synthetic", "5901", "6081", "8401"], True, **changes)
    lines = calls.read_text().splitlines()
    verb = "create" if env.get("REACH_EXECUTION_PROFILE") == "fpss-tier1" else "run"
    runs = [line.split() for line in lines if line.startswith(f"docker {verb} ")]
    assert len(runs) == 1, lines
    return runs[0]


def loopback(args):
    bindings = [args[i+1] for i, arg in enumerate(args) if arg == "-p"]
    assert bindings == ["127.0.0.1:5901:5900", "127.0.0.1:6081:6080",
                        "127.0.0.1:8401:8400"], args


del env["REACH_EXECUTION_PROFILE"]
legacy = launch()
assert "lifecycle " not in calls.read_text()
loopback(legacy)
assert legacy[-1] == "reach:golden" and "--cap-drop=ALL" not in legacy
env["REACH_EXECUTION_PROFILE"] = "fpss-tier1"
enroll(report)
output = run([launcher, "reset", "synthetic"], False, LOCAL_ID="sha256:" + "b"*64)
assert "local_image_digest_mismatch" in output and '"admitted":true' not in output
assert calls.read_text().splitlines() == ["docker image inspect --format {{.Id}} " + image]
strict = launch()
assert "--env=REACH_EXECUTION_PROFILE=fpss-tier1" in strict
assert strict[-1] == image and "-p" not in strict
assert {"--pull=never", "--network=none", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true"} <= set(strict)
cid = "1".zfill(64)
assert "reach:golden" not in calls.read_text() and f"docker exec {cid} curl" in calls.read_text()
for cmd in ("spawn", "fork", "reset"):
    run([launcher, cmd, "synthetic"], True)
    lines = calls.read_text().splitlines()
    reason = "reset" if cmd == "reset" else "replacement"
    create = next(i for i, line in enumerate(lines) if line.startswith("docker create "))
    assert "--name" not in lines[create]
    register = lines.index(f"lifecycle register synthetic {cid} {fingerprint(report)} --replace {reason}")
    rename = lines.index(f"docker rename {cid} synthetic")
    assert create < register < rename < lines.index(f"docker start {cid}"), lines
    assert not any(line.startswith(("docker run ", "docker rm ", "lifecycle revoke ")) for line in lines)
    run([launcher, cmd, "synthetic"], False, REGISTER_STATUS="1", REVOKE_STATUS="1")
    lines = calls.read_text().splitlines()
    assert lines[-2:] == [f"lifecycle revoke synthetic startup_failed {cid}", f"docker rm -f {cid}"]
    assert not any(line.startswith(("docker start ", "docker rename ", "docker rm -f synthetic")) for line in lines)
run([launcher, "nuke", "synthetic"], True)
assert calls.read_text().splitlines() == ["lifecycle revoke synthetic destroy"]
run([launcher, "spawn", "synthetic"], False, START_STATUS="1")
assert calls.read_text().splitlines()[-1] == f"lifecycle revoke synthetic startup_failed {cid}"
run([launcher, "spawn", "synthetic"], False, REACH_FPSS_LIFECYCLE_HOOK="")
assert "docker start " not in calls.read_text() and f"docker rm -f {cid}" in calls.read_text()
print("PASS strict revocation, registration, failed startup and missing hook")
network = "synthetic-broker"
enroll(dict(report, network=network, egress=base["egress"]), docker_network=network)
named = launch(REACH_FPSS_DOCKER_NETWORK=network)
assert "-p" not in named and f"docker exec {cid} curl" in calls.read_text()
assert "--network=" + network in named and named[-1] == image
print("PASS legacy and strict Docker arguments, legacy-only publishing and in-container health checks")

for required in ("0", "1"):
    output = run(["bash", lifecycle], required == "0", PATH=str(work / "bin"),
                 REACH_EXECUTION_PROFILE="legacy", REQUIRE_BACKEND=required)
    assert "zero backends exercised" in output and "ALL MICROVM" not in output, output
print("PASS zero-backend warning and REQUIRE_BACKEND=1 failure")
PY
