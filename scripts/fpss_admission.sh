#!/usr/bin/env bash
# Strict host admission only. The host owns the policy and pins independently
# verified containment reports in it. Never log arguments or report contents.
set -eu
if ! command -v python3 >/dev/null; then
    echo '{"admitted":false,"containment_evidence_ref":null,"policy_digest":null,"reason_code":"python_unavailable"}'
    exit 1
fi

exec python3 -I - "$@" <<'PY'
import datetime
import hashlib
import json
import os
import re
import sys

policy_digest = None


def canonical(obj):
    # v1 uses ASCII field names, strings, booleans and small integers only.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(obj):
    return "sha256:" + hashlib.sha256(canonical(obj).encode()).hexdigest()


def verdict(reason, evidence_ref=None):
    admitted = reason == "admitted"
    print(canonical(dict(admitted=admitted, reason_code=reason,
                         policy_digest=policy_digest, containment_evidence_ref=evidence_ref)))
    sys.exit(0 if admitted else 1)


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def read_object(path, kind):
    if not path or not os.path.isfile(path):
        verdict("missing_" + kind)
    try:
        with open(path, "rb") as f:
            raw = f.read(65537)
        if len(raw) > 65536:
            raise ValueError
        obj = json.loads(raw.decode(), object_pairs_hook=unique_object)
        if not isinstance(obj, dict):
            raise ValueError
        return obj
    except (OSError, ValueError, RecursionError):
        verdict("invalid_" + kind)


def arguments():
    options = {
        "--policy": os.getenv("REACH_FPSS_POLICY_FILE"),
        "--backend": "", "--digest": "",
        "--mounts": os.getenv("REACH_FPSS_MOUNTS", ""),
        "--guest-env": os.getenv("REACH_FPSS_GUEST_ENV", ""),
        "--egress-evidence": os.getenv("REACH_FPSS_EGRESS_EVIDENCE"),
    }
    seen = set()
    args = iter(sys.argv[1:])
    for key in args:
        value = next(args, None)
        if key not in options or key in seen or value is None or value.startswith("--"):
            verdict("invalid_arguments")
        options[key] = value
        seen.add(key)
    return options


SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
BACKENDS = {"docker-isolated", "qemu", "lima-confined", "orb"}


def validate_policy(p):
    required = {"schema_version", "profile", "allowed_backends", "approved_digests",
                "approved_evidence_digests", "docker_network", "broker_url", "egress",
                "disallowed_mounts", "disallowed_env_keys", "disallowed_env_prefixes"}
    if (set(p) != required or type(p["schema_version"]) is not int
            or p["schema_version"] != 1 or p["profile"] != "fpss-tier1"):
        verdict("invalid_policy")
    for key in ("allowed_backends", "approved_evidence_digests", "disallowed_mounts",
                "disallowed_env_keys", "disallowed_env_prefixes"):
        values = p[key]
        if (not isinstance(values, list) or (not values and key != "approved_evidence_digests")
                or not all(isinstance(v, str) and v for v in values)):
            verdict("invalid_policy")
    images = p["approved_digests"]
    if (not set(p["allowed_backends"]) <= BACKENDS or not isinstance(images, dict)
            or not images or not all(re.fullmatch(r"[a-zA-Z0-9_.-]+", k) for k in images)
            or not all(isinstance(v, str) and SHA256.fullmatch(v)
                       for v in [*images.values(), *p["approved_evidence_digests"]])):
        verdict("invalid_policy")

    broker = p["broker_url"]
    if (not isinstance(broker, str) or not re.fullmatch(
            r"https://[a-z0-9][a-z0-9.-]*[a-z0-9](?::[1-9][0-9]{0,4})?", broker)):
        verdict("invalid_policy")
    expected = dict(default_policy="deny", ipv4_enforced=True, ipv6_enforced=True,
                    dns_enforced=True, allowed_destinations=[broker])
    # Compare serialized values so JSON 1 cannot stand in for true.
    if canonical(p["egress"]) != canonical(expected):
        verdict("invalid_policy")
    network = p["docker_network"]
    if (not isinstance(network, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", network)
            or network.lower() in {"host", "bridge", "default"}):
        verdict("invalid_policy")


def verify_report(report, policy, backend, image, network):
    egress = policy["egress"].copy()
    if network == "none":
        egress["allowed_destinations"] = []
    expected = dict(backend=backend, digest=image, network=network, host_enforced=True,
                    mounts_enforced=True, host_integration_disabled=True,
                    egress=egress, expires_at=report.get("expires_at"))
    if canonical(report) != canonical(expected):
        verdict("incomplete_egress_evidence")
    try:
        expiry = datetime.datetime.strptime(report["expires_at"], "%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError):
        verdict("invalid_egress_evidence")
    if expiry.strftime("%Y-%m-%dT%H:%M:%SZ") != report["expires_at"]:
        verdict("invalid_egress_evidence")
    if expiry <= datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None):
        verdict("expired_egress_evidence")
    # The signed execution spec and containment.verified evidence bind this
    # exact eight-field report, including the image, egress rules and expiry.
    ref = digest(report)
    if ref not in policy["approved_evidence_digests"]:
        verdict("unverified_egress_evidence")
    return ref


def main():
    global policy_digest
    args = arguments()
    policy = read_object(args["--policy"], "policy")
    validate_policy(policy)
    policy_digest = digest(policy)
    backend = args["--backend"]
    if backend not in BACKENDS:
        verdict("unknown_backend")
    if backend not in policy["allowed_backends"]:
        verdict("unqualified_backend")
    image = args["--digest"]
    if not SHA256.fullmatch(image) or image not in policy["approved_digests"].values():
        verdict("unattested_digest")

    # v1 grants no host mounts or ambient env forwarding. This also denies
    # aliases, parent directories and unrecognized credentials by default.
    if args["--mounts"]:
        verdict("disallowed_mount")
    if args["--guest-env"]:
        verdict("disallowed_guest_env")
    network = None
    if backend == "docker-isolated":
        network = os.getenv("REACH_FPSS_DOCKER_NETWORK") or "none"
        if network != policy["docker_network"]:
            verdict("unapproved_network")
    report = read_object(args["--egress-evidence"], "egress_evidence")
    verdict("admitted", verify_report(report, policy, backend, image, network))


try:
    main()
except Exception:
    verdict("admission_error")
PY
