#!/usr/bin/env bash
# Offline Stage 0 gate. Uses only synthetic inputs and loopback services.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export CARGO_TARGET_DIR="$PWD/target" CARGO_NET_OFFLINE=true

git diff --exit-code HEAD -- crates/reach-cli/src/docker.rs
bash tests/test_fpss_admission.sh
cargo test -p reach-secrets
cargo test -p reach-supervisor
cargo test -p reach-cli --test fpss_lifecycle --test fpss_dispatch --test fpss_witness

# Some hosts install pytest only for the system interpreter. Never install
# dependencies or rerun failed tests against a different Python.
if python3 -c 'import pytest' >/dev/null 2>&1; then
    python3 -m pytest -q tests/test_vault.py
else
    /usr/bin/python3 -m pytest -q tests/test_vault.py
fi
git diff --exit-code HEAD -- crates/reach-cli/src/docker.rs
printf '%s\n' 'FPSS Stage 0 PASS | admission, secrets, supervisor, lifecycle, dispatch, witness (7/7), vault | docker.rs unchanged'
