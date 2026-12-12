#!/usr/bin/env bash
# Gate 5: Reproducible Linux Docker runner for Valgrind TIMECOP.
#
# Mounts the repository read-only at /work so host build artifacts (target/)
# are never modified, compiles libctai_ffi.a into /tmp/ctai-linux-target inside
# the container (both default and portable-scalar pure-scalar builds), and runs
# ci/run_timecop_binsec.sh --valgrind-only for each profile.
#
# Environment overrides:
#   CTAI_TIMECOP_IMAGE  Base Ubuntu/Debian image (default: ubuntu:24.04)
#   CTAI_RUST_VERSION   Rust toolchain channel   (default: 1.100.1)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BASE_IMAGE="${CTAI_TIMECOP_IMAGE:-ubuntu:24.04}"
RUST_VERSION="${CTAI_RUST_VERSION:-1.100.1}"

echo "[gate5-docker] Running Valgrind TIMECOP in ${BASE_IMAGE} (Rust ${RUST_VERSION})..."

MSYS_NO_PATHCONV=1 docker run --rm \
    -v "${REPO_ROOT}:/work:ro" \
    -e "CTAI_RUST_VERSION=${RUST_VERSION}" \
    -e "DEBIAN_FRONTEND=noninteractive" \
    "${BASE_IMAGE}" \
    bash -euo pipefail -c '
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends \
            build-essential \
            ca-certificates \
            curl \
            python3 \
            valgrind >/dev/null

        for attempt in 1 2 3 4 5; do
            if curl --proto "=https" --tlsv1.2 -sSf --retry 5 --retry-delay 2 \
                https://sh.rustup.rs -o /tmp/rustup-init.sh \
                && sh /tmp/rustup-init.sh -y --profile minimal --default-toolchain "${CTAI_RUST_VERSION}" >/dev/null; then
                break
            fi
            if [ "${attempt}" -eq 5 ]; then
                echo "[gate5-docker] ERROR: failed to install Rust ${CTAI_RUST_VERSION} after 5 attempts" >&2
                exit 1
            fi
            echo "[gate5-docker] rustup install attempt ${attempt} failed; retrying..." >&2
            sleep 3
        done
        export PATH="/root/.cargo/bin:${PATH}"
        export RUSTUP_TOOLCHAIN="${CTAI_RUST_VERSION}"

        cd /work

        echo "=== [gate5-docker] Profile 1/2: default release build ==="
        CARGO_TARGET_DIR=/tmp/ctai-linux-target/default \
            bash ci/run_timecop_binsec.sh --valgrind-only

        echo "=== [gate5-docker] Profile 2/2: portable-scalar (RustCrypto soft) release build ==="
        CARGO_TARGET_DIR=/tmp/ctai-linux-target/portable-scalar \
            bash ci/run_timecop_binsec.sh --valgrind-only --portable-scalar

        echo "[gate5-docker] PASS: Both default and portable-scalar Valgrind TIMECOP profiles succeeded."
    '
