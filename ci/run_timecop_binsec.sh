#!/usr/bin/env bash
# Gate 5: Valgrind TIMECOP + BINSEC/Rel + BINSEC/Haunted (Spectre-PHT / Spectre-STL)
# Normative reference: SPEC.md §4 (Linux x86_64 CI environment)
set -euo pipefail

HARNESS_SRC="ci/timecop_harness.c"
HARNESS_BIN="target/release/ctai-timecop-harness"
BINSEC_INI="ci/binsec_ct.ini"

echo "[gate5] Building release C FFI static library (libctai_ffi.a)..."
cargo build --release -p ctai-ffi --locked

if ! command -v gcc >/dev/null 2>&1; then
    echo "[gate5] ERROR: gcc not installed (required to build TIMECOP/BINSEC C harness)" >&2
    exit 1
fi

echo "[gate5] Compiling tainted C TIMECOP/BINSEC harness (${HARNESS_SRC})..."
gcc -std=c99 -O2 -g -Wall -Wextra -Werror \
    -DCTAI_TIMECOP_VALGRIND \
    -Ibindings/c \
    "${HARNESS_SRC}" \
    target/release/libctai_ffi.a \
    -lpthread -ldl -lm \
    -o "${HARNESS_BIN}"

if command -v valgrind >/dev/null 2>&1; then
    echo "[gate5] Running Valgrind TIMECOP / Memcheck undefined-branch & secret-addressing check..."
    valgrind --tool=memcheck \
        --error-exitcode=1 \
        --track-origins=yes \
        --undef-value-errors=yes \
        "${HARNESS_BIN}"
else
    echo "[gate5] ERROR: valgrind not installed (required on Linux CI for TIMECOP)" >&2
    exit 1
fi

if command -v binsec >/dev/null 2>&1; then
    MULTI_INI="$(mktemp)"
    trap 'rm -f "${MULTI_INI}"' EXIT
    sed 's/<ctai_binsec_target_open>/<ctai_binsec_target_multi_open>/' "${BINSEC_INI}" > "${MULTI_INI}"

    echo "[gate5] Running BINSEC/Rel constant-time symbolic analysis (ctai_binsec_target_open)..."
    binsec -sse -checkct -isa x86-64 -sse-script "${BINSEC_INI}" "${HARNESS_BIN}"
    echo "[gate5] Running BINSEC/Rel constant-time symbolic analysis (ctai_binsec_target_multi_open)..."
    binsec -sse -checkct -isa x86-64 -sse-script "${MULTI_INI}" "${HARNESS_BIN}"

    echo "[gate5] Running BINSEC/Haunted speculative CT check (Spectre-PHT/STL)..."
    binsec -sse -checkct -sse-spectre-pht -sse-spectre-stl -isa x86-64 -sse-script "${BINSEC_INI}" "${HARNESS_BIN}"
    binsec -sse -checkct -sse-spectre-pht -sse-spectre-stl -isa x86-64 -sse-script "${MULTI_INI}" "${HARNESS_BIN}"
else
    echo "[gate5] ERROR: binsec binary not installed in PATH; install BINSEC/Rel + BINSEC/Haunted in Linux CI image" >&2
    exit 1
fi

echo "[gate5] PASS: Valgrind TIMECOP + BINSEC/Rel + BINSEC/Haunted checks succeeded."
