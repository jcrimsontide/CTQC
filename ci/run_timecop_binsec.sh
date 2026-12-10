#!/usr/bin/env bash
# Gate 5: Valgrind TIMECOP + BINSEC/Rel + BINSEC/Haunted (Spectre-PHT / Spectre-STL)
# Normative reference: SPEC.md §4 (Linux x86_64 CI environment)
#
# Usage:
#   ci/run_timecop_binsec.sh [--valgrind-only] [--portable-scalar]
set -euo pipefail

VALGRIND_ONLY=0
PORTABLE_SCALAR=0

for arg in "$@"; do
    case "${arg}" in
        --valgrind-only)
            VALGRIND_ONLY=1
            ;;
        --portable-scalar)
            PORTABLE_SCALAR=1
            ;;
        -h|--help)
            echo "Usage: $0 [--valgrind-only] [--portable-scalar]"
            exit 0
            ;;
        *)
            echo "[gate5] ERROR: unknown argument: ${arg}" >&2
            echo "Usage: $0 [--valgrind-only] [--portable-scalar]" >&2
            exit 2
            ;;
    esac
done

TARGET_DIR="${CARGO_TARGET_DIR:-target}"
HARNESS_SRC="ci/timecop_harness.c"
HARNESS_BIN="${TARGET_DIR}/release/ctai-timecop-harness"
FFI_LIB="${TARGET_DIR}/release/libctai_ffi.a"
BINSEC_INI="ci/binsec_ct.ini"

CARGO_BUILD_ARGS=(build --release -p ctai-ffi --locked)
if [[ "${PORTABLE_SCALAR}" -eq 1 ]]; then
    export RUSTFLAGS='--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"'
    CARGO_BUILD_ARGS+=(--features portable-scalar)
    echo "[gate5] Building portable-scalar release C FFI static library (libctai_ffi.a)..."
else
    echo "[gate5] Building release C FFI static library (libctai_ffi.a)..."
fi

cargo "${CARGO_BUILD_ARGS[@]}"

if ! command -v gcc >/dev/null 2>&1; then
    echo "[gate5] ERROR: gcc not installed (required to build TIMECOP/BINSEC C harness)" >&2
    exit 1
fi

echo "[gate5] Compiling tainted C TIMECOP/BINSEC harness (${HARNESS_SRC})..."
gcc -std=c99 -O2 -g -Wall -Wextra -Werror \
    -DCTAI_TIMECOP_VALGRIND \
    -Ibindings/c \
    "${HARNESS_SRC}" \
    "${FFI_LIB}" \
    -lpthread -ldl -lm \
    -o "${HARNESS_BIN}"

if command -v valgrind >/dev/null 2>&1; then
    echo "[gate5] Stage 1/2: Strict zero-suppression Valgrind TIMECOP (--mode=strict-seal)..."
    valgrind --tool=memcheck \
        --error-exitcode=1 \
        --track-origins=yes \
        --undef-value-errors=yes \
        --vex-guest-max-insns=25 \
        "${HARNESS_BIN}" --mode=strict-seal

    OPEN_LOG="$(mktemp)"
    trap 'rm -f "${OPEN_LOG}" "${MULTI_INI:-}"' EXIT

    echo "[gate5] Stage 2/2: Tainted secret-key open/expand/multi/stream TIMECOP (--mode=taint-open)..."
    set +e
    valgrind --tool=memcheck \
        --error-exitcode=99 \
        --track-origins=yes \
        --undef-value-errors=yes \
        --vex-guest-max-insns=25 \
        "${HARNESS_BIN}" --mode=taint-open 2>"${OPEN_LOG}"
    VG_OPEN_RC=$?
    set -e
    if [[ "${VG_OPEN_RC}" -ne 0 && "${VG_OPEN_RC}" -ne 99 ]]; then
        echo "[gate5] ERROR: Harness or Valgrind exited unexpectedly with code ${VG_OPEN_RC}" >&2
        tail -n 40 "${OPEN_LOG}" >&2
        exit 1
    fi

    # Verify the harness itself succeeded and had zero memory/leak errors, and audit EVERY
    # Valgrind error block strictly against the 4 proven public-boundary declassification sites.
    # Any secret-dependent branch or secret-indexed memory access outside those 4 exact
    # boundaries fails immediately with full raw stack traces.
    awk '
        function flush_block() {
            if (kind == "") return
            total++
            ok = 0
            if (kind ~ /^Conditional jump or move depends on uninitialised value/) {
                if (body ~ /sample_matrix_A/ && (top ~ /rej_sample|sample_from_uniform_distribution_next|sample_from_xof/)) {
                    c_mlkem_sample_a++
                    ok = 1
                } else if (body ~ /build_unpacked_public_key/ && top ~ /cond_subtract_3329/) {
                    c_mlkem_pk_unpack++
                    ok = 1
                } else if (top ~ /from_validated_parts/ && top ~ /\(keys\.rs:[0-9]+\)/) {
                    c_pk_digest++
                    ok = 1
                } else if ( \
                    (top ~ /ctai_primitives::declassify_auth_verdict/ && top ~ /\(lib\.rs:[0-9]+\)/) || \
                    (top ~ /aes_gcm_siv::Cipher.*decrypt_inout_detached/) \
                ) {
                    c_auth_verdict++
                    ok = 1
                }
            } else if (kind ~ /^Use of uninitialised value/) {
                if (body ~ /sample_matrix_A/ && body ~ /libcrux_ml_kem::vector::avx2/) {
                    c_mlkem_sample_a++
                    ok = 1
                }
            }
            if (!ok) {
                unexpected++
                print "=== UNEXPECTED VALGRIND TIMECOP FINDING #" unexpected " ===" > "/dev/stderr"
                print raw > "/dev/stderr"
            }
            kind = ""; top = ""; body = ""; raw = ""
        }
        /^==[0-9]+== (definitely|indirectly) lost:/ {
            if ($0 !~ /: 0 bytes in 0 blocks/) {
                leak_err = 1
                print "=== VALGRIND LEAK DETECTED ===" > "/dev/stderr"
                print $0 > "/dev/stderr"
            }
        }
        /^==[0-9]+== ERROR SUMMARY:/ {
            flush_block()
            summary = $0
            next
        }
        /^==[0-9]+== (Conditional jump or move|Use of uninitialised value|Invalid |Mismatched |Syscall param)/ {
            flush_block()
            kind = $0
            sub(/^==[0-9]+== /, "", kind)
            raw = $0
            body = ""
            top = ""
            next
        }
        kind != "" {
            if ($0 ~ /^==[0-9]+== $/ || $0 ~ /^==[0-9]+==$/) {
                flush_block()
                next
            }
            raw = raw "\n" $0
            body = body "\n" $0
            if (top == "" && $0 ~ /at 0x[0-9A-Fa-f]+:/) {
                top = $0
            }
        }
        END {
            flush_block()
            printf "[gate5] taint-open audit: %s\n", (summary != "" ? summary : "(missing summary)")
            printf "[gate5] taint-open public-boundary breakdown (total=%d): mlkem_public_matrix_A=%d, mlkem_public_ek_unpack=%d, ctai_public_ek_digest=%d, final_auth_verdict=%d, unexpected=%d\n", \
                total, c_mlkem_sample_a + 0, c_mlkem_pk_unpack + 0, c_pk_digest + 0, c_auth_verdict + 0, unexpected + 0
            if (summary == "" || leak_err || unexpected > 0) {
                exit 1
            }
        }
    ' "${OPEN_LOG}"
else
    echo "[gate5] ERROR: valgrind not installed (required on Linux CI for TIMECOP)" >&2
    exit 1
fi

if [[ "${VALGRIND_ONLY}" -eq 1 ]]; then
    echo "[gate5] PASS: Valgrind TIMECOP checks succeeded (--valgrind-only)."
    exit 0
fi

if command -v binsec >/dev/null 2>&1; then
    MULTI_INI="$(mktemp)"
    trap 'rm -f "${OPEN_LOG:-}" "${MULTI_INI}"' EXIT
    sed 's/<ctai_binsec_target_open>/<ctai_binsec_target_multi_open>/' "${BINSEC_INI}" > "${MULTI_INI}"

    echo "[gate5] Running BINSEC/Rel constant-time symbolic analysis (ctai_binsec_target_open)..."
    binsec -sse -checkct -isa x86-64 -sse-script "${BINSEC_INI}" "${HARNESS_BIN}"
    echo "[gate5] Running BINSEC/Rel constant-time symbolic analysis (ctai_binsec_target_multi_open)..."
    binsec -sse -checkct -isa x86-64 -sse-script "${MULTI_INI}" "${HARNESS_BIN}"

    if binsec --help 2>&1 | grep -q 'sse-spectre-pht'; then
        echo "[gate5] Running BINSEC/Haunted speculative CT check (Spectre-PHT/STL)..."
        binsec -sse -checkct -sse-spectre-pht -sse-spectre-stl -isa x86-64 -sse-script "${BINSEC_INI}" "${HARNESS_BIN}"
        binsec -sse -checkct -sse-spectre-pht -sse-spectre-stl -isa x86-64 -sse-script "${MULTI_INI}" "${HARNESS_BIN}"
        HAUNTED_STATUS="BINSEC/Haunted (Spectre-PHT/STL) PASSED"
    else
        echo "[gate5] NOTE: installed binsec build does not expose -sse-spectre-pht/-sse-spectre-stl (BINSEC/Haunted speculative CT skipped; only BINSEC/Rel non-speculative CT ran)."
        HAUNTED_STATUS="BINSEC/Haunted SKIPPED (unsupported by installed binsec)"
    fi
else
    echo "[gate5] ERROR: binsec binary not installed in PATH; install BINSEC/Rel in Linux CI image" >&2
    exit 1
fi

echo "[gate5] PASS: Valgrind TIMECOP + BINSEC/Rel checks succeeded (${HAUNTED_STATUS})."
