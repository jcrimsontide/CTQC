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

    if ! command -v python3 >/dev/null 2>&1; then
        echo "[gate5] ERROR: python3 not installed (required to audit Valgrind XML output)" >&2
        exit 1
    fi

    OPEN_XML="$(mktemp)"
    OPEN_STDERR="$(mktemp)"
    trap 'rm -f "${OPEN_XML:-}" "${OPEN_STDERR:-}" "${MULTI_INI:-}"' EXIT

    echo "[gate5] Stage 2/2: Tainted secret-key open/expand/multi/stream TIMECOP (--mode=taint-open)..."
    set +e
    valgrind --tool=memcheck \
        --error-exitcode=99 \
        --track-origins=yes \
        --undef-value-errors=yes \
        --leak-check=full \
        --show-leak-kinds=definite,indirect \
        --vex-guest-max-insns=25 \
        --xml=yes \
        --xml-file="${OPEN_XML}" \
        "${HARNESS_BIN}" --mode=taint-open 2>"${OPEN_STDERR}"
    VG_OPEN_RC=$?
    set -e
    if [[ "${VG_OPEN_RC}" -ne 0 && "${VG_OPEN_RC}" -ne 99 ]]; then
        echo "[gate5] ERROR: Harness or Valgrind exited unexpectedly with code ${VG_OPEN_RC}" >&2
        tail -n 40 "${OPEN_STDERR}" >&2
        exit 1
    fi

    # Strictly parse Valgrind XML output and audit EVERY <error> node regardless of <kind>.
    # Rejects truncated/crashed runs, memory leaks, memory safety errors (Overlap, FishyValue,
    # InvalidRead/Write, SyscallParam, Leak_*), and any UninitCondition/UninitValue outside the
    # 4 audited public-boundary declassification sites.
    python3 - "${OPEN_XML}" <<'PY'
import re
import sys
import xml.etree.ElementTree as ET


def file_matches(file_text: str, basename: str) -> bool:
    return (
        file_text == basename
        or file_text.endswith("/" + basename)
        or file_text.endswith("\\" + basename)
    )


def classify_error(err: ET.Element):
    kind = (err.findtext("kind") or "").strip()
    if kind not in ("UninitCondition", "UninitValue"):
        return None

    # Inspect ONLY the primary stack trace (first <stack> child); ignore --track-origins stack.
    primary_stack = err.find("stack")
    if primary_stack is None:
        return None
    frames = [
        ((frame.findtext("fn") or "").strip(), (frame.findtext("file") or "").strip())
        for frame in primary_stack.findall("frame")
    ]
    if not frames:
        return None

    top_fn, top_file = frames[0]
    all_fns = "\n".join(fn for fn, _ in frames)

    # 1. Final constant-time auth verdict declassification site
    if kind == "UninitCondition" and (
        "ctai_primitives::declassify_auth_verdict" in top_fn
        and file_matches(top_file, "lib.rs")
    ):
        return "final_auth_verdict"

    # 2. Public ML-KEM matrix A sampling from public seed rho
    if "sample_matrix_A" in all_fns:
        if kind == "UninitCondition" and (
            re.search(
                r"rej_sample|sample_from_uniform_distribution_next|sample_from_xof",
                top_fn,
            )
            or "libcrux_ml_kem::vector" in top_fn
        ):
            return "mlkem_public_matrix_A"
        if kind == "UninitValue" and (
            "libcrux_ml_kem::vector" in all_fns
            or re.search(
                r"rej_sample|sample_from_uniform_distribution_next|sample_from_xof",
                top_fn,
            )
        ):
            return "mlkem_public_matrix_A"

    # 3. Public ML-KEM encapsulation key unpack inside expanded decapsulation key
    if (
        kind == "UninitCondition"
        and "build_unpacked_public_key" in all_fns
        and "cond_subtract_3329" in top_fn
    ):
        return "mlkem_public_ek_unpack"

    # 4. Public encapsulation key self-digest validation / AES-GCM-SIV final auth verdict
    if kind == "UninitCondition":
        if "from_validated_parts" in top_fn and file_matches(top_file, "keys.rs"):
            return "ctai_public_ek_digest"
        if re.search(r"aes_gcm_siv::Cipher.*decrypt_inout_detached", top_fn):
            return "final_auth_verdict"

    return None


xml_path = sys.argv[1]
try:
    tree = ET.parse(xml_path)
except Exception as exc:
    print(f"[gate5] ERROR: Failed to parse Valgrind XML output ({xml_path}): {exc}", file=sys.stderr)
    sys.exit(1)

root = tree.getroot()
if root.tag != "valgrindoutput":
    print(f"[gate5] ERROR: Unexpected Valgrind XML root tag: {root.tag!r}", file=sys.stderr)
    sys.exit(1)

states = [(s.findtext("state") or "").strip() for s in root.findall("status")]
if "RUNNING" not in states or "FINISHED" not in states:
    print(
        f"[gate5] ERROR: Valgrind XML run incomplete or crashed (status states={states!r})",
        file=sys.stderr,
    )
    sys.exit(1)

fatal_signals = root.findall("fatal_signal")
if fatal_signals:
    for sig in fatal_signals:
        print("=== VALGRIND FATAL SIGNAL ===", file=sys.stderr)
        print(ET.tostring(sig, encoding="unicode").strip(), file=sys.stderr)
    sys.exit(1)

counts = {
    "mlkem_public_matrix_A": 0,
    "mlkem_public_ek_unpack": 0,
    "ctai_public_ek_digest": 0,
    "final_auth_verdict": 0,
}
total = 0
unexpected = 0

for err in root.findall("error"):
    total += 1
    bucket = classify_error(err)
    if bucket is not None:
        counts[bucket] += 1
    else:
        unexpected += 1
        kind = (err.findtext("kind") or "<missing>").strip()
        print(
            f"=== UNEXPECTED VALGRIND TIMECOP FINDING #{unexpected} (kind={kind}) ===",
            file=sys.stderr,
        )
        print(ET.tostring(err, encoding="unicode").strip(), file=sys.stderr)

print(
    f"[gate5] taint-open XML audit: status=RUNNING->FINISHED, total={total}, "
    f"mlkem_public_matrix_A={counts['mlkem_public_matrix_A']}, "
    f"mlkem_public_ek_unpack={counts['mlkem_public_ek_unpack']}, "
    f"ctai_public_ek_digest={counts['ctai_public_ek_digest']}, "
    f"final_auth_verdict={counts['final_auth_verdict']}, "
    f"unexpected={unexpected}"
)
if unexpected > 0:
    sys.exit(1)
PY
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
    trap 'rm -f "${OPEN_XML:-}" "${OPEN_STDERR:-}" "${MULTI_INI}"' EXIT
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
