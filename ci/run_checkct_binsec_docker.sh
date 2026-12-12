#!/usr/bin/env bash
# Gate 5: Reproducible Linux Docker runner for BINSEC symbolic constant-time verification
# using Ledger Donjon `cargo-checkct` (Rust ELF symbolic taint-tracking) and
# `BINSEC/Rel` (+ capability-gated `BINSEC/Haunted` Spectre-PHT/STL when supported by
# the installed `binsec` build) over `ci/binsec_ct.ini`.
#
# Architecture:
#   - Mounts the repository read-only at /work so host build artifacts (target/) are never
#     modified.
#   - Uses prebuilt `binsec/binsec:latest` by default (skipping slow OCaml/Bitwuzla opam
#     compilation when `binsec` is already installed, while preserving an opam fallback for
#     custom images such as `CTAI_CHECKCT_IMAGE=ubuntu:24.04`).
#   - Scaffolds ephemeral `#![no_std]` + `alloc` `cargo-checkct` verification workspaces under
#     `/tmp/ctai-checkct-ws` against `/work/crates/{ctai-primitives,ctai-aead,ctai-combiners}`
#     using 11 `#[checkct]` entrypoints with `PrivateRng` (symbolic secret taint), `PublicRng`
#     (public inputs), `edition = "2024"`, pinned `1.100.1` + `rust-src` (`RUSTC_BOOTSTRAP=1`),
#     and a freestanding constant-time bump allocator whose `ALLOC_OFFSET` lives in `.data`
#     (non-zero initial offset `64`) so BINSEC loads the bump pointer concretely.
#   - Also executes direct `binsec -sse -checkct` checks against `ci/binsec_ct.ini`
#     (`ctai_binsec_target_open`, `ctai_binsec_target_multi_open`), gating optional
#     Spectre-PHT/STL (`-sse-spectre-pht -sse-spectre-stl`) behind a live `binsec --help`
#     capability probe so mainline `binsec` runs cleanly with honest reporting.
#   - Optionally hands off to `ci/run_timecop_docker.sh` (`--with-timecop`) for dynamic
#     Valgrind TIMECOP validation across default and `portable-scalar` profiles.
#
# Usage:
#   ci/run_checkct_binsec_docker.sh [OPTIONS]
#
# Options:
#   --suite <primitives|aead|combiners|checkct|binsec-ini|all>
#                        Select verification suite(s) (`checkct` = all 11 cargo-checkct targets;
#                        default: all)
#   --portable-scalar    Build with `--features portable-scalar` and RustCrypto `soft` rustflags
#   --with-timecop       Chain `ci/run_timecop_docker.sh` after BINSEC verification passes
#   --dry-run            Print resolved Docker command, pinned versions, and harness plan without running
#   --syntax-check       Validate shell syntax (`bash -n`) and companion Gate 5 scripts, then exit
#   -h, --help           Show this help message
#
# Environment overrides:
#   CTAI_CHECKCT_IMAGE    Base Linux container image (default: binsec/binsec:latest)
#   CTAI_RUST_VERSION     Pinned Rust toolchain      (default: 1.100.1)
#   CTAI_BINSEC_VERSION   Minimum/pinned BINSEC ver  (default: 0.11.0; used on opam fallback)
#   CTAI_CHECKCT_GIT      cargo-checkct git URL      (default: https://github.com/Ledger-Donjon/cargo-checkct)
#   CTAI_CHECKCT_REV      Pinned cargo-checkct SHA   (default: 85271e5ce9eab9ba895c62c8b5d4129810a635a0)
#   CTAI_CHECKCT_ARCH     Target triple in config    (default: x86_64-unknown-linux-gnu)
#   CTAI_CHECKCT_TIMEOUT  Per-entrypoint timeout (s) (default: 600)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BASE_IMAGE="${CTAI_CHECKCT_IMAGE:-binsec/binsec:latest}"
RUST_VERSION="${CTAI_RUST_VERSION:-1.100.1}"
BINSEC_VERSION="${CTAI_BINSEC_VERSION:-0.11.0}"
CHECKCT_GIT="${CTAI_CHECKCT_GIT:-https://github.com/Ledger-Donjon/cargo-checkct}"
CHECKCT_REV="${CTAI_CHECKCT_REV:-85271e5ce9eab9ba895c62c8b5d4129810a635a0}"
CHECKCT_ARCH="${CTAI_CHECKCT_ARCH:-x86_64-unknown-linux-gnu}"
CHECKCT_TIMEOUT="${CTAI_CHECKCT_TIMEOUT:-600}"

SUITE="all"
PORTABLE_SCALAR=0
WITH_TIMECOP=0
DRY_RUN=0
SYNTAX_CHECK=0

usage() {
    cat <<'EOF'
Usage: ci/run_checkct_binsec_docker.sh [OPTIONS]

Reproducible Linux Docker Gate 5 symbolic CT runner (Ledger Donjon `cargo-checkct` +
`BINSEC/Rel` + capability-gated `BINSEC/Haunted`) with optional `ci/run_timecop_docker.sh` handoff.

Options:
  --suite <primitives|aead|combiners|checkct|binsec-ini|all>
                       Symbolic verification target group (`checkct` runs all 11 cargo-checkct
                       targets in one container; default: all)
  --portable-scalar    Enable `portable-scalar` feature + RustCrypto `soft` rustflags
  --with-timecop       Chain `ci/run_timecop_docker.sh` (Valgrind TIMECOP) after BINSEC passes
  --dry-run            Show resolved toolchain, entrypoints, and Docker plan without executing
  --syntax-check       Verify bash syntax (`bash -n`) and required companion files, then exit
  -h, --help           Display this help text

Environment overrides:
  CTAI_CHECKCT_IMAGE    Base container image (default: binsec/binsec:latest; ubuntu:24.04 uses opam)
  CTAI_RUST_VERSION     Pinned Rust toolchain (default: 1.100.1)
  CTAI_BINSEC_VERSION   BINSEC opam version floor when falling back to opam (default: 0.11.0)
  CTAI_CHECKCT_GIT      cargo-checkct repository URL
  CTAI_CHECKCT_REV      Pinned cargo-checkct commit SHA (default: 85271e5ce9eab9ba895c62c8b5d4129810a635a0)
  CTAI_CHECKCT_ARCH     Target triple configured in checkct/.cargo/config.toml (default: x86_64-unknown-linux-gnu)
  CTAI_CHECKCT_TIMEOUT  BINSEC per-entrypoint timeout in seconds (default: 600)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --suite)
            if [[ $# -lt 2 ]]; then
                echo "[gate5-checkct] ERROR: --suite requires an argument" >&2
                exit 2
            fi
            SUITE="$2"
            shift 2
            ;;
        --suite=*)
            SUITE="${1#*=}"
            shift
            ;;
        --portable-scalar)
            PORTABLE_SCALAR=1
            shift
            ;;
        --with-timecop)
            WITH_TIMECOP=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --syntax-check)
            SYNTAX_CHECK=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[gate5-checkct] ERROR: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "${SUITE}" in
    primitives|aead|combiners|checkct|binsec-ini|all)
        ;;
    *)
        echo "[gate5-checkct] ERROR: invalid --suite '${SUITE}' (expected primitives|aead|combiners|checkct|binsec-ini|all)" >&2
        exit 2
        ;;
esac

if [[ "${SYNTAX_CHECK}" -eq 1 ]]; then
    echo "[gate5-checkct] Checking bash syntax and Gate 5 companion files..."
    bash -n "${BASH_SOURCE[0]}"
    for req in "${SCRIPT_DIR}/run_timecop_docker.sh" "${SCRIPT_DIR}/run_timecop_binsec.sh" "${SCRIPT_DIR}/binsec_ct.ini"; do
        if [[ ! -f "${req}" ]]; then
            echo "[gate5-checkct] ERROR: missing companion file: ${req}" >&2
            exit 1
        fi
    done
    bash -n "${SCRIPT_DIR}/run_timecop_docker.sh"
    bash -n "${SCRIPT_DIR}/run_timecop_binsec.sh"
    echo "[gate5-checkct] PASS: syntax check and companion Gate 5 files verified."
    exit 0
fi

print_plan() {
    cat <<EOF
[gate5-checkct] Reproducible Gate 5 BINSEC / cargo-checkct Plan
  Repo root (ro mount) : ${REPO_ROOT} -> /work:ro
  Container base image : ${BASE_IMAGE}
  Pinned Rust toolchain: ${RUST_VERSION} (+ rust-src, RUSTC_BOOTSTRAP=1)
  BINSEC install mode  : prebuilt in image if present, else opam >=${BINSEC_VERSION} (+ unisim_archisec, bitwuzla-cxx)
  cargo-checkct source : ${CHECKCT_GIT} (pinned rev=${CHECKCT_REV})
  Target architecture  : ${CHECKCT_ARCH} (configured via checkct/.cargo/config.toml)
  Entrypoint timeout   : ${CHECKCT_TIMEOUT}s
  Selected suite(s)    : ${SUITE}
  Portable scalar mode : ${PORTABLE_SCALAR}
  Chain Valgrind TIMECOP (--with-timecop): ${WITH_TIMECOP}

  cargo-checkct #[checkct] Rust ELF Symbolic Taint Targets (11 Entrypoints):
    1. primitives (ctai-primitives, 3 targets):
       - checkct_ct_eq_64b                      (PrivateRng secret[64] vs PublicRng digest[64])
       - checkct_x25519_dh_kem_decap            (PrivateRng sk[32]+rej[32], PublicRng ct[32])
       - checkct_x448_dh_kem_decap              (PrivateRng sk[56]+rej[32], PublicRng ct[56])
    2. aead (ctai-aead, 5 targets — branchless seal & MultiRecip wrap/unwrap_dek_ct;
       open_detached intentional declassify_auth_verdict verified dynamically via Valgrind TIMECOP):
       - checkct_xchacha20_siv_rtc384_seal      (0x0102 AeadSession XChaCha20-SIV + RtC-384)
       - checkct_aes_gcm_siv_rtc384_seal        (0x0201 AeadSession AES-256-GCM-SIV + RtC-384)
       - checkct_dek_wrap_and_unwrap_ct         (0x02 MultiRecip wrap_dek + branchless unwrap_dek_ct)
       - checkct_turbo_sw_mrae_seal_in_place    (0x0113 XChaCha20-TurboSIV + TurboSHAKE256 RtC-384)
       - checkct_aegis256_ctx384_seal_in_place  (0x0114 AEGIS-256 + CTX-384)
    3. combiners (ctai-combiners, 3 targets — isolates combiners/KDFs from ML-KEM public-rho rejection sampling):
       - checkct_sovereign_0102_kem_comb_v1_and_kdf (0x0102 CTAI-KEM-COMB-v1 + envelope/MultiRecip KDFs)
       - checkct_xwing_combiner_and_kdf         (0x0201 X-Wing combiner + envelope/MultiRecip KDFs)
       - checkct_kem_comb_v2_triple_hybrid      (CTAI-KEM-COMB-v2 rate-aligned triple-hybrid combiner)
    4. binsec-ini (ci/run_timecop_binsec.sh + ci/binsec_ct.ini):
       - binsec -sse -checkct -isa x86-64 (ctai_binsec_target_open, ctai_binsec_target_multi_open)
       - optional BINSEC/Haunted (-sse-spectre-pht -sse-spectre-stl) gated by live \`binsec --help\` probe
EOF
}

if [[ "${DRY_RUN}" -eq 1 ]]; then
    print_plan
    echo "[gate5-checkct] DRY-RUN: container execution skipped (exit 0)."
    exit 0
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "[gate5-checkct] ERROR: docker CLI not found in PATH." >&2
    exit 1
fi

print_plan
echo "[gate5-checkct] Launching Linux Docker container (${BASE_IMAGE})..."

# Inner container script runs inside `/work` (mounted read-only) with all ephemeral build
# artifacts and generated cargo-checkct driver workspaces isolated under `/tmp/ctai-checkct-*`.
# `--user 0:0` ensures apt-get/rustup succeed even on images whose default USER is non-root
# (such as `binsec/binsec:latest`, which defaults to `opam`).
MSYS_NO_PATHCONV=1 docker run --rm \
    --user 0:0 \
    -e "HOME=/root" \
    -v "${REPO_ROOT}:/work:ro" \
    -e "CTAI_RUST_VERSION=${RUST_VERSION}" \
    -e "CTAI_BINSEC_VERSION=${BINSEC_VERSION}" \
    -e "CTAI_CHECKCT_GIT=${CHECKCT_GIT}" \
    -e "CTAI_CHECKCT_REV=${CHECKCT_REV}" \
    -e "CTAI_CHECKCT_ARCH=${CHECKCT_ARCH}" \
    -e "CTAI_CHECKCT_TIMEOUT=${CHECKCT_TIMEOUT}" \
    -e "CTAI_CHECKCT_SUITE=${SUITE}" \
    -e "CTAI_PORTABLE_SCALAR=${PORTABLE_SCALAR}" \
    -e "DEBIAN_FRONTEND=noninteractive" \
    "${BASE_IMAGE}" \
    bash -euo pipefail -c '
        if command -v binsec >/dev/null 2>&1; then
            echo "[gate5-checkct] Prebuilt BINSEC detected in image; installing lightweight build/runtime deps..."
            apt-get update -qq
            apt-get install -y -qq --no-install-recommends \
                build-essential \
                ca-certificates \
                curl \
                git \
                pkg-config \
                python3 \
                valgrind >/dev/null
        else
            echo "[gate5-checkct] BINSEC not preinstalled; installing opam and compiling BINSEC >=${CTAI_BINSEC_VERSION}..."
            apt-get update -qq
            apt-get install -y -qq --no-install-recommends \
                build-essential \
                bzip2 \
                ca-certificates \
                cmake \
                curl \
                git \
                libgmp-dev \
                libmpfr-dev \
                m4 \
                meson \
                ninja-build \
                opam \
                patch \
                pkg-config \
                python3 \
                unzip \
                valgrind >/dev/null

            opam init -y --bare --disable-sandboxing >/dev/null
            opam switch create ctai-binsec ocaml-base-compiler.5.2.0 -y >/dev/null
            eval "$(opam env --switch=ctai-binsec)"
            opam install -y "binsec>=${CTAI_BINSEC_VERSION}" unisim_archisec bitwuzla-cxx >/dev/null
        fi

        binsec -version || binsec --version

        if binsec --help 2>&1 | grep -q '\''sse-spectre-pht'\''; then
            echo "[gate5-checkct] BINSEC capability probe: Spectre-PHT/STL (BINSEC/Haunted) flags DETECTED."
        else
            echo "[gate5-checkct] BINSEC capability probe: mainline BINSEC/Rel detected (-sse-spectre-pht/-sse-spectre-stl absent; BINSEC/Haunted speculative CT checks will be skipped)."
        fi

        echo "[gate5-checkct] Installing pinned Rust toolchain ${CTAI_RUST_VERSION} (+ rust-src)..."
        for attempt in 1 2 3 4 5; do
            if curl --proto "=https" --tlsv1.2 -sSf --retry 5 --retry-delay 2 \
                https://sh.rustup.rs -o /tmp/rustup-init.sh \
                && sh /tmp/rustup-init.sh -y --profile minimal --default-toolchain "${CTAI_RUST_VERSION}" -c rust-src >/dev/null; then
                break
            fi
            if [[ "${attempt}" -eq 5 ]]; then
                echo "[gate5-checkct] ERROR: failed to install Rust ${CTAI_RUST_VERSION} after 5 attempts" >&2
                exit 1
            fi
            echo "[gate5-checkct] rustup install attempt ${attempt} failed; retrying..." >&2
            sleep 3
        done
        export PATH="/root/.cargo/bin:${PATH}"
        export RUSTUP_TOOLCHAIN="${CTAI_RUST_VERSION}"

        if [[ "${CTAI_PORTABLE_SCALAR}" -eq 1 ]]; then
            CARGO_FEAT_TOML=", features = [\"portable-scalar\"]"
        else
            CARGO_FEAT_TOML=""
        fi

        run_checkct_driver() {
            local driver_name="$1"
            local extra_deps="$2"
            local driver_rs="$3"
            local ws_dir="/tmp/ctai-checkct-ws/${driver_name}"

            echo "=== [gate5-checkct] Building & verifying cargo-checkct target: ${driver_name} ==="
            rm -rf "${ws_dir}"
            mkdir -p "${ws_dir}/src"

            # Create a minimal freestanding stub library so `cargo checkct init -d` discovers a valid package
            cat > "${ws_dir}/Cargo.toml" <<STUB_TOML
[package]
name = "${driver_name}-stub"
version = "0.0.0"
edition = "2024"
publish = false
STUB_TOML
            cat > "${ws_dir}/src/lib.rs" <<'\''STUB_RS'\''
#![no_std]
STUB_RS

            cargo checkct init -d "${ws_dir}"

            # Override cargo-checkct default nightly toolchain pin so it uses our exact pinned
            # workspace Rust toolchain + rust-src (with RUSTC_BOOTSTRAP=1 for build-std).
            cat > "${ws_dir}/checkct/rust-toolchain.toml" <<TC_EOF
[toolchain]
channel = "${CTAI_RUST_VERSION}"
profile = "minimal"
components = ["rust-src"]
TC_EOF

            # Configure target triple, build-std with `alloc`, and optional portable-scalar rustflags.
            # Note: `cargo checkct run` intentionally ignores env RUSTFLAGS and reads config.toml.
            if [[ "${CTAI_CHECKCT_ARCH}" == "x86_64-unknown-linux-gnu" ]]; then
                if [[ "${CTAI_PORTABLE_SCALAR}" -eq 1 ]]; then
                    TARGET_RUSTFLAGS='\''["-C", "linker=rust-lld", "-C", "linker-flavor=ld.lld", "-C", "relocation-model=static", "--cfg", "aes_backend=\"soft\"", "--cfg", "chacha20_backend=\"soft\"", "--cfg", "polyval_backend=\"soft\"", "--cfg", "keccak_backend=\"soft\""]'\''
                else
                    TARGET_RUSTFLAGS='\''["-C", "linker=rust-lld", "-C", "linker-flavor=ld.lld", "-C", "relocation-model=static"]'\''
                fi
            else
                if [[ "${CTAI_PORTABLE_SCALAR}" -eq 1 ]]; then
                    TARGET_RUSTFLAGS='\''["--cfg", "aes_backend=\"soft\"", "--cfg", "chacha20_backend=\"soft\"", "--cfg", "polyval_backend=\"soft\"", "--cfg", "keccak_backend=\"soft\""]'\''
                else
                    TARGET_RUSTFLAGS='\''[]'\''
                fi
            fi

            cat > "${ws_dir}/checkct/.cargo/config.toml" <<CFG_EOF
[build]
target = ["${CTAI_CHECKCT_ARCH}"]

[target.${CTAI_CHECKCT_ARCH}]
rustflags = ${TARGET_RUSTFLAGS}

[unstable]
build-std = ["core", "alloc", "panic_abort"]
build-std-features = ["compiler-builtins-mem"]
CFG_EOF

            # Ensure edition = "2024", rand_core support, and CTQC path dependencies on driver manifest
            cat > "${ws_dir}/checkct/driver/Cargo.toml" <<DRIVER_TOML
[package]
name = "driver"
version = "0.0.0"
publish = false
edition = "2024"

[dependencies]
checkct_macros = { path = "../checkct_macros" }
rand_core = "0.10"
rand_core_09 = { package = "rand_core", version = "0.9" }
rand_core_06 = { package = "rand_core", version = "0.6" }
${extra_deps}
DRIVER_TOML

            # Install freestanding deterministic constant-time bump #[global_allocator] for `#![no_std]` + `alloc`.
            # Crucially, initialize `ALLOC_OFFSET` to a non-zero value (`64`) so LLVM places it in `.data`
            # (concrete in BINSEC) rather than `.bss` (unconstrained symbolic in BINSEC).
            cat > "${ws_dir}/checkct/driver/src/main.rs" <<'\''MAIN_RS'\''
#![no_std]
#![no_main]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

mod driver;
mod rng;

const ARENA_BYTES: usize = 4 * 1024 * 1024;

#[repr(align(64))]
struct Arena(UnsafeCell<[u8; ARENA_BYTES]>);

// Single-threaded freestanding ELF analyzed symbolically by BINSEC.
unsafe impl Sync for Arena {}

static ALLOC_OFFSET: AtomicUsize = AtomicUsize::new(64);
static ALLOC_ARENA: Arena = Arena(UnsafeCell::new([0u8; ARENA_BYTES]));

struct ConstantTimeBumpAlloc;

unsafe impl GlobalAlloc for ConstantTimeBumpAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align_mask = layout.align().saturating_sub(1);
        let size = layout.size();
        let cur = ALLOC_OFFSET.load(Ordering::Relaxed);
        let aligned = match cur.checked_add(align_mask) {
            Some(v) => v & !align_mask,
            None => return null_mut(),
        };
        let next = match aligned.checked_add(size) {
            Some(v) if v <= ARENA_BYTES => v,
            _ => return null_mut(),
        };
        ALLOC_OFFSET.store(next, Ordering::Relaxed);
        unsafe { (ALLOC_ARENA.0.get() as *mut u8).add(aligned) }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static ALLOC: ConstantTimeBumpAlloc = ConstantTimeBumpAlloc;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    panic!()
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    __checkct_panic()
}

/// The analysis of a path stops when it reaches this function.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn __checkct_panic() -> ! {
    loop {}
}
MAIN_RS

            # Write explicit #[checkct] taint-annotated verification harness
            cat > "${ws_dir}/checkct/driver/src/driver.rs" <<DRIVER_EOF
${driver_rs}
DRIVER_EOF

            (
                cd "${ws_dir}"
                env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
                    RUSTC_BOOTSTRAP=1 \
                    CARGO_TARGET_DIR="/tmp/ctai-checkct-target/${driver_name}" \
                    cargo checkct run -d "${ws_dir}" \
                        --timeout "${CTAI_CHECKCT_TIMEOUT}" \
                        --checks control-flow,memory-access,dividend,divisor
            )
        }

        if [[ "${CTAI_CHECKCT_SUITE}" != "binsec-ini" ]]; then
            echo "[gate5-checkct] Installing Ledger Donjon cargo-checkct (${CTAI_CHECKCT_GIT} @ ${CTAI_CHECKCT_REV})..."
            # Never leak host/target RUSTFLAGS into `cargo install`
            if [[ "${CTAI_CHECKCT_REV}" =~ ^[0-9a-fA-F]{7,40}$ ]]; then
                env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
                    cargo install --locked --git "${CTAI_CHECKCT_GIT}" --rev "${CTAI_CHECKCT_REV}" cargo-checkct
            else
                env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
                    cargo install --locked --git "${CTAI_CHECKCT_GIT}" --branch "${CTAI_CHECKCT_REV}" cargo-checkct
            fi
        fi

        if [[ "${CTAI_CHECKCT_SUITE}" == "all" || "${CTAI_CHECKCT_SUITE}" == "checkct" || "${CTAI_CHECKCT_SUITE}" == "primitives" ]]; then
            PRIMITIVES_DEPS=$(cat <<EOF
ctai-primitives = { path = "/work/crates/ctai-primitives", default-features = false${CARGO_FEAT_TOML} }
EOF
)
            PRIMITIVES_DRIVER=$(cat <<'\''EOF'\''
use checkct_macros::checkct;
use crate::rng::{PrivateRng, PublicRng};
use ctai_primitives::ct_eq;
use ctai_primitives::kem::dh_kem::{X25519DhKem, X448DhKem};

#[checkct]
pub fn checkct_ct_eq_64b() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();

    let mut secret_digest = [0u8; 64];
    let mut public_digest = [0u8; 64];
    secret_rng.fill_bytes(&mut secret_digest);
    public_rng.fill_bytes(&mut public_digest);

    core::hint::black_box(ct_eq(&secret_digest, &public_digest));
}

#[checkct]
pub fn checkct_x25519_dh_kem_decap() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();

    let mut sk = [0u8; 32];
    let mut rej_seed = [0u8; 32];
    let mut ct = [0u8; 32];
    secret_rng.fill_bytes(&mut sk);
    secret_rng.fill_bytes(&mut rej_seed);
    public_rng.fill_bytes(&mut ct);

    core::hint::black_box(X25519DhKem::decapsulate(&sk, &rej_seed, &ct));
}

#[checkct]
pub fn checkct_x448_dh_kem_decap() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();

    let mut sk = [0u8; 56];
    let mut rej_seed = [0u8; 32];
    let mut ct = [0u8; 56];
    secret_rng.fill_bytes(&mut sk);
    secret_rng.fill_bytes(&mut rej_seed);
    public_rng.fill_bytes(&mut ct);

    core::hint::black_box(X448DhKem::decapsulate(&sk, &rej_seed, &ct));
}
EOF
)
            run_checkct_driver "ctai-primitives" "${PRIMITIVES_DEPS}" "${PRIMITIVES_DRIVER}"
        fi

        if [[ "${CTAI_CHECKCT_SUITE}" == "all" || "${CTAI_CHECKCT_SUITE}" == "checkct" || "${CTAI_CHECKCT_SUITE}" == "aead" ]]; then
            AEAD_DEPS=$(cat <<EOF
ctai-primitives = { path = "/work/crates/ctai-primitives", default-features = false${CARGO_FEAT_TOML} }
ctai-aead = { path = "/work/crates/ctai-aead", default-features = false${CARGO_FEAT_TOML} }
EOF
)
            AEAD_DRIVER=$(cat <<'\''EOF'\''
use checkct_macros::checkct;
use crate::rng::{PrivateRng, PublicRng};
use ctai_aead::{AeadSession, unwrap_dek_ct, wrap_dek};
use ctai_primitives::{
    CtaiInteropXWing, CtaiSovereignMaxFrodo, CtaiSovereignStreamAegis, CtaiSovereignTurboSwMrae,
    Suite,
};

#[checkct]
pub fn checkct_xchacha20_siv_rtc384_seal() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();
    let mut key = [0u8; 32];
    let mut pt = [0u8; 64];
    let mut nonce = [0u8; 24];
    let mut aad = [0u8; 32];
    secret_rng.fill_bytes(&mut key);
    secret_rng.fill_bytes(&mut pt);
    public_rng.fill_bytes(&mut nonce);
    public_rng.fill_bytes(&mut aad);

    if let Ok(session) = AeadSession::<CtaiSovereignMaxFrodo>::new(&key) {
        let _ = core::hint::black_box(session.seal_detached(&nonce, &aad, &pt));
    }
}

#[checkct]
pub fn checkct_aes_gcm_siv_rtc384_seal() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();
    let mut key = [0u8; 32];
    let mut pt = [0u8; 64];
    let mut nonce = [0u8; 12];
    let mut aad = [0u8; 32];
    secret_rng.fill_bytes(&mut key);
    secret_rng.fill_bytes(&mut pt);
    public_rng.fill_bytes(&mut nonce);
    public_rng.fill_bytes(&mut aad);

    if let Ok(session) = AeadSession::<CtaiInteropXWing>::new(&key) {
        let _ = core::hint::black_box(session.seal_detached(&nonce, &aad, &pt));
    }
}

#[checkct]
pub fn checkct_dek_wrap_and_unwrap_ct() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();
    let mut kek = [0u8; 32];
    let mut dek = [0u8; 32];
    let mut hdr_dig = [0u8; 64];
    let mut pk_dig = [0u8; 64];
    let mut nonce = [0u8; 24];
    let mut wrapped = [0u8; 56];
    secret_rng.fill_bytes(&mut kek);
    secret_rng.fill_bytes(&mut dek);
    public_rng.fill_bytes(&mut hdr_dig);
    public_rng.fill_bytes(&mut pk_dig);
    public_rng.fill_bytes(&mut nonce);
    public_rng.fill_bytes(&mut wrapped);

    let _ = core::hint::black_box(wrap_dek::<CtaiSovereignMaxFrodo>(
        &kek, &hdr_dig, &pk_dig, &nonce, &dek,
    ));
    let _ = core::hint::black_box(unwrap_dek_ct::<CtaiSovereignMaxFrodo>(
        &kek, &hdr_dig, &pk_dig, &nonce, &wrapped,
    ));
}

#[checkct]
pub fn checkct_turbo_sw_mrae_seal_in_place() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();
    let mut key = [0u8; 32];
    let mut buf = [0u8; 64];
    let mut nonce = [0u8; 24];
    let mut aad = [0u8; 32];
    let mut tag = [0u8; CtaiSovereignTurboSwMrae::WIRE_TAG_BYTES];
    secret_rng.fill_bytes(&mut key);
    secret_rng.fill_bytes(&mut buf);
    public_rng.fill_bytes(&mut nonce);
    public_rng.fill_bytes(&mut aad);

    if let Ok(session) = AeadSession::<CtaiSovereignTurboSwMrae>::new(&key) {
        let _ = core::hint::black_box(
            session.seal_in_place_detached(&nonce, &aad, &mut buf, &mut tag),
        );
        core::hint::black_box(&tag);
    }
}

#[checkct]
pub fn checkct_aegis256_ctx384_seal_in_place() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();
    let mut key = [0u8; 32];
    let mut buf = [0u8; 64];
    let mut nonce = [0u8; 32];
    let mut aad = [0u8; 32];
    let mut tag = [0u8; CtaiSovereignStreamAegis::WIRE_TAG_BYTES];
    secret_rng.fill_bytes(&mut key);
    secret_rng.fill_bytes(&mut buf);
    public_rng.fill_bytes(&mut nonce);
    public_rng.fill_bytes(&mut aad);

    if let Ok(session) = AeadSession::<CtaiSovereignStreamAegis>::new(&key) {
        let _ = core::hint::black_box(
            session.seal_in_place_detached(&nonce, &aad, &mut buf, &mut tag),
        );
        core::hint::black_box(&tag);
    }
}
EOF
)
            run_checkct_driver "ctai-aead" "${AEAD_DEPS}" "${AEAD_DRIVER}"
        fi

        if [[ "${CTAI_CHECKCT_SUITE}" == "all" || "${CTAI_CHECKCT_SUITE}" == "checkct" || "${CTAI_CHECKCT_SUITE}" == "combiners" ]]; then
            COMBINERS_DEPS=$(cat <<EOF
ctai-primitives = { path = "/work/crates/ctai-primitives", default-features = false${CARGO_FEAT_TOML} }
ctai-combiners = { path = "/work/crates/ctai-combiners", default-features = false${CARGO_FEAT_TOML} }
zeroize = { version = "1.9", default-features = false, features = ["alloc"] }
EOF
)
            COMBINERS_DRIVER=$(cat <<'\''EOF'\''
use alloc::vec::Vec;
use checkct_macros::checkct;
use zeroize::Zeroizing;
use crate::rng::{PrivateRng, PublicRng};
use ctai_combiners::{
    SplitKemCustody, combine_kem_v2, decapsulate_split_custody, derive_envelope_root_key,
    derive_multirecip_kek, parse_encapsulation_key,
};
use ctai_primitives::{
    AlgId, CtaiError, CtaiInteropXWing, CtaiSovereignMaxFrodo, EncapsulationKey, Suite, SuiteId,
};

struct SymbolicXWingCustody {
    ek: EncapsulationKey<CtaiInteropXWing>,
    ss_x: [u8; 32],
    ss_m: [u8; 32],
}

impl SplitKemCustody<CtaiInteropXWing> for SymbolicXWingCustody {
    fn key_epoch(&self) -> u32 {
        1
    }

    fn encapsulation_key(&self) -> &EncapsulationKey<CtaiInteropXWing> {
        &self.ek
    }

    fn decapsulate_component(
        &self,
        alg: AlgId,
        _ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        match alg {
            AlgId::X25519 => Ok(Zeroizing::new(self.ss_x.to_vec())),
            AlgId::MlKem768 => Ok(Zeroizing::new(self.ss_m.to_vec())),
            _ => Err(CtaiError::PolicyViolation),
        }
    }
}

struct SymbolicSovereignFrodoCustody {
    ek: EncapsulationKey<CtaiSovereignMaxFrodo>,
    ss_x448: [u8; 56],
    ss_mlkem: [u8; 32],
    ss_frodo: [u8; 32],
}

impl SplitKemCustody<CtaiSovereignMaxFrodo> for SymbolicSovereignFrodoCustody {
    fn key_epoch(&self) -> u32 {
        1
    }

    fn encapsulation_key(&self) -> &EncapsulationKey<CtaiSovereignMaxFrodo> {
        &self.ek
    }

    fn decapsulate_component(
        &self,
        alg: AlgId,
        _ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        match alg {
            AlgId::X448 => Ok(Zeroizing::new(self.ss_x448.to_vec())),
            AlgId::MlKem1024 => Ok(Zeroizing::new(self.ss_mlkem.to_vec())),
            AlgId::FrodoKem1344Shake => Ok(Zeroizing::new(self.ss_frodo.to_vec())),
            _ => Err(CtaiError::PolicyViolation),
        }
    }
}

fn build_public_xwing_ek_and_ct(
    public_rng: &mut PublicRng,
) -> (EncapsulationKey<CtaiInteropXWing>, [u8; 1134]) {
    let mut ek_wire = Vec::with_capacity(6 + 6 + 32 + 6 + 1184);
    ek_wire.extend_from_slice(&CtaiInteropXWing::ID.to_be_bytes());
    ek_wire.extend_from_slice(&1u32.to_be_bytes());
    ek_wire.extend_from_slice(&AlgId::X25519.to_be_bytes());
    ek_wire.extend_from_slice(&32u32.to_be_bytes());
    let mut x_pk = [0u8; 32];
    public_rng.fill_bytes(&mut x_pk);
    ek_wire.extend_from_slice(&x_pk);
    ek_wire.extend_from_slice(&AlgId::MlKem768.to_be_bytes());
    ek_wire.extend_from_slice(&1184u32.to_be_bytes());
    let mut m_pk = [0u8; 1184];
    public_rng.fill_bytes(&mut m_pk);
    ek_wire.extend_from_slice(&m_pk);
    let ek = parse_encapsulation_key::<CtaiInteropXWing>(&ek_wire).unwrap();

    let mut kem_ct = [0u8; 1134];
    public_rng.fill_bytes(&mut kem_ct);
    kem_ct[0] = 0x02;
    kem_ct[1] = 0x01;
    kem_ct[2] = 0x00;
    kem_ct[3] = 0x01;
    kem_ct[4] = 0x00;
    kem_ct[5] = 0x00;
    kem_ct[6] = 0x00;
    kem_ct[7] = 0x20;
    kem_ct[40] = 0x00;
    kem_ct[41] = 0x10;
    kem_ct[42] = 0x00;
    kem_ct[43] = 0x00;
    kem_ct[44] = 0x04;
    kem_ct[45] = 0x40;
    (ek, kem_ct)
}

fn build_public_sovereign_0102_ek_and_ct(
    public_rng: &mut PublicRng,
) -> (EncapsulationKey<CtaiSovereignMaxFrodo>, Vec<u8>) {
    let mut ek_wire = Vec::with_capacity(6 + 6 + 56 + 6 + 1568 + 6 + 21520);
    ek_wire.extend_from_slice(&CtaiSovereignMaxFrodo::ID.to_be_bytes());
    ek_wire.extend_from_slice(&1u32.to_be_bytes());
    ek_wire.extend_from_slice(&AlgId::X448.to_be_bytes());
    ek_wire.extend_from_slice(&56u32.to_be_bytes());
    let mut pk_x = [0u8; 56];
    public_rng.fill_bytes(&mut pk_x);
    ek_wire.extend_from_slice(&pk_x);
    ek_wire.extend_from_slice(&AlgId::MlKem1024.to_be_bytes());
    ek_wire.extend_from_slice(&1568u32.to_be_bytes());
    let mut pk_m = [0u8; 1568];
    public_rng.fill_bytes(&mut pk_m);
    ek_wire.extend_from_slice(&pk_m);
    ek_wire.extend_from_slice(&AlgId::FrodoKem1344Shake.to_be_bytes());
    ek_wire.extend_from_slice(&21520u32.to_be_bytes());
    let mut pk_f = alloc::vec![0u8; 21520];
    public_rng.fill_bytes(&mut pk_f);
    ek_wire.extend_from_slice(&pk_f);
    let ek = parse_encapsulation_key::<CtaiSovereignMaxFrodo>(&ek_wire).unwrap();

    let mut kem_ct = Vec::with_capacity(2 + 6 + 56 + 6 + 1568 + 6 + 21696);
    kem_ct.extend_from_slice(&CtaiSovereignMaxFrodo::ID.to_be_bytes());
    kem_ct.extend_from_slice(&AlgId::X448.to_be_bytes());
    kem_ct.extend_from_slice(&56u32.to_be_bytes());
    let mut ct_x = [0u8; 56];
    public_rng.fill_bytes(&mut ct_x);
    kem_ct.extend_from_slice(&ct_x);
    kem_ct.extend_from_slice(&AlgId::MlKem1024.to_be_bytes());
    kem_ct.extend_from_slice(&1568u32.to_be_bytes());
    let mut ct_m = [0u8; 1568];
    public_rng.fill_bytes(&mut ct_m);
    kem_ct.extend_from_slice(&ct_m);
    kem_ct.extend_from_slice(&AlgId::FrodoKem1344Shake.to_be_bytes());
    kem_ct.extend_from_slice(&21696u32.to_be_bytes());
    let mut ct_f = alloc::vec![0u8; 21696];
    public_rng.fill_bytes(&mut ct_f);
    kem_ct.extend_from_slice(&ct_f);
    (ek, kem_ct)
}

#[checkct]
pub fn checkct_xwing_combiner_and_kdf() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();
    let mut ss_x = [0u8; 32];
    let mut ss_m = [0u8; 32];
    let mut header_dig = [0u8; 64];
    let mut aead_nonce = [0u8; 12];
    secret_rng.fill_bytes(&mut ss_x);
    secret_rng.fill_bytes(&mut ss_m);
    public_rng.fill_bytes(&mut header_dig);
    public_rng.fill_bytes(&mut aead_nonce);

    let (ek, kem_ct) = build_public_xwing_ek_and_ct(&mut public_rng);
    let custody = SymbolicXWingCustody { ek, ss_x, ss_m };
    if let Ok(ss) = decapsulate_split_custody(&custody, &kem_ct) {
        let _ = core::hint::black_box(derive_envelope_root_key(&ss, 0x01, custody.encapsulation_key()));
        let _ = core::hint::black_box(derive_multirecip_kek(
            &ss,
            &header_dig,
            custody.encapsulation_key(),
            &aead_nonce,
        ));
    }
}

#[checkct]
pub fn checkct_sovereign_0102_kem_comb_v1_and_kdf() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();
    let mut ss_x448 = [0u8; 56];
    let mut ss_mlkem = [0u8; 32];
    let mut ss_frodo = [0u8; 32];
    let mut header_dig = [0u8; 64];
    let mut aead_nonce = [0u8; 24];
    secret_rng.fill_bytes(&mut ss_x448);
    secret_rng.fill_bytes(&mut ss_mlkem);
    secret_rng.fill_bytes(&mut ss_frodo);
    public_rng.fill_bytes(&mut header_dig);
    public_rng.fill_bytes(&mut aead_nonce);

    let (ek, kem_ct) = build_public_sovereign_0102_ek_and_ct(&mut public_rng);
    let custody = SymbolicSovereignFrodoCustody { ek, ss_x448, ss_mlkem, ss_frodo };
    if let Ok(ss) = decapsulate_split_custody(&custody, &kem_ct) {
        let _ = core::hint::black_box(derive_envelope_root_key(&ss, 0x01, custody.encapsulation_key()));
        let _ = core::hint::black_box(derive_multirecip_kek(
            &ss,
            &header_dig,
            custody.encapsulation_key(),
            &aead_nonce,
        ));
    }
}

#[checkct]
pub fn checkct_kem_comb_v2_triple_hybrid() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();
    let mut ss0 = [0u8; 56];
    let mut ss1 = [0u8; 32];
    let mut ss2 = [0u8; 32];
    let mut ct0 = [0u8; 56];
    let mut ct1 = [0u8; 32];
    let mut ct2 = [0u8; 32];
    let mut pk0 = [0u8; 64];
    let mut pk1 = [0u8; 64];
    let mut pk2 = [0u8; 64];
    secret_rng.fill_bytes(&mut ss0);
    secret_rng.fill_bytes(&mut ss1);
    secret_rng.fill_bytes(&mut ss2);
    public_rng.fill_bytes(&mut ct0);
    public_rng.fill_bytes(&mut ct1);
    public_rng.fill_bytes(&mut ct2);
    public_rng.fill_bytes(&mut pk0);
    public_rng.fill_bytes(&mut pk1);
    public_rng.fill_bytes(&mut pk2);

    let secrets: [(AlgId, &[u8]); 3] = [
        (AlgId::X448, &ss0),
        (AlgId::MlKem1024, &ss1),
        (AlgId::FrodoKem1344Shake, &ss2),
    ];
    let cts: [(AlgId, &[u8]); 3] = [
        (AlgId::X448, &ct0),
        (AlgId::MlKem1024, &ct1),
        (AlgId::FrodoKem1344Shake, &ct2),
    ];
    let pks: [(AlgId, [u8; 64]); 3] = [
        (AlgId::X448, pk0),
        (AlgId::MlKem1024, pk1),
        (AlgId::FrodoKem1344Shake, pk2),
    ];
    let _ = core::hint::black_box(combine_kem_v2(
        SuiteId::CtaiSovereignMaxFrodo,
        1,
        &secrets,
        &cts,
        &pks,
    ));
}
EOF
)
            run_checkct_driver "ctai-combiners" "${COMBINERS_DEPS}" "${COMBINERS_DRIVER}"
        fi

        if [[ "${CTAI_CHECKCT_SUITE}" == "all" || "${CTAI_CHECKCT_SUITE}" == "binsec-ini" ]]; then
            echo "=== [gate5-checkct] Running BINSEC/Rel (+ capability-gated BINSEC/Haunted) via ci/run_timecop_binsec.sh ==="
            cd /work
            if [[ "${CTAI_PORTABLE_SCALAR}" -eq 1 ]]; then
                CARGO_TARGET_DIR=/tmp/ctai-checkct-target/ffi-binsec-scalar \
                    bash ci/run_timecop_binsec.sh --portable-scalar
            else
                CARGO_TARGET_DIR=/tmp/ctai-checkct-target/ffi-binsec-default \
                    bash ci/run_timecop_binsec.sh
            fi
        fi

        echo "[gate5-checkct] PASS: Gate 5 BINSEC / cargo-checkct symbolic verification succeeded."
    '

if [[ "${WITH_TIMECOP}" -eq 1 ]]; then
    echo "[gate5-checkct] Handing off to ci/run_timecop_docker.sh for dual-profile Valgrind TIMECOP..."
    bash "${SCRIPT_DIR}/run_timecop_docker.sh"
fi
