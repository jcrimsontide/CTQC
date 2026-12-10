#!/usr/bin/env bash
# Gate 5: Reproducible Linux Docker runner for BINSEC symbolic constant-time verification
# using Ledger Donjon `cargo-checkct` (Rust ELF symbolic taint-tracking) and
# `BINSEC/Rel` (+ capability-gated `BINSEC/Haunted` Spectre-PHT/STL when supported by
# the installed `binsec` build) over `ci/binsec_ct.ini`.
#
# Architecture:
#   - Mounts the repository read-only at /work so host build artifacts (target/) are never
#     modified.
#   - Scaffolds ephemeral `#![no_std]` + `alloc` `cargo-checkct` verification workspaces under
#     `/tmp/ctai-checkct-ws` against `/work/crates/{ctai-primitives,ctai-aead,ctai-combiners}`
#     using `#[checkct]` entrypoints with `PrivateRng` (symbolic secret taint), `PublicRng`
#     (public inputs), `edition = "2024"`, and a freestanding constant-time bump allocator.
#   - Also executes direct `binsec -sse -checkct` checks against `ci/binsec_ct.ini`
#     (`ctai_binsec_target_open`, `ctai_binsec_target_multi_open`), gating optional
#     Spectre-PHT/STL (`-sse-spectre-pht -sse-spectre-stl`) behind a live `binsec --help`
#     capability probe so mainline `binsec 0.11` runs cleanly with honest reporting.
#   - Optionally hands off to `ci/run_timecop_docker.sh` (`--with-timecop`) for dynamic
#     Valgrind TIMECOP validation across default and `portable-scalar` profiles.
#
# Usage:
#   ci/run_checkct_binsec_docker.sh [OPTIONS]
#
# Options:
#   --suite <primitives|aead|combiners|binsec-ini|all>
#                        Select verification suite(s) (default: all)
#   --portable-scalar    Build with `--features portable-scalar` and RustCrypto `soft` rustflags
#   --with-timecop       Chain `ci/run_timecop_docker.sh` after BINSEC verification passes
#   --dry-run            Print resolved Docker command, pinned versions, and harness plan without running
#   --syntax-check       Validate shell syntax (`bash -n`) and companion Gate 5 scripts, then exit
#   -h, --help           Show this help message
#
# Environment overrides:
#   CTAI_CHECKCT_IMAGE    Base Linux container image (default: ubuntu:24.04)
#   CTAI_RUST_VERSION     Pinned Rust toolchain      (default: 1.100.1)
#   CTAI_BINSEC_VERSION   Minimum/pinned BINSEC ver  (default: 0.11.0)
#   CTAI_CHECKCT_GIT      cargo-checkct git URL      (default: https://github.com/Ledger-Donjon/cargo-checkct)
#   CTAI_CHECKCT_REV      Pinned cargo-checkct SHA   (default: 85271e5ce9eab9ba895c62c8b5d4129810a635a0)
#   CTAI_CHECKCT_ARCH     Target triple in config    (default: x86_64-unknown-linux-gnu)
#   CTAI_CHECKCT_TIMEOUT  Per-entrypoint timeout (s) (default: 600)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BASE_IMAGE="${CTAI_CHECKCT_IMAGE:-ubuntu:24.04}"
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
  --suite <primitives|aead|combiners|binsec-ini|all>
                       Symbolic verification target group (default: all)
  --portable-scalar    Enable `portable-scalar` feature + RustCrypto `soft` rustflags
  --with-timecop       Chain `ci/run_timecop_docker.sh` (Valgrind TIMECOP) after BINSEC passes
  --dry-run            Show resolved toolchain, entrypoints, and Docker plan without executing
  --syntax-check       Verify bash syntax (`bash -n`) and required companion files, then exit
  -h, --help           Display this help text

Environment overrides:
  CTAI_CHECKCT_IMAGE    Base Ubuntu/Debian image (default: ubuntu:24.04)
  CTAI_RUST_VERSION     Pinned Rust toolchain    (default: 1.100.1)
  CTAI_BINSEC_VERSION   BINSEC opam version floor (default: 0.11.0)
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
    primitives|aead|combiners|binsec-ini|all)
        ;;
    *)
        echo "[gate5-checkct] ERROR: invalid --suite '${SUITE}' (expected primitives|aead|combiners|binsec-ini|all)" >&2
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
  Pinned Rust toolchain: ${RUST_VERSION}
  BINSEC version floor : >=${BINSEC_VERSION} (+ unisim_archisec, bitwuzla-cxx via opam)
  cargo-checkct source : ${CHECKCT_GIT} (pinned rev=${CHECKCT_REV})
  Target architecture  : ${CHECKCT_ARCH} (configured via checkct/.cargo/config.toml)
  Entrypoint timeout   : ${CHECKCT_TIMEOUT}s
  Selected suite(s)    : ${SUITE}
  Portable scalar mode : ${PORTABLE_SCALAR}
  Chain Valgrind TIMECOP (--with-timecop): ${WITH_TIMECOP}

  cargo-checkct #[checkct] Rust ELF Symbolic Taint Targets:
    1. primitives (ctai-primitives):
       - checkct_ct_eq_64b                (PrivateRng secret[64] vs PublicRng digest[64])
       - checkct_x25519_dh_kem_decap      (PrivateRng sk[32]+rej[32], PublicRng ct[32])
       - checkct_x448_dh_kem_decap        (PrivateRng sk[56]+rej[32], PublicRng ct[56])
    2. aead (ctai-aead):
       - checkct_xchacha20_siv_rtc384_open   (PrivateRng key[32], PublicRng nonce/aad/ct/tag)
       - checkct_turbo_sw_mrae_open_in_place (PrivateRng key[32], PublicRng nonce/aad/ct/tag)
       - checkct_aegis256_ctx384_open        (PrivateRng key[32], PublicRng nonce/aad/ct/tag)
    3. combiners (ctai-combiners):
       - checkct_xwing_split_custody_decap   (PrivateRng ComponentSeeds, PublicRng kem_ct)
       - checkct_derive_multirecip_kek       (PrivateRng ComponentSeeds -> ss -> KEK_r, PublicRng header/nonce)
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
MSYS_NO_PATHCONV=1 docker run --rm \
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
        echo "[gate5-checkct] Installing system packages, opam, and Valgrind..."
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

        echo "[gate5-checkct] Initializing opam (container non-sandboxed) and installing BINSEC >=${CTAI_BINSEC_VERSION}..."
        opam init -y --bare --disable-sandboxing >/dev/null
        opam switch create ctai-binsec ocaml-base-compiler.5.2.0 -y >/dev/null
        eval "$(opam env --switch=ctai-binsec)"
        opam install -y "binsec>=${CTAI_BINSEC_VERSION}" unisim_archisec bitwuzla-cxx >/dev/null
        binsec -version || binsec --version

        if binsec --help 2>&1 | grep -q '\''sse-spectre-pht'\''; then
            echo "[gate5-checkct] BINSEC capability probe: Spectre-PHT/STL (BINSEC/Haunted) flags DETECTED."
        else
            echo "[gate5-checkct] BINSEC capability probe: mainline BINSEC/Rel detected (-sse-spectre-pht/-sse-spectre-stl absent; BINSEC/Haunted speculative CT checks will be skipped)."
        fi

        echo "[gate5-checkct] Installing pinned Rust toolchain ${CTAI_RUST_VERSION}..."
        for attempt in 1 2 3 4 5; do
            if curl --proto "=https" --tlsv1.2 -sSf --retry 5 --retry-delay 2 \
                https://sh.rustup.rs -o /tmp/rustup-init.sh \
                && sh /tmp/rustup-init.sh -y --profile minimal --default-toolchain "${CTAI_RUST_VERSION}" >/dev/null; then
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

            # Install freestanding deterministic constant-time bump #[global_allocator] for `#![no_std]` + `alloc`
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

struct ConstantTimeBumpAlloc {
    arena: Arena,
    offset: AtomicUsize,
}

unsafe impl GlobalAlloc for ConstantTimeBumpAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align_mask = layout.align().saturating_sub(1);
        let size = layout.size();
        let cur = self.offset.load(Ordering::Relaxed);
        let aligned = match cur.checked_add(align_mask) {
            Some(v) => v & !align_mask,
            None => return null_mut(),
        };
        let next = match aligned.checked_add(size) {
            Some(v) if v <= ARENA_BYTES => v,
            _ => return null_mut(),
        };
        self.offset.store(next, Ordering::Relaxed);
        unsafe { (self.arena.0.get() as *mut u8).add(aligned) }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static ALLOC: ConstantTimeBumpAlloc = ConstantTimeBumpAlloc {
    arena: Arena(UnsafeCell::new([0u8; ARENA_BYTES])),
    offset: AtomicUsize::new(0),
};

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

        if [[ "${CTAI_CHECKCT_SUITE}" == "all" || "${CTAI_CHECKCT_SUITE}" == "primitives" ]]; then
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

        if [[ "${CTAI_CHECKCT_SUITE}" == "all" || "${CTAI_CHECKCT_SUITE}" == "aead" ]]; then
            AEAD_DEPS=$(cat <<EOF
ctai-primitives = { path = "/work/crates/ctai-primitives", default-features = false${CARGO_FEAT_TOML} }
ctai-aead = { path = "/work/crates/ctai-aead", default-features = false${CARGO_FEAT_TOML} }
EOF
)
            AEAD_DRIVER=$(cat <<'\''EOF'\''
use checkct_macros::checkct;
use crate::rng::{PrivateRng, PublicRng};
use ctai_aead::{AeadSession, unwrap_dek_ct};
use ctai_primitives::{
    CtaiSovereignMaxFrodo, CtaiSovereignStreamAegis, CtaiSovereignTurboSwMrae, Suite,
};

#[checkct]
pub fn checkct_xchacha20_siv_rtc384_open() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();

    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    let mut aad = [0u8; 32];
    let mut ct = [0u8; 64];
    let mut tag = [0u8; CtaiSovereignMaxFrodo::WIRE_TAG_BYTES];
    secret_rng.fill_bytes(&mut key);
    public_rng.fill_bytes(&mut nonce);
    public_rng.fill_bytes(&mut aad);
    public_rng.fill_bytes(&mut ct);
    public_rng.fill_bytes(&mut tag);

    if let Ok(session) = AeadSession::<CtaiSovereignMaxFrodo>::new(&key) {
        let _ = core::hint::black_box(session.open_detached(&nonce, &aad, &ct, &tag));
    }

    let mut hdr_dig = [0u8; 64];
    let mut pk_dig = [0u8; 64];
    let mut wrapped = [0u8; 56];
    public_rng.fill_bytes(&mut hdr_dig);
    public_rng.fill_bytes(&mut pk_dig);
    public_rng.fill_bytes(&mut wrapped);
    let _ = core::hint::black_box(unwrap_dek_ct::<CtaiSovereignMaxFrodo>(
        &key, &hdr_dig, &pk_dig, &nonce, &wrapped,
    ));
}

#[checkct]
pub fn checkct_turbo_sw_mrae_open_in_place() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();

    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    let mut aad = [0u8; 32];
    let mut buf = [0u8; 64];
    let mut tag = [0u8; CtaiSovereignTurboSwMrae::WIRE_TAG_BYTES];
    secret_rng.fill_bytes(&mut key);
    public_rng.fill_bytes(&mut nonce);
    public_rng.fill_bytes(&mut aad);
    public_rng.fill_bytes(&mut buf);
    public_rng.fill_bytes(&mut tag);

    if let Ok(session) = AeadSession::<CtaiSovereignTurboSwMrae>::new(&key) {
        let _ = core::hint::black_box(session.open_in_place_detached(&nonce, &aad, &mut buf, &tag));
    }
}

#[checkct]
pub fn checkct_aegis256_ctx384_open() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();

    let mut key = [0u8; 32];
    let mut nonce = [0u8; 32];
    let mut aad = [0u8; 32];
    let mut buf = [0u8; 64];
    let mut tag = [0u8; CtaiSovereignStreamAegis::WIRE_TAG_BYTES];
    secret_rng.fill_bytes(&mut key);
    public_rng.fill_bytes(&mut nonce);
    public_rng.fill_bytes(&mut aad);
    public_rng.fill_bytes(&mut buf);
    public_rng.fill_bytes(&mut tag);

    if let Ok(session) = AeadSession::<CtaiSovereignStreamAegis>::new(&key) {
        let _ = core::hint::black_box(session.open_in_place_detached(&nonce, &aad, &mut buf, &tag));
    }
}
EOF
)
            run_checkct_driver "ctai-aead" "${AEAD_DEPS}" "${AEAD_DRIVER}"
        fi

        if [[ "${CTAI_CHECKCT_SUITE}" == "all" || "${CTAI_CHECKCT_SUITE}" == "combiners" ]]; then
            COMBINERS_DEPS=$(cat <<EOF
ctai-primitives = { path = "/work/crates/ctai-primitives", default-features = false${CARGO_FEAT_TOML} }
ctai-combiners = { path = "/work/crates/ctai-combiners", default-features = false${CARGO_FEAT_TOML} }
EOF
)
            COMBINERS_DRIVER=$(cat <<'\''EOF'\''
use checkct_macros::checkct;
use crate::rng::{PrivateRng, PublicRng};
use ctai_combiners::{
    ComponentSeed, LocalSplitKemCustody, SplitKemCustody, decapsulate_split_custody,
    derive_multirecip_kek,
};
use ctai_primitives::{AlgId, CtaiInteropXWing};

fn build_public_xwing_kem_ct(public_rng: &mut PublicRng) -> [u8; 1134] {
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
    kem_ct
}

#[checkct]
pub fn checkct_xwing_split_custody_decap() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();

    let mut s_x = [0u8; 64];
    let mut s_m = [0u8; 64];
    secret_rng.fill_bytes(&mut s_x);
    secret_rng.fill_bytes(&mut s_m);

    let seeds = [
        ComponentSeed::new(AlgId::X25519, s_x),
        ComponentSeed::new(AlgId::MlKem768, s_m),
    ];
    let kem_ct = build_public_xwing_kem_ct(&mut public_rng);

    if let Ok(custody) = LocalSplitKemCustody::<CtaiInteropXWing>::from_independent_seeds(1, &seeds) {
        let _ = core::hint::black_box(decapsulate_split_custody(&custody, &kem_ct));
    }
}

#[checkct]
pub fn checkct_derive_multirecip_kek() {
    let mut secret_rng = PrivateRng::new();
    let mut public_rng = PublicRng::new();

    let mut s_x = [0u8; 64];
    let mut s_m = [0u8; 64];
    secret_rng.fill_bytes(&mut s_x);
    secret_rng.fill_bytes(&mut s_m);

    let seeds = [
        ComponentSeed::new(AlgId::X25519, s_x),
        ComponentSeed::new(AlgId::MlKem768, s_m),
    ];
    let kem_ct = build_public_xwing_kem_ct(&mut public_rng);
    let mut header_dig = [0u8; 64];
    let mut aead_nonce = [0u8; 12];
    public_rng.fill_bytes(&mut header_dig);
    public_rng.fill_bytes(&mut aead_nonce);

    if let Ok(custody) = LocalSplitKemCustody::<CtaiInteropXWing>::from_independent_seeds(1, &seeds)
        && let Ok(ss) = decapsulate_split_custody(&custody, &kem_ct)
    {
        let _ = core::hint::black_box(derive_multirecip_kek(
            &ss,
            &header_dig,
            custody.encapsulation_key(),
            &aead_nonce,
        ));
    }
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
