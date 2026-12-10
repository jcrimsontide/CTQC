#!/usr/bin/env python3
"""CTQC M4 Equivalent-Work & Multi-Language SDK Marshalling Benchmark Suite.

Measures bit-for-bit equivalent cryptographic workloads across live CTQC SDK runtimes
using a single shared fixture (identical 1 KiB payload, identical 6-key `CTAI-CTX-v1`
`STANDARD_OBJECT_V1` context, identical `0x0102` / `0x0201` / `0x0114` / `0x0112` keys
and envelopes, zero IPC inside any timed window):

  1. C99 Native FFI (`bindings/c/ctai.h` + `target/release/ctai_ffi.{dll,so,dylib}`)
     [compiled cleanly into a temporary directory if `cl.exe` / `cc` / `gcc` / `clang`
     is available; gracefully skipped if no C compiler is installed]
  2. Java 22-25 Panama FFM (`bindings/java` / `target/java-classes` + `ctai_ffi`)
  3. Python 3.9+ `ctypes` (`bindings/python/ctqc` + `ctai_ffi`)
  4. Node.js WebAssembly (`bindings/js/src/index.mjs` + `ctai_wasm.wasm`, `+simd128`)

Workloads:
  - Workload 1 (Cold vs. Prepared Setup & Amortization):
      `expand_kem_key` (uncached vs. cached FrodoKEM-1344 Matrix A), `prepare_sig_key`,
      and cold raw-seed `0x01` StE `seal`/`open` vs. cached-handle `0x01` StE `seal`/`open`.
  - Workload 2 (Complete Authenticated Object — `0x01` StE + `CTAI-CTX-v1` + `CTAI-RCPT-v1`):
      `0x0102` (`production_v1_sovereign`) and `0x0201` (`production_v1_compact`) on
      1 KiB payload: `seal_authenticated_object_prepared`,
      `open_authenticated_object_expanded` (uncached & Cached Matrix A on `0x0102`),
      `open_authenticated_object_expanded_with_receipt`, and third-party `verify_ste_receipt`.
  - Workload 3 (High-Frequency Marshalling Delta, Single Thread):
      `CTAI-CTX-v1` 6-key `STANDARD_OBJECT_V1` canonical encode and established
      `0x05 SessionChannel` 1 KiB `seal_frame_into` / `open_frame_into` on `0x0114`
      (`AEGIS-256 + CTX-384`) and `0x0112` (`AES-256-GCM-SIV + TurboSHAKE256 RtC-384`),
      isolating exact boundary marshalling deltas against the native C99 FFI baseline.

Usage:
  python ci/bench_sdk_marshalling.py
  python ci/bench_sdk_marshalling.py --json-out bench_results.json
  python ci/bench_sdk_marshalling.py --samples-heavy 40 --samples-compact 100 --samples-fast 2000
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

try:
    import ctqc
except ImportError:
    sys.path.insert(0, str(REPO_ROOT / "bindings" / "python"))
    import ctqc


STANDARD_OBJECT_V1_ENTRIES: list[tuple[str, bytes]] = [
    ("tenant", b"tenant-kingston-01"),
    ("application", b"ctqc-sdk-bench"),
    ("purpose", b"document-encryption"),
    ("record_type", b"settlement-record"),
    ("object_id", b"obj-bench-0001"),
    ("policy_version", b"2026.1"),
]

EPOCH_V1 = 2
EPOCH_SESS = 1


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def summarize_ns(samples_ns: list[int], *, batch_size: int = 1) -> dict[str, Any]:
    """Compute mean/p50/p95/p99/min/max in microseconds using ctai-verify's exact rank rule.

    When ``batch_size > 1`` (used for sub-microsecond Workload 3 observations to avoid
    Windows 100 ns QPC quantization distortion), each recorded sample is the elapsed
    nanoseconds for ``batch_size`` consecutive calls and is divided by ``batch_size``.
    """
    if batch_size < 1:
        raise ValueError(f"batch_size must be >= 1, got {batch_size}")
    n = len(samples_ns)
    if n == 0:
        return {
            "samples": 0,
            "batch_size": batch_size,
            "mean_us": 0.0,
            "p50_us": 0.0,
            "p95_us": 0.0,
            "p99_us": 0.0,
            "min_us": 0.0,
            "max_us": 0.0,
            "ops_per_sec": 0.0,
        }
    ordered = sorted(samples_ns)
    max_idx = n - 1
    divisor = 1000.0 * float(batch_size)

    def pct(p: int) -> float:
        idx = (max_idx * p + 99) // 100
        if idx > max_idx:
            idx = max_idx
        return ordered[idx] / divisor

    mean_us = (sum(ordered) / n) / divisor
    return {
        "samples": n,
        "batch_size": batch_size,
        "mean_us": round(mean_us, 4),
        "p50_us": round(pct(50), 4),
        "p95_us": round(pct(95), 4),
        "p99_us": round(pct(99), 4),
        "min_us": round(ordered[0] / divisor, 4),
        "max_us": round(ordered[-1] / divisor, 4),
        "ops_per_sec": round(1_000_000.0 / mean_us, 2) if mean_us > 0.0 else 0.0,
    }


# ---------------------------------------------------------------------------
# Artifact & Toolchain Discovery
# ---------------------------------------------------------------------------


def discover_ffi_library() -> Path:
    release_dir = REPO_ROOT / "target" / "release"
    if sys.platform.startswith("win"):
        preferred = ("ctai_ffi.dll", "libctai_ffi.so", "libctai_ffi.dylib")
    elif sys.platform == "darwin":
        preferred = ("libctai_ffi.dylib", "libctai_ffi.so", "ctai_ffi.dll")
    else:
        preferred = ("libctai_ffi.so", "libctai_ffi.dylib", "ctai_ffi.dll")

    for name in preferred:
        candidate = release_dir / name
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        f"Missing release native FFI library in {release_dir} "
        "(run `cargo build --release -p ctai-ffi --locked`)"
    )


def discover_wasm_module() -> tuple[Path, bool, int]:
    wasm_path = REPO_ROOT / "target" / "wasm32-unknown-unknown" / "release" / "ctai_wasm.wasm"
    if not wasm_path.is_file():
        raise FileNotFoundError(
            f"Missing release WebAssembly module: {wasm_path} "
            '(run `RUSTFLAGS="-C target-feature=+simd128" cargo build --release -p ctai-wasm '
            "--target wasm32-unknown-unknown --locked`)"
        )
    raw = wasm_path.read_bytes()
    tf_idx = raw.rfind(b"target_features")
    has_simd128 = tf_idx != -1 and b"simd128" in raw[tf_idx:]
    return wasm_path, has_simd128, len(raw)


def ensure_java_classes() -> Path:
    java_src_dir = REPO_ROOT / "bindings" / "java" / "src" / "ai" / "crimsontide" / "ctai"
    java_classes = REPO_ROOT / "target" / "java-classes"
    sources = sorted(java_src_dir.glob("*.java"))
    if not sources:
        raise FileNotFoundError(f"No Java SDK sources found in {java_src_dir}")

    needs_compile = not java_classes.is_dir()
    if not needs_compile:
        pkg_out = java_classes / "ai" / "crimsontide" / "ctai"
        for src in sources:
            cls = pkg_out / f"{src.stem}.class"
            if not cls.is_file() or cls.stat().st_mtime < src.stat().st_mtime:
                needs_compile = True
                break

    if needs_compile:
        java_classes.mkdir(parents=True, exist_ok=True)
        cmd = [
            "javac",
            "--release",
            "22",
            "-Xlint:all",
            "-Werror",
            "-d",
            str(java_classes),
            *[str(s) for s in sources],
        ]
        proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"javac failed compiling CTQC Java SDK classes (rc={proc.returncode}):\n"
                f"{proc.stdout}\n{proc.stderr}"
            )
    return java_classes


def _run_version_cmd(cmd: list[str]) -> str | None:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10)
        out = (proc.stdout or "").strip() or (proc.stderr or "").strip()
        if not out:
            return None
        return " | ".join(line.strip() for line in out.splitlines() if line.strip())
    except Exception:
        return None


def detect_cpu_info() -> dict[str, Any]:
    info: dict[str, Any] = {
        "model": platform.processor() or "unknown",
        "physical_cores": None,
        "logical_cores": os.cpu_count() or 1,
    }
    if sys.platform.startswith("win"):
        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-CimInstance Win32_Processor | "
                    "Select-Object -First 1 Name,NumberOfCores,NumberOfLogicalProcessors | "
                    "ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout.strip())
                if isinstance(data, dict):
                    if data.get("Name"):
                        info["model"] = str(data["Name"]).strip()
                    if data.get("NumberOfCores"):
                        info["physical_cores"] = int(data["NumberOfCores"])
                    if data.get("NumberOfLogicalProcessors"):
                        info["logical_cores"] = int(data["NumberOfLogicalProcessors"])
        except Exception:
            pass
    elif sys.platform == "darwin":
        brand = _run_version_cmd(["sysctl", "-n", "machdep.cpu.brand_string"])
        if brand:
            info["model"] = brand
        phys = _run_version_cmd(["sysctl", "-n", "hw.physicalcpu"])
        if phys and phys.isdigit():
            info["physical_cores"] = int(phys)
    else:
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.lower().startswith("model name"):
                    _, _, val = line.partition(":")
                    if val.strip():
                        info["model"] = val.strip()
                        break
    return info


def collect_host_metadata(
    *,
    ffi_lib: Path,
    wasm_path: Path,
    wasm_simd128: bool,
    wasm_bytes: int,
    c_compiler_info: str | None,
) -> dict[str, Any]:
    git_rev = _run_version_cmd(["git", "rev-parse", "--short", "HEAD"]) or "unknown"
    git_branch = _run_version_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"]) or "unknown"
    return {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": git_rev,
        "git_branch": git_branch,
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "machine": platform.machine(),
        "cpu": detect_cpu_info(),
        "toolchains": {
            "rustc": _run_version_cmd(["rustc", "--version"]),
            "c_compiler": c_compiler_info,
            "python": sys.version.splitlines()[0],
            "node": _run_version_cmd(["node", "--version"]),
            "java": _run_version_cmd(["java", "-version"]),
            "javac": _run_version_cmd(["javac", "-version"]),
        },
        "artifacts": {
            "ctai_ffi_version": ctqc.version(),
            "ffi_library": str(ffi_lib.relative_to(REPO_ROOT)),
            "ffi_library_bytes": ffi_lib.stat().st_size,
            "wasm_module": str(wasm_path.relative_to(REPO_ROOT)),
            "wasm_module_bytes": wasm_bytes,
            "wasm_simd128": wasm_simd128,
        },
    }


# ---------------------------------------------------------------------------
# Shared Fixture Generation & Binary Serialization
# ---------------------------------------------------------------------------


def build_shared_fixture(cfg: dict[str, int]) -> tuple[dict[str, Any], bytes]:
    payload_1k = bytes(((i * 31) + 7) & 0xFF for i in range(1024))
    ctx_obj = ctqc.ExpectedContext.standard_object_v1(STANDARD_OBJECT_V1_ENTRIES)
    canonical_aad = ctx_obj.to_canonical_aad()
    assert canonical_aad.startswith(b"CTAI-CTX-v1\x00")

    pol_0102 = ctqc.Policy.production_v1_sovereign(min_key_epoch=EPOCH_V1)
    pol_0201 = ctqc.Policy.production_v1_compact(min_key_epoch=EPOCH_V1)

    with ctqc.kem_keygen(ctqc.Suite.SOVEREIGN_MAX_FRODO, key_epoch=EPOCH_V1) as recip_0102, \
         ctqc.sig_keygen(ctqc.Suite.SOVEREIGN_MAX_FRODO, key_epoch=EPOCH_V1) as sender_0102, \
         ctqc.prepare_sig_key(ctqc.Suite.SOVEREIGN_MAX_FRODO, sender_0102.sk_seed, epoch=EPOCH_V1) as prep_0102, \
         ctqc.expand_kem_key(ctqc.Suite.SOVEREIGN_MAX_FRODO, recip_0102.sk_seed, epoch=EPOCH_V1, cache_matrix_a=True) as dk_0102:
        env_0102 = ctqc.seal_authenticated_object_prepared(
            ctqc.Suite.SOVEREIGN_MAX_FRODO,
            recip_0102.ek,
            prep_0102,
            payload_1k,
            canonical_aad,
            policy=pol_0102,
        )
        pt_chk, rcpt_0102 = ctqc.open_authenticated_object_expanded_with_receipt(
            ctqc.Suite.SOVEREIGN_MAX_FRODO,
            dk_0102,
            sender_0102.vk,
            env_0102,
            canonical_aad,
            policy=pol_0102,
        )
        assert pt_chk == payload_1k
        ctqc.verify_ste_receipt(
            ctqc.Suite.SOVEREIGN_MAX_FRODO,
            sender_0102.vk,
            recip_0102.ek,
            payload_1k,
            canonical_aad,
            rcpt_0102,
            policy=pol_0102,
        )
        fix_0102 = {
            "recip_seed": bytes(recip_0102.sk_seed),
            "recip_ek": bytes(recip_0102.ek),
            "sender_seed": bytes(sender_0102.sk_seed),
            "sender_vk": bytes(sender_0102.vk),
            "auth_env": env_0102,
            "receipt": rcpt_0102,
        }

    with ctqc.kem_keygen(ctqc.Suite.INTEROP_XWING, key_epoch=EPOCH_V1) as recip_0201, \
         ctqc.sig_keygen(ctqc.Suite.INTEROP_XWING, key_epoch=EPOCH_V1) as sender_0201, \
         ctqc.prepare_sig_key(ctqc.Suite.INTEROP_XWING, sender_0201.sk_seed, epoch=EPOCH_V1) as prep_0201, \
         ctqc.expand_kem_key(ctqc.Suite.INTEROP_XWING, recip_0201.sk_seed, epoch=EPOCH_V1) as dk_0201:
        env_0201 = ctqc.seal_authenticated_object_prepared(
            ctqc.Suite.INTEROP_XWING,
            recip_0201.ek,
            prep_0201,
            payload_1k,
            canonical_aad,
            policy=pol_0201,
        )
        pt_chk, rcpt_0201 = ctqc.open_authenticated_object_expanded_with_receipt(
            ctqc.Suite.INTEROP_XWING,
            dk_0201,
            sender_0201.vk,
            env_0201,
            canonical_aad,
            policy=pol_0201,
        )
        assert pt_chk == payload_1k
        ctqc.verify_ste_receipt(
            ctqc.Suite.INTEROP_XWING,
            sender_0201.vk,
            recip_0201.ek,
            payload_1k,
            canonical_aad,
            rcpt_0201,
            policy=pol_0201,
        )
        fix_0201 = {
            "recip_seed": bytes(recip_0201.sk_seed),
            "recip_ek": bytes(recip_0201.ek),
            "sender_seed": bytes(sender_0201.sk_seed),
            "sender_vk": bytes(sender_0201.vk),
            "auth_env": env_0201,
            "receipt": rcpt_0201,
        }

    with ctqc.kem_keygen(ctqc.Suite.SOVEREIGN_STREAM_AEGIS, key_epoch=EPOCH_SESS) as resp_0114:
        fix_0114 = {
            "resp_seed": bytes(resp_0114.sk_seed),
            "resp_ek": bytes(resp_0114.ek),
            "session_aad": b"ctqc:bench:v04:session:0x0114",
        }

    with ctqc.kem_keygen(ctqc.Suite.SOVEREIGN_TURBO_MRAE, key_epoch=EPOCH_SESS) as resp_0112:
        fix_0112 = {
            "resp_seed": bytes(resp_0112.sk_seed),
            "resp_ek": bytes(resp_0112.ek),
            "session_aad": b"ctqc:bench:v04:session:0x0112",
        }

    fixture = {
        "config": cfg,
        "epoch_v1": EPOCH_V1,
        "epoch_sess": EPOCH_SESS,
        "payload_1k": payload_1k,
        "canonical_aad": canonical_aad,
        "ctx_entries": STANDARD_OBJECT_V1_ENTRIES,
        "s0102": fix_0102,
        "s0201": fix_0201,
        "s0114": fix_0114,
        "s0112": fix_0112,
    }

    # Pack big-endian binary fixture for C99 & Java runners (zero JSON parser needed).
    parts: list[bytes] = [
        struct.pack(
            ">11I",
            cfg["samples_heavy"],
            cfg["warmup_heavy"],
            cfg["samples_cold_0102"],
            cfg["warmup_cold_0102"],
            cfg["samples_compact"],
            cfg["warmup_compact"],
            cfg["samples_fast"],
            cfg["warmup_fast"],
            cfg["w3_batch_size"],
            EPOCH_V1,
            EPOCH_SESS,
        )
    ]

    def pack_blob(data: bytes) -> None:
        parts.append(struct.pack(">I", len(data)))
        parts.append(data)

    pack_blob(payload_1k)
    pack_blob(canonical_aad)
    parts.append(struct.pack(">I", len(STANDARD_OBJECT_V1_ENTRIES)))
    for k, v in STANDARD_OBJECT_V1_ENTRIES:
        pack_blob(k.encode("utf-8"))
        pack_blob(v)

    for block in (fix_0102, fix_0201):
        for field in ("recip_seed", "recip_ek", "sender_seed", "sender_vk", "auth_env", "receipt"):
            pack_blob(block[field])

    for block in (fix_0114, fix_0112):
        for field in ("resp_seed", "resp_ek", "session_aad"):
            pack_blob(block[field])

    return fixture, b"".join(parts)


# ---------------------------------------------------------------------------
# Python 3.9+ (`ctqc` / `ctypes`) Benchmark Runner (In-Process)
# ---------------------------------------------------------------------------


def run_python_benchmarks(fixture: dict[str, Any]) -> dict[str, Any]:
    cfg = fixture["config"]
    epoch_v1 = fixture["epoch_v1"]
    epoch_sess = fixture["epoch_sess"]
    pt_1k: bytes = fixture["payload_1k"]
    canonical_aad: bytes = fixture["canonical_aad"]
    ctx_map: dict[str, bytes] = dict(fixture["ctx_entries"])
    f0102 = fixture["s0102"]
    f0201 = fixture["s0201"]
    f0114 = fixture["s0114"]
    f0112 = fixture["s0112"]

    pol_0102 = ctqc.Policy.production_v1_sovereign(min_key_epoch=epoch_v1)
    pol_0102_sig = ctqc.Policy.production_v1_sovereign(
        min_key_epoch=epoch_v1, require_sender_signature=True
    )
    pol_0201 = ctqc.Policy.production_v1_compact(min_key_epoch=epoch_v1)
    pol_0201_sig = ctqc.Policy.production_v1_compact(
        min_key_epoch=epoch_v1, require_sender_signature=True
    )
    pol_0114 = ctqc.Policy.sovereign_stream_hft(min_key_epoch=epoch_sess)
    pol_0112 = ctqc.Policy.sovereign_max(min_key_epoch=epoch_sess)

    metrics: dict[str, Any] = {}
    wire_sizes: dict[str, int] = {}

    def bench_op(name: str, warmup: int, samples: int, fn: Any, *, batch_size: int = 1) -> Any:
        last_val = None
        for _ in range(warmup):
            last_val = fn()
        timings: list[int] = [0] * samples
        perf = time.perf_counter_ns
        if batch_size == 1:
            for idx in range(samples):
                t0 = perf()
                last_val = fn()
                t1 = perf()
                timings[idx] = t1 - t0
        else:
            for idx in range(samples):
                t0 = perf()
                for _ in range(batch_size):
                    last_val = fn()
                t1 = perf()
                timings[idx] = t1 - t0
        metrics[name] = summarize_ns(timings, batch_size=batch_size)
        return last_val

    def bench_handle_setup(name: str, warmup: int, samples: int, create_fn: Any) -> None:
        for _ in range(warmup):
            h = create_fn()
            h.close()
        timings: list[int] = [0] * samples
        perf = time.perf_counter_ns
        for idx in range(samples):
            t0 = perf()
            h = create_fn()
            h.close()
            t1 = perf()
            timings[idx] = t1 - t0
        metrics[name] = summarize_ns(timings)

    # --- Workload 1: Cold vs. Prepared Key-Handle Setup & Cold Raw-Seed Baseline ---
    bench_handle_setup(
        "w1_0102_expand_kem_uncached",
        cfg["warmup_heavy"],
        cfg["samples_heavy"],
        lambda: ctqc.expand_kem_key(
            ctqc.Suite.SOVEREIGN_MAX_FRODO, f0102["recip_seed"], epoch=epoch_v1, cache_matrix_a=False
        ),
    )
    bench_handle_setup(
        "w1_0102_expand_kem_cached_a",
        cfg["warmup_heavy"],
        cfg["samples_heavy"],
        lambda: ctqc.expand_kem_key(
            ctqc.Suite.SOVEREIGN_MAX_FRODO, f0102["recip_seed"], epoch=epoch_v1, cache_matrix_a=True
        ),
    )
    bench_handle_setup(
        "w1_0102_prepare_sig_key",
        cfg["warmup_heavy"],
        cfg["samples_heavy"],
        lambda: ctqc.prepare_sig_key(
            ctqc.Suite.SOVEREIGN_MAX_FRODO, f0102["sender_seed"], epoch=epoch_v1
        ),
    )
    cold_0102_pt = bench_op(
        "w1_0102_cold_open_ste",
        cfg["warmup_heavy"],
        cfg["samples_heavy"],
        lambda: ctqc.open_envelope(
            f0102["recip_seed"],
            f0102["auth_env"],
            aad=canonical_aad,
            recipient_epoch=epoch_v1,
            suite=ctqc.Suite.SOVEREIGN_MAX_FRODO,
            policy=pol_0102_sig,
            expected_sender_vk=f0102["sender_vk"],
        ),
    )
    assert cold_0102_pt == pt_1k
    cold_0102_env = bench_op(
        "w1_0102_cold_seal_ste",
        cfg["warmup_cold_0102"],
        cfg["samples_cold_0102"],
        lambda: ctqc.seal(
            f0102["recip_ek"],
            pt_1k,
            aad=canonical_aad,
            suite=ctqc.Suite.SOVEREIGN_MAX_FRODO,
            policy=pol_0102_sig,
            sender_sk_seed=f0102["sender_seed"],
            sender_epoch=epoch_v1,
        ),
    )
    assert len(cold_0102_env) == len(f0102["auth_env"])

    bench_handle_setup(
        "w1_0201_expand_kem",
        cfg["warmup_compact"],
        cfg["samples_compact"],
        lambda: ctqc.expand_kem_key(ctqc.Suite.INTEROP_XWING, f0201["recip_seed"], epoch=epoch_v1),
    )
    bench_handle_setup(
        "w1_0201_prepare_sig_key",
        cfg["warmup_compact"],
        cfg["samples_compact"],
        lambda: ctqc.prepare_sig_key(ctqc.Suite.INTEROP_XWING, f0201["sender_seed"], epoch=epoch_v1),
    )
    cold_0201_pt = bench_op(
        "w1_0201_cold_open_ste",
        cfg["warmup_compact"],
        cfg["samples_compact"],
        lambda: ctqc.open_envelope(
            f0201["recip_seed"],
            f0201["auth_env"],
            aad=canonical_aad,
            recipient_epoch=epoch_v1,
            suite=ctqc.Suite.INTEROP_XWING,
            policy=pol_0201_sig,
            expected_sender_vk=f0201["sender_vk"],
        ),
    )
    assert cold_0201_pt == pt_1k
    cold_0201_env = bench_op(
        "w1_0201_cold_seal_ste",
        cfg["warmup_compact"],
        cfg["samples_compact"],
        lambda: ctqc.seal(
            f0201["recip_ek"],
            pt_1k,
            aad=canonical_aad,
            suite=ctqc.Suite.INTEROP_XWING,
            policy=pol_0201_sig,
            sender_sk_seed=f0201["sender_seed"],
            sender_epoch=epoch_v1,
        ),
    )
    assert len(cold_0201_env) == len(f0201["auth_env"])

    # Apples-to-apples prepared counterparts for Workload 1 (same open/seal API family & policy)
    with ctqc.prepare_sig_key(ctqc.Suite.SOVEREIGN_MAX_FRODO, f0102["sender_seed"], epoch=epoch_v1) as prep_w1_0102, \
         ctqc.expand_kem_key(ctqc.Suite.SOVEREIGN_MAX_FRODO, f0102["recip_seed"], epoch=epoch_v1, cache_matrix_a=False) as dk_w1_0102_unc, \
         ctqc.expand_kem_key(ctqc.Suite.SOVEREIGN_MAX_FRODO, f0102["recip_seed"], epoch=epoch_v1, cache_matrix_a=True) as dk_w1_0102_ca:
        prep_0102_pt = bench_op(
            "w1_0102_prepared_open_ste",
            cfg["warmup_heavy"],
            cfg["samples_heavy"],
            lambda: ctqc.open_expanded(
                dk_w1_0102_unc,
                f0102["auth_env"],
                aad=canonical_aad,
                policy=pol_0102_sig,
                expected_sender_vk=f0102["sender_vk"],
            ),
        )
        assert prep_0102_pt == pt_1k
        prep_0102_ca_pt = bench_op(
            "w1_0102_prepared_open_cached_a",
            cfg["warmup_heavy"],
            cfg["samples_heavy"],
            lambda: ctqc.open_expanded(
                dk_w1_0102_ca,
                f0102["auth_env"],
                aad=canonical_aad,
                policy=pol_0102_sig,
                expected_sender_vk=f0102["sender_vk"],
            ),
        )
        assert prep_0102_ca_pt == pt_1k
        prep_0102_env = bench_op(
            "w1_0102_prepared_seal_ste",
            cfg["warmup_heavy"],
            cfg["samples_heavy"],
            lambda: ctqc.seal_prepared(
                prep_w1_0102,
                f0102["recip_ek"],
                pt_1k,
                aad=canonical_aad,
                policy=pol_0102_sig,
            ),
        )
        assert len(prep_0102_env) == len(f0102["auth_env"])

    with ctqc.prepare_sig_key(ctqc.Suite.INTEROP_XWING, f0201["sender_seed"], epoch=epoch_v1) as prep_w1_0201, \
         ctqc.expand_kem_key(ctqc.Suite.INTEROP_XWING, f0201["recip_seed"], epoch=epoch_v1) as dk_w1_0201:
        prep_0201_pt = bench_op(
            "w1_0201_prepared_open_ste",
            cfg["warmup_compact"],
            cfg["samples_compact"],
            lambda: ctqc.open_expanded(
                dk_w1_0201,
                f0201["auth_env"],
                aad=canonical_aad,
                policy=pol_0201_sig,
                expected_sender_vk=f0201["sender_vk"],
            ),
        )
        assert prep_0201_pt == pt_1k
        prep_0201_env = bench_op(
            "w1_0201_prepared_seal_ste",
            cfg["warmup_compact"],
            cfg["samples_compact"],
            lambda: ctqc.seal_prepared(
                prep_w1_0201,
                f0201["recip_ek"],
                pt_1k,
                aad=canonical_aad,
                policy=pol_0201_sig,
            ),
        )
        assert len(prep_0201_env) == len(f0201["auth_env"])

    # --- Workload 2: Complete Authenticated Object (0x01 StE + CTAI-CTX-v1 + CTAI-RCPT-v1) ---
    with ctqc.prepare_sig_key(ctqc.Suite.SOVEREIGN_MAX_FRODO, f0102["sender_seed"], epoch=epoch_v1) as prep_0102, \
         ctqc.expand_kem_key(ctqc.Suite.SOVEREIGN_MAX_FRODO, f0102["recip_seed"], epoch=epoch_v1, cache_matrix_a=False) as dk_0102_unc, \
         ctqc.expand_kem_key(ctqc.Suite.SOVEREIGN_MAX_FRODO, f0102["recip_seed"], epoch=epoch_v1, cache_matrix_a=True) as dk_0102_ca:
        sealed_0102 = bench_op(
            "w2_0102_auth_seal_prepared",
            cfg["warmup_heavy"],
            cfg["samples_heavy"],
            lambda: ctqc.seal_authenticated_object_prepared(
                ctqc.Suite.SOVEREIGN_MAX_FRODO,
                f0102["recip_ek"],
                prep_0102,
                pt_1k,
                canonical_aad,
                policy=pol_0102,
            ),
        )
        wire_sizes["0x0102_auth_envelope_bytes"] = len(sealed_0102)
        pt_unc = bench_op(
            "w2_0102_auth_open_expanded",
            cfg["warmup_heavy"],
            cfg["samples_heavy"],
            lambda: ctqc.open_authenticated_object_expanded(
                ctqc.Suite.SOVEREIGN_MAX_FRODO,
                dk_0102_unc,
                f0102["sender_vk"],
                f0102["auth_env"],
                canonical_aad,
                policy=pol_0102,
            ),
        )
        assert pt_unc == pt_1k
        pt_ca = bench_op(
            "w2_0102_auth_open_cached_a",
            cfg["warmup_heavy"],
            cfg["samples_heavy"],
            lambda: ctqc.open_authenticated_object_expanded(
                ctqc.Suite.SOVEREIGN_MAX_FRODO,
                dk_0102_ca,
                f0102["sender_vk"],
                f0102["auth_env"],
                canonical_aad,
                policy=pol_0102,
            ),
        )
        assert pt_ca == pt_1k
        pt_rcpt, rcpt_0102 = bench_op(
            "w2_0102_auth_open_with_receipt",
            cfg["warmup_heavy"],
            cfg["samples_heavy"],
            lambda: ctqc.open_authenticated_object_expanded_with_receipt(
                ctqc.Suite.SOVEREIGN_MAX_FRODO,
                dk_0102_unc,
                f0102["sender_vk"],
                f0102["auth_env"],
                canonical_aad,
                policy=pol_0102,
            ),
        )
        assert pt_rcpt == pt_1k
        wire_sizes["0x0102_receipt_bytes"] = len(rcpt_0102)
        bench_op(
            "w2_0102_verify_ste_receipt",
            cfg["warmup_heavy"],
            cfg["samples_heavy"],
            lambda: ctqc.verify_ste_receipt(
                ctqc.Suite.SOVEREIGN_MAX_FRODO,
                f0102["sender_vk"],
                f0102["recip_ek"],
                pt_1k,
                canonical_aad,
                f0102["receipt"],
                policy=pol_0102,
            ),
        )

    with ctqc.prepare_sig_key(ctqc.Suite.INTEROP_XWING, f0201["sender_seed"], epoch=epoch_v1) as prep_0201, \
         ctqc.expand_kem_key(ctqc.Suite.INTEROP_XWING, f0201["recip_seed"], epoch=epoch_v1) as dk_0201:
        sealed_0201 = bench_op(
            "w2_0201_auth_seal_prepared",
            cfg["warmup_compact"],
            cfg["samples_compact"],
            lambda: ctqc.seal_authenticated_object_prepared(
                ctqc.Suite.INTEROP_XWING,
                f0201["recip_ek"],
                prep_0201,
                pt_1k,
                canonical_aad,
                policy=pol_0201,
            ),
        )
        wire_sizes["0x0201_auth_envelope_bytes"] = len(sealed_0201)
        pt_201 = bench_op(
            "w2_0201_auth_open_expanded",
            cfg["warmup_compact"],
            cfg["samples_compact"],
            lambda: ctqc.open_authenticated_object_expanded(
                ctqc.Suite.INTEROP_XWING,
                dk_0201,
                f0201["sender_vk"],
                f0201["auth_env"],
                canonical_aad,
                policy=pol_0201,
            ),
        )
        assert pt_201 == pt_1k
        pt_201_r, rcpt_0201 = bench_op(
            "w2_0201_auth_open_with_receipt",
            cfg["warmup_compact"],
            cfg["samples_compact"],
            lambda: ctqc.open_authenticated_object_expanded_with_receipt(
                ctqc.Suite.INTEROP_XWING,
                dk_0201,
                f0201["sender_vk"],
                f0201["auth_env"],
                canonical_aad,
                policy=pol_0201,
            ),
        )
        assert pt_201_r == pt_1k
        wire_sizes["0x0201_receipt_bytes"] = len(rcpt_0201)
        bench_op(
            "w2_0201_verify_ste_receipt",
            cfg["warmup_compact"],
            cfg["samples_compact"],
            lambda: ctqc.verify_ste_receipt(
                ctqc.Suite.INTEROP_XWING,
                f0201["sender_vk"],
                f0201["recip_ek"],
                pt_1k,
                canonical_aad,
                f0201["receipt"],
                policy=pol_0201,
            ),
        )

    # --- Workload 3: High-Frequency Marshalling Delta (Single Thread, QPC-batched) ---
    w3_batch = cfg["w3_batch_size"]
    encoded_aad = bench_op(
        "w3_ctx_encode_standard_object_v1",
        cfg["warmup_fast"],
        cfg["samples_fast"],
        lambda: ctqc.encode_canonical_context(
            ctx_map,
            schema_kind=ctqc.CTX_SCHEMA_STANDARD_OBJECT_V1,
            schema_version=1,
        ),
        batch_size=w3_batch,
    )
    assert encoded_aad == canonical_aad
    wire_sizes["canonical_ctx_aad_bytes"] = len(encoded_aad)

    def bench_session_frames(
        *,
        tag: str,
        suite: ctqc.Suite,
        policy: ctqc.Policy,
        sess_fix: dict[str, bytes],
    ) -> None:
        with ctqc.expand_kem_key(
            suite, sess_fix["resp_seed"], epoch=epoch_sess, cache_matrix_a=True
        ) as resp_dk:
            pending, ch = ctqc.session_initiate(
                sess_fix["resp_ek"], suite_id=suite, policy=policy, aad=sess_fix["session_aad"]
            )
            with pending:
                resp_ch, sh = ctqc.session_accept_expanded(
                    resp_dk, ch, suite_id=suite, policy=policy, aad=sess_fix["session_aad"]
                )
                with resp_ch, pending.finish(sh) as init_ch:
                    wire_len = init_ch.frame_wire_len(len(pt_1k))
                    wire_sizes[f"0x{int(suite):04x}_session_1k_frame_bytes"] = wire_len
                    frame_bufs = [bytearray(wire_len) for _ in range(w3_batch)]
                    out_pt = bytearray(len(pt_1k))

                    for _ in range(cfg["warmup_fast"]):
                        w = init_ch.seal_frame_into(pt_1k, frame_bufs[0])
                        assert w == wire_len
                        o = resp_ch.open_frame_into(frame_bufs[0], out_pt)
                        assert o == len(pt_1k)
                    assert bytes(out_pt) == pt_1k

                    n = cfg["samples_fast"]
                    seal_ns: list[int] = [0] * n
                    open_ns: list[int] = [0] * n
                    perf = time.perf_counter_ns
                    seal_fn = init_ch.seal_frame_into
                    open_fn = resp_ch.open_frame_into
                    pt_len = len(pt_1k)
                    for idx in range(n):
                        t0 = perf()
                        for b in range(w3_batch):
                            w = seal_fn(pt_1k, frame_bufs[b])
                            if w != wire_len:
                                raise AssertionError(f"unexpected session seal len ({w})")
                        t1 = perf()
                        for b in range(w3_batch):
                            o = open_fn(frame_bufs[b], out_pt)
                            if o != pt_len:
                                raise AssertionError(f"unexpected session open len ({o})")
                        t2 = perf()
                        seal_ns[idx] = t1 - t0
                        open_ns[idx] = t2 - t1
                    assert bytes(out_pt) == pt_1k
                    metrics[f"w3_{tag}_session_seal_into_1k"] = summarize_ns(seal_ns, batch_size=w3_batch)
                    metrics[f"w3_{tag}_session_open_into_1k"] = summarize_ns(open_ns, batch_size=w3_batch)

    bench_session_frames(
        tag="0114",
        suite=ctqc.Suite.SOVEREIGN_STREAM_AEGIS,
        policy=pol_0114,
        sess_fix=f0114,
    )
    bench_session_frames(
        tag="0112",
        suite=ctqc.Suite.SOVEREIGN_TURBO_MRAE,
        policy=pol_0112,
        sess_fix=f0112,
    )

    return {
        "runtime": "python_ctypes",
        "label": "Python 3.11 (ctypes)",
        "sdk_version": ctqc.version(),
        "wire_sizes": wire_sizes,
        "metrics": metrics,
    }


# ---------------------------------------------------------------------------
# C99 Native FFI Benchmark Harness Source & Cross-OS Compiler Discovery
# ---------------------------------------------------------------------------

C99_BENCH_SOURCE = r"""
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "ctai.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static LARGE_INTEGER g_qpc_freq;
static void timer_init(void) {
    QueryPerformanceFrequency(&g_qpc_freq);
}
static uint64_t now_ns(void) {
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    uint64_t ticks = (uint64_t)c.QuadPart;
    uint64_t freq = (uint64_t)g_qpc_freq.QuadPart;
    return (ticks / freq) * 1000000000ULL + ((ticks % freq) * 1000000000ULL) / freq;
}
#else
#include <time.h>
static void timer_init(void) {}
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

typedef struct Blob {
    uint8_t *ptr;
    size_t len;
} Blob;

typedef struct SuiteFixture {
    Blob recip_seed;
    Blob recip_ek;
    Blob sender_seed;
    Blob sender_vk;
    Blob auth_env;
    Blob receipt;
} SuiteFixture;

typedef struct SessionFixture {
    Blob resp_seed;
    Blob resp_ek;
    Blob session_aad;
} SessionFixture;

static void die(const char *msg) {
    fprintf(stderr, "C99 bench fatal: %s\n", msg);
    exit(1);
}

static void check_ok(const char *op, int32_t rc) {
    if (rc != CTAI_OK) {
        fprintf(stderr, "C99 bench op '%s' failed: status=%d (%s)\n",
                op, rc, ctai_status_message(rc));
        exit(1);
    }
}

static uint32_t read_u32_be(FILE *fp) {
    uint8_t b[4];
    if (fread(b, 1, 4, fp) != 4) {
        die("unexpected EOF reading u32");
    }
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | (uint32_t)b[3];
}

static Blob read_blob(FILE *fp) {
    uint32_t len = read_u32_be(fp);
    uint8_t *p = (uint8_t *)malloc(len > 0 ? (size_t)len : 1u);
    if (!p) {
        die("malloc failed reading blob");
    }
    if (len > 0 && fread(p, 1, (size_t)len, fp) != (size_t)len) {
        die("unexpected EOF reading blob payload");
    }
    Blob out;
    out.ptr = p;
    out.len = (size_t)len;
    return out;
}

static void read_suite_fixture(FILE *fp, SuiteFixture *f) {
    f->recip_seed = read_blob(fp);
    f->recip_ek = read_blob(fp);
    f->sender_seed = read_blob(fp);
    f->sender_vk = read_blob(fp);
    f->auth_env = read_blob(fp);
    f->receipt = read_blob(fp);
}

static void read_session_fixture(FILE *fp, SessionFixture *f) {
    f->resp_seed = read_blob(fp);
    f->resp_ek = read_blob(fp);
    f->session_aad = read_blob(fp);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va < vb) ? -1 : (va > vb ? 1 : 0);
}

static int g_first_metric = 1;
static volatile uint8_t g_bench_sink = 0;

/* Materialize a caller-owned byte copy of a returned CtaiBuffer before freeing it,
 * matching the output-copy work performed by Python/Java/JS managed bindings. */
static void copy_ctai_buffer_to_caller(const CtaiBuffer *buf) {
    if (!buf || !buf->ptr || buf->len == 0u) {
        return;
    }
    uint8_t *owned = (uint8_t *)malloc(buf->len);
    if (!owned) {
        die("malloc failed copying CtaiBuffer to caller");
    }
    memcpy(owned, buf->ptr, buf->len);
    g_bench_sink ^= owned[0] ^ owned[buf->len - 1u];
    free(owned);
}

static void emit_metric_json(const char *name, uint64_t *samples, size_t n, size_t batch_size) {
    if (batch_size == 0u) {
        die("emit_metric_json batch_size must be >= 1");
    }
    qsort(samples, n, sizeof(uint64_t), cmp_u64);
    double sum_ns = 0.0;
    for (size_t i = 0; i < n; ++i) {
        sum_ns += (double)samples[i];
    }
    double divisor = 1000.0 * (double)batch_size;
    double mean_us = (n > 0) ? (sum_ns / (double)n) / divisor : 0.0;
    size_t max_idx = (n > 0) ? (n - 1u) : 0u;
    size_t i50 = (max_idx * 50u + 99u) / 100u;
    size_t i95 = (max_idx * 95u + 99u) / 100u;
    size_t i99 = (max_idx * 99u + 99u) / 100u;
    if (i50 > max_idx) i50 = max_idx;
    if (i95 > max_idx) i95 = max_idx;
    if (i99 > max_idx) i99 = max_idx;

    double p50_us = (n > 0) ? (double)samples[i50] / divisor : 0.0;
    double p95_us = (n > 0) ? (double)samples[i95] / divisor : 0.0;
    double p99_us = (n > 0) ? (double)samples[i99] / divisor : 0.0;
    double min_us = (n > 0) ? (double)samples[0] / divisor : 0.0;
    double max_us = (n > 0) ? (double)samples[max_idx] / divisor : 0.0;
    double ops_s = (mean_us > 0.0) ? (1000000.0 / mean_us) : 0.0;

    if (!g_first_metric) {
        printf(",");
    }
    g_first_metric = 0;
    printf("\"%s\":{\"samples\":%zu,\"batch_size\":%zu,\"mean_us\":%.4f,\"p50_us\":%.4f,\"p95_us\":%.4f,"
           "\"p99_us\":%.4f,\"min_us\":%.4f,\"max_us\":%.4f,\"ops_per_sec\":%.2f}",
           name, n, batch_size, mean_us, p50_us, p95_us, p99_us, min_us, max_us, ops_s);
}

static void bench_session_suite(
    const char *tag,
    uint16_t suite_id,
    uint32_t policy_preset,
    uint32_t epoch_sess,
    const SessionFixture *sf,
    const Blob *pt_1k,
    size_t warmup,
    size_t samples,
    size_t w3_batch_size,
    size_t *out_wire_len
) {
    CtaiPolicy pol = {policy_preset, epoch_sess, 0u, {0, 0, 0}};
    CtaiExpandedKemKey *resp_dk = NULL;
    CtaiSessionPending *pending = NULL;
    CtaiBuffer ch = {NULL, 0, 0};
    CtaiSessionChannel *resp_ch = NULL;
    CtaiBuffer sh = {NULL, 0, 0};
    CtaiSessionChannel *init_ch = NULL;
    size_t wire_len = 0;

    if (samples == 0u || samples > SIZE_MAX / sizeof(uint64_t)) {
        die("session timings allocation overflow");
    }
    if (w3_batch_size == 0u) {
        die("w3_batch_size must be >= 1");
    }

    check_ok("session expand_cached_a",
             ctai_kem_key_expand_cached_matrix_a(suite_id, sf->resp_seed.ptr, epoch_sess, &resp_dk));
    check_ok("session_initiate",
             ctai_session_initiate(suite_id, &pol, sf->resp_ek.ptr, sf->resp_ek.len,
                                   sf->session_aad.ptr, sf->session_aad.len, &pending, &ch));
    check_ok("session_accept_expanded",
             ctai_session_accept_expanded(suite_id, &pol, resp_dk, ch.ptr, ch.len,
                                          sf->session_aad.ptr, sf->session_aad.len, &resp_ch, &sh));
    check_ok("session_finish_initiator",
             ctai_session_finish_initiator(pending, sh.ptr, sh.len, &init_ch));
    ctai_session_pending_free(pending);
    ctai_buffer_free(&ch);
    ctai_buffer_free(&sh);

    check_ok("session_frame_wire_len",
             ctai_session_frame_wire_len(init_ch, pt_1k->len, &wire_len));
    if (wire_len == 0u || w3_batch_size > SIZE_MAX / wire_len) {
        die("session frame batch allocation overflow");
    }
    *out_wire_len = wire_len;

    uint8_t *frame_bufs = (uint8_t *)malloc(w3_batch_size * wire_len);
    uint8_t *out_pt = (uint8_t *)malloc(pt_1k->len);
    uint64_t *seal_ns = (uint64_t *)malloc(samples * sizeof(uint64_t));
    uint64_t *open_ns = (uint64_t *)malloc(samples * sizeof(uint64_t));
    if (!frame_bufs || !out_pt || !seal_ns || !open_ns) {
        die("malloc failed in bench_session_suite");
    }

    size_t written = 0;
    size_t opened = 0;
    for (size_t i = 0; i < warmup; ++i) {
        check_ok("warmup seal_frame_into",
                 ctai_session_seal_frame_into(init_ch, pt_1k->ptr, pt_1k->len, frame_bufs, wire_len, &written));
        check_ok("warmup open_frame_into",
                 ctai_session_open_frame_into(resp_ch, frame_bufs, written, out_pt, pt_1k->len, &opened));
        if (written != wire_len || opened != pt_1k->len) {
            die("warmup frame length mismatch");
        }
    }
    if (memcmp(out_pt, pt_1k->ptr, pt_1k->len) != 0) {
        die("warmup session plaintext mismatch");
    }

    for (size_t i = 0; i < samples; ++i) {
        uint64_t t0 = now_ns();
        for (size_t b = 0; b < w3_batch_size; ++b) {
            uint8_t *slot = frame_bufs + b * wire_len;
            int32_t rc1 = ctai_session_seal_frame_into(
                init_ch, pt_1k->ptr, pt_1k->len, slot, wire_len, &written);
            if (rc1 != CTAI_OK || written != wire_len) {
                die("timed session seal error");
            }
        }
        uint64_t t1 = now_ns();
        for (size_t b = 0; b < w3_batch_size; ++b) {
            uint8_t *slot = frame_bufs + b * wire_len;
            int32_t rc2 = ctai_session_open_frame_into(
                resp_ch, slot, wire_len, out_pt, pt_1k->len, &opened);
            if (rc2 != CTAI_OK || opened != pt_1k->len) {
                die("timed session open error");
            }
        }
        uint64_t t2 = now_ns();
        g_bench_sink ^= out_pt[0];
        seal_ns[i] = t1 - t0;
        open_ns[i] = t2 - t1;
    }
    if (memcmp(out_pt, pt_1k->ptr, pt_1k->len) != 0) {
        die("timed session plaintext mismatch");
    }

    char name_buf[64];
    snprintf(name_buf, sizeof(name_buf), "w3_%s_session_seal_into_1k", tag);
    emit_metric_json(name_buf, seal_ns, samples, w3_batch_size);
    snprintf(name_buf, sizeof(name_buf), "w3_%s_session_open_into_1k", tag);
    emit_metric_json(name_buf, open_ns, samples, w3_batch_size);

    free(open_ns);
    free(seal_ns);
    free(out_pt);
    free(frame_bufs);
    ctai_session_channel_free(init_ch);
    ctai_session_channel_free(resp_ch);
    ctai_kem_key_free(resp_dk);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        die("usage: ctqc_bench <fixture.bin>");
    }
    timer_init();

    FILE *fp = fopen(argv[1], "rb");
    if (!fp) {
        die("failed to open fixture file");
    }

    size_t samples_heavy = (size_t)read_u32_be(fp);
    size_t warmup_heavy = (size_t)read_u32_be(fp);
    size_t samples_cold_0102 = (size_t)read_u32_be(fp);
    size_t warmup_cold_0102 = (size_t)read_u32_be(fp);
    size_t samples_compact = (size_t)read_u32_be(fp);
    size_t warmup_compact = (size_t)read_u32_be(fp);
    size_t samples_fast = (size_t)read_u32_be(fp);
    size_t warmup_fast = (size_t)read_u32_be(fp);
    size_t w3_batch_size = (size_t)read_u32_be(fp);
    uint32_t epoch_v1 = read_u32_be(fp);
    uint32_t epoch_sess = read_u32_be(fp);
    if (w3_batch_size == 0u) {
        die("w3_batch_size must be >= 1");
    }

    Blob pt_1k = read_blob(fp);
    Blob canonical_aad = read_blob(fp);
    uint32_t ctx_count = read_u32_be(fp);
    if (ctx_count != 6u) {
        die("expected exactly 6 STANDARD_OBJECT_V1 entries");
    }
    Blob ctx_keys[6];
    Blob ctx_vals[6];
    CtaiContextEntry ctx_entries[6];
    for (uint32_t i = 0; i < 6u; ++i) {
        ctx_keys[i] = read_blob(fp);
        ctx_vals[i] = read_blob(fp);
        ctx_entries[i].key = ctx_keys[i].ptr;
        ctx_entries[i].key_len = ctx_keys[i].len;
        ctx_entries[i].val = ctx_vals[i].ptr;
        ctx_entries[i].val_len = ctx_vals[i].len;
    }

    SuiteFixture f0102;
    SuiteFixture f0201;
    SessionFixture f0114;
    SessionFixture f0112;
    read_suite_fixture(fp, &f0102);
    read_suite_fixture(fp, &f0201);
    read_session_fixture(fp, &f0114);
    read_session_fixture(fp, &f0112);
    fclose(fp);

    size_t max_samples = samples_fast;
    if (samples_compact > max_samples) max_samples = samples_compact;
    if (samples_heavy > max_samples) max_samples = samples_heavy;
    if (samples_cold_0102 > max_samples) max_samples = samples_cold_0102;
    if (max_samples == 0 || max_samples > SIZE_MAX / sizeof(uint64_t)) {
        die("timings allocation overflow");
    }
    uint64_t *timings = (uint64_t *)malloc(max_samples * sizeof(uint64_t));
    if (!timings) {
        die("malloc failed for timings");
    }

    const CtaiPolicy pol_0102 = {CTAI_POLICY_PRODUCTION_V1_SOVEREIGN, epoch_v1, 0u, {0, 0, 0}};
    const CtaiPolicy pol_0102_sig = {CTAI_POLICY_PRODUCTION_V1_SOVEREIGN, epoch_v1, 1u, {0, 0, 0}};
    const CtaiPolicy pol_0201 = {CTAI_POLICY_PRODUCTION_V1_COMPACT, epoch_v1, 0u, {0, 0, 0}};
    const CtaiPolicy pol_0201_sig = {CTAI_POLICY_PRODUCTION_V1_COMPACT, epoch_v1, 1u, {0, 0, 0}};

    size_t env_0102_len = 0, rcpt_0102_len = 0;
    size_t env_0201_len = 0, rcpt_0201_len = 0;
    size_t ctx_aad_len = 0, wire_0114_len = 0, wire_0112_len = 0;

    printf("{\"runtime\":\"c99_ffi\",\"label\":\"C99 Native (ctai-ffi)\",\"sdk_version\":\"%s\",\"metrics\":{",
           ctai_version());

    /* --- Workload 1 --- */
    for (size_t i = 0; i < warmup_heavy; ++i) {
        CtaiExpandedKemKey *k = NULL;
        check_ok("w1 0102 expand", ctai_kem_key_expand(CTAI_SUITE_SOVEREIGN_MAX_FRODO, f0102.recip_seed.ptr, epoch_v1, &k));
        ctai_kem_key_free(k);
    }
    for (size_t i = 0; i < samples_heavy; ++i) {
        CtaiExpandedKemKey *k = NULL;
        uint64_t t0 = now_ns();
        check_ok("w1 0102 expand", ctai_kem_key_expand(CTAI_SUITE_SOVEREIGN_MAX_FRODO, f0102.recip_seed.ptr, epoch_v1, &k));
        ctai_kem_key_free(k);
        uint64_t t1 = now_ns();
        timings[i] = t1 - t0;
    }
    emit_metric_json("w1_0102_expand_kem_uncached", timings, samples_heavy, 1u);

    for (size_t i = 0; i < warmup_heavy; ++i) {
        CtaiExpandedKemKey *k = NULL;
        check_ok("w1 0102 expand ca", ctai_kem_key_expand_cached_matrix_a(CTAI_SUITE_SOVEREIGN_MAX_FRODO, f0102.recip_seed.ptr, epoch_v1, &k));
        ctai_kem_key_free(k);
    }
    for (size_t i = 0; i < samples_heavy; ++i) {
        CtaiExpandedKemKey *k = NULL;
        uint64_t t0 = now_ns();
        check_ok("w1 0102 expand ca", ctai_kem_key_expand_cached_matrix_a(CTAI_SUITE_SOVEREIGN_MAX_FRODO, f0102.recip_seed.ptr, epoch_v1, &k));
        ctai_kem_key_free(k);
        uint64_t t1 = now_ns();
        timings[i] = t1 - t0;
    }
    emit_metric_json("w1_0102_expand_kem_cached_a", timings, samples_heavy, 1u);

    for (size_t i = 0; i < warmup_heavy; ++i) {
        CtaiPreparedSigKey *k = NULL;
        check_ok("w1 0102 prep sig", ctai_sig_key_prepare(CTAI_SUITE_SOVEREIGN_MAX_FRODO, f0102.sender_seed.ptr, epoch_v1, &k));
        ctai_sig_key_free(k);
    }
    for (size_t i = 0; i < samples_heavy; ++i) {
        CtaiPreparedSigKey *k = NULL;
        uint64_t t0 = now_ns();
        check_ok("w1 0102 prep sig", ctai_sig_key_prepare(CTAI_SUITE_SOVEREIGN_MAX_FRODO, f0102.sender_seed.ptr, epoch_v1, &k));
        ctai_sig_key_free(k);
        uint64_t t1 = now_ns();
        timings[i] = t1 - t0;
    }
    emit_metric_json("w1_0102_prepare_sig_key", timings, samples_heavy, 1u);

    for (size_t i = 0; i < warmup_heavy; ++i) {
        CtaiBuffer out = {NULL, 0, 0};
        check_ok("w1 0102 cold open",
                 ctai_open(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102_sig, f0102.recip_seed.ptr, epoch_v1,
                           f0102.sender_vk.ptr, f0102.sender_vk.len, f0102.auth_env.ptr, f0102.auth_env.len,
                           canonical_aad.ptr, canonical_aad.len, &out));
        if (out.len != pt_1k.len || memcmp(out.ptr, pt_1k.ptr, pt_1k.len) != 0) die("0102 cold open mismatch");
        copy_ctai_buffer_to_caller(&out);
        ctai_buffer_free(&out);
    }
    for (size_t i = 0; i < samples_heavy; ++i) {
        CtaiBuffer out = {NULL, 0, 0};
        uint64_t t0 = now_ns();
        check_ok("w1 0102 cold open",
                 ctai_open(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102_sig, f0102.recip_seed.ptr, epoch_v1,
                           f0102.sender_vk.ptr, f0102.sender_vk.len, f0102.auth_env.ptr, f0102.auth_env.len,
                           canonical_aad.ptr, canonical_aad.len, &out));
        copy_ctai_buffer_to_caller(&out);
        ctai_buffer_free(&out);
        uint64_t t1 = now_ns();
        timings[i] = t1 - t0;
    }
    emit_metric_json("w1_0102_cold_open_ste", timings, samples_heavy, 1u);

    for (size_t i = 0; i < warmup_cold_0102; ++i) {
        CtaiBuffer out = {NULL, 0, 0};
        check_ok("w1 0102 cold seal",
                 ctai_seal(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102_sig, f0102.recip_ek.ptr, f0102.recip_ek.len,
                           f0102.sender_seed.ptr, epoch_v1, pt_1k.ptr, pt_1k.len,
                           canonical_aad.ptr, canonical_aad.len, &out));
        copy_ctai_buffer_to_caller(&out);
        ctai_buffer_free(&out);
    }
    for (size_t i = 0; i < samples_cold_0102; ++i) {
        CtaiBuffer out = {NULL, 0, 0};
        uint64_t t0 = now_ns();
        check_ok("w1 0102 cold seal",
                 ctai_seal(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102_sig, f0102.recip_ek.ptr, f0102.recip_ek.len,
                           f0102.sender_seed.ptr, epoch_v1, pt_1k.ptr, pt_1k.len,
                           canonical_aad.ptr, canonical_aad.len, &out));
        copy_ctai_buffer_to_caller(&out);
        ctai_buffer_free(&out);
        uint64_t t1 = now_ns();
        timings[i] = t1 - t0;
    }
    emit_metric_json("w1_0102_cold_seal_ste", timings, samples_cold_0102, 1u);

    for (size_t i = 0; i < warmup_compact; ++i) {
        CtaiExpandedKemKey *k = NULL;
        check_ok("w1 0201 expand", ctai_kem_key_expand(CTAI_SUITE_INTEROP_XWING, f0201.recip_seed.ptr, epoch_v1, &k));
        ctai_kem_key_free(k);
    }
    for (size_t i = 0; i < samples_compact; ++i) {
        CtaiExpandedKemKey *k = NULL;
        uint64_t t0 = now_ns();
        check_ok("w1 0201 expand", ctai_kem_key_expand(CTAI_SUITE_INTEROP_XWING, f0201.recip_seed.ptr, epoch_v1, &k));
        ctai_kem_key_free(k);
        uint64_t t1 = now_ns();
        timings[i] = t1 - t0;
    }
    emit_metric_json("w1_0201_expand_kem", timings, samples_compact, 1u);

    for (size_t i = 0; i < warmup_compact; ++i) {
        CtaiPreparedSigKey *k = NULL;
        check_ok("w1 0201 prep sig", ctai_sig_key_prepare(CTAI_SUITE_INTEROP_XWING, f0201.sender_seed.ptr, epoch_v1, &k));
        ctai_sig_key_free(k);
    }
    for (size_t i = 0; i < samples_compact; ++i) {
        CtaiPreparedSigKey *k = NULL;
        uint64_t t0 = now_ns();
        check_ok("w1 0201 prep sig", ctai_sig_key_prepare(CTAI_SUITE_INTEROP_XWING, f0201.sender_seed.ptr, epoch_v1, &k));
        ctai_sig_key_free(k);
        uint64_t t1 = now_ns();
        timings[i] = t1 - t0;
    }
    emit_metric_json("w1_0201_prepare_sig_key", timings, samples_compact, 1u);

    for (size_t i = 0; i < warmup_compact; ++i) {
        CtaiBuffer out = {NULL, 0, 0};
        check_ok("w1 0201 cold open",
                 ctai_open(CTAI_SUITE_INTEROP_XWING, &pol_0201_sig, f0201.recip_seed.ptr, epoch_v1,
                           f0201.sender_vk.ptr, f0201.sender_vk.len, f0201.auth_env.ptr, f0201.auth_env.len,
                           canonical_aad.ptr, canonical_aad.len, &out));
        if (out.len != pt_1k.len || memcmp(out.ptr, pt_1k.ptr, pt_1k.len) != 0) die("0201 cold open mismatch");
        copy_ctai_buffer_to_caller(&out);
        ctai_buffer_free(&out);
    }
    for (size_t i = 0; i < samples_compact; ++i) {
        CtaiBuffer out = {NULL, 0, 0};
        uint64_t t0 = now_ns();
        check_ok("w1 0201 cold open",
                 ctai_open(CTAI_SUITE_INTEROP_XWING, &pol_0201_sig, f0201.recip_seed.ptr, epoch_v1,
                           f0201.sender_vk.ptr, f0201.sender_vk.len, f0201.auth_env.ptr, f0201.auth_env.len,
                           canonical_aad.ptr, canonical_aad.len, &out));
        copy_ctai_buffer_to_caller(&out);
        ctai_buffer_free(&out);
        uint64_t t1 = now_ns();
        timings[i] = t1 - t0;
    }
    emit_metric_json("w1_0201_cold_open_ste", timings, samples_compact, 1u);

    for (size_t i = 0; i < warmup_compact; ++i) {
        CtaiBuffer out = {NULL, 0, 0};
        check_ok("w1 0201 cold seal",
                 ctai_seal(CTAI_SUITE_INTEROP_XWING, &pol_0201_sig, f0201.recip_ek.ptr, f0201.recip_ek.len,
                           f0201.sender_seed.ptr, epoch_v1, pt_1k.ptr, pt_1k.len,
                           canonical_aad.ptr, canonical_aad.len, &out));
        copy_ctai_buffer_to_caller(&out);
        ctai_buffer_free(&out);
    }
    for (size_t i = 0; i < samples_compact; ++i) {
        CtaiBuffer out = {NULL, 0, 0};
        uint64_t t0 = now_ns();
        check_ok("w1 0201 cold seal",
                 ctai_seal(CTAI_SUITE_INTEROP_XWING, &pol_0201_sig, f0201.recip_ek.ptr, f0201.recip_ek.len,
                           f0201.sender_seed.ptr, epoch_v1, pt_1k.ptr, pt_1k.len,
                           canonical_aad.ptr, canonical_aad.len, &out));
        copy_ctai_buffer_to_caller(&out);
        ctai_buffer_free(&out);
        uint64_t t1 = now_ns();
        timings[i] = t1 - t0;
    }
    emit_metric_json("w1_0201_cold_seal_ste", timings, samples_compact, 1u);

    /* Apples-to-apples prepared counterparts for Workload 1 (same ctai_open/ctai_seal API family) */
    {
        CtaiPreparedSigKey *prep0102 = NULL;
        CtaiExpandedKemKey *dk0102_unc = NULL;
        CtaiExpandedKemKey *dk0102_ca = NULL;
        check_ok("w1 prep 0102", ctai_sig_key_prepare(CTAI_SUITE_SOVEREIGN_MAX_FRODO, f0102.sender_seed.ptr, epoch_v1, &prep0102));
        check_ok("w1 dk_unc 0102", ctai_kem_key_expand(CTAI_SUITE_SOVEREIGN_MAX_FRODO, f0102.recip_seed.ptr, epoch_v1, &dk0102_unc));
        check_ok("w1 dk_ca 0102", ctai_kem_key_expand_cached_matrix_a(CTAI_SUITE_SOVEREIGN_MAX_FRODO, f0102.recip_seed.ptr, epoch_v1, &dk0102_ca));

        for (size_t i = 0; i < warmup_heavy; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            check_ok("w1 0102 prep open",
                     ctai_open_expanded(dk0102_unc, &pol_0102_sig,
                                        f0102.sender_vk.ptr, f0102.sender_vk.len,
                                        f0102.auth_env.ptr, f0102.auth_env.len,
                                        canonical_aad.ptr, canonical_aad.len, &out));
            if (out.len != pt_1k.len || memcmp(out.ptr, pt_1k.ptr, pt_1k.len) != 0) die("0102 prep open mismatch");
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
        }
        for (size_t i = 0; i < samples_heavy; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            uint64_t t0 = now_ns();
            check_ok("w1 0102 prep open",
                     ctai_open_expanded(dk0102_unc, &pol_0102_sig,
                                        f0102.sender_vk.ptr, f0102.sender_vk.len,
                                        f0102.auth_env.ptr, f0102.auth_env.len,
                                        canonical_aad.ptr, canonical_aad.len, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w1_0102_prepared_open_ste", timings, samples_heavy, 1u);

        for (size_t i = 0; i < warmup_heavy; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            check_ok("w1 0102 prep open ca",
                     ctai_open_expanded(dk0102_ca, &pol_0102_sig,
                                        f0102.sender_vk.ptr, f0102.sender_vk.len,
                                        f0102.auth_env.ptr, f0102.auth_env.len,
                                        canonical_aad.ptr, canonical_aad.len, &out));
            if (out.len != pt_1k.len || memcmp(out.ptr, pt_1k.ptr, pt_1k.len) != 0) die("0102 prep open ca mismatch");
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
        }
        for (size_t i = 0; i < samples_heavy; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            uint64_t t0 = now_ns();
            check_ok("w1 0102 prep open ca",
                     ctai_open_expanded(dk0102_ca, &pol_0102_sig,
                                        f0102.sender_vk.ptr, f0102.sender_vk.len,
                                        f0102.auth_env.ptr, f0102.auth_env.len,
                                        canonical_aad.ptr, canonical_aad.len, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w1_0102_prepared_open_cached_a", timings, samples_heavy, 1u);

        for (size_t i = 0; i < warmup_heavy; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            check_ok("w1 0102 prep seal",
                     ctai_seal_prepared(prep0102, &pol_0102_sig,
                                        f0102.recip_ek.ptr, f0102.recip_ek.len,
                                        pt_1k.ptr, pt_1k.len,
                                        canonical_aad.ptr, canonical_aad.len, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
        }
        for (size_t i = 0; i < samples_heavy; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            uint64_t t0 = now_ns();
            check_ok("w1 0102 prep seal",
                     ctai_seal_prepared(prep0102, &pol_0102_sig,
                                        f0102.recip_ek.ptr, f0102.recip_ek.len,
                                        pt_1k.ptr, pt_1k.len,
                                        canonical_aad.ptr, canonical_aad.len, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w1_0102_prepared_seal_ste", timings, samples_heavy, 1u);

        ctai_kem_key_free(dk0102_ca);
        ctai_kem_key_free(dk0102_unc);
        ctai_sig_key_free(prep0102);
    }

    {
        CtaiPreparedSigKey *prep0201 = NULL;
        CtaiExpandedKemKey *dk0201 = NULL;
        check_ok("w1 prep 0201", ctai_sig_key_prepare(CTAI_SUITE_INTEROP_XWING, f0201.sender_seed.ptr, epoch_v1, &prep0201));
        check_ok("w1 dk 0201", ctai_kem_key_expand(CTAI_SUITE_INTEROP_XWING, f0201.recip_seed.ptr, epoch_v1, &dk0201));

        for (size_t i = 0; i < warmup_compact; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            check_ok("w1 0201 prep open",
                     ctai_open_expanded(dk0201, &pol_0201_sig,
                                        f0201.sender_vk.ptr, f0201.sender_vk.len,
                                        f0201.auth_env.ptr, f0201.auth_env.len,
                                        canonical_aad.ptr, canonical_aad.len, &out));
            if (out.len != pt_1k.len || memcmp(out.ptr, pt_1k.ptr, pt_1k.len) != 0) die("0201 prep open mismatch");
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
        }
        for (size_t i = 0; i < samples_compact; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            uint64_t t0 = now_ns();
            check_ok("w1 0201 prep open",
                     ctai_open_expanded(dk0201, &pol_0201_sig,
                                        f0201.sender_vk.ptr, f0201.sender_vk.len,
                                        f0201.auth_env.ptr, f0201.auth_env.len,
                                        canonical_aad.ptr, canonical_aad.len, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w1_0201_prepared_open_ste", timings, samples_compact, 1u);

        for (size_t i = 0; i < warmup_compact; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            check_ok("w1 0201 prep seal",
                     ctai_seal_prepared(prep0201, &pol_0201_sig,
                                        f0201.recip_ek.ptr, f0201.recip_ek.len,
                                        pt_1k.ptr, pt_1k.len,
                                        canonical_aad.ptr, canonical_aad.len, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
        }
        for (size_t i = 0; i < samples_compact; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            uint64_t t0 = now_ns();
            check_ok("w1 0201 prep seal",
                     ctai_seal_prepared(prep0201, &pol_0201_sig,
                                        f0201.recip_ek.ptr, f0201.recip_ek.len,
                                        pt_1k.ptr, pt_1k.len,
                                        canonical_aad.ptr, canonical_aad.len, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w1_0201_prepared_seal_ste", timings, samples_compact, 1u);

        ctai_kem_key_free(dk0201);
        ctai_sig_key_free(prep0201);
    }

    /* --- Workload 2: 0x0102 --- */
    {
        CtaiPreparedSigKey *prep = NULL;
        CtaiExpandedKemKey *dk_unc = NULL;
        CtaiExpandedKemKey *dk_ca = NULL;
        check_ok("prep 0102", ctai_sig_key_prepare(CTAI_SUITE_SOVEREIGN_MAX_FRODO, f0102.sender_seed.ptr, epoch_v1, &prep));
        check_ok("dk_unc 0102", ctai_kem_key_expand(CTAI_SUITE_SOVEREIGN_MAX_FRODO, f0102.recip_seed.ptr, epoch_v1, &dk_unc));
        check_ok("dk_ca 0102", ctai_kem_key_expand_cached_matrix_a(CTAI_SUITE_SOVEREIGN_MAX_FRODO, f0102.recip_seed.ptr, epoch_v1, &dk_ca));

        for (size_t i = 0; i < warmup_heavy; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            check_ok("w2 0102 seal",
                     ctai_seal_authenticated_object_prepared(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102,
                         f0102.recip_ek.ptr, f0102.recip_ek.len, prep, pt_1k.ptr, pt_1k.len,
                         canonical_aad.ptr, canonical_aad.len, &out));
            env_0102_len = out.len;
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
        }
        for (size_t i = 0; i < samples_heavy; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            uint64_t t0 = now_ns();
            check_ok("w2 0102 seal",
                     ctai_seal_authenticated_object_prepared(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102,
                         f0102.recip_ek.ptr, f0102.recip_ek.len, prep, pt_1k.ptr, pt_1k.len,
                         canonical_aad.ptr, canonical_aad.len, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w2_0102_auth_seal_prepared", timings, samples_heavy, 1u);

        for (size_t i = 0; i < warmup_heavy; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            check_ok("w2 0102 open unc",
                     ctai_open_authenticated_object_expanded(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102, dk_unc,
                         f0102.sender_vk.ptr, f0102.sender_vk.len, f0102.auth_env.ptr, f0102.auth_env.len,
                         canonical_aad.ptr, canonical_aad.len, &out));
            if (out.len != pt_1k.len || memcmp(out.ptr, pt_1k.ptr, pt_1k.len) != 0) die("0102 open mismatch");
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
        }
        for (size_t i = 0; i < samples_heavy; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            uint64_t t0 = now_ns();
            check_ok("w2 0102 open unc",
                     ctai_open_authenticated_object_expanded(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102, dk_unc,
                         f0102.sender_vk.ptr, f0102.sender_vk.len, f0102.auth_env.ptr, f0102.auth_env.len,
                         canonical_aad.ptr, canonical_aad.len, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w2_0102_auth_open_expanded", timings, samples_heavy, 1u);

        for (size_t i = 0; i < warmup_heavy; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            check_ok("w2 0102 open ca",
                     ctai_open_authenticated_object_expanded(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102, dk_ca,
                         f0102.sender_vk.ptr, f0102.sender_vk.len, f0102.auth_env.ptr, f0102.auth_env.len,
                         canonical_aad.ptr, canonical_aad.len, &out));
            if (out.len != pt_1k.len || memcmp(out.ptr, pt_1k.ptr, pt_1k.len) != 0) die("0102 open ca mismatch");
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
        }
        for (size_t i = 0; i < samples_heavy; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            uint64_t t0 = now_ns();
            check_ok("w2 0102 open ca",
                     ctai_open_authenticated_object_expanded(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102, dk_ca,
                         f0102.sender_vk.ptr, f0102.sender_vk.len, f0102.auth_env.ptr, f0102.auth_env.len,
                         canonical_aad.ptr, canonical_aad.len, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w2_0102_auth_open_cached_a", timings, samples_heavy, 1u);

        for (size_t i = 0; i < warmup_heavy; ++i) {
            CtaiBuffer out_pt = {NULL, 0, 0};
            CtaiBuffer out_rcpt = {NULL, 0, 0};
            check_ok("w2 0102 open rcpt",
                     ctai_open_authenticated_object_expanded_with_receipt(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102, dk_unc,
                         f0102.sender_vk.ptr, f0102.sender_vk.len, f0102.auth_env.ptr, f0102.auth_env.len,
                         canonical_aad.ptr, canonical_aad.len, &out_pt, &out_rcpt));
            rcpt_0102_len = out_rcpt.len;
            copy_ctai_buffer_to_caller(&out_pt);
            copy_ctai_buffer_to_caller(&out_rcpt);
            ctai_buffer_free(&out_pt);
            ctai_buffer_free(&out_rcpt);
        }
        for (size_t i = 0; i < samples_heavy; ++i) {
            CtaiBuffer out_pt = {NULL, 0, 0};
            CtaiBuffer out_rcpt = {NULL, 0, 0};
            uint64_t t0 = now_ns();
            check_ok("w2 0102 open rcpt",
                     ctai_open_authenticated_object_expanded_with_receipt(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102, dk_unc,
                         f0102.sender_vk.ptr, f0102.sender_vk.len, f0102.auth_env.ptr, f0102.auth_env.len,
                         canonical_aad.ptr, canonical_aad.len, &out_pt, &out_rcpt));
            copy_ctai_buffer_to_caller(&out_pt);
            copy_ctai_buffer_to_caller(&out_rcpt);
            ctai_buffer_free(&out_pt);
            ctai_buffer_free(&out_rcpt);
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w2_0102_auth_open_with_receipt", timings, samples_heavy, 1u);

        for (size_t i = 0; i < warmup_heavy; ++i) {
            check_ok("w2 0102 verify rcpt",
                     ctai_verify_ste_receipt(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102,
                         f0102.sender_vk.ptr, f0102.sender_vk.len,
                         f0102.recip_ek.ptr, f0102.recip_ek.len,
                         pt_1k.ptr, pt_1k.len,
                         canonical_aad.ptr, canonical_aad.len, f0102.receipt.ptr, f0102.receipt.len));
        }
        for (size_t i = 0; i < samples_heavy; ++i) {
            uint64_t t0 = now_ns();
            check_ok("w2 0102 verify rcpt",
                     ctai_verify_ste_receipt(CTAI_SUITE_SOVEREIGN_MAX_FRODO, &pol_0102,
                         f0102.sender_vk.ptr, f0102.sender_vk.len,
                         f0102.recip_ek.ptr, f0102.recip_ek.len,
                         pt_1k.ptr, pt_1k.len,
                         canonical_aad.ptr, canonical_aad.len, f0102.receipt.ptr, f0102.receipt.len));
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w2_0102_verify_ste_receipt", timings, samples_heavy, 1u);

        ctai_kem_key_free(dk_ca);
        ctai_kem_key_free(dk_unc);
        ctai_sig_key_free(prep);
    }

    /* --- Workload 2: 0x0201 --- */
    {
        CtaiPreparedSigKey *prep = NULL;
        CtaiExpandedKemKey *dk = NULL;
        check_ok("prep 0201", ctai_sig_key_prepare(CTAI_SUITE_INTEROP_XWING, f0201.sender_seed.ptr, epoch_v1, &prep));
        check_ok("dk 0201", ctai_kem_key_expand(CTAI_SUITE_INTEROP_XWING, f0201.recip_seed.ptr, epoch_v1, &dk));

        for (size_t i = 0; i < warmup_compact; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            check_ok("w2 0201 seal",
                     ctai_seal_authenticated_object_prepared(CTAI_SUITE_INTEROP_XWING, &pol_0201,
                         f0201.recip_ek.ptr, f0201.recip_ek.len, prep, pt_1k.ptr, pt_1k.len,
                         canonical_aad.ptr, canonical_aad.len, &out));
            env_0201_len = out.len;
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
        }
        for (size_t i = 0; i < samples_compact; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            uint64_t t0 = now_ns();
            check_ok("w2 0201 seal",
                     ctai_seal_authenticated_object_prepared(CTAI_SUITE_INTEROP_XWING, &pol_0201,
                         f0201.recip_ek.ptr, f0201.recip_ek.len, prep, pt_1k.ptr, pt_1k.len,
                         canonical_aad.ptr, canonical_aad.len, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w2_0201_auth_seal_prepared", timings, samples_compact, 1u);

        for (size_t i = 0; i < warmup_compact; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            check_ok("w2 0201 open",
                     ctai_open_authenticated_object_expanded(CTAI_SUITE_INTEROP_XWING, &pol_0201, dk,
                         f0201.sender_vk.ptr, f0201.sender_vk.len, f0201.auth_env.ptr, f0201.auth_env.len,
                         canonical_aad.ptr, canonical_aad.len, &out));
            if (out.len != pt_1k.len || memcmp(out.ptr, pt_1k.ptr, pt_1k.len) != 0) die("0201 open mismatch");
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
        }
        for (size_t i = 0; i < samples_compact; ++i) {
            CtaiBuffer out = {NULL, 0, 0};
            uint64_t t0 = now_ns();
            check_ok("w2 0201 open",
                     ctai_open_authenticated_object_expanded(CTAI_SUITE_INTEROP_XWING, &pol_0201, dk,
                         f0201.sender_vk.ptr, f0201.sender_vk.len, f0201.auth_env.ptr, f0201.auth_env.len,
                         canonical_aad.ptr, canonical_aad.len, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w2_0201_auth_open_expanded", timings, samples_compact, 1u);

        for (size_t i = 0; i < warmup_compact; ++i) {
            CtaiBuffer out_pt = {NULL, 0, 0};
            CtaiBuffer out_rcpt = {NULL, 0, 0};
            check_ok("w2 0201 open rcpt",
                     ctai_open_authenticated_object_expanded_with_receipt(CTAI_SUITE_INTEROP_XWING, &pol_0201, dk,
                         f0201.sender_vk.ptr, f0201.sender_vk.len, f0201.auth_env.ptr, f0201.auth_env.len,
                         canonical_aad.ptr, canonical_aad.len, &out_pt, &out_rcpt));
            rcpt_0201_len = out_rcpt.len;
            copy_ctai_buffer_to_caller(&out_pt);
            copy_ctai_buffer_to_caller(&out_rcpt);
            ctai_buffer_free(&out_pt);
            ctai_buffer_free(&out_rcpt);
        }
        for (size_t i = 0; i < samples_compact; ++i) {
            CtaiBuffer out_pt = {NULL, 0, 0};
            CtaiBuffer out_rcpt = {NULL, 0, 0};
            uint64_t t0 = now_ns();
            check_ok("w2 0201 open rcpt",
                     ctai_open_authenticated_object_expanded_with_receipt(CTAI_SUITE_INTEROP_XWING, &pol_0201, dk,
                         f0201.sender_vk.ptr, f0201.sender_vk.len, f0201.auth_env.ptr, f0201.auth_env.len,
                         canonical_aad.ptr, canonical_aad.len, &out_pt, &out_rcpt));
            copy_ctai_buffer_to_caller(&out_pt);
            copy_ctai_buffer_to_caller(&out_rcpt);
            ctai_buffer_free(&out_pt);
            ctai_buffer_free(&out_rcpt);
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w2_0201_auth_open_with_receipt", timings, samples_compact, 1u);

        for (size_t i = 0; i < warmup_compact; ++i) {
            check_ok("w2 0201 verify rcpt",
                     ctai_verify_ste_receipt(CTAI_SUITE_INTEROP_XWING, &pol_0201,
                         f0201.sender_vk.ptr, f0201.sender_vk.len,
                         f0201.recip_ek.ptr, f0201.recip_ek.len,
                         pt_1k.ptr, pt_1k.len,
                         canonical_aad.ptr, canonical_aad.len, f0201.receipt.ptr, f0201.receipt.len));
        }
        for (size_t i = 0; i < samples_compact; ++i) {
            uint64_t t0 = now_ns();
            check_ok("w2 0201 verify rcpt",
                     ctai_verify_ste_receipt(CTAI_SUITE_INTEROP_XWING, &pol_0201,
                         f0201.sender_vk.ptr, f0201.sender_vk.len,
                         f0201.recip_ek.ptr, f0201.recip_ek.len,
                         pt_1k.ptr, pt_1k.len,
                         canonical_aad.ptr, canonical_aad.len, f0201.receipt.ptr, f0201.receipt.len));
            uint64_t t1 = now_ns();
            timings[i] = t1 - t0;
        }
        emit_metric_json("w2_0201_verify_ste_receipt", timings, samples_compact, 1u);

        ctai_kem_key_free(dk);
        ctai_sig_key_free(prep);
    }

    /* --- Workload 3: High-Frequency Marshalling Delta (QPC-batched + symmetric copy) --- */
    for (size_t i = 0; i < warmup_fast; ++i) {
        CtaiBuffer out = {NULL, 0, 0};
        check_ok("w3 ctx encode",
                 ctai_context_encode_canonical(CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1, 1u, ctx_entries, 6u, &out));
        if (i == 0 && (out.len != canonical_aad.len || memcmp(out.ptr, canonical_aad.ptr, canonical_aad.len) != 0)) {
            die("C99 canonical AAD mismatch");
        }
        ctx_aad_len = out.len;
        copy_ctai_buffer_to_caller(&out);
        ctai_buffer_free(&out);
    }
    for (size_t i = 0; i < samples_fast; ++i) {
        uint64_t t0 = now_ns();
        for (size_t b = 0; b < w3_batch_size; ++b) {
            CtaiBuffer out = {NULL, 0, 0};
            check_ok("w3 ctx encode",
                     ctai_context_encode_canonical(CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1, 1u, ctx_entries, 6u, &out));
            copy_ctai_buffer_to_caller(&out);
            ctai_buffer_free(&out);
        }
        uint64_t t1 = now_ns();
        timings[i] = t1 - t0;
    }
    emit_metric_json("w3_ctx_encode_standard_object_v1", timings, samples_fast, w3_batch_size);

    bench_session_suite("0114", CTAI_SUITE_SOVEREIGN_STREAM_AEGIS, CTAI_POLICY_SOVEREIGN_STREAM_HFT,
                        epoch_sess, &f0114, &pt_1k, warmup_fast, samples_fast, w3_batch_size, &wire_0114_len);
    bench_session_suite("0112", CTAI_SUITE_SOVEREIGN_TURBO_MRAE, CTAI_POLICY_SOVEREIGN_MAX,
                        epoch_sess, &f0112, &pt_1k, warmup_fast, samples_fast, w3_batch_size, &wire_0112_len);

    printf("},\"wire_sizes\":{"
           "\"0x0102_auth_envelope_bytes\":%zu,"
           "\"0x0102_receipt_bytes\":%zu,"
           "\"0x0201_auth_envelope_bytes\":%zu,"
           "\"0x0201_receipt_bytes\":%zu,"
           "\"canonical_ctx_aad_bytes\":%zu,"
           "\"0x0114_session_1k_frame_bytes\":%zu,"
           "\"0x0112_session_1k_frame_bytes\":%zu}}\n",
           env_0102_len, rcpt_0102_len, env_0201_len, rcpt_0201_len,
           ctx_aad_len, wire_0114_len, wire_0112_len);

    free(timings);
    return 0;
}
"""


def find_vcvars64() -> Path | None:
    if not sys.platform.startswith("win"):
        return None
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    vswhere = Path(pf86) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if not vswhere.is_file():
        return None
    proc = subprocess.run(
        [
            str(vswhere),
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    vcvars = Path(proc.stdout.strip().splitlines()[0].strip()) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
    return vcvars if vcvars.is_file() else None


def compile_and_run_c99_benchmarks(
    tmpdir: Path,
    ffi_lib: Path,
    fixture_bin: Path,
) -> tuple[dict[str, Any] | None, str | None]:
    src_path = tmpdir / "ctqc_bench.c"
    src_path.write_text(C99_BENCH_SOURCE, encoding="utf-8")
    include_dir = REPO_ROOT / "bindings" / "c"
    exe_path = tmpdir / ("ctqc_bench.exe" if sys.platform.startswith("win") else "ctqc_bench")
    compiler_info: str | None = None

    if sys.platform.startswith("win"):
        import_lib = ffi_lib.parent / "ctai_ffi.dll.lib"
        cl_on_path = shutil.which("cl")
        vcvars = None if cl_on_path else find_vcvars64()
        if (cl_on_path or vcvars) and import_lib.is_file():
            obj_path = tmpdir / "ctqc_bench.obj"
            bat_path = tmpdir / "build_c_bench.bat"
            lines = ["@echo off"]
            if vcvars:
                lines.append(f'call "{vcvars}" >NUL 2>&1')
            lines.append(
                f'cl /O2 /W3 /I"{include_dir}" "{src_path}" "{import_lib}" '
                f'/Fe:"{exe_path}" /Fo:"{obj_path}"'
            )
            bat_path.write_text("\r\n".join(lines) + "\r\n", encoding="utf-8")
            proc = subprocess.run(
                ["cmd.exe", "/d", "/c", str(bat_path)],
                cwd=str(tmpdir),
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"MSVC cl.exe failed compiling C99 benchmark (rc={proc.returncode}):\n"
                    f"{proc.stdout}\n{proc.stderr}"
                )
            for line in (proc.stderr + "\n" + proc.stdout).splitlines():
                stripped = line.strip()
                if "19." in stripped or "Compiler Version" in stripped or "compilador" in stripped.lower():
                    compiler_info = stripped
                    break
            compiler_info = compiler_info or "MSVC cl.exe"
        else:
            cc = shutil.which("gcc") or shutil.which("clang")
            if not cc:
                return None, None
            compiler_info = _run_version_cmd([cc, "--version"]) or cc
            proc = subprocess.run(
                [
                    cc,
                    "-O3",
                    "-std=c99",
                    "-Wall",
                    "-Wextra",
                    f"-I{include_dir}",
                    str(src_path),
                    str(ffi_lib),
                    "-o",
                    str(exe_path),
                ],
                cwd=str(tmpdir),
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"{cc} failed compiling C99 benchmark (rc={proc.returncode}):\n"
                    f"{proc.stdout}\n{proc.stderr}"
                )
    else:
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if not cc:
            return None, None
        compiler_info = (_run_version_cmd([cc, "--version"]) or cc).split(" | ")[0]
        proc = subprocess.run(
            [
                cc,
                "-O3",
                "-std=c99",
                "-Wall",
                "-Wextra",
                f"-I{include_dir}",
                str(src_path),
                f"-L{ffi_lib.parent}",
                f"-Wl,-rpath,{ffi_lib.parent}",
                "-lctai_ffi",
                "-o",
                str(exe_path),
            ],
            cwd=str(tmpdir),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"{cc} failed compiling C99 benchmark (rc={proc.returncode}):\n"
                f"{proc.stdout}\n{proc.stderr}"
            )

    env = os.environ.copy()
    lib_dir_str = str(ffi_lib.parent)
    if sys.platform.startswith("win"):
        env["PATH"] = lib_dir_str + os.pathsep + env.get("PATH", "")
    elif sys.platform == "darwin":
        env["DYLD_LIBRARY_PATH"] = lib_dir_str + os.pathsep + env.get("DYLD_LIBRARY_PATH", "")
    else:
        env["LD_LIBRARY_PATH"] = lib_dir_str + os.pathsep + env.get("LD_LIBRARY_PATH", "")

    run_proc = subprocess.run(
        [str(exe_path), str(fixture_bin)],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if run_proc.returncode != 0:
        raise RuntimeError(
            f"C99 benchmark runner failed (rc={run_proc.returncode}):\n"
            f"{run_proc.stdout}\n{run_proc.stderr}"
        )
    return json.loads(run_proc.stdout.strip()), compiler_info


# ---------------------------------------------------------------------------
# Java 22-25 Panama FFM Benchmark Runner
# ---------------------------------------------------------------------------

JAVA_BENCH_SOURCE = r"""
import ai.crimsontide.ctai.*;
import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.Supplier;

public final class SdkMarshallingBench {
    private static final class SuiteFixture {
        byte[] recipSeed;
        byte[] recipEk;
        byte[] senderSeed;
        byte[] senderVk;
        byte[] authEnv;
        byte[] receipt;
    }

    private static final class SessionFixture {
        byte[] respSeed;
        byte[] respEk;
        byte[] sessionAad;
    }

    private static byte[] readBlob(DataInputStream in) throws Exception {
        int len = in.readInt();
        byte[] out = new byte[len];
        in.readFully(out);
        return out;
    }

    private static SuiteFixture readSuiteFixture(DataInputStream in) throws Exception {
        SuiteFixture f = new SuiteFixture();
        f.recipSeed = readBlob(in);
        f.recipEk = readBlob(in);
        f.senderSeed = readBlob(in);
        f.senderVk = readBlob(in);
        f.authEnv = readBlob(in);
        f.receipt = readBlob(in);
        return f;
    }

    private static SessionFixture readSessionFixture(DataInputStream in) throws Exception {
        SessionFixture f = new SessionFixture();
        f.respSeed = readBlob(in);
        f.respEk = readBlob(in);
        f.sessionAad = readBlob(in);
        return f;
    }

    private static boolean firstMetric = true;

    private static void emitMetric(String name, long[] samplesNs) {
        emitMetric(name, samplesNs, 1);
    }

    private static void emitMetric(String name, long[] samplesNs, int batchSize) {
        if (batchSize < 1) {
            throw new IllegalArgumentException("batchSize must be >= 1");
        }
        int n = samplesNs.length;
        Arrays.sort(samplesNs);
        double sum = 0.0;
        for (long v : samplesNs) {
            sum += (double) v;
        }
        double divisor = 1000.0 * (double) batchSize;
        double meanUs = n > 0 ? (sum / (double) n) / divisor : 0.0;
        int maxIdx = Math.max(0, n - 1);
        int i50 = Math.min(maxIdx, (maxIdx * 50 + 99) / 100);
        int i95 = Math.min(maxIdx, (maxIdx * 95 + 99) / 100);
        int i99 = Math.min(maxIdx, (maxIdx * 99 + 99) / 100);
        double p50Us = n > 0 ? (double) samplesNs[i50] / divisor : 0.0;
        double p95Us = n > 0 ? (double) samplesNs[i95] / divisor : 0.0;
        double p99Us = n > 0 ? (double) samplesNs[i99] / divisor : 0.0;
        double minUs = n > 0 ? (double) samplesNs[0] / divisor : 0.0;
        double maxUs = n > 0 ? (double) samplesNs[maxIdx] / divisor : 0.0;
        double opsS = meanUs > 0.0 ? 1_000_000.0 / meanUs : 0.0;

        if (!firstMetric) {
            System.out.print(',');
        }
        firstMetric = false;
        System.out.printf(
                Locale.ROOT,
                "\"%s\":{\"samples\":%d,\"batch_size\":%d,\"mean_us\":%.4f,\"p50_us\":%.4f,\"p95_us\":%.4f,"
                        + "\"p99_us\":%.4f,\"min_us\":%.4f,\"max_us\":%.4f,\"ops_per_sec\":%.2f}",
                name, n, batchSize, meanUs, p50Us, p95Us, p99Us, minUs, maxUs, opsS);
    }

    private static <T> T benchOp(String name, int warmup, int samples, Supplier<T> fn) {
        return benchOp(name, warmup, samples, 1, fn);
    }

    private static <T> T benchOp(String name, int warmup, int samples, int batchSize, Supplier<T> fn) {
        T last = null;
        for (int i = 0; i < warmup; i++) {
            last = fn.get();
        }
        long[] timings = new long[samples];
        if (batchSize == 1) {
            for (int i = 0; i < samples; i++) {
                long t0 = System.nanoTime();
                last = fn.get();
                long t1 = System.nanoTime();
                timings[i] = t1 - t0;
            }
        } else {
            for (int i = 0; i < samples; i++) {
                long t0 = System.nanoTime();
                for (int b = 0; b < batchSize; b++) {
                    last = fn.get();
                }
                long t1 = System.nanoTime();
                timings[i] = t1 - t0;
            }
        }
        emitMetric(name, timings, batchSize);
        return last;
    }

    private static void benchVoid(String name, int warmup, int samples, Runnable fn) {
        for (int i = 0; i < warmup; i++) {
            fn.run();
        }
        long[] timings = new long[samples];
        for (int i = 0; i < samples; i++) {
            long t0 = System.nanoTime();
            fn.run();
            long t1 = System.nanoTime();
            timings[i] = t1 - t0;
        }
        emitMetric(name, timings, 1);
    }

    private static <T extends AutoCloseable> void benchHandleSetup(
            String name, int warmup, int samples, Supplier<T> createFn) throws Exception {
        for (int i = 0; i < warmup; i++) {
            T h = createFn.get();
            h.close();
        }
        long[] timings = new long[samples];
        for (int i = 0; i < samples; i++) {
            long t0 = System.nanoTime();
            T h = createFn.get();
            h.close();
            long t1 = System.nanoTime();
            timings[i] = t1 - t0;
        }
        emitMetric(name, timings, 1);
    }

    private static int benchSessionSuite(
            Ctqc ctai,
            String tag,
            Suite suite,
            Policy policy,
            int epochSess,
            SessionFixture sf,
            byte[] pt1k,
            int warmup,
            int samples,
            int w3BatchSize) {
        try (ExpandedKemKey respDk = ctai.expandKemKeyCachedMatrixA(suite, sf.respSeed, epochSess)) {
            SessionInitiateResult initiated = ctai.sessionInitiate(suite, policy, sf.respEk, sf.sessionAad);
            try (SessionPending pending = initiated.pending()) {
                SessionAcceptResult accepted = ctai.sessionAcceptExpanded(
                        suite, policy, respDk, initiated.clientHello(), sf.sessionAad);
                try (SessionChannel respCh = accepted.channel();
                     SessionChannel initCh = pending.finish(accepted.serverHello())) {
                    int wireLen = initCh.frameWireLen(pt1k.length);
                    byte[][] frameBufs = new byte[w3BatchSize][wireLen];
                    byte[] outPt = new byte[pt1k.length];

                    for (int i = 0; i < warmup; i++) {
                        int w = initCh.sealFrameInto(pt1k, frameBufs[0]);
                        int o = respCh.openFrameInto(frameBufs[0], outPt);
                        if (w != wireLen || o != pt1k.length) {
                            throw new AssertionError("warmup session frame length mismatch");
                        }
                    }
                    if (!Arrays.equals(outPt, pt1k)) {
                        throw new AssertionError("warmup session plaintext mismatch");
                    }

                    long[] sealNs = new long[samples];
                    long[] openNs = new long[samples];
                    for (int i = 0; i < samples; i++) {
                        long t0 = System.nanoTime();
                        for (int b = 0; b < w3BatchSize; b++) {
                            int w = initCh.sealFrameInto(pt1k, frameBufs[b]);
                            if (w != wireLen) {
                                throw new AssertionError("timed session seal length mismatch");
                            }
                        }
                        long t1 = System.nanoTime();
                        for (int b = 0; b < w3BatchSize; b++) {
                            int o = respCh.openFrameInto(frameBufs[b], outPt);
                            if (o != pt1k.length) {
                                throw new AssertionError("timed session open length mismatch");
                            }
                        }
                        long t2 = System.nanoTime();
                        sealNs[i] = t1 - t0;
                        openNs[i] = t2 - t1;
                    }
                    if (!Arrays.equals(outPt, pt1k)) {
                        throw new AssertionError("timed session plaintext mismatch");
                    }
                    emitMetric("w3_" + tag + "_session_seal_into_1k", sealNs, w3BatchSize);
                    emitMetric("w3_" + tag + "_session_open_into_1k", openNs, w3BatchSize);
                    return wireLen;
                }
            }
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            throw new IllegalArgumentException("usage: SdkMarshallingBench <fixture.bin>");
        }
        int samplesHeavy;
        int warmupHeavy;
        int samplesCold0102;
        int warmupCold0102;
        int samplesCompact;
        int warmupCompact;
        int samplesFast;
        int warmupFast;
        int w3BatchSize;
        int epochV1;
        int epochSess;
        byte[] pt1k;
        byte[] canonicalAad;
        Map<String, byte[]> ctxMap = new LinkedHashMap<>();
        SuiteFixture f0102;
        SuiteFixture f0201;
        SessionFixture f0114;
        SessionFixture f0112;

        try (DataInputStream in = new DataInputStream(new BufferedInputStream(new FileInputStream(args[0])))) {
            samplesHeavy = in.readInt();
            warmupHeavy = in.readInt();
            samplesCold0102 = in.readInt();
            warmupCold0102 = in.readInt();
            samplesCompact = in.readInt();
            warmupCompact = in.readInt();
            samplesFast = in.readInt();
            warmupFast = in.readInt();
            w3BatchSize = in.readInt();
            epochV1 = in.readInt();
            epochSess = in.readInt();
            pt1k = readBlob(in);
            canonicalAad = readBlob(in);
            int ctxCount = in.readInt();
            for (int i = 0; i < ctxCount; i++) {
                String k = new String(readBlob(in), StandardCharsets.UTF_8);
                byte[] v = readBlob(in);
                ctxMap.put(k, v);
            }
            f0102 = readSuiteFixture(in);
            f0201 = readSuiteFixture(in);
            f0114 = readSessionFixture(in);
            f0112 = readSessionFixture(in);
        }

        Ctqc ctai = Ctqc.load();
        Policy pol0102 = Policy.productionV1Sovereign(epochV1, false);
        Policy pol0102Sig = Policy.productionV1Sovereign(epochV1, true);
        Policy pol0201 = Policy.productionV1Compact(epochV1, false);
        Policy pol0201Sig = Policy.productionV1Compact(epochV1, true);
        Policy pol0114 = Policy.sovereignStreamHft(epochSess, false);
        Policy pol0112 = Policy.sovereignMax(epochSess, false);

        System.out.print("{\"runtime\":\"java_ffm\",\"label\":\"Java 25 (Panama FFM)\",\"sdk_version\":\""
                + ctai.version() + "\",\"metrics\":{");

        // --- Workload 1 ---
        benchHandleSetup("w1_0102_expand_kem_uncached", warmupHeavy, samplesHeavy,
                () -> ctai.expandKemKey(Suite.SOVEREIGN_MAX_FRODO, f0102.recipSeed, epochV1));
        benchHandleSetup("w1_0102_expand_kem_cached_a", warmupHeavy, samplesHeavy,
                () -> ctai.expandKemKeyCachedMatrixA(Suite.SOVEREIGN_MAX_FRODO, f0102.recipSeed, epochV1));
        benchHandleSetup("w1_0102_prepare_sig_key", warmupHeavy, samplesHeavy,
                () -> ctai.prepareSigKey(Suite.SOVEREIGN_MAX_FRODO, f0102.senderSeed, epochV1));
        byte[] cold0102Pt = benchOp("w1_0102_cold_open_ste", warmupHeavy, samplesHeavy,
                () -> ctai.open(Suite.SOVEREIGN_MAX_FRODO, pol0102Sig, f0102.recipSeed, epochV1,
                        f0102.senderVk, f0102.authEnv, canonicalAad));
        if (!Arrays.equals(cold0102Pt, pt1k)) {
            throw new AssertionError("0102 cold open plaintext mismatch");
        }
        benchOp("w1_0102_cold_seal_ste", warmupCold0102, samplesCold0102,
                () -> ctai.seal(Suite.SOVEREIGN_MAX_FRODO, pol0102Sig, f0102.recipEk,
                        f0102.senderSeed, epochV1, pt1k, canonicalAad));

        benchHandleSetup("w1_0201_expand_kem", warmupCompact, samplesCompact,
                () -> ctai.expandKemKey(Suite.INTEROP_XWING, f0201.recipSeed, epochV1));
        benchHandleSetup("w1_0201_prepare_sig_key", warmupCompact, samplesCompact,
                () -> ctai.prepareSigKey(Suite.INTEROP_XWING, f0201.senderSeed, epochV1));
        byte[] cold0201Pt = benchOp("w1_0201_cold_open_ste", warmupCompact, samplesCompact,
                () -> ctai.open(Suite.INTEROP_XWING, pol0201Sig, f0201.recipSeed, epochV1,
                        f0201.senderVk, f0201.authEnv, canonicalAad));
        if (!Arrays.equals(cold0201Pt, pt1k)) {
            throw new AssertionError("0201 cold open plaintext mismatch");
        }
        benchOp("w1_0201_cold_seal_ste", warmupCompact, samplesCompact,
                () -> ctai.seal(Suite.INTEROP_XWING, pol0201Sig, f0201.recipEk,
                        f0201.senderSeed, epochV1, pt1k, canonicalAad));

        // Apples-to-apples prepared counterparts for Workload 1
        try (PreparedSigKey prepW1 = ctai.prepareSigKey(Suite.SOVEREIGN_MAX_FRODO, f0102.senderSeed, epochV1);
             ExpandedKemKey dkW1Unc = ctai.expandKemKey(Suite.SOVEREIGN_MAX_FRODO, f0102.recipSeed, epochV1);
             ExpandedKemKey dkW1Ca = ctai.expandKemKeyCachedMatrixA(Suite.SOVEREIGN_MAX_FRODO, f0102.recipSeed, epochV1)) {
            byte[] pUnc = benchOp("w1_0102_prepared_open_ste", warmupHeavy, samplesHeavy,
                    () -> ctai.openExpanded(dkW1Unc, pol0102Sig, f0102.senderVk, f0102.authEnv, canonicalAad));
            if (!Arrays.equals(pUnc, pt1k)) {
                throw new AssertionError("0102 prepared open mismatch");
            }
            byte[] pCa = benchOp("w1_0102_prepared_open_cached_a", warmupHeavy, samplesHeavy,
                    () -> ctai.openExpanded(dkW1Ca, pol0102Sig, f0102.senderVk, f0102.authEnv, canonicalAad));
            if (!Arrays.equals(pCa, pt1k)) {
                throw new AssertionError("0102 prepared open cached-A mismatch");
            }
            benchOp("w1_0102_prepared_seal_ste", warmupHeavy, samplesHeavy,
                    () -> ctai.sealPrepared(prepW1, pol0102Sig, f0102.recipEk, pt1k, canonicalAad));
        }

        try (PreparedSigKey prepW1 = ctai.prepareSigKey(Suite.INTEROP_XWING, f0201.senderSeed, epochV1);
             ExpandedKemKey dkW1 = ctai.expandKemKey(Suite.INTEROP_XWING, f0201.recipSeed, epochV1)) {
            byte[] p201 = benchOp("w1_0201_prepared_open_ste", warmupCompact, samplesCompact,
                    () -> ctai.openExpanded(dkW1, pol0201Sig, f0201.senderVk, f0201.authEnv, canonicalAad));
            if (!Arrays.equals(p201, pt1k)) {
                throw new AssertionError("0201 prepared open mismatch");
            }
            benchOp("w1_0201_prepared_seal_ste", warmupCompact, samplesCompact,
                    () -> ctai.sealPrepared(prepW1, pol0201Sig, f0201.recipEk, pt1k, canonicalAad));
        }

        // --- Workload 2 ---
        int env0102Len;
        int rcpt0102Len;
        try (PreparedSigKey prep = ctai.prepareSigKey(Suite.SOVEREIGN_MAX_FRODO, f0102.senderSeed, epochV1);
             ExpandedKemKey dkUnc = ctai.expandKemKey(Suite.SOVEREIGN_MAX_FRODO, f0102.recipSeed, epochV1);
             ExpandedKemKey dkCa = ctai.expandKemKeyCachedMatrixA(Suite.SOVEREIGN_MAX_FRODO, f0102.recipSeed, epochV1)) {
            byte[] sealed = benchOp("w2_0102_auth_seal_prepared", warmupHeavy, samplesHeavy,
                    () -> ctai.sealAuthenticatedObjectPrepared(
                            Suite.SOVEREIGN_MAX_FRODO, pol0102, f0102.recipEk, prep, pt1k, canonicalAad));
            env0102Len = sealed.length;

            byte[] ptUnc = benchOp("w2_0102_auth_open_expanded", warmupHeavy, samplesHeavy,
                    () -> ctai.openAuthenticatedObjectExpanded(
                            Suite.SOVEREIGN_MAX_FRODO, pol0102, dkUnc, f0102.senderVk, f0102.authEnv, canonicalAad));
            if (!Arrays.equals(ptUnc, pt1k)) {
                throw new AssertionError("0102 open mismatch");
            }
            byte[] ptCa = benchOp("w2_0102_auth_open_cached_a", warmupHeavy, samplesHeavy,
                    () -> ctai.openAuthenticatedObjectExpanded(
                            Suite.SOVEREIGN_MAX_FRODO, pol0102, dkCa, f0102.senderVk, f0102.authEnv, canonicalAad));
            if (!Arrays.equals(ptCa, pt1k)) {
                throw new AssertionError("0102 open cached-A mismatch");
            }
            OpenedAuthenticatedObject openedRcpt = benchOp("w2_0102_auth_open_with_receipt", warmupHeavy, samplesHeavy,
                    () -> ctai.openAuthenticatedObjectExpandedWithReceipt(
                            Suite.SOVEREIGN_MAX_FRODO, pol0102, dkUnc, f0102.senderVk, f0102.authEnv, canonicalAad));
            if (!Arrays.equals(openedRcpt.plaintext(), pt1k)) {
                throw new AssertionError("0102 open with receipt mismatch");
            }
            rcpt0102Len = openedRcpt.receipt().length;

            benchVoid("w2_0102_verify_ste_receipt", warmupHeavy, samplesHeavy,
                    () -> ctai.verifySteReceipt(
                            Suite.SOVEREIGN_MAX_FRODO, pol0102, f0102.senderVk, f0102.recipEk, pt1k, canonicalAad, f0102.receipt));
        }

        int env0201Len;
        int rcpt0201Len;
        try (PreparedSigKey prep = ctai.prepareSigKey(Suite.INTEROP_XWING, f0201.senderSeed, epochV1);
             ExpandedKemKey dk = ctai.expandKemKey(Suite.INTEROP_XWING, f0201.recipSeed, epochV1)) {
            byte[] sealed = benchOp("w2_0201_auth_seal_prepared", warmupCompact, samplesCompact,
                    () -> ctai.sealAuthenticatedObjectPrepared(
                            Suite.INTEROP_XWING, pol0201, f0201.recipEk, prep, pt1k, canonicalAad));
            env0201Len = sealed.length;

            byte[] pt = benchOp("w2_0201_auth_open_expanded", warmupCompact, samplesCompact,
                    () -> ctai.openAuthenticatedObjectExpanded(
                            Suite.INTEROP_XWING, pol0201, dk, f0201.senderVk, f0201.authEnv, canonicalAad));
            if (!Arrays.equals(pt, pt1k)) {
                throw new AssertionError("0201 open mismatch");
            }
            OpenedAuthenticatedObject openedRcpt = benchOp("w2_0201_auth_open_with_receipt", warmupCompact, samplesCompact,
                    () -> ctai.openAuthenticatedObjectExpandedWithReceipt(
                            Suite.INTEROP_XWING, pol0201, dk, f0201.senderVk, f0201.authEnv, canonicalAad));
            if (!Arrays.equals(openedRcpt.plaintext(), pt1k)) {
                throw new AssertionError("0201 open with receipt mismatch");
            }
            rcpt0201Len = openedRcpt.receipt().length;

            benchVoid("w2_0201_verify_ste_receipt", warmupCompact, samplesCompact,
                    () -> ctai.verifySteReceipt(
                            Suite.INTEROP_XWING, pol0201, f0201.senderVk, f0201.recipEk, pt1k, canonicalAad, f0201.receipt));
        }

        // --- Workload 3 (QPC-batched) ---
        byte[] encodedAad = benchOp("w3_ctx_encode_standard_object_v1", warmupFast, samplesFast, w3BatchSize,
                () -> ctai.encodeCanonicalContext(Ctqc.CTX_SCHEMA_STANDARD_OBJECT_V1, 1, ctxMap));
        if (!Arrays.equals(encodedAad, canonicalAad)) {
            throw new AssertionError("Java canonical AAD mismatch");
        }
        int wire0114Len = benchSessionSuite(
                ctai, "0114", Suite.SOVEREIGN_STREAM_AEGIS, pol0114, epochSess, f0114, pt1k, warmupFast, samplesFast, w3BatchSize);
        int wire0112Len = benchSessionSuite(
                ctai, "0112", Suite.SOVEREIGN_TURBO_MRAE, pol0112, epochSess, f0112, pt1k, warmupFast, samplesFast, w3BatchSize);

        System.out.printf(
                Locale.ROOT,
                "},\"wire_sizes\":{"
                        + "\"0x0102_auth_envelope_bytes\":%d,"
                        + "\"0x0102_receipt_bytes\":%d,"
                        + "\"0x0201_auth_envelope_bytes\":%d,"
                        + "\"0x0201_receipt_bytes\":%d,"
                        + "\"canonical_ctx_aad_bytes\":%d,"
                        + "\"0x0114_session_1k_frame_bytes\":%d,"
                        + "\"0x0112_session_1k_frame_bytes\":%d}}%n",
                env0102Len, rcpt0102Len, env0201Len, rcpt0201Len,
                encodedAad.length, wire0114Len, wire0112Len);
    }
}
"""


def compile_and_run_java_benchmarks(
    tmpdir: Path,
    java_classes: Path,
    ffi_lib: Path,
    fixture_bin: Path,
) -> dict[str, Any]:
    src_path = tmpdir / "SdkMarshallingBench.java"
    src_path.write_text(JAVA_BENCH_SOURCE, encoding="utf-8")
    compile_proc = subprocess.run(
        [
            "javac",
            "--release",
            "22",
            "-Xlint:all",
            "-Werror",
            "-cp",
            str(java_classes),
            "-d",
            str(tmpdir),
            str(src_path),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if compile_proc.returncode != 0:
        raise RuntimeError(
            f"javac failed compiling SdkMarshallingBench.java (rc={compile_proc.returncode}):\n"
            f"{compile_proc.stdout}\n{compile_proc.stderr}"
        )

    java_cp = f"{java_classes}{os.pathsep}{tmpdir}"
    run_proc = subprocess.run(
        [
            "java",
            "--enable-native-access=ALL-UNNAMED",
            f"-Dctai.ffi.lib={ffi_lib}",
            "-cp",
            java_cp,
            "SdkMarshallingBench",
            str(fixture_bin),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if run_proc.returncode != 0:
        raise RuntimeError(
            f"Java FFM benchmark runner failed (rc={run_proc.returncode}):\n"
            f"{run_proc.stdout}\n{run_proc.stderr}"
        )
    return json.loads(run_proc.stdout.strip())


# ---------------------------------------------------------------------------
# Node.js WebAssembly (`ctai-wasm` +simd128) Benchmark Runner
# ---------------------------------------------------------------------------

NODE_BENCH_TEMPLATE = r"""
import fs from 'node:fs';
import {
  initCtai,
  Suite,
  Policy,
  CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
} from '__INDEX_MJS_URI__';

const rawBuf = fs.readFileSync(process.argv[2]);
const view = new DataView(rawBuf.buffer, rawBuf.byteOffset, rawBuf.byteLength);
let offset = 0;

function readU32() {
  const v = view.getUint32(offset, false);
  offset += 4;
  return v;
}

function readBlob() {
  const len = readU32();
  const out = new Uint8Array(rawBuf.buffer, rawBuf.byteOffset + offset, len).slice();
  offset += len;
  return out;
}

function readSuiteFixture() {
  return {
    recipSeed: readBlob(),
    recipEk: readBlob(),
    senderSeed: readBlob(),
    senderVk: readBlob(),
    authEnv: readBlob(),
    receipt: readBlob(),
  };
}

function readSessionFixture() {
  return {
    respSeed: readBlob(),
    respEk: readBlob(),
    sessionAad: readBlob(),
  };
}

function bytesEq(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function summarizeNs(samplesNs, batchSize = 1) {
  if (batchSize < 1) throw new Error('batchSize must be >= 1');
  const n = samplesNs.length;
  const sorted = samplesNs.slice().sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  let sum = 0.0;
  for (let i = 0; i < n; i += 1) {
    sum += Number(sorted[i]);
  }
  const divisor = 1000.0 * batchSize;
  const meanUs = n > 0 ? (sum / n) / divisor : 0.0;
  const maxIdx = Math.max(0, n - 1);
  const pct = (p) => {
    const idx = Math.min(maxIdx, Math.floor((maxIdx * p + 99) / 100));
    return Number(sorted[idx]) / divisor;
  };
  return {
    samples: n,
    batch_size: batchSize,
    mean_us: Number(meanUs.toFixed(4)),
    p50_us: Number(pct(50).toFixed(4)),
    p95_us: Number(pct(95).toFixed(4)),
    p99_us: Number(pct(99).toFixed(4)),
    min_us: Number((Number(sorted[0]) / divisor).toFixed(4)),
    max_us: Number((Number(sorted[maxIdx]) / divisor).toFixed(4)),
    ops_per_sec: meanUs > 0.0 ? Number((1_000_000.0 / meanUs).toFixed(2)) : 0.0,
  };
}

const samplesHeavy = readU32();
const warmupHeavy = readU32();
const samplesCold0102 = readU32();
const warmupCold0102 = readU32();
const samplesCompact = readU32();
const warmupCompact = readU32();
const samplesFast = readU32();
const warmupFast = readU32();
const w3BatchSize = readU32();
const epochV1 = readU32();
const epochSess = readU32();

const pt1k = readBlob();
const canonicalAad = readBlob();
const ctxCount = readU32();
const ctxPairs = [];
const dec = new TextDecoder('utf-8');
for (let i = 0; i < ctxCount; i += 1) {
  const k = dec.decode(readBlob());
  const v = readBlob();
  ctxPairs.push([k, v]);
}
const f0102 = readSuiteFixture();
const f0201 = readSuiteFixture();
const f0114 = readSessionFixture();
const f0112 = readSessionFixture();

const ctai = await initCtai('__WASM_URI__');
const metrics = {};
const wireSizes = {};

function benchOp(name, warmup, samples, fn, batchSize = 1) {
  let last = null;
  for (let i = 0; i < warmup; i += 1) {
    last = fn();
  }
  const timings = new Array(samples);
  const hr = process.hrtime.bigint;
  if (batchSize === 1) {
    for (let i = 0; i < samples; i += 1) {
      const t0 = hr();
      last = fn();
      const t1 = hr();
      timings[i] = t1 - t0;
    }
  } else {
    for (let i = 0; i < samples; i += 1) {
      const t0 = hr();
      for (let b = 0; b < batchSize; b += 1) {
        last = fn();
      }
      const t1 = hr();
      timings[i] = t1 - t0;
    }
  }
  metrics[name] = summarizeNs(timings, batchSize);
  return last;
}

function benchHandleSetup(name, warmup, samples, createFn) {
  for (let i = 0; i < warmup; i += 1) {
    const h = createFn();
    h.close();
  }
  const timings = new Array(samples);
  const hr = process.hrtime.bigint;
  for (let i = 0; i < samples; i += 1) {
    const t0 = hr();
    const h = createFn();
    h.close();
    const t1 = hr();
    timings[i] = t1 - t0;
  }
  metrics[name] = summarizeNs(timings, 1);
}

// --- Workload 1 ---
benchHandleSetup('w1_0102_expand_kem_uncached', warmupHeavy, samplesHeavy, () =>
  ctai.expandKemKey({ seed: f0102.recipSeed, suite: Suite.SOVEREIGN_MAX_FRODO, epoch: epochV1, cacheMatrixA: false }),
);
benchHandleSetup('w1_0102_expand_kem_cached_a', warmupHeavy, samplesHeavy, () =>
  ctai.expandKemKey({ seed: f0102.recipSeed, suite: Suite.SOVEREIGN_MAX_FRODO, epoch: epochV1, cacheMatrixA: true }),
);
benchHandleSetup('w1_0102_prepare_sig_key', warmupHeavy, samplesHeavy, () =>
  ctai.prepareSigKey({ seed: f0102.senderSeed, suite: Suite.SOVEREIGN_MAX_FRODO, epoch: epochV1 }),
);
const cold0102Pt = benchOp('w1_0102_cold_open_ste', warmupHeavy, samplesHeavy, () =>
  ctai.open({
    suite: Suite.SOVEREIGN_MAX_FRODO,
    policy: Policy.PRODUCTION_V1_SOVEREIGN,
    minEpoch: epochV1,
    recipientSeed: f0102.recipSeed,
    recipientEpoch: epochV1,
    envelope: f0102.authEnv,
    aad: canonicalAad,
    expectedSenderVk: f0102.senderVk,
    requireSenderSignature: true,
  }),
);
if (!bytesEq(cold0102Pt, pt1k)) throw new Error('Node 0102 cold open mismatch');

benchOp('w1_0102_cold_seal_ste', warmupCold0102, samplesCold0102, () =>
  ctai.seal({
    suite: Suite.SOVEREIGN_MAX_FRODO,
    policy: Policy.PRODUCTION_V1_SOVEREIGN,
    minEpoch: epochV1,
    recipientEk: f0102.recipEk,
    plaintext: pt1k,
    aad: canonicalAad,
    senderSeed: f0102.senderSeed,
    senderEpoch: epochV1,
    requireSenderSignature: true,
  }),
);

benchHandleSetup('w1_0201_expand_kem', warmupCompact, samplesCompact, () =>
  ctai.expandKemKey({ seed: f0201.recipSeed, suite: Suite.INTEROP_XWING, epoch: epochV1 }),
);
benchHandleSetup('w1_0201_prepare_sig_key', warmupCompact, samplesCompact, () =>
  ctai.prepareSigKey({ seed: f0201.senderSeed, suite: Suite.INTEROP_XWING, epoch: epochV1 }),
);
const cold0201Pt = benchOp('w1_0201_cold_open_ste', warmupCompact, samplesCompact, () =>
  ctai.open({
    suite: Suite.INTEROP_XWING,
    policy: Policy.PRODUCTION_V1_COMPACT,
    minEpoch: epochV1,
    recipientSeed: f0201.recipSeed,
    recipientEpoch: epochV1,
    envelope: f0201.authEnv,
    aad: canonicalAad,
    expectedSenderVk: f0201.senderVk,
    requireSenderSignature: true,
  }),
);
if (!bytesEq(cold0201Pt, pt1k)) throw new Error('Node 0201 cold open mismatch');

benchOp('w1_0201_cold_seal_ste', warmupCompact, samplesCompact, () =>
  ctai.seal({
    suite: Suite.INTEROP_XWING,
    policy: Policy.PRODUCTION_V1_COMPACT,
    minEpoch: epochV1,
    recipientEk: f0201.recipEk,
    plaintext: pt1k,
    aad: canonicalAad,
    senderSeed: f0201.senderSeed,
    senderEpoch: epochV1,
    requireSenderSignature: true,
  }),
);

// Apples-to-apples prepared counterparts for Workload 1
{
  const prep = ctai.prepareSigKey({ seed: f0102.senderSeed, suite: Suite.SOVEREIGN_MAX_FRODO, epoch: epochV1 });
  const dkUnc = ctai.expandKemKey({ seed: f0102.recipSeed, suite: Suite.SOVEREIGN_MAX_FRODO, epoch: epochV1, cacheMatrixA: false });
  const dkCa = ctai.expandKemKey({ seed: f0102.recipSeed, suite: Suite.SOVEREIGN_MAX_FRODO, epoch: epochV1, cacheMatrixA: true });
  try {
    const pUnc = benchOp('w1_0102_prepared_open_ste', warmupHeavy, samplesHeavy, () =>
      ctai.openExpanded({
        recipientKey: dkUnc,
        policy: Policy.PRODUCTION_V1_SOVEREIGN,
        minEpoch: epochV1,
        envelope: f0102.authEnv,
        aad: canonicalAad,
        expectedSenderVk: f0102.senderVk,
        requireSenderSignature: true,
      }),
    );
    if (!bytesEq(pUnc, pt1k)) throw new Error('Node 0102 prepared open mismatch');
    const pCa = benchOp('w1_0102_prepared_open_cached_a', warmupHeavy, samplesHeavy, () =>
      ctai.openExpanded({
        recipientKey: dkCa,
        policy: Policy.PRODUCTION_V1_SOVEREIGN,
        minEpoch: epochV1,
        envelope: f0102.authEnv,
        aad: canonicalAad,
        expectedSenderVk: f0102.senderVk,
        requireSenderSignature: true,
      }),
    );
    if (!bytesEq(pCa, pt1k)) throw new Error('Node 0102 prepared open cached-A mismatch');
    benchOp('w1_0102_prepared_seal_ste', warmupHeavy, samplesHeavy, () =>
      ctai.sealPrepared({
        senderKey: prep,
        policy: Policy.PRODUCTION_V1_SOVEREIGN,
        minEpoch: epochV1,
        recipientEk: f0102.recipEk,
        plaintext: pt1k,
        aad: canonicalAad,
        requireSenderSignature: true,
      }),
    );
  } finally {
    dkCa.close();
    dkUnc.close();
    prep.close();
  }
}

{
  const prep = ctai.prepareSigKey({ seed: f0201.senderSeed, suite: Suite.INTEROP_XWING, epoch: epochV1 });
  const dk = ctai.expandKemKey({ seed: f0201.recipSeed, suite: Suite.INTEROP_XWING, epoch: epochV1 });
  try {
    const p201 = benchOp('w1_0201_prepared_open_ste', warmupCompact, samplesCompact, () =>
      ctai.openExpanded({
        recipientKey: dk,
        policy: Policy.PRODUCTION_V1_COMPACT,
        minEpoch: epochV1,
        envelope: f0201.authEnv,
        aad: canonicalAad,
        expectedSenderVk: f0201.senderVk,
        requireSenderSignature: true,
      }),
    );
    if (!bytesEq(p201, pt1k)) throw new Error('Node 0201 prepared open mismatch');
    benchOp('w1_0201_prepared_seal_ste', warmupCompact, samplesCompact, () =>
      ctai.sealPrepared({
        senderKey: prep,
        policy: Policy.PRODUCTION_V1_COMPACT,
        minEpoch: epochV1,
        recipientEk: f0201.recipEk,
        plaintext: pt1k,
        aad: canonicalAad,
        requireSenderSignature: true,
      }),
    );
  } finally {
    dk.close();
    prep.close();
  }
}

// --- Workload 2: 0x0102 ---
{
  const prep = ctai.prepareSigKey({ seed: f0102.senderSeed, suite: Suite.SOVEREIGN_MAX_FRODO, epoch: epochV1 });
  const dkUnc = ctai.expandKemKey({ seed: f0102.recipSeed, suite: Suite.SOVEREIGN_MAX_FRODO, epoch: epochV1, cacheMatrixA: false });
  const dkCa = ctai.expandKemKey({ seed: f0102.recipSeed, suite: Suite.SOVEREIGN_MAX_FRODO, epoch: epochV1, cacheMatrixA: true });
  const polArg = { policy: Policy.PRODUCTION_V1_SOVEREIGN, minEpoch: epochV1 };
  try {
    const sealed = benchOp('w2_0102_auth_seal_prepared', warmupHeavy, samplesHeavy, () =>
      ctai.sealAuthenticatedObjectPrepared(
        Suite.SOVEREIGN_MAX_FRODO, f0102.recipEk, prep, pt1k, canonicalAad, polArg,
      ),
    );
    wireSizes['0x0102_auth_envelope_bytes'] = sealed.byteLength;

    const ptUnc = benchOp('w2_0102_auth_open_expanded', warmupHeavy, samplesHeavy, () =>
      ctai.openAuthenticatedObjectExpanded(
        Suite.SOVEREIGN_MAX_FRODO, dkUnc, f0102.senderVk, f0102.authEnv, canonicalAad, polArg,
      ),
    );
    if (!bytesEq(ptUnc, pt1k)) throw new Error('Node 0102 open mismatch');

    const ptCa = benchOp('w2_0102_auth_open_cached_a', warmupHeavy, samplesHeavy, () =>
      ctai.openAuthenticatedObjectExpanded(
        Suite.SOVEREIGN_MAX_FRODO, dkCa, f0102.senderVk, f0102.authEnv, canonicalAad, polArg,
      ),
    );
    if (!bytesEq(ptCa, pt1k)) throw new Error('Node 0102 open cached-A mismatch');

    const openedRcpt = benchOp('w2_0102_auth_open_with_receipt', warmupHeavy, samplesHeavy, () =>
      ctai.openAuthenticatedObjectExpandedWithReceipt(
        Suite.SOVEREIGN_MAX_FRODO, dkUnc, f0102.senderVk, f0102.authEnv, canonicalAad, polArg,
      ),
    );
    if (!bytesEq(openedRcpt.plaintext, pt1k)) throw new Error('Node 0102 open with receipt mismatch');
    wireSizes['0x0102_receipt_bytes'] = openedRcpt.receipt.byteLength;

    benchOp('w2_0102_verify_ste_receipt', warmupHeavy, samplesHeavy, () =>
      ctai.verifySteReceipt(
        Suite.SOVEREIGN_MAX_FRODO, f0102.senderVk, f0102.recipEk, pt1k, canonicalAad, f0102.receipt, polArg,
      ),
    );
  } finally {
    dkCa.close();
    dkUnc.close();
    prep.close();
  }
}

// --- Workload 2: 0x0201 ---
{
  const prep = ctai.prepareSigKey({ seed: f0201.senderSeed, suite: Suite.INTEROP_XWING, epoch: epochV1 });
  const dk = ctai.expandKemKey({ seed: f0201.recipSeed, suite: Suite.INTEROP_XWING, epoch: epochV1 });
  const polArg = { policy: Policy.PRODUCTION_V1_COMPACT, minEpoch: epochV1 };
  try {
    const sealed = benchOp('w2_0201_auth_seal_prepared', warmupCompact, samplesCompact, () =>
      ctai.sealAuthenticatedObjectPrepared(
        Suite.INTEROP_XWING, f0201.recipEk, prep, pt1k, canonicalAad, polArg,
      ),
    );
    wireSizes['0x0201_auth_envelope_bytes'] = sealed.byteLength;

    const pt = benchOp('w2_0201_auth_open_expanded', warmupCompact, samplesCompact, () =>
      ctai.openAuthenticatedObjectExpanded(
        Suite.INTEROP_XWING, dk, f0201.senderVk, f0201.authEnv, canonicalAad, polArg,
      ),
    );
    if (!bytesEq(pt, pt1k)) throw new Error('Node 0201 open mismatch');

    const openedRcpt = benchOp('w2_0201_auth_open_with_receipt', warmupCompact, samplesCompact, () =>
      ctai.openAuthenticatedObjectExpandedWithReceipt(
        Suite.INTEROP_XWING, dk, f0201.senderVk, f0201.authEnv, canonicalAad, polArg,
      ),
    );
    if (!bytesEq(openedRcpt.plaintext, pt1k)) throw new Error('Node 0201 open with receipt mismatch');
    wireSizes['0x0201_receipt_bytes'] = openedRcpt.receipt.byteLength;

    benchOp('w2_0201_verify_ste_receipt', warmupCompact, samplesCompact, () =>
      ctai.verifySteReceipt(
        Suite.INTEROP_XWING, f0201.senderVk, f0201.recipEk, pt1k, canonicalAad, f0201.receipt, polArg,
      ),
    );
  } finally {
    dk.close();
    prep.close();
  }
}

// --- Workload 3 (QPC-batched) ---
const ctxOpts = { schemaKind: CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1, schemaVersion: 1 };
const encodedAad = benchOp('w3_ctx_encode_standard_object_v1', warmupFast, samplesFast, () =>
  ctai.encodeCanonicalContext(ctxPairs, ctxOpts),
  w3BatchSize,
);
if (!bytesEq(encodedAad, canonicalAad)) throw new Error('Node canonical AAD mismatch');
wireSizes['canonical_ctx_aad_bytes'] = encodedAad.byteLength;

function benchSession(tag, suite, policy, sf) {
  const respDk = ctai.expandKemKey({ seed: sf.respSeed, suite, epoch: epochSess, cacheMatrixA: true });
  let pending = null;
  let respCh = null;
  let initCh = null;
  try {
    const initRes = ctai.sessionInitiate({
      suite,
      policy,
      minEpoch: epochSess,
      responderEk: sf.respEk,
      aad: sf.sessionAad,
    });
    pending = initRes.pending;
    const accRes = ctai.sessionAcceptExpanded({
      suite,
      policy,
      minEpoch: epochSess,
      responderKey: respDk,
      clientHello: initRes.clientHello,
      aad: sf.sessionAad,
    });
    respCh = accRes.channel;
    initCh = pending.finish(accRes.serverHello);

    const wireLen = initCh.frameWireLen(pt1k.byteLength);
    wireSizes[`0x${suite.toString(16).padStart(4, '0')}_session_1k_frame_bytes`] = wireLen;
    const frameBufs = Array.from({ length: w3BatchSize }, () => new Uint8Array(wireLen));
    const outPt = new Uint8Array(pt1k.byteLength);

    for (let i = 0; i < warmupFast; i += 1) {
      const w = initCh.sealFrameInto(pt1k, frameBufs[0]);
      const o = respCh.openFrameInto(frameBufs[0], outPt);
      if (w !== wireLen || o !== pt1k.byteLength) {
        throw new Error('Node warmup session frame len mismatch');
      }
    }
    if (!bytesEq(outPt, pt1k)) throw new Error('Node warmup session plaintext mismatch');

    const sealNs = new Array(samplesFast);
    const openNs = new Array(samplesFast);
    const hr = process.hrtime.bigint;
    for (let i = 0; i < samplesFast; i += 1) {
      const t0 = hr();
      for (let b = 0; b < w3BatchSize; b += 1) {
        const w = initCh.sealFrameInto(pt1k, frameBufs[b]);
        if (w !== wireLen) {
          throw new Error('Node timed session seal len mismatch');
        }
      }
      const t1 = hr();
      for (let b = 0; b < w3BatchSize; b += 1) {
        const o = respCh.openFrameInto(frameBufs[b], outPt);
        if (o !== pt1k.byteLength) {
          throw new Error('Node timed session open len mismatch');
        }
      }
      const t2 = hr();
      sealNs[i] = t1 - t0;
      openNs[i] = t2 - t1;
    }
    if (!bytesEq(outPt, pt1k)) throw new Error('Node timed session plaintext mismatch');
    metrics[`w3_${tag}_session_seal_into_1k`] = summarizeNs(sealNs, w3BatchSize);
    metrics[`w3_${tag}_session_open_into_1k`] = summarizeNs(openNs, w3BatchSize);
  } finally {
    if (initCh !== null) initCh.close();
    if (respCh !== null) respCh.close();
    if (pending !== null) pending.close();
    respDk.close();
  }
}

benchSession('0114', Suite.SOVEREIGN_STREAM_AEGIS, Policy.SOVEREIGN_STREAM_HFT, f0114);
benchSession('0112', Suite.SOVEREIGN_TURBO_MRAE, Policy.SOVEREIGN_MAX, f0112);

process.stdout.write(JSON.stringify({
  runtime: 'node_wasm',
  label: 'Node.js 24 (WASM +simd128)',
  sdk_version: ctai.version,
  wire_sizes: wireSizes,
  metrics,
}) + '\n');
"""


def run_node_benchmarks(
    tmpdir: Path,
    wasm_path: Path,
    fixture_bin: Path,
) -> dict[str, Any]:
    index_mjs = REPO_ROOT / "bindings" / "js" / "src" / "index.mjs"
    if not index_mjs.is_file():
        raise FileNotFoundError(f"Missing JS SDK entry point: {index_mjs}")
    script_path = tmpdir / "node_sdk_bench.mjs"
    script_path.write_text(
        NODE_BENCH_TEMPLATE
        .replace("__INDEX_MJS_URI__", index_mjs.as_uri())
        .replace("__WASM_URI__", wasm_path.as_uri()),
        encoding="utf-8",
    )
    proc = subprocess.run(
        ["node", str(script_path), str(fixture_bin)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Node.js WASM benchmark runner failed (rc={proc.returncode}):\n"
            f"{proc.stdout}\n{proc.stderr}"
        )
    return json.loads(proc.stdout.strip())


# ---------------------------------------------------------------------------
# Derived Marshalling Deltas & Summary Formatting
# ---------------------------------------------------------------------------


def compute_marshalling_deltas(results: dict[str, dict[str, Any]]) -> dict[str, Any]:
    baseline_key = "c99_ffi" if "c99_ffi" in results else "java_ffm"
    baseline = results[baseline_key]["metrics"]
    w3_ops = [
        "w3_ctx_encode_standard_object_v1",
        "w3_0114_session_seal_into_1k",
        "w3_0114_session_open_into_1k",
        "w3_0112_session_seal_into_1k",
        "w3_0112_session_open_into_1k",
    ]
    deltas: dict[str, Any] = {"baseline_runtime": baseline_key, "operations": {}}
    for op in w3_ops:
        base_m = baseline[op]
        op_entry: dict[str, Any] = {}
        for rt_key, rt_data in results.items():
            m = rt_data["metrics"][op]
            delta_mean = m["mean_us"] - base_m["mean_us"]
            delta_p50 = m["p50_us"] - base_m["p50_us"]
            ratio = (m["mean_us"] / base_m["mean_us"]) if base_m["mean_us"] > 0 else 0.0
            op_entry[rt_key] = {
                "mean_us": m["mean_us"],
                "p50_us": m["p50_us"],
                "p95_us": m["p95_us"],
                "p99_us": m["p99_us"],
                "ops_per_sec": m["ops_per_sec"],
                "delta_mean_us_vs_baseline": round(delta_mean, 4),
                "delta_p50_us_vs_baseline": round(delta_p50, 4),
                "ratio_vs_baseline": round(ratio, 3),
            }
        deltas["operations"][op] = op_entry
    return deltas


def compute_amortization_summary(results: dict[str, dict[str, Any]]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for rt_key, rt_data in results.items():
        m = rt_data["metrics"]

        def resolve_prep_key(primary_key: str, fallback_key: str) -> str:
            return primary_key if primary_key in m else fallback_key

        def breakeven(setup_key: str, cold_key: str, prep_key: str) -> dict[str, Any]:
            setup = float(m[setup_key]["mean_us"])
            cold = float(m[cold_key]["mean_us"])
            prep = float(m[prep_key]["mean_us"])
            saving = cold - prep

            setup_p50 = float(m[setup_key].get("p50_us", setup))
            cold_p50 = float(m[cold_key].get("p50_us", cold))
            prep_p50 = float(m[prep_key].get("p50_us", prep))
            saving_p50 = cold_p50 - prep_p50

            if saving <= 0.0:
                raw_ratio = None
                calls = None
                sub_one_guarded = False
                status = "no_measured_saving"
            else:
                raw_ratio = round(setup / saving, 2)
                if raw_ratio < 1.0:
                    calls = 1.0
                    sub_one_guarded = True
                    status = "clamped_min_1_call"
                else:
                    calls = raw_ratio
                    sub_one_guarded = False
                    status = "ok"

            if saving_p50 <= 0.0:
                calls_p50 = None
            else:
                calls_p50 = max(1.0, round(setup_p50 / saving_p50, 2))

            return {
                "cold_metric": cold_key,
                "prepared_metric": prep_key,
                "setup_us": round(setup, 2),
                "cold_us": round(cold, 2),
                "prepared_us": round(prep, 2),
                "saving_per_call_us": round(saving, 2),
                "raw_breakeven_ratio": raw_ratio,
                "breakeven_calls": calls,
                "p50_breakeven_calls": calls_p50,
                "sub_one_artifact_guarded": sub_one_guarded,
                "amortization_status": status,
            }

        summary[rt_key] = {
            "0x0102_open_uncached": breakeven(
                "w1_0102_expand_kem_uncached",
                "w1_0102_cold_open_ste",
                resolve_prep_key("w1_0102_prepared_open_ste", "w2_0102_auth_open_expanded"),
            ),
            "0x0102_open_cached_a": breakeven(
                "w1_0102_expand_kem_cached_a",
                "w1_0102_cold_open_ste",
                resolve_prep_key("w1_0102_prepared_open_cached_a", "w2_0102_auth_open_cached_a"),
            ),
            "0x0102_seal_prepared": breakeven(
                "w1_0102_prepare_sig_key",
                "w1_0102_cold_seal_ste",
                resolve_prep_key("w1_0102_prepared_seal_ste", "w2_0102_auth_seal_prepared"),
            ),
            "0x0201_open_expanded": breakeven(
                "w1_0201_expand_kem",
                "w1_0201_cold_open_ste",
                resolve_prep_key("w1_0201_prepared_open_ste", "w2_0201_auth_open_expanded"),
            ),
            "0x0201_seal_prepared": breakeven(
                "w1_0201_prepare_sig_key",
                "w1_0201_cold_seal_ste",
                resolve_prep_key("w1_0201_prepared_seal_ste", "w2_0201_auth_seal_prepared"),
            ),
        }
    return summary


def fmt_us_or_ms(us: float, *, force_us: bool = False) -> str:
    if not force_us and us >= 1000.0:
        return f"{us / 1000.0:.2f} ms"
    return f"{us:.2f} us"


def print_summary(report: dict[str, Any]) -> None:
    host = report["host"]
    results = report["runtimes"]
    rt_order = [k for k in ("c99_ffi", "java_ffm", "python_ctypes", "node_wasm") if k in results]
    wire = report["wire_sizes"]

    print("\n" + "=" * 96)
    print("CTQC M4 Equivalent-Work & Multi-Language SDK Marshalling Benchmark Summary")
    print("=" * 96)
    print(
        f"Host    : {host['cpu']['model']} "
        f"({host['cpu']['physical_cores'] or '?'}C / {host['cpu']['logical_cores']}T), "
        f"{host['os']} {host['os_release']} ({host['machine']})"
    )
    print(f"Rust    : {host['toolchains']['rustc']}")
    print(f"C99     : {host['toolchains']['c_compiler'] or 'SKIPPED (no C compiler found)'}")
    print(f"Java    : {host['toolchains']['java']}")
    print(f"Python  : {host['toolchains']['python']}")
    print(f"Node.js : {host['toolchains']['node']} (WASM +simd128={host['artifacts']['wasm_simd128']})")
    print(
        f"Wire    : 0x0102 env={wire['0x0102_auth_envelope_bytes']} B, rcpt={wire['0x0102_receipt_bytes']} B | "
        f"0x0201 env={wire['0x0201_auth_envelope_bytes']} B, rcpt={wire['0x0201_receipt_bytes']} B | "
        f"CTAI-CTX-v1={wire['canonical_ctx_aad_bytes']} B | "
        f"0x05(1 KiB): 0x0114={wire['0x0114_session_1k_frame_bytes']} B, 0x0112={wire['0x0112_session_1k_frame_bytes']} B"
    )

    sections = [
        (
            "Workload 1: Cold vs. Prepared Key Setup & Cold-Seed Baselines (mean / p50 / p95 / p99)",
            [
                ("w1_0102_expand_kem_uncached", "0x0102 expand_kem (uncached)"),
                ("w1_0102_expand_kem_cached_a", "0x0102 expand_kem (Cached-A)"),
                ("w1_0102_prepare_sig_key", "0x0102 prepare_sig_key"),
                ("w1_0102_cold_open_ste", "0x0102 cold raw-seed open"),
                ("w1_0102_cold_seal_ste", "0x0102 cold raw-seed seal"),
                ("w1_0201_expand_kem", "0x0201 expand_kem"),
                ("w1_0201_prepare_sig_key", "0x0201 prepare_sig_key"),
                ("w1_0201_cold_open_ste", "0x0201 cold raw-seed open"),
                ("w1_0201_cold_seal_ste", "0x0201 cold raw-seed seal"),
            ],
            False,
        ),
        (
            "Workload 2: Complete Authenticated Object (1 KiB + CTAI-CTX-v1 + CTAI-RCPT-v1)",
            [
                ("w2_0102_auth_seal_prepared", "0x0102 auth seal (prepared)"),
                ("w2_0102_auth_open_expanded", "0x0102 auth open (expanded)"),
                ("w2_0102_auth_open_cached_a", "0x0102 auth open (Cached-A)"),
                ("w2_0102_auth_open_with_receipt", "0x0102 auth open + receipt"),
                ("w2_0102_verify_ste_receipt", "0x0102 verify CTAI-RCPT-v1"),
                ("w2_0201_auth_seal_prepared", "0x0201 auth seal (prepared)"),
                ("w2_0201_auth_open_expanded", "0x0201 auth open (expanded)"),
                ("w2_0201_auth_open_with_receipt", "0x0201 auth open + receipt"),
                ("w2_0201_verify_ste_receipt", "0x0201 verify CTAI-RCPT-v1"),
            ],
            False,
        ),
        (
            "Workload 3: High-Frequency Marshalling Delta (Single Thread, us)",
            [
                ("w3_ctx_encode_standard_object_v1", "CTAI-CTX-v1 6-key encode"),
                ("w3_0114_session_seal_into_1k", "0x0114 0x05 seal_into (1K)"),
                ("w3_0114_session_open_into_1k", "0x0114 0x05 open_into (1K)"),
                ("w3_0112_session_seal_into_1k", "0x0112 0x05 seal_into (1K)"),
                ("w3_0112_session_open_into_1k", "0x0112 0x05 open_into (1K)"),
            ],
            True,
        ),
    ]

    for title, rows, force_us in sections:
        print("\n" + title)
        print("-" * 96)
        hdr = f"{'Operation':<30}" + "".join(f" | {k:<24}" for k in rt_order)
        print(hdr)
        print("-" * len(hdr))
        for key, label in rows:
            cells = []
            for rt in rt_order:
                m = results[rt]["metrics"][key]
                cells.append(f"{fmt_us_or_ms(m['mean_us'], force_us=force_us):>9} (p50 {fmt_us_or_ms(m['p50_us'], force_us=force_us):>9})")
            print(f"{label:<30}" + "".join(f" | {c}" for c in cells))

    deltas = report["marshalling_deltas"]
    base_rt = deltas["baseline_runtime"]
    print(f"\nMarshalling Overhead Delta vs. {base_rt} (Workload 3, mean us / +delta us / ratio / ops/s):")
    print("-" * 96)
    for op, per_rt in deltas["operations"].items():
        parts = []
        for rt in rt_order:
            d = per_rt[rt]
            if rt == base_rt:
                parts.append(f"{rt}={d['mean_us']:.2f}us ({d['ops_per_sec']:,.0f}/s)")
            else:
                parts.append(
                    f"{rt}={d['mean_us']:.2f}us ({d['delta_mean_us_vs_baseline']:+.2f}us, "
                    f"{d['ratio_vs_baseline']:.2f}x, {d['ops_per_sec']:,.0f}/s)"
                )
        print(f"  {op}:")
        for p in parts:
            print(f"    - {p}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="CTQC M4 Equivalent-Work & Multi-Language SDK Marshalling Benchmark Suite"
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write complete machine-readable JSON results.",
    )
    parser.add_argument(
        "--samples-heavy",
        type=int,
        default=40,
        help="Timed sample count for 0x0102 heavy operations (default: 40).",
    )
    parser.add_argument(
        "--samples-cold-0102",
        type=int,
        default=None,
        help="Timed sample count for cold raw-seed 0x0102 StE seal (default: min(samples-heavy, 12)).",
    )
    parser.add_argument(
        "--samples-compact",
        type=int,
        default=100,
        help="Timed sample count for 0x0201 compact operations (default: 100).",
    )
    parser.add_argument(
        "--samples-fast",
        type=int,
        default=2000,
        help="Timed sample count for high-frequency Workload 3 ops (default: 2000).",
    )
    parser.add_argument(
        "--warmup-heavy",
        type=int,
        default=16,
        help="Warmup iterations for 0x0102 heavy operations (default: 16).",
    )
    parser.add_argument(
        "--warmup-cold-0102",
        type=int,
        default=None,
        help="Warmup iterations for cold raw-seed 0x0102 StE seal (default: min(warmup-heavy, 8)).",
    )
    parser.add_argument(
        "--warmup-compact",
        type=int,
        default=250,
        help="Warmup iterations for 0x0201 compact operations (default: 250).",
    )
    parser.add_argument(
        "--warmup-fast",
        type=int,
        default=5000,
        help="Warmup iterations for Workload 3 JIT/cache steady state (default: 5000).",
    )
    parser.add_argument(
        "--w3-batch-size",
        type=int,
        default=64,
        help="Batched calls per timed Workload 3 observation to prevent 100 ns QPC quantization (default: 64, min: 32).",
    )
    parser.add_argument(
        "--skip-c",
        action="store_true",
        help="Skip compiling and running the native C99 FFI baseline.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline static/unit self-tests for harness safety, batching, and amortization guards.",
    )
    return parser.parse_args()


def run_self_test() -> int:
    """Validate C99 buffer/overflow safety, recipient-EK receipt args, batching, and break-even guards."""
    assert "if (samples_cold_0102 > max_samples) max_samples = samples_cold_0102;" in C99_BENCH_SOURCE
    assert "max_samples == 0 || max_samples > SIZE_MAX / sizeof(uint64_t)" in C99_BENCH_SOURCE
    assert "samples == 0u || samples > SIZE_MAX / sizeof(uint64_t)" in C99_BENCH_SOURCE
    assert "copy_ctai_buffer_to_caller" in C99_BENCH_SOURCE
    assert "volatile uint8_t" in C99_BENCH_SOURCE

    # Verify all 4 runtimes pass expected_recipient_ek to verify_ste_receipt
    assert "f0102.recip_ek.ptr, f0102.recip_ek.len" in C99_BENCH_SOURCE
    assert "f0201.recip_ek.ptr, f0201.recip_ek.len" in C99_BENCH_SOURCE
    assert "f0102.senderVk, f0102.recipEk" in JAVA_BENCH_SOURCE
    assert "f0201.senderVk, f0201.recipEk" in JAVA_BENCH_SOURCE
    assert "f0102.senderVk, f0102.recipEk" in NODE_BENCH_TEMPLATE
    assert "f0201.senderVk, f0201.recipEk" in NODE_BENCH_TEMPLATE

    # Verify batching division precision
    s = summarize_ns([6400, 6400, 6400], batch_size=64)
    assert s["batch_size"] == 64
    assert abs(s["mean_us"] - 0.1) < 1e-6
    assert abs(s["p50_us"] - 0.1) < 1e-6

    # Verify amortization guards sub-1.0 and negative artifacts
    sample_metrics = {
        "w1_0102_expand_kem_uncached": {"mean_us": 1000.0, "p50_us": 1000.0},
        "w1_0102_expand_kem_cached_a": {"mean_us": 3800.0, "p50_us": 3800.0},
        "w1_0102_prepare_sig_key": {"mean_us": 8500.0, "p50_us": 8500.0},
        "w1_0102_cold_open_ste": {"mean_us": 6500.0, "p50_us": 6500.0},
        "w1_0102_prepared_open_ste": {"mean_us": 5200.0, "p50_us": 5200.0},
        "w1_0102_prepared_open_cached_a": {"mean_us": 2900.0, "p50_us": 2900.0},
        "w1_0102_cold_seal_ste": {"mean_us": 21000.0, "p50_us": 21000.0},
        "w1_0102_prepared_seal_ste": {"mean_us": 12700.0, "p50_us": 12700.0},
        "w1_0201_expand_kem": {"mean_us": 55.0, "p50_us": 55.0},
        "w1_0201_prepare_sig_key": {"mean_us": 135.0, "p50_us": 135.0},
        "w1_0201_cold_open_ste": {"mean_us": 250.0, "p50_us": 250.0},
        "w1_0201_prepared_open_ste": {"mean_us": 265.0, "p50_us": 265.0},
        "w1_0201_cold_seal_ste": {"mean_us": 700.0, "p50_us": 700.0},
        "w1_0201_prepared_seal_ste": {"mean_us": 540.0, "p50_us": 540.0},
    }
    amort = compute_amortization_summary({"self_test": {"metrics": sample_metrics}})["self_test"]
    assert amort["0x0102_open_uncached"]["breakeven_calls"] == 1.0
    assert amort["0x0102_open_uncached"]["sub_one_artifact_guarded"] is True
    assert amort["0x0102_open_cached_a"]["breakeven_calls"] == 1.06
    assert amort["0x0201_open_expanded"]["breakeven_calls"] is None
    assert amort["0x0201_open_expanded"]["amortization_status"] == "no_measured_saving"
    print("[bench_sdk_marshalling] SELF-TEST PASS (C99 bounds/overflow, recipient-EK, QPC batching, amortization guards).")
    return 0


def main() -> int:
    args = parse_args()
    if args.self_test:
        return run_self_test()

    for name in (
        "samples_heavy",
        "samples_compact",
        "samples_fast",
        "warmup_heavy",
        "warmup_compact",
        "warmup_fast",
    ):
        if getattr(args, name) < 1:
            raise ValueError(f"--{name.replace('_', '-')} must be >= 1")
    if args.w3_batch_size < 32:
        raise ValueError("--w3-batch-size must be >= 32 to avoid 100 ns QPC quantization artifacts")

    samples_cold_0102 = (
        args.samples_cold_0102
        if args.samples_cold_0102 is not None
        else min(args.samples_heavy, 12)
    )
    if samples_cold_0102 < 1:
        raise ValueError("--samples-cold-0102 must be >= 1")

    warmup_cold_0102 = (
        args.warmup_cold_0102
        if args.warmup_cold_0102 is not None
        else min(args.warmup_heavy, 8)
    )
    if warmup_cold_0102 < 1:
        raise ValueError("--warmup-cold-0102 must be >= 1")

    for tool in ("node", "java", "javac"):
        if shutil.which(tool) is None:
            raise FileNotFoundError(f"Required runtime tool not found on PATH: {tool}")

    ffi_lib = discover_ffi_library()
    wasm_path, wasm_simd128, wasm_bytes = discover_wasm_module()
    java_classes = ensure_java_classes()

    cfg = {
        "samples_heavy": args.samples_heavy,
        "warmup_heavy": args.warmup_heavy,
        "samples_cold_0102": samples_cold_0102,
        "warmup_cold_0102": warmup_cold_0102,
        "samples_compact": args.samples_compact,
        "warmup_compact": args.warmup_compact,
        "samples_fast": args.samples_fast,
        "warmup_fast": args.warmup_fast,
        "w3_batch_size": args.w3_batch_size,
    }

    print(
        f"CTQC M4 SDK Equivalence & Marshalling Benchmark Suite\n"
        f"  FFI library : {ffi_lib}\n"
        f"  WASM module : {wasm_path} (+simd128={wasm_simd128})\n"
        f"  Java classes: {java_classes}\n"
        f"  Config      : heavy={cfg['samples_heavy']} (warmup {cfg['warmup_heavy']}), "
        f"cold_0102={cfg['samples_cold_0102']} (warmup {cfg['warmup_cold_0102']}), "
        f"compact={cfg['samples_compact']} (warmup {cfg['warmup_compact']}), "
        f"fast={cfg['samples_fast']} (warmup {cfg['warmup_fast']}, batch {cfg['w3_batch_size']}x)",
        flush=True,
    )

    fixture, fixture_bytes = build_shared_fixture(cfg)
    results: dict[str, dict[str, Any]] = {}
    c_compiler_info: str | None = None

    with tempfile.TemporaryDirectory(prefix="ctqc_sdk_bench_") as tmp:
        tmpdir = Path(tmp)
        fixture_bin = tmpdir / "fixture.bin"
        fixture_bin.write_bytes(fixture_bytes)

        if not args.skip_c:
            print("[1/4] Running C99 Native FFI baseline...", flush=True)
            c_res, c_compiler_info = compile_and_run_c99_benchmarks(tmpdir, ffi_lib, fixture_bin)
            if c_res is not None:
                results["c99_ffi"] = c_res
                print(f"      done ({c_compiler_info})", flush=True)
            else:
                print("      [SKIP] no C compiler found on PATH or via vswhere", flush=True)
        else:
            print("[1/4] Skipping C99 Native FFI baseline (--skip-c)", flush=True)

        print("[2/4] Running Java 22-25 Panama FFM SDK...", flush=True)
        results["java_ffm"] = compile_and_run_java_benchmarks(
            tmpdir, java_classes, ffi_lib, fixture_bin
        )
        print("      done", flush=True)

        print("[3/4] Running Python ctypes SDK...", flush=True)
        results["python_ctypes"] = run_python_benchmarks(fixture)
        print("      done", flush=True)

        print("[4/4] Running Node.js WebAssembly (+simd128) SDK...", flush=True)
        results["node_wasm"] = run_node_benchmarks(tmpdir, wasm_path, fixture_bin)
        print("      done", flush=True)

    # Verify cross-runtime wire-size parity before emitting report.
    ref_wire = results["python_ctypes"]["wire_sizes"]
    for rt_key, rt_data in results.items():
        if rt_data["wire_sizes"] != ref_wire:
            raise AssertionError(
                f"Wire size mismatch between python_ctypes ({ref_wire}) and "
                f"{rt_key} ({rt_data['wire_sizes']})"
            )

    host_meta = collect_host_metadata(
        ffi_lib=ffi_lib,
        wasm_path=wasm_path,
        wasm_simd128=wasm_simd128,
        wasm_bytes=wasm_bytes,
        c_compiler_info=c_compiler_info,
    )

    report = {
        "schema_version": "ctqc.bench.sdk_equivalence.v1",
        "host": host_meta,
        "config": cfg,
        "threading_notes": {
            "native_ctai_ffi": (
                "C99, Java FFM, and Python call the native release ctai_ffi library. "
                "SLH-DSA-256f signing uses multi-core work-stealing (up to 8 worker threads on this host); "
                "FrodoKEM-1344 and hybrid KEM combiners use multi-threaded fan-out; "
                "Workload 3 (CTAI-CTX-v1 encode and 0x05 SessionChannel established 1 KiB frames) "
                "executes strictly on 1 thread."
            ),
            "node_wasm": (
                "Node.js executes ctai_wasm.wasm compiled for wasm32-unknown-unknown "
                f"(+simd128={wasm_simd128}), which is strictly single-threaded with no OS worker "
                "threads and no x86-64 AVX2/AES-NI/VAES hardware instructions."
            ),
        },
        "wire_sizes": ref_wire,
        "runtimes": results,
        "marshalling_deltas": compute_marshalling_deltas(results),
        "amortization": compute_amortization_summary(results),
    }

    print_summary(report)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nSaved JSON report to: {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
