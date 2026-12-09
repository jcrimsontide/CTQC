#!/usr/bin/env python3
"""Gate 3: Symbol-Scoped Hardware Division & Pure-Scalar SIMD Scanner (`SPEC.md` §4).

Scans compiled release machine code for variable-time integer division opcodes
(`div`, `idiv`, `udiv`, `sdiv` and width-suffixed x86 variants) inside
CTQC crates and (with `--audit-all-crypto-deps`) cryptographic
dependency helpers. With `--forbid-hw-simd`, also fails if any hardware
cryptographic SIMD instruction (x86_64 AES-NI/VAES/PCLMULQDQ/VPCLMULQDQ or
AArch64 ARMv8 Crypto) appears in scanned symbols of a `portable-scalar` build.

Supports `llvm-objdump`, GNU `objdump`, and Windows MSVC `dumpbin.exe /DISASM`.
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

OWN_CRYPTO_PREFIXES = (
    "ctai_primitives",
    "ctai_combiners",
    "ctai_aead",
    "ctai_envelope",
    "ctai_ffi",
    "ctai_wasm",
)

DEP_CRYPTO_PREFIXES = (
    "libcrux_",
    "hqc_kem",
    "hqc_",
    "x25519_dalek",
    "curve25519_dalek",
    "ed25519_dalek",
    "x448",
    "slh_dsa",
    "aes_gcm",
    "aes::",
    "_3aes",
    "chacha20",
    "poly1305",
    "polyval",
    "ghash",
    "keccak",
    "sha2::",
    "_4sha2",
    "hkdf::",
    "_4hkdf",
    "subtle::",
    "_6subtle",
    "hmac::",
    "_4hmac",
)

# Non-secret formatting / panic-unwind / allocation glue that may appear inside crate namespaces
NON_SECRET_EXCLUDES = (
    "::fmt::",
    "fmt::Debug",
    "core::fmt",
    "alloc::raw_vec",
    "__rust_",
)

# Source-audited upstream dependency symbols whose ONLY integer divisions operate strictly
# on compile-time/public algorithm parameters (NEVER on secret data), bounded by a strict
# per-symbol maximum division instruction count `(crate_token, fn_token, max_divs_per_symbol)`.
# Owned CTAI crates (`ctai_*`) are NEVER allowlisted and must always have 0 `div` instructions.
AUDITED_UPSTREAM_PUBLIC_PARAM_ALLOWLIST: tuple[tuple[str, str, int], ...] = (
    (
        "libcrux_ml_dsa",
        "matrix_flat",
        8,
    ),  # libcrux-ml-dsa 0.0.12 samplex4.rs: public matrix A dimension indexing (rows/cols)
    (
        "hqc_kem",
        "sample_fixed_wt_rej",
        1,
    ),  # hqc-kem 0.1.0-rc.0 sampling.rs:117 `((1<<24) / p.n) * p.n` (public p.n; secret loop uses Barrett)
    (
        "hqc_kem",
        "code_decode",
        2,
    ),  # hqc-kem 0.1.0-rc.0 reed_solomon.rs:168 `(i + k) % p.delta` (public loop counters & public p.delta)
    (
        "curve25519_dalek",
        "as_radix_2w",
        1,
    ),  # curve25519-dalek 5.1.0 scalar.rs:1095 public window parameter `w` loop bound
)

# Exact variable-time integer division mnemonics (x86_64 AT&T/Intel + AArch64 + ARMv7)
DIV_MNEMONIC_RE = re.compile(
    r"\b(?:i?div[bwlq]?|[us]div)\b",
    re.IGNORECASE,
)

# Hardware cryptographic SIMD mnemonics forbidden in `portable-scalar` builds
# (x86_64 AES-NI / VAES / PCLMULQDQ / VPCLMULQDQ + objdump immediate aliases; AArch64 ARMv8 Crypto)
HW_SIMD_MNEMONIC_RE = re.compile(
    r"\b(?:"
    r"v?aes(?:enc|enclast|dec|declast|imc|keygenassist)|"
    r"v?pclmul(?:qdq|lqlqdq|hqlqdq|lqhqdq|hqhqdq)|"
    r"aes[ed]|aesmc|"
    r"pmull2?"
    r")\b",
    re.IGNORECASE,
)

# Match objdump `<symbol>:` header or dumpbin `symbol:` header (including demangled `::` symbols)
OBJDUMP_SYM_RE = re.compile(r"^[0-9a-fA-F]+\s+<(.+)>:\s*$")
DUMPBIN_SYM_RE = re.compile(r"^([^\s].*):\s*$")
DUMPBIN_INST_RE = re.compile(r"^\s+[0-9a-fA-F]+:\s+(?:[0-9a-fA-F]{2}\s+)*([a-zA-Z][a-zA-Z0-9]*)\b(.*)$")
OBJDUMP_INST_RE = re.compile(
    r"^\s+[0-9a-fA-F]+:\s+(?:(?:[0-9a-fA-F]{2}|[0-9a-fA-F]{8})\s+)+\s*([a-zA-Z][a-zA-Z0-9]*)\b(.*)$"
)


def find_disassembler() -> tuple[str, list[str]]:
    """Locate the best available disassembler on the current platform."""
    for tool in ("llvm-objdump", "rust-objdump", "objdump"):
        path = shutil.which(tool)
        if path:
            return ("objdump", [path, "-d", "-C"])

    # Check rustc sysroot for llvm-objdump
    rustc = shutil.which("rustc")
    if rustc:
        try:
            sysroot = subprocess.check_output(
                [rustc, "--print", "sysroot"], text=True
            ).strip()
            for candidate in glob.glob(
                os.path.join(sysroot, "**", "llvm-objdump*"), recursive=True
            ):
                if os.path.isfile(candidate):
                    return ("objdump", [candidate, "-d", "-C"])
        except subprocess.SubprocessError:
            pass

    # Windows MSVC dumpbin.exe fallback
    dumpbin = shutil.which("dumpbin")
    if dumpbin:
        return ("dumpbin", [dumpbin, "/DISASM:NOBYTES"])

    vs_candidates = sorted(
        glob.glob(
            r"C:\Program Files\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe"
        ),
        reverse=True,
    )
    if vs_candidates:
        return ("dumpbin", [vs_candidates[0], "/DISASM:NOBYTES"])

    raise RuntimeError(
        "No disassembler found (checked llvm-objdump, rust-objdump, objdump, and MSVC dumpbin.exe)"
    )


def symbol_in_scope(symbol: str, audit_deps: bool) -> bool:
    low = symbol.lower()
    if any(ex.lower() in low for ex in NON_SECRET_EXCLUDES):
        return False
    prefixes = OWN_CRYPTO_PREFIXES + (DEP_CRYPTO_PREFIXES if audit_deps else ())
    return any(p.lower() in low for p in prefixes)


def matched_allowlist_bound(symbol: str) -> int | None:
    low = symbol.lower()
    if any(p in low for p in OWN_CRYPTO_PREFIXES):
        return None
    for crate_tok, fn_tok, max_divs in AUDITED_UPSTREAM_PUBLIC_PARAM_ALLOWLIST:
        if crate_tok in low and fn_tok in low:
            return max_divs
    return None


def scan_binary(
    binary: Path,
    audit_deps: bool,
    strict_no_allowlist: bool,
    forbid_hw_simd: bool = False,
) -> tuple[int, list[tuple[str, str]], list[tuple[str, str]], list[tuple[str, str]]]:
    mode, base_cmd = find_disassembler()
    cmd = base_cmd + [str(binary)]
    print(f"[gate3] Disassembling {binary} with {mode}: {base_cmd[0]}")

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    assert proc.stdout is not None

    current_sym = ""
    current_sym_div_count = 0
    in_scope = False
    scanned_syms = 0
    findings: list[tuple[str, str]] = []
    allowlisted: list[tuple[str, str]] = []
    hw_simd_findings: list[tuple[str, str]] = []

    for raw_line in proc.stdout:
        line = raw_line.rstrip("\r\n")
        if mode == "objdump":
            m_sym = OBJDUMP_SYM_RE.match(line)
            if m_sym:
                current_sym = m_sym.group(1)
                current_sym_div_count = 0
                in_scope = symbol_in_scope(current_sym, audit_deps)
                if in_scope:
                    scanned_syms += 1
                continue
            if not in_scope:
                continue
            m_inst = OBJDUMP_INST_RE.match(line)
        else:
            m_sym = DUMPBIN_SYM_RE.match(line)
            if m_sym:
                current_sym = m_sym.group(1).strip()
                current_sym_div_count = 0
                in_scope = symbol_in_scope(current_sym, audit_deps)
                if in_scope:
                    scanned_syms += 1
                continue
            if not in_scope:
                continue
            m_inst = DUMPBIN_INST_RE.match(line)

        if m_inst:
            mnemonic = m_inst.group(1)
            if DIV_MNEMONIC_RE.fullmatch(mnemonic):
                max_divs = None if strict_no_allowlist else matched_allowlist_bound(current_sym)
                if max_divs is not None:
                    current_sym_div_count += 1
                    if current_sym_div_count <= max_divs:
                        allowlisted.append((current_sym, line.strip()))
                    else:
                        findings.append(
                            (
                                current_sym,
                                f"{line.strip()} [exceeded allowlist max_divs={max_divs}; count={current_sym_div_count}]",
                            )
                        )
                else:
                    findings.append((current_sym, line.strip()))
            elif forbid_hw_simd and HW_SIMD_MNEMONIC_RE.fullmatch(mnemonic):
                hw_simd_findings.append((current_sym, line.strip()))

    stderr = proc.stderr.read() if proc.stderr else ""
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"Disassembler exited with code {rc}: {stderr.strip()}")

    return scanned_syms, findings, allowlisted, hw_simd_findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Gate 3: Secret-path division and pure-scalar hardware SIMD scanner"
    )
    parser.add_argument("--binary", required=True, type=Path, help="Path to compiled release binary")
    parser.add_argument(
        "--audit-all-crypto-deps",
        action="store_true",
        help="Also scan cryptographic dependency crate symbols (libcrux, hqc, x25519, x448, slh-dsa, etc.)",
    )
    parser.add_argument(
        "--strict-no-allowlist",
        action="store_true",
        help="Report even audited upstream public-parameter divisions as failures",
    )
    parser.add_argument(
        "--forbid-hw-simd",
        action="store_true",
        help="Fail if any hardware crypto SIMD instruction (AES-NI/VAES/PCLMULQDQ/VPCLMULQDQ/ARMv8-Crypto) appears in scanned symbols",
    )
    args = parser.parse_args()

    if not args.binary.is_file():
        print(f"[gate3] ERROR: binary not found: {args.binary}", file=sys.stderr)
        return 2

    try:
        scanned_syms, findings, allowlisted, hw_simd_findings = scan_binary(
            args.binary,
            args.audit_all_crypto_deps,
            args.strict_no_allowlist,
            args.forbid_hw_simd,
        )
    except RuntimeError as exc:
        print(f"[gate3] ERROR: {exc}", file=sys.stderr)
        return 2

    print(
        f"[gate3] Scanned {scanned_syms} in-scope cryptographic symbols "
        f"(audit_all_crypto_deps={args.audit_all_crypto_deps}, "
        f"forbid_hw_simd={args.forbid_hw_simd}, "
        f"audited_public_param_divs={len(allowlisted)})."
    )
    if scanned_syms == 0:
        print(
            "[gate3] ERROR: 0 cryptographic symbols discovered — ensure release PDB/DWARF symbols are present!",
            file=sys.stderr,
        )
        return 1

    failed = False
    if findings:
        print(f"[gate3] FAIL: {len(findings)} unaudited hardware division instruction(s) found:")
        for sym, inst in findings:
            print(f"  - {sym} :: {inst}")
        failed = True

    if hw_simd_findings:
        print(
            f"[gate3] FAIL: {len(hw_simd_findings)} forbidden hardware crypto SIMD instruction(s) "
            f"found (--forbid-hw-simd):"
        )
        for sym, inst in hw_simd_findings:
            print(f"  - {sym} :: {inst}")
        failed = True

    if failed:
        return 1

    if args.forbid_hw_simd:
        print(
            "[gate3] PASS: 0 hardware integer division instructions in owned CTAI crates, "
            "0 unaudited division instructions in scanned cryptographic dependencies, and "
            "0 forbidden hardware crypto SIMD instructions."
        )
    else:
        print(
            "[gate3] PASS: 0 hardware integer division instructions in owned CTAI crates and "
            "0 unaudited division instructions in scanned cryptographic dependencies."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
