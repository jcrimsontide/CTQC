# CTQC v0.1.1 Benchmark & Assurance Report (`x86_64-pc-windows-msvc`)

> **Toolchain:** `rustc 1.100.1` (Edition 2024), `--release` (`opt-level = 3`, `debug = 1`)
> **Command:** `.\target\release\ctai-verify-harness.exe --bench`
> **Date:** 2026-12-07

## 1. Measured End-to-End Suite Latency & Wire Sizes (`0x0101`–`0x0301`)

All timings measured on host `x86_64-pc-windows-msvc` across `20` iterations per KEM/envelope op (`3` iterations for `0x0101` `SLH-DSA-SHAKE-256s` sign/verify; `10` iterations for other signatures), including mandatory recomputed-$M'$ verify-after-sign on every signature.

| SuiteId | Profile | KEM KeyGen | KEM Encap | KEM Decap | Sig Sign | Sig Verify | Env Seal (1 KiB) | Env Open (1 KiB) | KEM CT | Composite Sig |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `0x0101` | **`CTAI-Sovereign-Max-HQC`** *(Non-Lattice Hedge)* | 2,257.4 us | 3,850.7 us | 6,225.0 us | 1,232.47 ms | 1.67 ms | 3,555.3 us | 7,522.0 us | 16,065 B | 34,437 B |
| `0x0102` | **`CTAI-Sovereign-Max-Frodo`** *(Interim Default, SW-CT MRAE)* | 9,734.1 us | 8,740.0 us | 16,435.1 us | 144.60 ms | 3.83 ms | 12,884.8 us | 23,209.8 us | 23,340 B | 54,501 B |
| `0x0103` | **`CTAI-Sovereign-Balanced`** *(Non-MRAE)* | 1,871.0 us | 2,937.3 us | 5,274.5 us | 0.60 ms | 0.12 ms | 3,624.9 us | 7,269.9 us | 16,041 B | 4,709 B |
| `0x0201` | **`CTAI-Interop-XWing`** *(IETF X-Wing + RFC 10073)* | 49.7 us | 84.8 us | 122.7 us | 0.57 ms | 0.09 ms | 92.5 us | 186.8 us | 1,134 B | 3,391 B |
| `0x0301` | **`CNSA-2.0-Strict`** *(Opt-in DoD/NSS)* | 39.5 us | 24.8 us | 58.9 us | 0.48 ms | 0.09 ms | 32.2 us | 99.5 us | 1,576 B | 4,639 B |

## 2. Empirical Constant-Time Verification (`Gate 4` — `dudect_suite --release`, 8 Classes)

| Operation Under Test | Mean Class 0 | Mean Class 1 | Welch `\|t\|` | Gate (`< 4.5`) |
|---|---:|---:|---:|---|
| `ct_eq(64B equal vs diff@0)` | 302.9 ns | 303.0 ns | `0.204` | **PASS** |
| `X25519` DH-KEM decap (valid vs low-order implicit reject) | 56,452.1 ns | 55,411.8 ns | `1.670` | **PASS** |
| `X448` DH-KEM decap (valid vs low-order implicit reject) | 540,757.4 ns | 535,852.6 ns | `0.981` | **PASS** |
| `0x0101` `CTAI-KEM-COMB-v1` decap (valid vs implicit-reject) | 6,841,785.6 ns | 6,842,769.5 ns | `0.009` | **PASS** |
| `0x0101` `RtC-384` open (`bad T_base` vs `bad P`) | 1,849.7 ns | 1,856.0 ns | `0.793` | **PASS** |
| `0x0102` `XChaCha20-SIV + RtC-384` open (`bad SIV` vs `bad P`) | 7,991.2 ns | 7,956.4 ns | `0.549` | **PASS** |
| `FrodoKEM-1344-SHAKE` decap (valid vs implicit-reject) | 16,247,816.1 ns | 16,417,131.2 ns | `0.772` | **PASS** |
| `0x0102` `MultiRecip` anonymous open (enrolled vs absent, corrupted 1 KiB tag) | 41,895,297.4 ns | 41,651,087.9 ns | `0.455` | **PASS** |

## 3. Gate-by-Gate v0.1.1 Execution Summary

| Gate | Scope | Status on Windows Host |
|---|---|---|
| **Gate 1** | `cargo fmt --all -- --check`, default workspace tests (`63` passed, `4 dudect` filtered), `legacy-mceliece-hybrid-only` tests (`64` passed, `4 dudect` filtered), strict `clippy` (`-D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D clippy::indexing_slicing`), `#![no_std]` `thumbv7em-none-eabihf --no-default-features --locked` across all 4 core crates | **PASS** |
| **Gate 2** | `portable-scalar` workspace tests (`63` passed, `4 dudect` filtered); `MIRI` + `Kani` require nightly + Linux/Kani CI | **PARTIAL** (`portable-scalar` tests PASS; `MIRI`/`Kani` pending nightly/Linux CI) |
| **Gate 3** | `ci/check_no_secret_div.py --binary target/release/ctai-verify-harness.exe --audit-all-crypto-deps` (`563` in-scope crypto symbols scanned) | **PASS** (`0` divs in all 4 owned crates; `20` audited public-parameter divs in upstream deps; `0` unaudited dependency divs) |
| **Gate 4** | `cargo test --release -p ctai-verify --test dudect_suite --locked -- --nocapture` | **PASS** (all 8 classes `\|t\| <= 1.670 < 4.5`) |
| **Gate 5** | `ci/run_timecop_binsec.sh` (Valgrind TIMECOP + `BINSEC/Rel` + `BINSEC/Haunted`) | **PENDING LINUX CI** (script authored; requires Linux `valgrind` + `binsec`) |
| **Gate 6** | Synthetic fault-injection suite (`fault_injection_suite --release`, `2` passed), `negative_abuse_suite --release` (`2` passed), `ctai-verify-harness` self-check (`all 5 v0.1.1 suites verified OK`), `deny.toml` (`cargo audit`/`cargo deny`) | **PARTIAL** (fault, negative abuse & harness suites PASS; `cargo-audit`/`cargo-deny` binaries not installed on host) |
| **Formal** | `formal/ctai_envelope_v1.pv` (`SHA-256: 79463cdce082c7f98bebddb33c730ef92854f510cf20612cd85a1cc342cb541c`) | **PASS** (Docker ProVerif 2.05 `eclipse-temurin:25.0.5_8-jre-noble`, `2026-12-08 UTC`, `45m13s`: `16/16` queries `is true` + `7/7` non-vacuity reachability checks, `0` warnings/errors; automated CI re-run pending) |
