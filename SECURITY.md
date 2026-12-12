# Security Policy

## Supported Versions

CTQC is currently in **pre-v1.0 alpha** (`0.2.0-alpha.1`). Security fixes are applied to `main`:

| Version | Supported | Status |
|---|---|---|
| `0.2.x-alpha` (`main`) | Yes | Active development; independent external cryptographic audit of Tier-2 crates pending prior to `v1.0` |
| `< 0.2.0-alpha.1` | No | Superseded |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected cryptographic, side-channel, memory-safety, FFI/WASM, or protocol vulnerabilities.

Instead, report vulnerabilities privately via one of:

1. **GitHub Private Vulnerability Reporting (Preferred):** Use the **Security → Advisories → Report a vulnerability** button on `https://github.com/jcrimsontide/CTQC/security/advisories/new`.
2. **Direct Contact:** Reach out to **CrimsontideAI Limited** via <https://crimsontide.ai>.

Please include:
- Affected crate, binding (`C`, `Python`, `JS/WASM`, `Java`), suite ID, or formal-model file and commit SHA.
- Minimal reproduction steps, proof-of-concept input, or timing/memory measurement methodology.
- Expected vs. actual security property violated.

### Response Targets
- **Acknowledgement:** Within 72 hours.
- **Triage & Severity Classification:** Within 7 days.
- **Coordinated Disclosure:** We coordinate remediation and advisory publication with reporters before public disclosure.

## Known Pre-v1.0 Audit Boundaries

Before reporting a known tracked limitation, please review [docs/tier2-audit-checklist.md](docs/tier2-audit-checklist.md):
- Tier-1 F*-verified primitives: `libcrux-ml-kem`, `libcrux-sha3`.
- Tier-1.5 primitives: `libcrux-ml-dsa` (`hax` extraction / F* runtime-safety verification, distinct from full functional-correctness proof; NEON parity tracked upstream) and `aes-gcm-siv` (underlying `aes`/`polyval` audited; composition crate unaudited upstream). (`libcrux-kmac 0.0.3` is retained strictly as a `dev-dependencies` differential test oracle; runtime `KMAC256` and `SHAKE256` execute on CTQC's owned `ZeroizeOnDrop` sponge engines in `ctai-primitives/src/hash.rs`.)
- Tier-2 unaudited crates requiring external audit prior to `v1.0`: `FrodoKEM-1344-SHAKE`, owned `slh_dsa_fast.rs` (`slh-dsa` dev-only oracle), owned `ZeroizeOnDrop` `KMAC256`/`SHAKE256` sponges (`hash.rs`), `x448`, `XChaCha20-SIV`, owned combiners/envelopes/M5 frontier modules, and pre-FIPS-207 `hqc-kem 0.1.0-rc.0` (which has known upstream non-constant-time decapsulation sampler behavior documented in `SPEC.md` and `docs/tier2-audit-checklist.md`, and is excluded from `ctqc.prod.v1` and the interim `0x0102` default).
- Upstream `libcrux-sha3 0.0.12` incremental XOF/cSHAKE structs and AVX2/NEON `x4`/`x2` batched helpers (still used inside `libcrux-ml-kem`, `libcrux-ml-dsa`, and `slh_dsa_fast` batched `SHAKE256`) do not yet zeroize transient internal sponge or SIMD stack buffers on return.
