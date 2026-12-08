# ADR-002: Two-Stage Split-Key + QROM-Binding KEM Combiner, Epoch-Bound Seed Keys, and Composite Signatures

## Status
Accepted (2026-12-07)

## Date
2026-12-07

## Context
Cryptographic design analysis established five mandatory constraints:
1. Keying a single `KMAC256` call with concatenated multi-KEM `ikm` (`>136 B`) enters a related-key PRF regime; conversely, XOR-of-KMACs alone proves IND-CCA2 via single-key PRF security but does *not* prove `MAL-BIND` under malicious attacker-chosen keys/secrets without an outer collision-resistant binding hash in the QROM.
2. Raw `X25519`/`X448` DH must be framed as **DH-KEM** (`RFC 9180` §4.1) with ephemeral encapsulation and constant-time implicit rejection.
3. Sender-stamped `key_epoch` does not retire old keys unless `key_epoch` is bound inside `DecapsulationSeed<S>`, `EncapsulationKey<S>`, and `pk_bundle_dig`.
4. **RFC 10073 §6** registers `ML-DSA-65 + Ed25519` (and `ML-DSA-87 + Ed448`), NOT `ML-DSA-87 + Ed25519`, and its `Label` is an ASCII algorithm label rather than an encoded OID.
5. Parallel composite signatures achieve **EUF-CMA** + **Weak Non-Separability (WNS)** (`ePrint 2023/423`), NOT SNS.

## Decision
1. **Two-Stage `CTAI-KEM-COMB-v1`:**
   - Stage 1 (GHP18 Split-Key PRF): $t_i = \text{KMAC256}(K=\text{ss}_i, X=\text{u16be}(\text{alg}_i) \parallel \text{transcript}, L=512, S=\text{"CTAI-KEM-SPLIT-v1"})$, $S_{\text{xor}} = \bigoplus_i t_i$.
   - Stage 2 (QROM Outer Binding Hash): $\text{SS}_{\text{master}} = \text{SHAKE256}(\text{"CTAI-KEM-BIND-v1"} \parallel S_{\text{xor}} \parallel \text{transcript}, 64\text{ B})$.
2. **Epoch-Bound Seed-Only Keys:** Bind `key_epoch: u32` into both key types, seed expansion (`CTAI-SEED-EXP-v1`), and `pk_bundle_dig`; retain raw FIPS 203 `(d || z)` seed for `0x0301` (`CNSA-2.0-Strict`).
3. **Separated Composite Signature Specs:**
   - `0x0201` (`ML-DSA-65 + Ed25519`): **Exact `RFC 10073`** with RFC 10073 ASCII `Label` (`"CompositeAlgorithmSignatures2025"` + `SHA-512` pre-hash).
   - `0x0101`/`0x0102` (`ML-DSA-87 + SLH-DSA-SHAKE-256s/f`) & `0x0103` (`ML-DSA-87 + Ed25519`): **`CTAI-SIG-COMB-v1`** (WNS + EUF-CMA), passing native `ctx_alg = "CTAI-SIG-v1" || u16be(suite_id)` to **BOTH** FIPS 204 & FIPS 205, with distinct `"CTAI-ENV-SIG-v1"`, `"CTAI-SIGNED-ENV-v1"`, and `"CTAI-MSG-SIG-v1"` domain tags. Stateful `LMS`/`XMSS` remain forbidden in software.

## Alternatives Considered
- Single-stage concatenated `KMAC256(K=ikm)` (rejected: related-key PRF assumption) or XOR-only without outer `SHAKE256` (rejected: weak against chosen-key XOR cancellation in `MAL-BIND`).
- Claiming `RFC 10073` on `ML-DSA-87 + Ed25519` (rejected: unregistered in RFC 10073 §6).

## Consequences
- Clean separation between IND-CCA2 (single-key PRF reduction on $\ge 1$ surviving component) and `MAL-BIND-K-PK`/`K-CT` (QROM collision resistance of outer `SHAKE256`).
- Old recipient keys are cryptographically retired once `min_key_epoch` advances.
