# Formal Symbolic Verification (`formal/`)

This directory contains the ProVerif 2.05 symbolic protocol model for **`CTAI-KEM-COMB-v1`**, **`CTAI-SIG-COMB-v1`**, **`CTAI-AEAD-CMT4-v1`**, and **`CTAI-PQ-ENV v1`** (`SPEC.md` §§2.2–2.6, §5; `ADR-005`), aligned with the `v0.1.1` hardened wire behavior in [`crates/ctai-envelope/src/`](../crates/ctai-envelope/src/).

## Model File

- [`ctai_envelope_v1.pv`](ctai_envelope_v1.pv) (`882` lines, SHA-256 `79463cdce082c7f98bebddb33c730ef92854f510cf20612cd85a1cc342cb541c`)

## Threat Model & Principals

All protocol sessions run concurrently over a shared public Dolev–Yao channel `c` with an active attacker controlling the network and holding the following compromised keys:

- **Honest Principals (`EPOCH_ACTIVE`):**
  - **Alice** (`alice_mldsa`, `alice_slhdsa`): composite `ML-DSA-87 + SLH-DSA-256s/f` sender with **`alice_mldsa` leaked to `c`** (`alice_slhdsa` honest).
  - **Alice_Alt** (`alice2_mldsa`, `alice2_slhdsa`): composite sender with the reverse 1-of-2 compromise (**`alice2_slhdsa` leaked to `c`**, `alice2_mldsa` honest).
  - **Bob** & **Charlie**: honest recipients with active `0x0101`/`0x0102` KEM keys.
- **Explicit Attacker Principal Mallory (`EPOCH_ACTIVE`):**
  - Holds full signing (`mal_mldsa`, `mal_slhdsa`) and KEM (`mal_sk1..mal_sk4`) private keys **all leaked to `c`**.
  - Legitimately receives a signed `SingleRecip` `StE` envelope from Alice (`Alice -> Mallory`), receives a signed `MultiRecip` `StE` broadcast as co-recipient (`Alice -> {Charlie, Mallory}`) where Mallory unwraps the shared `DEK` and recovers Alice's inner `(sorted_digs, msg, sig_bundle)`, and interacts with a dedicated `Bob` listener expecting `mallory_vk` (`RecipientAcceptedFromMallory`).
- **Triple-Hedge `(k-1)` Compromise Bundles (`EPOCH_ACTIVE`):**
  - Separate bundles leaking 2-of-3 KEM private keys in every combination (`X448 + ML-KEM-1024`, `X448 + HQC-256`, `ML-KEM-1024 + HQC-256`, and `0x0102` `X448 + ML-KEM-1024` leaving `FrodoKEM-1344` honest).
- **Retired-Epoch & Downgrade Material:**
  - All `EPOCH_RETIRED` KEM keys leaked to `c`; an active `0x0301 CNSA-2.0-Strict` sender sealing with `ML-KEM-1024` + `ML-DSA-87` (`alice_mldsa`) on `c`.

## Modeled Security Properties (`16/16` Queries)

1. **Triple-Hedge $(k-1)$-Component Compromise Secrecy (`Q1`, 4 queries):**
   - `secret_survive_hqc`, `secret_survive_mlkem`, `secret_survive_x448` (`0x0101`), and `secret_survive_frodo` (`0x0102`) remain confidential (`not attacker(...)`) whenever at least one KEM component stays uncompromised.
2. **Confidentiality Against Multi-Principal Adversary & Real `MultiRecip` Secrecy (`Q2`, 2 queries):**
   - `secret_single_alice_bob` (`0x01 SingleRecip` `StE`, `Alice -> Bob`) remains confidential.
   - `secret_multi_honest` (`0x02 MultiRecip` `StE`, `Alice -> {Bob, Charlie}` in `Anonymous` mode with non-circular `header_dig`, `XChaCha20-SIV` DEK wrap, and `TrySlot0102` trial decapsulation across both slots) remains confidential.
3. **Suite Downgrade Immunity (`Q3`, 2 queries):**
   - Recipients enforcing `MinimumPolicy::sovereign_max` accept only `SUITE_0101` or `SUITE_0102` across `SingleRecip` (`RecipientAcceptedSingle`) and `MultiRecip` (`RecipientAcceptedSignedMulti`), rejecting `SUITE_0301` (`CNSA-2.0-Strict`).
4. **Key-Epoch Retirement (`Q4`, 1 query):**
   - Honest recipients enforcing `min_key_epoch = EPOCH_ACTIVE` never accept `EPOCH_RETIRED` (`RecipientAcceptedSingle ==> e = EPOCH_ACTIVE`), even when retired private keys are fully leaked.
5. **Multi-Principal `SingleRecip` Hardened `StE` Integrity & Authorship-Hijack Immunity (`Q5`, 2 queries):**
   - Models `CTAI-STE-v2` (`sha3_ste_v2(s, ENV_SINGLE, sender_ep, sender_vk_dig, recip_pkb, ext_aad, m)`) signed with `CTAI-SIG-COMB-v1` inside `RtC` `CMT-4` AEAD (zero trailing outer bytes).
   - `inj-event(RecipientAcceptedSignedSingle(s, ep, svk, rpkb, m, a)) ==> inj-event(SenderSealedSingle(s, ep, svk, rpkb, m, a))` holds even with 1-of-2 signature leakage and valid `Alice -> Mallory` envelopes available for splicing.
   - `not event(RecipientAcceptedFromMallory(secret_single_alice_bob))` proves Mallory cannot hijack authorship of Alice's encrypted `StE` payload to Bob even when Bob runs an active listener accepting messages signed by Mallory.
6. **Multi-Principal `MultiRecip` Hardened `StE` Correspondence Under Compromised Co-Recipient (`Q6`, 2 queries):**
   - Models `0x02` `StE` carrying sorted unique inner recipient digests `(d_lo, d_hi)` inside AEAD and binding `recip_set_dig = sha3_recip_set2(d_lo, d_hi)` + `ext_aad` inside `CTAI-STE-v2`.
   - `inj-event(RecipientAcceptedSignedMulti(s, svk, rsd, m, a)) ==> inj-event(SenderSealedMulti(s, svk, rsd, m, a))` holds for `Charlie` in `{Charlie, Mallory}` even though Mallory holds `DEK` and can re-encrypt under fresh `DEK'` — defeating `ext_aad` swap, recipient-set substitution, inner digest reordering, and slot-2 recipient replacement (2-to-1 slot dropping is verified by Rust tests in `crates/ctai-envelope/tests/envelope_suite.rs`).
   - `event(RecipientAcceptedMultiMember(s, svk, rpkb, rsd, m, a)) ==> event(SenderSealedMulti(s, svk, rsd, m, a))` holds across all members (`Bob` and `Charlie` in `MultiRecipHonestSession`, and `Charlie` in `{Charlie, Mallory}`).
7. **`0x04 StreamChunk` Secrecy, Monotonic Order, Anti-Splicing & Truncation Integrity (`Q7`, 3 queries):**
   - Models stateful 2-chunk `StreamSealer0101` / `StreamOpener0101` (`seq=0, is_final=0` with `kem_ct` -> `seq=1, is_final=1` with `flags = FLAGS_NONE`) concurrently with a second stream (`msg_stream2_a`, `msg_stream2_b`) sharing the same `(Bob, ext_aad_stream)`.
   - `secret_stream_m0` and `secret_stream_m1` remain confidential.
   - `inj-event(StreamFinished(q_sid, secret_stream_m0, m1)) ==> inj-event(StreamSentComplete(q_sid, secret_stream_m0, m1))` holds, proving monotonic ordering, no chunk replay, no cross-stream splicing, and `finish()` rejection of truncated streams.

## Honest Modeling Boundaries & Scope Limits

ProVerif is a **symbolic Dolev–Yao** verifier. It proves algebraic/protocol invariants under idealized cryptographic constructors and explicitly does **not** prove:

1. **Computational / QROM Security Bounds:** Concrete bit-security margins, GHP18 PRF bounds (`ePrint 2018/024`), QROM `SHAKE256` `MAL-BIND-K-PK`/`MAL-BIND-K-CT` collision bounds (`ePrint 2023/1933`), MRAE security (`RFC 8452`, `XChaCha20-SIV`), or Keccak `CMT-4` commitment bounds (`Bellare–Hoang §7 RtC`) are computational arguments (`SPEC.md` §§2.2–2.4) not evaluated by symbolic terms. In particular, `s_xor_3` abstracts XOR combination as non-cancellable under the GHP18 PRF assumption.
2. **Injective vs. Non-Injective Correspondence & Replay Semantics:**
   - **Stateless Envelopes (`0x01 SingleRecip`, `0x02 MultiRecip`):** The Rust APIs `open_envelope` and `open_multi_recipient` are pure stateless functions without an internal replay cache. In `ctai_envelope_v1.pv`, `inj-event` on `RecipientAcceptedSignedSingle` and `RecipientAcceptedSignedMulti` holds in the **bounded single-open-per-session** threat model (single receiver instance per key/AAD). Under unbounded replicated receivers (`!Recipient`), an attacker could replay identical wire bytes twice unless the calling application/transport enforces nonce or envelope deduplication.
   - **1-to-$N$ Multicast (`MultiRecip`):** In `MultiRecipHonestSession`, one `SenderSealedMulti` is legitimately opened once by `Bob` and once by `Charlie` (two acceptances per broadcast); therefore member correspondence `RecipientAcceptedMultiMember` is stated non-injectively (`event(...) ==> event(...)`).
   - **Stateful `0x04 StreamChunk`:** `StreamOpener` is stateful per stream (`stream_id`, `expected_seq`, `finalized`) and detects intra-stream replay, reordering, splicing, and truncation. However, `0x04` forbids `bit2=attached_sig` (`flags == 0x0000` only), so chunk 0 is anonymously encrypted and not sender-authenticated against an attacker initiating a brand-new stream with a public key; accordingly, Q7 establishes integrity once chunk 0 of the honest stream (`secret_stream_m0`) authenticates `k_root` and `stream_id`. (Replay of an entire separate stream across *different* `StreamOpener` instances still requires application-level `stream_id` tracking if needed.)
3. **No Observational-Equivalence Anonymity Proof:** `ctai_envelope_v1.pv` checks reachability and correspondence properties, not observational equivalence (`diff[...]`). Slot-order unlinkability (`Anonymous` vs. `RoutingHint` observer visibility) is specified in `SPEC.md` §2.6 and tested empirically in `crates/ctai-envelope/tests/envelope_suite.rs`.
4. **No Side-Channel, Fault, or Rust-to-PV Refinement Proof:** ProVerif does not verify constant-time execution, microarchitectural leakage, fault tolerance, or equivalence between the `.pv` specification and Rust code. Those are verified by `crates/ctai-verify` Gates 1–6 (`clippy`, Miri/Kani, `check_no_secret_div.py`, `dudect`, TIMECOP, `BINSEC/Rel`, `BINSEC/Haunted`, and `fault_injection_suite`).

## Machine-Checked Verification Record

- **Tooling & Environment:** ProVerif `2.05` compiled from official INRIA source (`proverif2.05.tar.gz`, SHA-256 `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`) inside Docker (`eclipse-temurin:25.0.5_8-jre-noble`), executed cleanly with `0` warnings and `0` errors on [`ctai_envelope_v1.pv`](ctai_envelope_v1.pv) (`SHA-256: 79463cdce082c7f98bebddb33c730ef92854f510cf20612cd85a1cc342cb541c`).
- **Observed Verification Summary (2026-12-08 UTC, runtime 45m13s):**

```text
--------------------------------------------------------------
Verification summary:

Query not attacker_msg_t(secret_survive_hqc[]) is true.

Query not attacker_msg_t(secret_survive_mlkem[]) is true.

Query not attacker_msg_t(secret_survive_x448[]) is true.

Query not attacker_msg_t(secret_survive_frodo[]) is true.

Query not attacker_msg_t(secret_single_alice_bob[]) is true.

Query not attacker_msg_t(secret_multi_honest[]) is true.

Query event(RecipientAcceptedSingle(s,e,m)) ==> s = SUITE_0101 || s = SUITE_0102 is true.

Query event(RecipientAcceptedSignedMulti(s,svk,rsd_5,m,a)) ==> s = SUITE_0101 || s = SUITE_0102 is true.

Query event(RecipientAcceptedSingle(s,e,m)) ==> e = EPOCH_ACTIVE is true.

Query inj-event(RecipientAcceptedSignedSingle(s,ep_10,svk,rpkb,m,a)) ==> inj-event(SenderSealedSingle(s,ep_10,svk,rpkb,m,a)) is true.

Query not event(RecipientAcceptedFromMallory(secret_single_alice_bob[])) is true.

Query inj-event(RecipientAcceptedSignedMulti(s,svk,rsd_5,m,a)) ==> inj-event(SenderSealedMulti(s,svk,rsd_5,m,a)) is true.

Query event(RecipientAcceptedMultiMember(s,svk,rpkb,rsd_5,m,a)) ==> event(SenderSealedMulti(s,svk,rsd_5,m,a)) is true.

Query not attacker_msg_t(secret_stream_m0[]) is true.

Query not attacker_msg_t(secret_stream_m1[]) is true.

Query inj-event(StreamFinished(q_sid,secret_stream_m0[],m1_2)) ==> inj-event(StreamSentComplete(q_sid,secret_stream_m0[],m1_2)) is true.

--------------------------------------------------------------
```

## How to Re-Run Verification

```bash
# Native ProVerif 2.05+
proverif formal/ctai_envelope_v1.pv

# Reproducible Docker execution (building official ProVerif 2.05 from source)
docker run --rm -v "$PWD/formal:/work:ro" debian:bookworm-slim bash -lc '
  set -e
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ocaml-nox gcc make curl ca-certificates >/dev/null
  curl -fsSL https://proverif.inria.fr/proverif2.05.tar.gz -o /tmp/pv.tar.gz
  echo "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4  /tmp/pv.tar.gz" | sha256sum -c -
  tar -xzf /tmp/pv.tar.gz -C /tmp && cd /tmp/proverif2.05 && ./build -nointeract >/dev/null
  ./proverif /work/ctai_envelope_v1.pv
'
```
