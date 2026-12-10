# Formal Symbolic Verification (`formal/`)

This directory contains the ProVerif 2.05 symbolic protocol models for **`CTAI-KEM-COMB-v1`**, **`CTAI-SIG-COMB-v1`**, **`CTAI-AEAD-CMT4-v1`**, **`CTAI-PQ-ENV v1`** (`0x01`/`0x02`/`0x04`), and **`0x05 SessionChannel`** (`SPEC.md` §§2.2–2.6, §5; `ADR-005`), aligned with [`crates/ctai-envelope/src/`](../crates/ctai-envelope/src/).

## Model Inventory

| Model File | Scope | Lines | SHA-256 | Queries | Runtime (ProVerif 2.05) |
| :--- | :--- | ---: | :--- | :--- | :--- |
| [`ctai_envelope_v1.pv`](ctai_envelope_v1.pv) | `0x01 SingleRecip`, `0x02 MultiRecip`, `0x04 StreamChunk` security proofs | `882` | `0a279d4d36186cdb814149ac10a503573065b2e336f15ef9aef66434e4c7aaae` | `16/16 is true` | `45m13s` |
| [`ctai_envelope_v1_sanity.pv`](ctai_envelope_v1_sanity.pv) | Non-vacuity reachability witness for `ctai_envelope_v1.pv` | `829` | `810f4c5c1c55d51c0403e912639625f23f85c7a3471b7c35e338cc2476002f14` | `7/7 is false` (reachable) | `1m24s` |
| [`ctai_session_v1.pv`](ctai_session_v1.pv) | `0x05 SessionChannel` 1-RTT handshake, key-phase ratchet FS, & async PQ PCS rekey | `1038` | `12c1e2dbcbababc1a127a40918cc2dd977b14045101af76a97a69fecf202d4b0` | `20/20 is true` (+ `9/9 is false` non-vacuity) | `17s` (+ `5s` witness) |

---

## 1. Envelope Model (`ctai_envelope_v1.pv` & `ctai_envelope_v1_sanity.pv`)

### Threat Model & Principals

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

### Modeled Security Properties (`16/16` Queries in `ctai_envelope_v1.pv`)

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

### Non-Vacuity Reachability Witness (`7/7` Queries in `ctai_envelope_v1_sanity.pv`)

To confirm that no correspondence query in [`ctai_envelope_v1.pv`](ctai_envelope_v1.pv) holds vacuously due to unreachable acceptance events or deadlocked processes, [`ctai_envelope_v1_sanity.pv`](ctai_envelope_v1_sanity.pv) retains the exact same protocol declarations, cryptographic equations, events, and honest helper processes as `ctai_envelope_v1.pv` under the active Dolev–Yao attacker on `c`, replacing the 16 security queries with 7 reachability checks of the form `event(E) ==> false` (`not event(E)`).

- **Expected & Observed Result (`is false` for all 7):** ProVerif reconstructs a concrete execution trace reaching every honest acceptance event:
  - **S1:** `RecipientAcceptedSingle(SUITE_0101, EPOCH_ACTIVE, secret_single_alice_bob)` reachable (`Alice -> Bob`).
  - **S2:** `RecipientAcceptedSignedSingle(SUITE_0101, EPOCH_ACTIVE, svk, rpkb, secret_single_alice_bob, a)` reachable (`Alice -> Bob` `StE`).
  - **S3:** `RecipientAcceptedSignedMulti(SUITE_0102, svk, rsd, m, a)` reachable (`Charlie` in `{Charlie, Mallory}`).
  - **S4:** `RecipientAcceptedMultiMember(SUITE_0102, svk, rpkb, rsd, secret_multi_honest, a)` reachable (honest `{Bob, Charlie}` broadcast in `Anonymous` mode).
  - **S5:** `RecipientAcceptedFromMallory(m)` reachable (proving Bob's Mallory-sender listener is live for messages Mallory actually signs, so `Q5b`'s `not event(RecipientAcceptedFromMallory(secret_single_alice_bob))` is non-vacuous).
  - **S6:** `StreamFinished(q_sid, secret_stream_m0, secret_stream_m1)` reachable (honest 2-chunk `0x04` stream).
  - **S7:** `RecipientAcceptedSignedSingle(SUITE_0102, EPOCH_ACTIVE, svk, rpkb, secret_survive_frodo, a)` reachable (honest `0x0102` FrodoKEM-1344 path with `Alice_Alt`).
- **Parallel Composition Monotonicity:** In `ctai_envelope_v1_sanity.pv`, non-target duplicate parallel branches (extra `(k-1)` `0x0101` bundles, rejected retired/CNSA senders, and decoy `stream2`) are omitted so verification finishes in ~1.5 minutes. By applied pi-calculus parallel monotonicity ($P \to^* E \implies P \mid Q \to^* E$), every concrete reachability trace reconstructed in `ctai_envelope_v1_sanity.pv` is a valid execution trace in the full `ctai_envelope_v1.pv` process.

---

## 2. `0x05 SessionChannel` Model (`ctai_session_v1.pv`)

[`ctai_session_v1.pv`](ctai_session_v1.pv) models the `0x05 = SessionChannel` protocol implemented in [`crates/ctai-envelope/src/session.rs`](../crates/ctai-envelope/src/session.rs) over `SUITE_0102` (`X448 + ML-KEM-1024 + FrodoKEM-1344` + Bellare–Hoang §7 RtC `CMT-4` AEAD).

### Modeled Protocol Mechanisms

1. **1-RTT 2-Flight Triple-Hedge PQ KEM Handshake:**
   - Flight 1 (`initiate`): fresh `session_id`, `client_nonce`, Triple-Hedge PQ KEM encapsulation (`CTAI-KEM-COMB-v1`), and `hello_transcript_dig = SHA3-512(client_hello_wire || ext_aad || responder_pk_dig)`.
   - Flight 2 (`accept_expanded` -> `PendingSessionInitiator::finish`): fresh `responder_nonce` and `KMAC256(ss_master, "CTAI-SESS-INIT-v2", S::ID || sid || hello_transcript_dig || responder_nonce)` split into four independent secrets `(c2s_chain, s2c_chain, pcs_secret, confirm_mac)`.
2. **Directional Symmetric Key-Phase Ratchets (`c2s_chain`, `s2c_chain`):**
   - One-way `KMAC256(chain_secret, "CTAI-SESS-PHASE-v2", S::ID || sid || dir || rekey_epoch || gen)` advancing `phase 0 -> phase 1 -> phase 2` (`FLAG_DATA_P0` / `FLAG_KEY_PHASE`), deriving per-phase `(aead_key, base_iv, next_chain)` and per-frame nonces bound to `seq`.
   - Authenticated `RtC CMT-4` frames binding `DOM_SESS_AAD`, the 40-byte wire header (`env_type || suite || key_epoch || flags || session_id || rekey_epoch || seq`), and `ext_aad`.
3. **Initiator-Owned Single-Flight Async Triple-Hedge PQ PCS Rekey:**
   - `FLAG_SESSION_REKEY` (`REKEY_1`) authenticated by `rekey_mac` under `pcs_auth_key = KMAC256(pcs_secret, "CTAI-SESS-PCS-AUTH-v2", S::ID || sid || pcs_epoch)` verified BEFORE KEM decapsulation.
   - Fresh Triple-Hedge PQ KEM shared secret `ss_rekey` + `rekey_transcript_dig` mixed into `pcs_secret` via `DOM_SESS_PCS` (`"CTAI-SESS-PCS-v2"`) to produce Epoch-1 `(pcs_secret_1, c2s_chain_e1, s2c_chain_e1)`.

### Concurrent Threat Scenarios & Modeled Security Properties (`20/20` Queries)

- **`Q1` — `(k-1)` Triple-Hedge KEM Compromise Secrecy (6 queries):**
  - Across all 3 survival combinations of `X448 + ML-KEM-1024 + FrodoKEM-1344` (`FrodoKEM-1344` survives in Scenario 1 handshake with `X448 + ML-KEM-1024` leaked; `X448` survives Scenario 1 PQ rekey with `ML-KEM-1024 + FrodoKEM-1344` leaked; `ML-KEM-1024` survives Scenario 2; `X448` survives Scenario 3), C2S payloads remain confidential across Epoch 0 Phases 0/1/2 and Epoch 1 (`secret_e0_p0_c2s`, `secret_e0_p1_c2s`, `secret_e0_p2_c2s`, `secret_e1_p0_c2s`, `secret_k1_mlkem_c2s`, `secret_k1_x448_c2s`).
- **`Q2` — Erased-Phase Forward Secrecy Under Total Phase-1 RAM Compromise (1 query):**
  - In Scenario 5, after Phase 0 (`SEQ_0`) completes and Phase 0 keys are erased, the entire live Phase-1 session RAM state — `(c2s_1, k_c1, iv_c1, c2s_2, s2c_1, k_s1, iv_s1, s2c_2, pcs_0)` — is leaked directly onto `c` while Phase 1 and Phase 2 traffic continues. Erased Phase-0 payload `secret_fs_phase0_c2s` remains strictly confidential (`not attacker(secret_fs_phase0_c2s)`).
- **`Q3` — Passive Prior-State Disclosure -> Triple-Hedge PQ PCS Recovery (2 queries):**
  - In Scenario 6, ALL Epoch-0 session secrets `(pcs_0, c2s_0, s2c_0)` are leaked to `c` BEFORE rekey. The initiator executes `initiate_pq_rekey` with a fresh `(k-1)`-compromised Triple-Hedge PQ KEM (2-of-3 rekey KEM keys leaked, `FrodoKEM-1344` honest), publishing the full wire `rekey_msg` to `c` (passive attacker sees every byte) while delivering it faithfully to the responder. Subsequent Epoch-1 frames flow over fully untrusted public channel `c`, and BOTH `secret_pcs_epoch1_c2s` and `secret_pcs_epoch1_s2c` recover full confidentiality.
- **`Q4` — Suite Downgrade & Retired Key-Epoch Immunity (2 queries):**
  - Under concurrent `EPOCH_RETIRED` (fully leaked keys) and `SUITE_0301` (`CNSA-2.0`) downgrade attempts, `InitiatorConfirmedSession` and `ResponderAcceptedSession` hold only for `(SUITE_0102, EPOCH_ACTIVE)`.
- **`Q5` — 1-RTT Responder Authentication & Key Confirmation (1 query):**
  - `inj-event(InitiatorConfirmedSession(s, ep, q_sid, a, pkb, rn)) ==> inj-event(ResponderAcceptedSession(s, ep, q_sid, a, pkb, rn))` proves the initiator only completes handshake if the authentic responder accepted the matching `(suite, key_epoch, session_id, ext_aad, responder_pk_dig, responder_nonce)`.
- **`Q6` — Active-Network `FLAG_SESSION_REKEY` Authentication (1 query):**
  - `(event(InitiatorConfirmedSession(...)) && event(ResponderAppliedRekey(...))) ==> event(InitiatorPreparedRekey(...))` proves off-path / active network attackers without `pcs_secret` cannot forge `rekey_mac` onto a confirmed honest session.
- **`Q7` — Injective S2C Frame Authenticity (1 query):**
  - `inj-event(InitiatorAcceptedS2C(q_sid, rn, re, sq, a, m)) ==> inj-event(ResponderSentS2C(q_sid, rn, re, sq, a, m))` holds across Epoch 0 (Phases 0 & 1) and Epoch 1.
- **`Q8` — C2S Frame Authenticity on Confirmed Honest Sessions (4 queries):**
  - General confirmed-session correspondence `(event(InitiatorConfirmedSession(...)) && event(ResponderAcceptedC2S(...))) ==> event(InitiatorSentC2S(...))` plus injective `inj-event` correspondence for Epoch 0 Phase 0 (`secret_e0_p0_c2s`), Epoch 0 Phase 2 (`secret_e0_p2_c2s`), and Epoch 1 (`secret_e1_p0_c2s`).
- **`Q9` — Post-PCS-Healing Injective Frame Authenticity (2 queries):**
  - Both `PcsHealedAcceptedC2S` and `PcsHealedAcceptedS2C` satisfy injective `inj-event` correspondence in Epoch 1 over untrusted channel `c` even after full Epoch-0 state disclosure.

---

## Honest Modeling Boundaries & Scope Limits

ProVerif is a **symbolic Dolev–Yao** verifier. It proves algebraic/protocol invariants under idealized cryptographic constructors and explicitly does **not** prove:

1. **Computational / QROM Security Bounds:** Concrete bit-security margins, GHP18 PRF bounds (`ePrint 2018/024`), QROM `SHAKE256` `MAL-BIND-K-PK`/`MAL-BIND-K-CT` collision bounds (`ePrint 2023/1933`), MRAE security (`RFC 8452`, `XChaCha20-SIV`), or Keccak `CMT-4` commitment bounds (`Bellare–Hoang §7 RtC`) are computational arguments (`SPEC.md` §§2.2–2.4) not evaluated by symbolic terms. In particular, `s_xor_3` abstracts XOR combination as non-cancellable under the GHP18 PRF assumption, and `rtc_seal` in `ctai_session_v1.pv` abstracts Bellare–Hoang §7 `RtC CMT-4` (`ct || t_base || p_cmt`) as an indivisible committing AEAD constructor.
2. **Explicit `0x05 SessionChannel` Threat-Model Boundaries:**
   - **No Built-In Client Identity Authentication:** `0x05` is an anonymous-initiator 1-RTT KEM handshake (analogous to server-only TLS 1.3): only the responder's `EncapsulationKey` is authenticated during the handshake. An active Dolev–Yao attacker can initiate its own anonymous `client_hello` to a responder; accordingly, **S2C payload confidentiality against an active MitM requires authenticating the client** (e.g., via an application-layer credential in C2S frame 0 or a higher-layer `0x01`/`0x03` signed identity binding), whereas **C2S payload confidentiality, responder key confirmation (`Q5`), and injective S2C frame authenticity (`Q7`) for an honest initiator hold unconditionally**.
   - **Static Long-Term Responder KEM Compromise vs. Erased Traffic-Phase Forward Secrecy:** Compromising a responder's static long-term KEM decapsulation key (all 3 components) breaks forward secrecy for past sessions encapsulated to that static key. The forward secrecy proved by `Q2` is **erased-phase forward secrecy** against live session-RAM disclosure (leaking active Phase-1 directional chains, Phase-1 keys/IVs, and `pcs_secret_0` after Phase 0 has rotated and zeroized). Full handshake forward secrecy against long-term key compromise requires rotating ephemeral responder KEM keys per epoch.
   - **Passive Prior-State PCS vs. Active MitM Holding Prior State:** Matching the security contract in `crates/ctai-envelope/src/session.rs`, `rekey_mac` (keyed by `pcs_auth_key` derived from `pcs_secret`) authenticates `FLAG_SESSION_REKEY` against off-path / active network attackers who do *not* hold `pcs_secret` (`Q6`), and heals confidentiality + injective authenticity in Epoch 1 against **passive** disclosure of prior Epoch-0 session state (`Q3`, `Q9`). Because an **active MitM** who *already* holds `pcs_secret_0` can derive `pcs_auth_key`, encapsulate its own `kem_ct`, and forge a valid `rekey_mac` to the responder (intercepting Epoch-1 S2C), defending PCS rekeys against an active MitM holding prior session state requires signed peer rekey authentication at a higher layer.
3. **Injective vs. Non-Injective Correspondence & Replay Semantics (`0x01`/`0x02`/`0x04`):**
   - **Stateless Envelopes (`0x01 SingleRecip`, `0x02 MultiRecip`):** `open_envelope` and `open_multi_recipient` are pure stateless functions without an internal replay cache. In `ctai_envelope_v1.pv`, `inj-event` on `RecipientAcceptedSignedSingle` and `RecipientAcceptedSignedMulti` holds in the **bounded single-open-per-session** threat model; under unbounded replicated receivers, callers must deduplicate envelopes/nonces.
   - **1-to-$N$ Multicast (`MultiRecip`):** One `SenderSealedMulti` is legitimately opened once by `Bob` and once by `Charlie`; therefore `RecipientAcceptedMultiMember` is stated non-injectively (`event(...) ==> event(...)`).
   - **Stateful `0x04 StreamChunk`:** `StreamOpener` detects intra-stream replay, reordering, splicing, and truncation, but `0x04` forbids `bit2=attached_sig` (`flags == 0x0000` only), so chunk 0 is anonymously encrypted; `Q7` establishes integrity once chunk 0 of the honest stream (`secret_stream_m0`) authenticates `k_root` and `stream_id`.
4. **No Observational-Equivalence Anonymity Proof:** These models check reachability and correspondence properties, not observational equivalence (`diff[...]`). Slot-order unlinkability (`Anonymous` vs. `RoutingHint`) is specified in `SPEC.md` §2.6 and tested in `crates/ctai-envelope/tests/envelope_suite.rs`.
5. **No Side-Channel, Fault, or Rust-to-PV Refinement Proof:** ProVerif does not verify constant-time execution, microarchitectural leakage, fault tolerance, or refinement equivalence between `.pv` models and Rust source. Those are covered by `crates/ctai-verify` Gates 1–6 (`clippy`, Miri/Kani, `check_no_secret_div.py`, `dudect`, TIMECOP, `BINSEC/Rel`, `BINSEC/Haunted`, and `fault_injection_suite`).

---

## Machine-Checked Verification Records

- **Tooling & Environment:** ProVerif `2.05` compiled from official INRIA source (`proverif2.05.tar.gz`, SHA-256 `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`) inside Docker (`eclipse-temurin:25.0.5_8-jre-noble`), executed cleanly with **`0` warnings and `0` errors** on all three models.

### A. `ctai_envelope_v1.pv` — Security Verification (`16/16 is true`)

- **File:** [`ctai_envelope_v1.pv`](ctai_envelope_v1.pv) (`SHA-256: 0a279d4d36186cdb814149ac10a503573065b2e336f15ef9aef66434e4c7aaae`, LF-normalized; comment-only hygiene cleanup, zero protocol or query changes)
- **Observed Verification Summary (2026-12-08 UTC, runtime `45m13s`, `0` warnings, `0` errors):**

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

### B. `ctai_envelope_v1_sanity.pv` — Non-Vacuity Reachability (`7/7 is false`)

- **File:** [`ctai_envelope_v1_sanity.pv`](ctai_envelope_v1_sanity.pv) (`SHA-256: 810f4c5c1c55d51c0403e912639625f23f85c7a3471b7c35e338cc2476002f14`, LF-normalized; comment-only hygiene cleanup, zero protocol or query changes)
- **Observed Verification Summary (2026-12-09 UTC, runtime `1m24s` (`84s`), `0` warnings, `0` errors):**

```text
--------------------------------------------------------------
Verification summary:

Query not event(RecipientAcceptedSingle(SUITE_0101,EPOCH_ACTIVE,secret_single_alice_bob[])) is false.

Query not event(RecipientAcceptedSignedSingle(SUITE_0101,EPOCH_ACTIVE,svk,rpkb,secret_single_alice_bob[],a)) is false.

Query not event(RecipientAcceptedSignedMulti(SUITE_0102,svk,rsd_5,m,a)) is false.

Query not event(RecipientAcceptedMultiMember(SUITE_0102,svk,rpkb,rsd_5,secret_multi_honest[],a)) is false.

Query not event(RecipientAcceptedFromMallory(m)) is false.

Query not event(StreamFinished(q_sid,secret_stream_m0[],secret_stream_m1[])) is false.

Query not event(RecipientAcceptedSignedSingle(SUITE_0102,EPOCH_ACTIVE,svk,rpkb,secret_survive_frodo[],a)) is false.

--------------------------------------------------------------
```

### C. `ctai_session_v1.pv` — `0x05 SessionChannel` Verification (`20/20 is true` + `9/9` Non-Vacuity)

- **File:** [`ctai_session_v1.pv`](ctai_session_v1.pv) (`SHA-256: 12c1e2dbcbababc1a127a40918cc2dd977b14045101af76a97a69fecf202d4b0`, LF-normalized; comment-only hygiene cleanup, zero protocol or query changes)
- **Observed Verification Summary (2026-12-09 UTC, runtime `17s`, `0` warnings, `0` errors):**

```text
--------------------------------------------------------------
Verification summary:

Query not attacker_msg_t(secret_e0_p0_c2s[]) is true.

Query not attacker_msg_t(secret_e0_p1_c2s[]) is true.

Query not attacker_msg_t(secret_e0_p2_c2s[]) is true.

Query not attacker_msg_t(secret_e1_p0_c2s[]) is true.

Query not attacker_msg_t(secret_k1_mlkem_c2s[]) is true.

Query not attacker_msg_t(secret_k1_x448_c2s[]) is true.

Query not attacker_msg_t(secret_fs_phase0_c2s[]) is true.

Query not attacker_msg_t(secret_pcs_epoch1_c2s[]) is true.

Query not attacker_msg_t(secret_pcs_epoch1_s2c[]) is true.

Query event(InitiatorConfirmedSession(s,ep,q_sid,a,pkb,rn)) ==> s = SUITE_0102 && ep = EPOCH_ACTIVE is true.

Query event(ResponderAcceptedSession(s,ep,q_sid,a,pkb,rn)) ==> s = SUITE_0102 && ep = EPOCH_ACTIVE is true.

Query inj-event(InitiatorConfirmedSession(s,ep,q_sid,a,pkb,rn)) ==> inj-event(ResponderAcceptedSession(s,ep,q_sid,a,pkb,rn)) is true.

Query event(InitiatorConfirmedSession(s,ep,q_sid,a,pkb,rn)) && event(ResponderAppliedRekey(s,ep,q_sid,rn,re,rk_pkb_4,rtr_4)) ==> event(InitiatorPreparedRekey(s,ep,q_sid,rn,re,rk_pkb_4,rtr_4)) is true.

Query inj-event(InitiatorAcceptedS2C(q_sid,rn,re,sq,a,m)) ==> inj-event(ResponderSentS2C(q_sid,rn,re,sq,a,m)) is true.

Query event(InitiatorConfirmedSession(s,ep,q_sid,a,pkb,rn)) && event(ResponderAcceptedC2S(q_sid,rn,re,sq,a,m)) ==> event(InitiatorSentC2S(q_sid,rn,re,sq,a,m)) is true.

Query inj-event(ResponderAcceptedC2S(q_sid,rn,re,sq,a,secret_e0_p0_c2s[])) ==> inj-event(InitiatorSentC2S(q_sid,rn,re,sq,a,secret_e0_p0_c2s[])) is true.

Query inj-event(ResponderAcceptedC2S(q_sid,rn,re,sq,a,secret_e0_p2_c2s[])) ==> inj-event(InitiatorSentC2S(q_sid,rn,re,sq,a,secret_e0_p2_c2s[])) is true.

Query inj-event(ResponderAcceptedC2S(q_sid,rn,re,sq,a,secret_e1_p0_c2s[])) ==> inj-event(InitiatorSentC2S(q_sid,rn,re,sq,a,secret_e1_p0_c2s[])) is true.

Query inj-event(PcsHealedAcceptedC2S(q_sid,re,sq,a,m)) ==> inj-event(PcsHealedSentC2S(q_sid,re,sq,a,m)) is true.

Query inj-event(PcsHealedAcceptedS2C(q_sid,re,sq,a,m)) ==> inj-event(PcsHealedSentS2C(q_sid,re,sq,a,m)) is true.

--------------------------------------------------------------
```

- **Companion Non-Vacuity Reachability Witness (2026-12-09 UTC, runtime `5s`, `0` warnings, `0` errors; replacing `ctai_session_v1.pv` security queries with the 9 commented reachability queries and `set reconstructTrace = 20.`):**

```text
--------------------------------------------------------------
Verification summary:

Query not event(InitiatorConfirmedSession(SUITE_0102,EPOCH_ACTIVE,q_sid,a,pkb,rn)) is false.

Query not event(ResponderAppliedRekey(SUITE_0102,EPOCH_ACTIVE,q_sid,rn,REKEY_1,rk_pkb_4,rtr_4)) is false.

Query not event(ResponderAcceptedC2S(q_sid,rn,REKEY_0,SEQ_2,a,secret_e0_p2_c2s[])) is false.

Query not event(ResponderAcceptedC2S(q_sid,rn,REKEY_1,SEQ_3,a,secret_e1_p0_c2s[])) is false.

Query not event(InitiatorAcceptedS2C(q_sid,rn,REKEY_1,SEQ_3,a,m)) is false.

Query not event(FsPhase0AcceptedC2S(q_sid,secret_fs_phase0_c2s[])) is false.

Query not event(FsPhase0AcceptedS2C(q_sid,m)) is false.

Query not event(PcsHealedAcceptedC2S(q_sid,REKEY_1,SEQ_3,a,secret_pcs_epoch1_c2s[])) is false.

Query not event(PcsHealedAcceptedS2C(q_sid,REKEY_1,SEQ_3,a,secret_pcs_epoch1_s2c[])) is false.

--------------------------------------------------------------
```

---

## How to Re-Run Verification

### Native ProVerif 2.05+

```bash
proverif formal/ctai_envelope_v1.pv
proverif formal/ctai_envelope_v1_sanity.pv
proverif formal/ctai_session_v1.pv
```

### Reproducible Docker One-Liners (Official INRIA ProVerif 2.05 Source)

```bash
# 1. Envelope security model (ctai_envelope_v1.pv — 16/16 is true, ~45m)
docker run --rm -v "$PWD/formal:/work:ro" eclipse-temurin:25.0.5_8-jre-noble bash -lc 'set -e; apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ocaml-nox gcc make curl ca-certificates >/dev/null && curl -fsSL https://proverif.inria.fr/proverif2.05.tar.gz -o /tmp/pv.tar.gz && echo "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4  /tmp/pv.tar.gz" | sha256sum -c - && tar -xzf /tmp/pv.tar.gz -C /tmp && cd /tmp/proverif2.05 && ./build -nointeract >/dev/null && ./proverif /work/ctai_envelope_v1.pv'

# 2. Envelope non-vacuity reachability witness (ctai_envelope_v1_sanity.pv — 7/7 is false, ~1.5m)
docker run --rm -v "$PWD/formal:/work:ro" eclipse-temurin:25.0.5_8-jre-noble bash -lc 'set -e; apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ocaml-nox gcc make curl ca-certificates >/dev/null && curl -fsSL https://proverif.inria.fr/proverif2.05.tar.gz -o /tmp/pv.tar.gz && echo "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4  /tmp/pv.tar.gz" | sha256sum -c - && tar -xzf /tmp/pv.tar.gz -C /tmp && cd /tmp/proverif2.05 && ./build -nointeract >/dev/null && ./proverif /work/ctai_envelope_v1_sanity.pv'

# 3. 0x05 SessionChannel model (ctai_session_v1.pv — 20/20 is true, ~20s)
docker run --rm -v "$PWD/formal:/work:ro" eclipse-temurin:25.0.5_8-jre-noble bash -lc 'set -e; apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ocaml-nox gcc make curl ca-certificates >/dev/null && curl -fsSL https://proverif.inria.fr/proverif2.05.tar.gz -o /tmp/pv.tar.gz && echo "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4  /tmp/pv.tar.gz" | sha256sum -c - && tar -xzf /tmp/pv.tar.gz -C /tmp && cd /tmp/proverif2.05 && ./build -nointeract >/dev/null && ./proverif /work/ctai_session_v1.pv'
```
