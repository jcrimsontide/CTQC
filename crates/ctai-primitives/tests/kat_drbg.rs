//! Official NIST SP 800-90A `CTR_DRBG(AES-256)` KATs, `CTAI-DRBG-v1` Dual-PRNG
//! reproducibility/backtracking/reseed tests, and `hw_guard` memory-lock/DIT tests.

use ctai_primitives::CtaiError;
use ctai_primitives::cnsa_drbg::CnsaCtrDrbg;
use ctai_primitives::drbg::{CtaiDrbg, CtaiRng, EntropySource, MAX_REQUEST_BYTES, OsEntropy};
use ctai_primitives::hash::sha512;
use ctai_primitives::hw_guard::{DitGuard, MemoryLockGuard, MemoryLockPolicy};

fn from_hex(hex: &str) -> Vec<u8> {
    let clean: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0);
    let mut out = Vec::with_capacity(clean.len() / 2);
    for &[a, b] in clean.as_chunks::<2>().0 {
        out.push((hex_nibble(a) << 4) | hex_nibble(b));
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

struct CountingEntropy {
    calls: usize,
    counter: u8,
}

impl CountingEntropy {
    fn new() -> Self {
        Self {
            calls: 0,
            counter: 1,
        }
    }
}

impl EntropySource for CountingEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        self.calls = self.calls.saturating_add(1);
        for b in dest.iter_mut() {
            *b = self.counter;
            self.counter = self.counter.wrapping_add(1);
        }
        Ok(())
    }
}

#[test]
fn sp800_90a_ctr_drbg_aes256_df_cavp_count0_kat() {
    let entropy = from_hex("2d4c9f46b981c6a0b2b5d8c69391e569ff13851437ebc0fc00d616340252fed5");
    let nonce = from_hex("0bf814b411f65ec4866be1abb59d3c32");
    let reseed_entropy =
        from_hex("93500fae4fa32b86033b7a7bac9d37e710dcc67ca266bc8607d665937766d207");
    let expected = from_hex(
        "322dd28670e75c0ea638f3cb68d6a9d6e50ddfd052b772a7b1d78263a7b8978b\
         6740c2b65a9550c3a76325866fa97e16d74006bc96f26249b9f0a90d076f08e5",
    );

    let mut drbg = match CnsaCtrDrbg::instantiate(&entropy, &nonce, &[]) {
        Ok(d) => d,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(drbg.reseed(&reseed_entropy, &[]), Ok(()));

    let mut gen1 = [0u8; 64];
    let mut gen2 = [0u8; 64];
    assert_eq!(drbg.generate(&[], &mut gen1), Ok(()));
    assert_eq!(drbg.generate(&[], &mut gen2), Ok(()));
    assert_eq!(gen2.as_slice(), expected.as_slice());
}

#[test]
fn sp800_90a_ctr_drbg_rejects_short_entropy_and_enforces_prediction_resistance() {
    assert!(matches!(
        CnsaCtrDrbg::instantiate(&[0u8; 31], &[0u8; 16], &[]),
        Err(CtaiError::EntropyFailure)
    ));
    assert!(matches!(
        CnsaCtrDrbg::instantiate(&[0u8; 32], &[0u8; 15], &[]),
        Err(CtaiError::EntropyFailure)
    ));

    let mut ent = CountingEntropy::new();
    let mut drbg = match CnsaCtrDrbg::instantiate(&[0x11u8; 32], &[0x22u8; 16], b"CNSA2") {
        Ok(d) => d,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    let mut out1 = [0u8; 32];
    let mut out2 = [0u8; 32];
    assert_eq!(
        drbg.generate_with_prediction_resistance(&mut ent, &[], &mut out1),
        Ok(())
    );
    assert_eq!(
        drbg.generate_with_prediction_resistance(&mut ent, &[], &mut out2),
        Ok(())
    );
    assert_eq!(ent.calls, 2);
    assert_ne!(out1, out2);
}

#[test]
fn ctai_drbg_v1_determinism_dual_independence_request_cap_and_1mib_reseed() {
    let seed1_a = [0x11u8; 64];
    let seed2_a = [0x22u8; 32];
    let mut seed1_b = seed1_a;
    if let Some(b) = seed1_b.first_mut() {
        *b ^= 0x01;
    }
    let mut seed2_b = seed2_a;
    if let Some(b) = seed2_b.first_mut() {
        *b ^= 0x01;
    }

    let mut d1 = CtaiDrbg::from_deterministic_seeds(seed1_a, seed2_a, CountingEntropy::new());
    let mut d2 = CtaiDrbg::from_deterministic_seeds(seed1_a, seed2_a, CountingEntropy::new());
    let mut d_diff_k = CtaiDrbg::from_deterministic_seeds(seed1_b, seed2_a, CountingEntropy::new());
    let mut d_diff_c = CtaiDrbg::from_deterministic_seeds(seed1_a, seed2_b, CountingEntropy::new());

    let mut o1 = [0u8; 256];
    let mut o2 = [0u8; 256];
    let mut ok = [0u8; 256];
    let mut oc = [0u8; 256];
    assert_eq!(d1.fill_bytes(&mut o1), Ok(()));
    assert_eq!(d2.fill_bytes(&mut o2), Ok(()));
    assert_eq!(d_diff_k.fill_bytes(&mut ok), Ok(()));
    assert_eq!(d_diff_c.fill_bytes(&mut oc), Ok(()));
    assert_eq!(o1, o2);
    assert_ne!(o1, ok);
    assert_ne!(o1, oc);

    // Backtracking resistance: consecutive requests must never repeat
    let mut next_block = [0u8; 256];
    assert_eq!(d1.fill_bytes(&mut next_block), Ok(()));
    assert_ne!(o1, next_block);

    // Request cap (> 65,536 bytes fails closed)
    let mut too_large = vec![0u8; MAX_REQUEST_BYTES + 1];
    assert_eq!(
        d1.fill_bytes(&mut too_large),
        Err(CtaiError::EntropyFailure)
    );

    // 1 MiB automatic reseed threshold triggers entropy source
    let mut d_reseed = CtaiDrbg::from_deterministic_seeds(seed1_a, seed2_a, CountingEntropy::new());
    let mut chunk = vec![0u8; 65_536];
    for _ in 0..17 {
        assert_eq!(d_reseed.fill_bytes(&mut chunk), Ok(()));
    }
    assert!(d_reseed.reseed_count() >= 1);
}

#[test]
fn ctai_drbg_os_entropy_and_hw_guard_lifecycle() {
    let mut os_drbg = match CtaiDrbg::new_from_entropy(OsEntropy) {
        Ok(d) => d,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    assert_eq!(os_drbg.fill_bytes(&mut a), Ok(()));
    assert_eq!(os_drbg.fill_bytes(&mut b), Ok(()));
    assert_ne!(a, [0u8; 32]);
    assert_ne!(a, b);

    // MemoryLockGuard locks, exposes buffer, and zeroizes on drop
    let mut secret_buf = [0xAAu8; 64];
    {
        let _dit = DitGuard::enter();
        let guard = MemoryLockGuard::new(&mut secret_buf, MemoryLockPolicy::BestEffort);
        assert!(guard.is_ok());
    }
    assert_eq!(secret_buf, [0u8; 64]);
}

#[test]
fn ctai_fast_drbg_boundaries_request_cap_and_1mib_reseed() -> Result<(), CtaiError> {
    use ctai_primitives::drbg::CtaiFastDrbg;

    let mut d = CtaiFastDrbg::new_from_entropy(CountingEntropy::new())?;
    let mut prev = [0u8; 24];
    d.fill_bytes(&mut prev)?;
    for _ in 0..300 {
        let mut next = [0u8; 24];
        d.fill_bytes(&mut next)?;
        assert_ne!(next, prev);
        assert_ne!(next, [0u8; 24]);
        prev = next;
    }

    // Exercise spanning across the 4 KiB buffer boundary and >= 4 KiB direct generation
    let mut span = vec![0u8; 4097];
    d.fill_bytes(&mut span)?;
    assert!(span.iter().any(|&b| b != 0));

    // Reject oversized request > 64 KiB
    let mut too_big = vec![0u8; MAX_REQUEST_BYTES + 1];
    assert_eq!(d.fill_bytes(&mut too_big), Err(CtaiError::EntropyFailure));

    // 1 MiB threshold triggers automatic reseed
    let mut big = vec![0u8; 65_536];
    for _ in 0..17 {
        d.fill_bytes(&mut big)?;
    }
    assert!(d.reseed_count() >= 1);
    Ok(())
}

#[test]
fn ctai_fast_drbg_mixes_entropy_on_every_refill_and_direct_draw() -> Result<(), CtaiError> {
    use ctai_primitives::drbg::CtaiFastDrbg;
    use std::cell::Cell;
    use std::rc::Rc;

    struct SharedEntropy {
        calls: Rc<Cell<usize>>,
        counter: u8,
        salt: u8,
    }

    impl EntropySource for SharedEntropy {
        fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
            self.calls.set(self.calls.get().saturating_add(1));
            for b in dest.iter_mut() {
                *b = self.counter ^ self.salt;
                self.counter = self.counter.wrapping_add(1);
            }
            Ok(())
        }
    }

    let calls = Rc::new(Cell::new(0usize));
    let mut d = CtaiFastDrbg::new_from_entropy(SharedEntropy {
        calls: Rc::clone(&calls),
        counter: 1,
        salt: 0,
    })?;
    assert_eq!(
        calls.get(),
        2,
        "init must perform 2 independent entropy reads"
    );

    // First small draw refills 4 KiB buffer and mixes 32 B of fresh entropy
    let mut buf24 = [0u8; 24];
    d.fill_bytes(&mut buf24)?;
    assert_eq!(calls.get(), 3, "first 4 KiB refill must mix fresh entropy");

    // Remaining bytes in the 4 KiB buffer do not hit entropy source again (170 * 24 = 4080 <= 4096)
    for _ in 0..169 {
        d.fill_bytes(&mut buf24)?;
    }
    assert_eq!(
        calls.get(),
        3,
        "draws served from buffer must amortize entropy reads"
    );

    // Crossing the 4 KiB boundary triggers a refill and mixes 32 B of fresh entropy
    d.fill_bytes(&mut buf24)?;
    assert_eq!(calls.get(), 4, "second 4 KiB refill must mix fresh entropy");

    // Direct draw >= 4 KiB must also mix fresh entropy
    let mut direct = vec![0u8; 4096];
    d.fill_bytes(&mut direct)?;
    assert_eq!(
        calls.get(),
        5,
        "direct >= 4 KiB draw must mix fresh entropy"
    );

    // Deterministic constructor skips per-refill entropy mixing below 1 MiB
    let det_calls = Rc::new(Cell::new(0usize));
    let mut det_a = CtaiFastDrbg::from_deterministic_seeds(
        [0x33u8; 64],
        [0x44u8; 32],
        SharedEntropy {
            calls: Rc::clone(&det_calls),
            counter: 7,
            salt: 0,
        },
    );
    let mut det_b = CtaiFastDrbg::from_deterministic_seeds(
        [0x33u8; 64],
        [0x44u8; 32],
        SharedEntropy {
            calls: Rc::new(Cell::new(0usize)),
            counter: 99,
            salt: 0xAA,
        },
    );
    let mut out_a = vec![0u8; 9000];
    let mut out_b = vec![0u8; 9000];
    det_a.fill_bytes(&mut out_a)?;
    det_b.fill_bytes(&mut out_b)?;
    assert_eq!(out_a, out_b);
    assert_eq!(det_calls.get(), 0);
    Ok(())
}

#[test]
fn ctai_fast_drbg_enforces_1mib_bound_against_generated_bytes() -> Result<(), CtaiError> {
    use ctai_primitives::drbg::CtaiFastDrbg;

    let mut d =
        CtaiFastDrbg::from_deterministic_seeds([0x55u8; 64], [0x66u8; 32], CountingEntropy::new());

    // Generate 15 * 65,536 + 63,488 = 1,046,528 bytes (2,048 B below 1 MiB)
    let mut chunk64k = vec![0u8; 65_536];
    for _ in 0..15 {
        d.fill_bytes(&mut chunk64k)?;
    }
    let mut chunk_rem = vec![0u8; 63_488];
    d.fill_bytes(&mut chunk_rem)?;
    assert_eq!(d.reseed_count(), 0);

    // Requesting 16 B requires a 4 KiB buffer refill (1,046,528 + 4,096 > 1,048,576),
    // so reseed MUST occur before generating the next 4 KiB block.
    let mut small = [0u8; 16];
    d.fill_bytes(&mut small)?;
    assert_eq!(d.reseed_count(), 1);
    Ok(())
}

#[test]
fn chacha20_fke_reseed_decoupled_from_keccak_and_disjoint_xor() {
    use chacha20::ChaCha20;
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use keccak::Keccak;

    let seed1 = [0x41u8; 64];
    let seed2 = [0x52u8; 32];
    let additional = b"reseed-context-v2";

    let mut d_a1 = CtaiDrbg::from_deterministic_seeds(seed1, seed2, CountingEntropy::new());
    let mut d_a2 = CtaiDrbg::from_deterministic_seeds(seed1, seed2, CountingEntropy::new());
    let mut d_empty = CtaiDrbg::from_deterministic_seeds(seed1, seed2, CountingEntropy::new());
    let mut d_zero = CtaiDrbg::from_deterministic_seeds(seed1, seed2, CountingEntropy::new());

    assert_eq!(d_a1.reseed_with_additional(additional), Ok(()));
    assert_eq!(d_a2.reseed_with_additional(additional), Ok(()));
    assert_eq!(d_empty.reseed_with_additional(b""), Ok(()));
    assert_eq!(d_zero.reseed_with_additional(b"\x00"), Ok(()));

    let mut out_a1 = [0xAAu8; 137];
    let mut out_a2 = [0x00u8; 137];
    let mut out_empty = [0u8; 137];
    let mut out_zero = [0u8; 137];
    assert_eq!(d_a1.fill_bytes(&mut out_a1), Ok(()));
    assert_eq!(d_a2.fill_bytes(&mut out_a2), Ok(()));
    assert_eq!(d_empty.fill_bytes(&mut out_empty), Ok(()));
    assert_eq!(d_zero.fill_bytes(&mut out_zero), Ok(()));

    assert_eq!(out_a1, out_a2);
    assert_ne!(out_a1, out_empty);
    assert_ne!(out_empty, out_zero);

    // Independently recompute G1 (Keccak1600-SpongePRNG) ^ G2 (SHA-512 decoupled ChaCha20-FKE)
    let mut ent = CountingEntropy::new();
    let mut ent_k = [0u8; 64];
    let mut ent_c = [0u8; 32];
    assert_eq!(ent.fill_entropy(&mut ent_k), Ok(()));
    assert_eq!(ent.fill_entropy(&mut ent_c), Ok(()));

    let permute = |state: &mut [u8; 200]| {
        let mut lanes = [0u64; 25];
        for (l, c) in lanes.iter_mut().zip(state.as_chunks::<8>().0.iter()) {
            *l = u64::from_le_bytes(*c);
        }
        Keccak::new().with_f1600(|f| f(&mut lanes));
        for (l, c) in lanes.iter().zip(state.as_chunks_mut::<8>().0.iter_mut()) {
            *c = l.to_le_bytes();
        }
    };
    let absorb_reseed_ref = |state: &mut [u8; 200], data: &[u8]| {
        let mut pos = 0usize;
        let len_bytes = (data.len() as u64).to_be_bytes();
        for &b in b"CTAI-PRNG-K-RESEED-v2"
            .iter()
            .chain(len_bytes.iter())
            .chain(data.iter())
        {
            if let Some(slot) = state.get_mut(pos) {
                *slot ^= b;
            }
            pos += 1;
            if pos == 136 {
                permute(state);
                pos = 0;
            }
        }
        if let Some(slot) = state.get_mut(pos) {
            *slot ^= 0x1F;
        }
        if let Some(end_slot) = state.get_mut(135) {
            *end_slot ^= 0x80;
        }
        permute(state);
    };

    let mut k_state = [0u8; 200];
    for (dst, &src) in k_state
        .iter_mut()
        .zip(b"CTAI-PRNG-K-v1".iter().chain(seed1.iter()))
    {
        *dst ^= src;
    }
    if let Some(s) = k_state.get_mut(14 + 64) {
        *s ^= 0x1F;
    }
    if let Some(s) = k_state.get_mut(135) {
        *s ^= 0x80;
    }
    permute(&mut k_state);
    absorb_reseed_ref(&mut k_state, &ent_k);
    absorb_reseed_ref(&mut k_state, additional);

    let mut add_in = Vec::new();
    add_in.extend_from_slice(b"CTAI-PRNG-ADD-v2");
    add_in.extend_from_slice(&ent_c);
    add_in.extend_from_slice(&(additional.len() as u64).to_be_bytes());
    add_in.extend_from_slice(additional);
    let mix = sha512(&add_in);

    let mut reseed_in = Vec::new();
    reseed_in.extend_from_slice(b"CTAI-PRNG-C-RESEED-v2");
    reseed_in.extend_from_slice(&seed2);
    reseed_in.extend_from_slice(&(mix.len() as u64).to_be_bytes());
    reseed_in.extend_from_slice(&mix);
    let reseed_dig = sha512(&reseed_in);
    let mut c_key = [0u8; 32];
    c_key.copy_from_slice(reseed_dig.split_at(32).0);

    let mut g1 = [0u8; 137];
    for chunk in g1.chunks_mut(136) {
        for (dst, &src) in chunk.iter_mut().zip(k_state.iter()) {
            *dst = src;
        }
        permute(&mut k_state);
    }
    let mut g2 = [0u8; 137];
    let mut cipher = ChaCha20::new(&c_key.into(), &[0u8; 12].into());
    let mut next_key = [0u8; 32];
    cipher.apply_keystream(&mut next_key);
    cipher.apply_keystream(&mut g2);

    let mut expected = [0u8; 137];
    for ((dst, &b1), &b2) in expected.iter_mut().zip(g1.iter()).zip(g2.iter()) {
        *dst = b1 ^ b2;
    }
    assert_eq!(out_a1, expected);

    // Verify fill_bytes works identically across varied request sizes with dirty dest buffers
    for &len in &[1usize, 31, 32, 135, 136, 137, 512, 4096] {
        let mut da = CtaiDrbg::from_deterministic_seeds(seed1, seed2, CountingEntropy::new());
        let mut db = CtaiDrbg::from_deterministic_seeds(seed1, seed2, CountingEntropy::new());
        let mut ba = vec![0xFFu8; len];
        let mut bb = vec![0x00u8; len];
        assert_eq!(da.fill_bytes(&mut ba), Ok(()));
        assert_eq!(db.fill_bytes(&mut bb), Ok(()));
        assert_eq!(ba, bb);
    }
}
