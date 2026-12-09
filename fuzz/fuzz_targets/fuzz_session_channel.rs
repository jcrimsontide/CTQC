#![no_main]
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use ctai_combiners::ExpandedDecapsulationKey;
use ctai_envelope::SessionChannel;
use ctai_primitives::drbg::{CtaiFastDrbg, EntropySource};
use ctai_primitives::{
    CtaiError, CtaiInteropXWing, CtaiSovereignStreamAegis, DecapsulationSeed, MinimumPolicy,
};
use libfuzzer_sys::fuzz_target;

struct FixedEntropy(u8);

impl EntropySource for FixedEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(31);
        }
        self.0 = self.0.wrapping_add(17);
        Ok(())
    }
}

struct SessionKeys {
    xw_dk: ExpandedDecapsulationKey<CtaiInteropXWing>,
    aegis_dk: ExpandedDecapsulationKey<CtaiSovereignStreamAegis>,
}

fn keys() -> Option<&'static SessionKeys> {
    static KEYS: OnceLock<Option<SessionKeys>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let xw_dk = ExpandedDecapsulationKey::from_seed(
            &DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x51u8; 64], 1),
        )
        .ok()?;
        let aegis_dk = ExpandedDecapsulationKey::from_seed(
            &DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed([0x52u8; 64], 1),
        )
        .ok()?
        .with_cached_frodo_matrix_a();
        Some(SessionKeys { xw_dk, aegis_dk })
    })
    .as_ref()
}

fuzz_target!(|data: &[u8]| {
    let Some(k) = keys() else {
        return;
    };
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let Ok(mut rng) = CtaiFastDrbg::new_from_entropy(FixedEntropy(selector)) else {
        return;
    };

    let mut interop = MinimumPolicy::interop_xwing(1);
    interop.max_envelope_bytes = 1024 * 1024;
    let mut hft = MinimumPolicy::sovereign_stream_hft(1);
    hft.max_envelope_bytes = 1024 * 1024;
    let aad = b"ctqc-fuzz-session";

    match selector % 3 {
        0 => {
            // Fuzz Flight 1 ClientHello parsing
            let _ = SessionChannel::<CtaiInteropXWing>::accept_expanded(
                &mut rng,
                &k.xw_dk,
                rest,
                aad,
                &interop,
            );
            let _ = SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
                &mut rng,
                &k.aegis_dk,
                rest,
                aad,
                &hft,
            );
        }
        1 => {
            // Fuzz Flight 2 ServerFinish confirmation
            if let Ok((pending, _)) = SessionChannel::<CtaiInteropXWing>::initiate(
                &mut rng,
                k.xw_dk.encapsulation_key(),
                aad,
                &interop,
            ) {
                let _ = pending.finish(rest);
            }
        }
        _ => {
            // Fuzz established SessionChannel state machine (frames, replays, bad/valid rekeys)
            let Ok((pending, ch)) = SessionChannel::<CtaiInteropXWing>::initiate(
                &mut rng,
                k.xw_dk.encapsulation_key(),
                aad,
                &interop,
            ) else {
                return;
            };
            let Ok((srv_raw, sf)) = SessionChannel::<CtaiInteropXWing>::accept_expanded(
                &mut rng,
                &k.xw_dk,
                &ch,
                aad,
                &interop,
            ) else {
                return;
            };
            let Ok(cli_raw) = pending.finish(&sf) else {
                return;
            };
            let Ok(mut client) = cli_raw.with_key_phase_limit(64) else {
                return;
            };
            let Ok(mut server) = srv_raw.with_key_phase_limit(64) else {
                return;
            };

            let mut cursor = rest;
            let mut steps = 0usize;
            while let Some((&op, tail)) = cursor.split_first() {
                if steps >= 64 {
                    break;
                }
                steps += 1;
                let chunk_len = usize::from(op & 0x3F).min(tail.len());
                let (chunk, next) = tail.split_at(chunk_len);
                cursor = next;

                match op >> 6 {
                    0 => {
                        // Valid seal + open roundtrip
                        if let Ok(frame) = client.seal_frame(chunk) {
                            let _ = server.open_frame(&frame);
                        }
                    }
                    1 => {
                        // Arbitrary untrusted bytes into open_frame on both peers
                        let _ = server.open_frame(chunk);
                        let _ = client.open_frame(chunk);
                    }
                    2 => {
                        // Arbitrary untrusted bytes into apply_pq_rekey_expanded
                        let _ = server.apply_pq_rekey_expanded(&k.xw_dk, chunk, &interop);
                    }
                    _ => {
                        // Authentic rekey initiation / cancellation / activation
                        if let Ok((pend_rk, rk_wire)) = client.initiate_pq_rekey(
                            &mut rng,
                            k.xw_dk.encapsulation_key(),
                            &interop,
                        ) {
                            if (op & 1) == 0 {
                                client.cancel_pending_pq_rekey();
                                drop(pend_rk);
                            } else if server
                                .apply_pq_rekey_expanded(&k.xw_dk, &rk_wire, &interop)
                                .is_ok()
                            {
                                let _ = client.activate_pq_rekey(pend_rk);
                            }
                        }
                    }
                }
            }
        }
    }
});
