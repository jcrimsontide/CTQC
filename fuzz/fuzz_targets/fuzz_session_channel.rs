#![no_main]
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use arbitrary::{Arbitrary, Unstructured};
use ctai_combiners::ExpandedDecapsulationKey;
use ctai_envelope::{EnvelopeSuite, SessionChannel, inspect_header_untrusted};
use ctai_fuzz::{SESSION_AAD, det_rng};
use ctai_primitives::{
    CtaiError, CtaiInteropXWing, CtaiSovereignStreamAegis, DecapsulationSeed,
    ExperimentalSuiteAccess, MinimumPolicy,
};
use libfuzzer_sys::fuzz_target;

const MAX_OPS: usize = 64;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
const MAX_IN_FLIGHT: usize = 24;
const MAX_HISTORY: usize = 32;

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

#[derive(Debug, Arbitrary)]
enum SessionOp {
    SendFrame {
        c2s: bool,
        payload_len_hint: u16,
        fill_byte: u8,
        queue_out_of_order: bool,
    },
    BurstRotateKeyPhase {
        c2s: bool,
        burst_count: u8,
        hold_delayed: bool,
    },
    DeliverOutOfOrder {
        c2s: bool,
        index_hint: u8,
    },
    ReplayOpenedFrame {
        c2s: bool,
        index_hint: u8,
    },
    InjectMutatedFrame {
        c2s: bool,
        offset_ratio: u16,
        bit: u8,
    },
    InjectArbitraryBytes {
        to_server: bool,
        raw: Vec<u8>,
    },
    PqPcsRekey {
        cancel: bool,
        mutate_first: bool,
        replay_after: bool,
        flip_ratio: u16,
    },
    InjectGarbageRekey {
        raw: Vec<u8>,
    },
}

struct InFlightFrame {
    wire: Vec<u8>,
    pt: Vec<u8>,
}

fn flip_one_bit(src: &[u8], offset_ratio: u16, bit: u8) -> Vec<u8> {
    if src.is_empty() {
        return vec![0x80];
    }
    let mut out = src.to_vec();
    let idx = ((u64::from(offset_ratio) * (out.len() as u64)) / 65_536) as usize;
    if let Some(slot) = out.get_mut(idx) {
        *slot ^= 1u8 << (bit & 7);
    }
    out
}

fn run_session_state_machine<S: EnvelopeSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    policy: &MinimumPolicy,
    rng_seed: u8,
    rest: &[u8],
) {
    let Ok(mut rng) = det_rng(rng_seed) else {
        return;
    };
    let ek = dk.encapsulation_key();

    let Ok((pending, ch)) = SessionChannel::<S>::initiate(&mut rng, ek, SESSION_AAD, policy) else {
        return;
    };
    let Ok((srv_raw, sf)) =
        SessionChannel::<S>::accept_expanded(&mut rng, dk, &ch, SESSION_AAD, policy)
    else {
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

    let mut in_flight_c2s: Vec<InFlightFrame> = Vec::new();
    let mut in_flight_s2c: Vec<InFlightFrame> = Vec::new();
    let mut opened_c2s: Vec<Vec<u8>> = Vec::new();
    let mut opened_s2c: Vec<Vec<u8>> = Vec::new();
    let mut rekey_count = 0usize;

    let mut u = Unstructured::new(rest);
    for _ in 0..MAX_OPS {
        let Ok(op) = SessionOp::arbitrary(&mut u) else {
            break;
        };

        match op {
            SessionOp::SendFrame {
                c2s,
                payload_len_hint,
                fill_byte,
                queue_out_of_order,
            } => {
                // Exercise payloads from 0 B up to 16 KiB (16,384 B).
                let plen = usize::from(payload_len_hint) % (MAX_PAYLOAD_BYTES + 1);
                let mut pt = vec![fill_byte; plen];
                if let Some(first) = pt.first_mut() {
                    *first ^= 0xA5;
                }
                if let Some(last) = pt.last_mut() {
                    *last ^= 0x5A;
                }

                let (sender, receiver, queue, history) = if c2s {
                    (&mut client, &mut server, &mut in_flight_c2s, &mut opened_c2s)
                } else {
                    (&mut server, &mut client, &mut in_flight_s2c, &mut opened_s2c)
                };

                if let Ok(frame) = sender.seal_frame(&pt) {
                    if queue_out_of_order && queue.len() < MAX_IN_FLIGHT {
                        queue.push(InFlightFrame { wire: frame, pt });
                    } else if let Ok(dec) = receiver.open_frame(&frame) {
                        assert_eq!(dec.as_slice(), pt.as_slice());
                        if history.len() < MAX_HISTORY {
                            history.push(frame);
                        }
                    }
                }
            }
            SessionOp::BurstRotateKeyPhase {
                c2s,
                burst_count,
                hold_delayed,
            } => {
                // Seal 16..=47 small frames to traverse multiple 64-frame Key Phase boundaries.
                let count = 16 + usize::from(burst_count % 32);
                let (sender, receiver, queue, history) = if c2s {
                    (&mut client, &mut server, &mut in_flight_c2s, &mut opened_c2s)
                } else {
                    (&mut server, &mut client, &mut in_flight_s2c, &mut opened_s2c)
                };

                for i in 0..count {
                    let pt = [i as u8, burst_count, 0xCC, 0x33];
                    if let Ok(frame) = sender.seal_frame(&pt) {
                        if hold_delayed && i == 0 && queue.len() < MAX_IN_FLIGHT {
                            queue.push(InFlightFrame {
                                wire: frame,
                                pt: pt.to_vec(),
                            });
                        } else if let Ok(dec) = receiver.open_frame(&frame) {
                            assert_eq!(dec.as_slice(), pt.as_slice());
                            if i + 1 == count && history.len() < MAX_HISTORY {
                                history.push(frame);
                            }
                        }
                    }
                }
            }
            SessionOp::DeliverOutOfOrder { c2s, index_hint } => {
                let (receiver, queue, history) = if c2s {
                    (&mut server, &mut in_flight_c2s, &mut opened_c2s)
                } else {
                    (&mut client, &mut in_flight_s2c, &mut opened_s2c)
                };
                if !queue.is_empty() {
                    let idx = usize::from(index_hint) % queue.len();
                    let item = queue.remove(idx);
                    if let Ok(dec) = receiver.open_frame(&item.wire) {
                        assert_eq!(dec.as_slice(), item.pt.as_slice());
                        // Immediate replay MUST fail with StreamStateViolation.
                        assert_eq!(
                            receiver.open_frame(&item.wire),
                            Err(CtaiError::StreamStateViolation)
                        );
                        if history.len() < MAX_HISTORY {
                            history.push(item.wire);
                        }
                    }
                }
            }
            SessionOp::ReplayOpenedFrame { c2s, index_hint } => {
                let (receiver, history) = if c2s {
                    (&mut server, &opened_c2s)
                } else {
                    (&mut client, &opened_s2c)
                };
                if !history.is_empty() {
                    let idx = usize::from(index_hint) % history.len();
                    if let Some(old_wire) = history.get(idx) {
                        assert_eq!(
                            receiver.open_frame(old_wire),
                            Err(CtaiError::StreamStateViolation)
                        );
                    }
                }
            }
            SessionOp::InjectMutatedFrame {
                c2s,
                offset_ratio,
                bit,
            } => {
                let (receiver, queue, history) = if c2s {
                    (&mut server, &in_flight_c2s, &opened_c2s)
                } else {
                    (&mut client, &in_flight_s2c, &opened_s2c)
                };
                let src_opt = queue
                    .first()
                    .map(|item| item.wire.as_slice())
                    .or_else(|| history.first().map(Vec::as_slice));
                if let Some(src) = src_opt {
                    let bad = flip_one_bit(src, offset_ratio, bit);
                    assert!(receiver.open_frame(&bad).is_err());
                }
            }
            SessionOp::InjectArbitraryBytes { to_server, raw } => {
                let bounded = raw.get(..raw.len().min(4096)).unwrap_or(&raw);
                let _ = inspect_header_untrusted(bounded);
                if to_server {
                    let _ = server.open_frame(bounded);
                } else {
                    let _ = client.open_frame(bounded);
                }
            }
            SessionOp::PqPcsRekey {
                cancel,
                mutate_first,
                replay_after,
                flip_ratio,
            } => {
                // Cap per-iteration PQ PCS rekeys at 6 so FrodoKEM-1344 suites stay brisk.
                if rekey_count >= 6 {
                    continue;
                }
                rekey_count += 1;

                if let Ok((pend_rk, rk_wire)) = client.initiate_pq_rekey(&mut rng, ek, policy) {
                    if mutate_first {
                        let bad_rk = flip_one_bit(&rk_wire, flip_ratio, 3);
                        assert!(server.apply_pq_rekey_expanded(dk, &bad_rk, policy).is_err());
                    }
                    if cancel {
                        client.cancel_pending_pq_rekey();
                        drop(pend_rk);
                    } else if server
                        .apply_pq_rekey_expanded(dk, &rk_wire, policy)
                        .is_ok()
                    {
                        let _ = client.activate_pq_rekey(pend_rk);
                        if replay_after {
                            assert!(server.apply_pq_rekey_expanded(dk, &rk_wire, policy).is_err());
                        }
                    }
                }
            }
            SessionOp::InjectGarbageRekey { raw } => {
                let bounded = raw.get(..raw.len().min(4096)).unwrap_or(&raw);
                assert!(server.apply_pq_rekey_expanded(dk, bounded, policy).is_err());
            }
        }
    }

    // Final health check: adversarial fuzzing MUST NEVER poison a live session.
    if let Ok(c2s_fin) = client.seal_frame(b"post-fuzz-c2s-health")
        && let Ok(dec) = server.open_frame(&c2s_fin)
    {
        assert_eq!(dec.as_slice(), b"post-fuzz-c2s-health");
    }
    if let Ok(s2c_fin) = server.seal_frame(b"post-fuzz-s2c-health")
        && let Ok(dec) = client.open_frame(&s2c_fin)
    {
        assert_eq!(dec.as_slice(), b"post-fuzz-s2c-health");
    }
}

fuzz_target!(|data: &[u8]| {
    let Some(k) = keys() else {
        return;
    };
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };

    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let mut interop = MinimumPolicy::interop_xwing(1, &exp);
    interop.max_envelope_bytes = 1024 * 1024;
    let mut hft = MinimumPolicy::sovereign_stream_hft(1, &exp);
    hft.max_envelope_bytes = 1024 * 1024;

    match selector % 4 {
        0 => {
            let Ok(mut rng) = det_rng(selector) else {
                return;
            };
            let _ = inspect_header_untrusted(rest);
            let _ = SessionChannel::<CtaiInteropXWing>::accept_expanded(
                &mut rng,
                &k.xw_dk,
                rest,
                SESSION_AAD,
                &interop,
            );
            let _ = SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
                &mut rng,
                &k.aegis_dk,
                rest,
                SESSION_AAD,
                &hft,
            );
        }
        1 => {
            let Ok(mut rng) = det_rng(selector) else {
                return;
            };
            let _ = inspect_header_untrusted(rest);
            if let Ok((pending, _)) = SessionChannel::<CtaiInteropXWing>::initiate(
                &mut rng,
                k.xw_dk.encapsulation_key(),
                SESSION_AAD,
                &interop,
            ) {
                let _ = pending.finish(rest);
            }
            if let Ok((pending, _)) = SessionChannel::<CtaiSovereignStreamAegis>::initiate(
                &mut rng,
                k.aegis_dk.encapsulation_key(),
                SESSION_AAD,
                &hft,
            ) {
                let _ = pending.finish(rest);
            }
        }
        2 => {
            run_session_state_machine(&k.xw_dk, &interop, selector, rest);
        }
        _ => {
            run_session_state_machine(&k.aegis_dk, &hft, selector, rest);
        }
    }
});
