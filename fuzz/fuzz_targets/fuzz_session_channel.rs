#![no_main]
#![forbid(unsafe_code)]

use std::sync::OnceLock;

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
const NUM_SESSION_OPS: u8 = 9;
const MAX_GARBAGE_BYTES: usize = 64;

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
        let aegis_dk = ExpandedDecapsulationKey::from_seed(&DecapsulationSeed::<
            CtaiSovereignStreamAegis,
        >::from_seed([0x52u8; 64], 1))
        .ok()?
        .with_cached_frodo_matrix_a();
        Some(SessionKeys { xw_dk, aegis_dk })
    })
    .as_ref()
}

struct InFlightFrame {
    wire: Vec<u8>,
    pt: Vec<u8>,
}

struct ByteCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn next_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn next_u8_or(&mut self, default: u8) -> u8 {
        self.next_u8().unwrap_or(default)
    }

    fn next_u16_or(&mut self, default: u16) -> u16 {
        let lo = self.next_u8_or((default & 0xFF) as u8);
        let hi = self.next_u8_or((default >> 8) as u8);
        u16::from_le_bytes([lo, hi])
    }

    fn take_bounded(&mut self, max_len: usize) -> &'a [u8] {
        let avail = self.buf.len().saturating_sub(self.pos);
        let take = max_len.min(avail);
        let slice = self.buf.get(self.pos..self.pos + take).unwrap_or(&[]);
        self.pos += take;
        slice
    }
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

    let mut cur = ByteCursor::new(rest);
    for step in 0..MAX_OPS {
        let Some(raw_op) = cur.next_u8() else {
            break;
        };

        // Compact modulo opcode dispatch ensures zero selector bytes are wasted on invalid
        // discriminants while bounding variable-length inputs so multi-epoch sequences run deep.
        match raw_op % NUM_SESSION_OPS {
            // 0: SendFrame (0 B..=16 KiB, in-order or queued for out-of-order delivery)
            0 => {
                let flags = cur.next_u8_or(step as u8);
                let c2s = (flags & 1) == 0;
                let queue_out_of_order = (flags & 2) != 0;
                let payload_len_hint = cur.next_u16_or(64);
                let fill_byte = cur.next_u8_or(0x42);

                let plen = usize::from(payload_len_hint) % (MAX_PAYLOAD_BYTES + 1);
                let mut pt = vec![fill_byte; plen];
                if let Some(first) = pt.first_mut() {
                    *first ^= 0xA5;
                }
                if let Some(last) = pt.last_mut() {
                    *last ^= 0x5A;
                }

                let (sender, receiver, queue, history) = if c2s {
                    (
                        &mut client,
                        &mut server,
                        &mut in_flight_c2s,
                        &mut opened_c2s,
                    )
                } else {
                    (
                        &mut server,
                        &mut client,
                        &mut in_flight_s2c,
                        &mut opened_s2c,
                    )
                };

                if let Ok(frame) = sender.seal_frame(&pt) {
                    if queue_out_of_order && queue.len() < MAX_IN_FLIGHT {
                        queue.push(InFlightFrame { wire: frame, pt });
                    } else if let Ok(dec) = receiver.open_frame(&frame) {
                        assert_eq!(dec.as_slice(), pt.as_slice());
                        assert_eq!(
                            receiver.open_frame(&frame),
                            Err(CtaiError::StreamStateViolation)
                        );
                        if history.len() < MAX_HISTORY {
                            history.push(frame);
                        }
                    }
                }
            }
            // 1: BurstRotateKeyPhase (traverse 64-frame Key Phase boundaries + delayed frame)
            1 => {
                let flags = cur.next_u8_or(0);
                let c2s = (flags & 1) == 0;
                let hold_delayed = (flags & 2) != 0;
                let burst_count = cur.next_u8_or(8);

                let count = 16 + usize::from(burst_count % 32);
                let (sender, receiver, queue, history) = if c2s {
                    (
                        &mut client,
                        &mut server,
                        &mut in_flight_c2s,
                        &mut opened_c2s,
                    )
                } else {
                    (
                        &mut server,
                        &mut client,
                        &mut in_flight_s2c,
                        &mut opened_s2c,
                    )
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
            // 2: DeliverOutOfOrder (pop delayed frame, verify exact plaintext & replay rejection)
            2 => {
                let flags = cur.next_u8_or(0);
                let c2s = (flags & 1) == 0;
                let index_hint = cur.next_u8_or(0);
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
            // 3: ReplayOpenedFrame (MUST fail closed with StreamStateViolation)
            3 => {
                let flags = cur.next_u8_or(0);
                let c2s = (flags & 1) == 0;
                let index_hint = cur.next_u8_or(0);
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
            // 4: InjectMutatedFrame (1-bit tamper on queued or opened frame MUST fail closed)
            4 => {
                let flags = cur.next_u8_or(0);
                let c2s = (flags & 1) == 0;
                let offset_ratio = cur.next_u16_or(0x4000);
                let bit = cur.next_u8_or(1);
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
            // 5: InjectBoundedGarbageFrame (bounded length so input stream is never exhausted)
            5 => {
                let flags = cur.next_u8_or(0);
                let to_server = (flags & 1) == 0;
                let len = usize::from(cur.next_u8_or(16)) % (MAX_GARBAGE_BYTES + 1);
                let bounded = cur.take_bounded(len);
                let _ = inspect_header_untrusted(bounded);
                if to_server {
                    let _ = server.open_frame(bounded);
                } else {
                    let _ = client.open_frame(bounded);
                }
            }
            // 6: PqPcsRekey (multi-epoch PQ PCS rekey, tampered control rejection, cancel/commit, replay)
            6 => {
                let flags = cur.next_u8_or(0);
                let cancel = (flags & 1) != 0;
                let mutate_first = (flags & 2) != 0;
                let replay_after = (flags & 4) != 0;
                let flip_ratio = cur.next_u16_or(0x8000);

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
                    } else if server.apply_pq_rekey_expanded(dk, &rk_wire, policy).is_ok() {
                        assert!(client.activate_pq_rekey(pend_rk).is_ok());
                        if replay_after {
                            assert!(
                                server
                                    .apply_pq_rekey_expanded(dk, &rk_wire, policy)
                                    .is_err()
                            );
                        }
                    }
                }
            }
            // 7: MultiEpochBidirectionalExchange (verify live bidirectional epoch + cross-epoch queue)
            7 => {
                let tag = cur.next_u8_or(step as u8);
                let c2s_msg = [0xE1, tag, rekey_count as u8, 0x1E];
                let s2c_msg = [0xE2, tag, rekey_count as u8, 0x2E];
                if let Ok(f_c2s) = client.seal_frame(&c2s_msg) {
                    if (tag & 1) != 0 && in_flight_c2s.len() < MAX_IN_FLIGHT {
                        in_flight_c2s.push(InFlightFrame {
                            wire: f_c2s,
                            pt: c2s_msg.to_vec(),
                        });
                    } else if let Ok(dec) = server.open_frame(&f_c2s) {
                        assert_eq!(dec.as_slice(), c2s_msg.as_slice());
                        if opened_c2s.len() < MAX_HISTORY {
                            opened_c2s.push(f_c2s);
                        }
                    }
                }
                if let Ok(f_s2c) = server.seal_frame(&s2c_msg) {
                    if let Ok(dec) = client.open_frame(&f_s2c) {
                        assert_eq!(dec.as_slice(), s2c_msg.as_slice());
                        if opened_s2c.len() < MAX_HISTORY {
                            opened_s2c.push(f_s2c);
                        }
                    }
                }
            }
            // 8: InjectBoundedGarbageRekey (MUST fail closed without poisoning channel)
            _ => {
                let len = usize::from(cur.next_u8_or(16)) % (MAX_GARBAGE_BYTES + 1);
                let bounded = cur.take_bounded(len);
                assert!(server.apply_pq_rekey_expanded(dk, bounded, policy).is_err());
            }
        }
    }

    // Final health check: adversarial fuzzing MUST NEVER poison a live session.
    let c2s_fin = client.seal_frame(b"post-fuzz-c2s-health");
    assert!(c2s_fin.is_ok());
    if let Ok(wire) = c2s_fin {
        let dec = server.open_frame(&wire);
        assert!(dec.is_ok());
        if let Ok(pt) = dec {
            assert_eq!(pt.as_slice(), b"post-fuzz-c2s-health");
        }
    }
    let s2c_fin = server.seal_frame(b"post-fuzz-s2c-health");
    assert!(s2c_fin.is_ok());
    if let Ok(wire) = s2c_fin {
        let dec = client.open_frame(&wire);
        assert!(dec.is_ok());
        if let Ok(pt) = dec {
            assert_eq!(pt.as_slice(), b"post-fuzz-s2c-health");
        }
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
