#![no_main]
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use ctai_combiners::{ExpandedDecapsulationKey, sig_keygen_from_seed};
use ctai_envelope::wire::parse_header;
use ctai_envelope::{
    StreamOpener, open_envelope_expanded, open_multi_recipient_expanded, verify_signed_envelope,
};
use ctai_primitives::{
    Cnsa2Strict, CtaiInteropXWing, CtaiSovereignMaxFrodo, CtaiSovereignStreamAegis,
    DecapsulationSeed, ExperimentalSuiteAccess, MinimumPolicy, SigningSeed, VerifyingKey,
};
use libfuzzer_sys::fuzz_target;

struct HarnessKeys {
    xw_dk: ExpandedDecapsulationKey<CtaiInteropXWing>,
    xw_vk: VerifyingKey<CtaiInteropXWing>,
    cnsa_dk: ExpandedDecapsulationKey<Cnsa2Strict>,
    cnsa_vk: VerifyingKey<Cnsa2Strict>,
    frodo_dk: ExpandedDecapsulationKey<CtaiSovereignMaxFrodo>,
    frodo_vk: VerifyingKey<CtaiSovereignMaxFrodo>,
    aegis_dk: ExpandedDecapsulationKey<CtaiSovereignStreamAegis>,
    aegis_vk: VerifyingKey<CtaiSovereignStreamAegis>,
}

fn keys() -> Option<&'static HarnessKeys> {
    static KEYS: OnceLock<Option<HarnessKeys>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let xw_dk = ExpandedDecapsulationKey::from_seed(
            &DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x11u8; 64], 1),
        )
        .ok()?;
        let xw_vk =
            sig_keygen_from_seed(&SigningSeed::<CtaiInteropXWing>::from_seed([0x12u8; 64], 1))
                .ok()?;

        let cnsa_dk = ExpandedDecapsulationKey::from_seed(
            &DecapsulationSeed::<Cnsa2Strict>::from_seed([0x21u8; 64], 1),
        )
        .ok()?;
        let cnsa_vk =
            sig_keygen_from_seed(&SigningSeed::<Cnsa2Strict>::from_seed([0x22u8; 64], 1)).ok()?;

        let frodo_dk = ExpandedDecapsulationKey::from_seed(
            &DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x31u8; 64], 1),
        )
        .ok()?
        .with_cached_frodo_matrix_a();
        let frodo_vk = sig_keygen_from_seed(&SigningSeed::<CtaiSovereignMaxFrodo>::from_seed(
            [0x32u8; 64],
            1,
        ))
        .ok()?;

        let aegis_dk = ExpandedDecapsulationKey::from_seed(
            &DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed([0x41u8; 64], 1),
        )
        .ok()?
        .with_cached_frodo_matrix_a();
        let aegis_vk = sig_keygen_from_seed(&SigningSeed::<CtaiSovereignStreamAegis>::from_seed(
            [0x42u8; 64],
            1,
        ))
        .ok()?;

        Some(HarnessKeys {
            xw_dk,
            xw_vk,
            cnsa_dk,
            cnsa_vk,
            frodo_dk,
            frodo_vk,
            aegis_dk,
            aegis_vk,
        })
    })
    .as_ref()
}

fuzz_target!(|data: &[u8]| {
    let Some(k) = keys() else {
        return;
    };

    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let mut interop = MinimumPolicy::interop_xwing(1, &exp);
    interop.max_envelope_bytes = 1024 * 1024;
    let mut cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);
    cnsa.max_envelope_bytes = 1024 * 1024;
    let mut sov = MinimumPolicy::sovereign_max(1, &exp);
    sov.max_envelope_bytes = 1024 * 1024;
    let mut hft = MinimumPolicy::sovereign_stream_hft(1, &exp);
    hft.max_envelope_bytes = 1024 * 1024;

    let aad = b"ctqc-fuzz-aad";

    // Common header parsing
    let mut cur = data;
    let _ = parse_header::<CtaiInteropXWing>(&mut cur);
    let mut cur = data;
    let _ = parse_header::<Cnsa2Strict>(&mut cur);
    let mut cur = data;
    let _ = parse_header::<CtaiSovereignMaxFrodo>(&mut cur);
    let mut cur = data;
    let _ = parse_header::<CtaiSovereignStreamAegis>(&mut cur);

    // 0x01 SingleRecip (unsigned + StE)
    let _ = open_envelope_expanded(&k.xw_dk, None, data, aad, &interop);
    let _ = open_envelope_expanded(&k.xw_dk, Some(&k.xw_vk), data, aad, &interop);
    let _ = open_envelope_expanded(&k.cnsa_dk, None, data, aad, &cnsa);
    let _ = open_envelope_expanded(&k.cnsa_dk, Some(&k.cnsa_vk), data, aad, &cnsa);
    let _ = open_envelope_expanded(&k.frodo_dk, None, data, aad, &sov);
    let _ = open_envelope_expanded(&k.frodo_dk, Some(&k.frodo_vk), data, aad, &sov);
    let _ = open_envelope_expanded(&k.aegis_dk, None, data, aad, &hft);
    let _ = open_envelope_expanded(&k.aegis_dk, Some(&k.aegis_vk), data, aad, &hft);

    // 0x02 MultiRecip (unsigned + StE)
    let _ = open_multi_recipient_expanded(&k.xw_dk, None, data, aad, &interop);
    let _ = open_multi_recipient_expanded(&k.xw_dk, Some(&k.xw_vk), data, aad, &interop);
    let _ = open_multi_recipient_expanded(&k.frodo_dk, None, data, aad, &sov);

    // 0x03 Signed (attached + detached)
    let _ = verify_signed_envelope(&k.xw_vk, data, None, aad, &interop);
    let _ = verify_signed_envelope(&k.xw_vk, data, Some(b"detached"), aad, &interop);
    let _ = verify_signed_envelope(&k.cnsa_vk, data, None, aad, &cnsa);
    let _ = verify_signed_envelope(&k.frodo_vk, data, None, aad, &sov);

    // 0x04 StreamChunk (chunk 0 + finish)
    if let Ok(mut opener) = StreamOpener::new_expanded(&k.xw_dk, aad.to_vec(), interop) {
        let _ = opener.open_chunk(data);
        let _ = opener.finish();
    }
    if let Ok(mut opener) = StreamOpener::new_expanded(&k.cnsa_dk, aad.to_vec(), cnsa) {
        let _ = opener.open_chunk(data);
        let _ = opener.finish();
    }
});
