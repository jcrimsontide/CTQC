#![no_main]
#![forbid(unsafe_code)]

use ctai_combiners::{
    CompositeSigSuite, HybridKemSuite, parse_encapsulation_key, parse_verifying_key,
};
use ctai_envelope::wire::{encode_tlvs, parse_header, parse_tlvs};
use ctai_primitives::{
    Cnsa2Strict, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, Suite,
};
use libfuzzer_sys::fuzz_target;

fn fuzz_suite_parsers<S: Suite + HybridKemSuite + CompositeSigSuite>(data: &[u8]) {
    let mut cur = data;
    let _ = parse_header::<S>(&mut cur);

    if let Ok(ek) = parse_encapsulation_key::<S>(data) {
        assert_eq!(ek.as_wire_bytes(), data);
    }
    if let Ok(vk) = parse_verifying_key::<S>(data) {
        assert_eq!(vk.as_wire_bytes(), data);
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(entries) = parse_tlvs(data) {
        if let Ok(reencoded) = encode_tlvs(&entries) {
            assert_eq!(reencoded.as_slice(), data);
        }
    }

    fuzz_suite_parsers::<CtaiSovereignMaxHqc>(data);
    fuzz_suite_parsers::<CtaiSovereignMaxFrodo>(data);
    fuzz_suite_parsers::<CtaiSovereignBalanced>(data);
    fuzz_suite_parsers::<CtaiSovereignTurboMrae>(data);
    fuzz_suite_parsers::<CtaiSovereignTurboSwMrae>(data);
    fuzz_suite_parsers::<CtaiSovereignStreamAegis>(data);
    fuzz_suite_parsers::<CtaiInteropXWing>(data);
    fuzz_suite_parsers::<Cnsa2Strict>(data);
});
