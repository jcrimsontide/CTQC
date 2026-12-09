//! Official IRTF RFC 9861 §5 Known-Answer Tests for `TurboSHAKE256` and `KT256`
//! plus streaming/keyed equivalence tests for [`TurboShake256KeyedState`] and `hopmac256`.

use ctai_primitives::CtaiError;
use ctai_primitives::turbo_hash::{
    TURBOSHAKE_DEFAULT_DOMAIN, TurboShake256Hasher, TurboShake256KeyedState, hopmac256, kt256,
    turboshake256,
};

fn ptn(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let mut out = Vec::with_capacity(clean.len() / 2);
    let (pairs, _) = clean.as_bytes().as_chunks::<2>();
    for &[h, l] in pairs {
        let hi = char::from(h).to_digit(16).unwrap_or(0);
        let lo = char::from(l).to_digit(16).unwrap_or(0);
        out.push(((hi << 4) | lo) as u8);
    }
    out
}

#[test]
fn official_rfc9861_turboshake256_kats() -> Result<(), CtaiError> {
    // TurboSHAKE256(M=empty, D=0x1F, 64)
    let mut out64 = [0u8; 64];
    turboshake256(&[], TURBOSHAKE_DEFAULT_DOMAIN, &mut out64)?;
    assert_eq!(
        out64.as_slice(),
        hex_to_bytes(
            "36 7A 32 9D AF EA 87 1C 78 02 EC 67 F9 05 AE 13
             C5 76 95 DC 2C 66 63 C6 10 35 F5 9A 18 F8 E7 DB
             11 ED C0 E1 2E 91 EA 60 EB 6B 32 DF 06 DD 7F 00
             2F BA FA BB 6E 13 EC 1C C2 0D 99 55 47 60 0D B0"
        )
        .as_slice()
    );

    // TurboSHAKE256(M=empty, D=0x1F, 10032), last 32 bytes
    let mut out10032 = vec![0u8; 10032];
    turboshake256(&[], TURBOSHAKE_DEFAULT_DOMAIN, &mut out10032)?;
    assert_eq!(
        out10032.get(10000..10032),
        Some(
            hex_to_bytes(
                "AB EF A1 16 30 C6 61 26 92 49 74 26 85 EC 08 2F
                 20 72 65 DC CF 2F 43 53 4E 9C 61 BA 0C 9D 1D 75"
            )
            .as_slice()
        )
    );

    // TurboSHAKE256(ptn(1), 0x1F, 64)
    turboshake256(&ptn(1), TURBOSHAKE_DEFAULT_DOMAIN, &mut out64)?;
    assert_eq!(
        out64.as_slice(),
        hex_to_bytes(
            "3E 17 12 F9 28 F8 EA F1 05 46 32 B2 AA 0A 24 6E
             D8 B0 C3 78 72 8F 60 BC 97 04 10 15 5C 28 82 0E
             90 CC 90 D8 A3 00 6A A2 37 2C 5C 5E A1 76 B0 68
             2B F2 2B AE 74 67 AC 94 F7 4D 43 D3 9B 04 82 E2"
        )
        .as_slice()
    );

    // TurboSHAKE256(ptn(17), 0x1F, 64)
    turboshake256(&ptn(17), TURBOSHAKE_DEFAULT_DOMAIN, &mut out64)?;
    assert_eq!(
        out64.as_slice(),
        hex_to_bytes(
            "B3 BA B0 30 0E 6A 19 1F BE 61 37 93 98 35 92 35
             78 79 4E A5 48 43 F5 01 10 90 FA 2F 37 80 A9 E5
             CB 22 C5 9D 78 B4 0A 0F BF F9 E6 72 C0 FB E0 97
             0B D2 C8 45 09 1C 60 44 D6 87 05 4D A5 D8 E9 C7"
        )
        .as_slice()
    );

    // Streaming chunked absorption matches one-shot across 136-byte rate boundaries
    let big = ptn(289);
    let mut one_shot = [0u8; 64];
    turboshake256(&big, TURBOSHAKE_DEFAULT_DOMAIN, &mut one_shot)?;
    let mut streamed = [0u8; 64];
    let mut h = TurboShake256Hasher::new();
    for piece in big.chunks(13) {
        h.update(piece);
    }
    h.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut streamed)?;
    assert_eq!(one_shot, streamed);

    // Invalid domain bytes (0x00 or >= 0x80) rejected
    assert_eq!(
        turboshake256(b"x", 0x00, &mut out64),
        Err(CtaiError::InvalidKeyLength)
    );
    assert_eq!(
        turboshake256(b"x", 0x80, &mut out64),
        Err(CtaiError::InvalidKeyLength)
    );
    Ok(())
}

#[test]
fn official_rfc9861_kt256_kats_single_and_multichunk() -> Result<(), CtaiError> {
    // KT256(M=empty, C=empty, 128)
    let mut out128 = [0u8; 128];
    kt256(&[], &[], &mut out128)?;
    assert_eq!(
        out128.as_slice(),
        hex_to_bytes(
            "B2 3D 2E 9C EA 9F 49 04 E0 2B EC 06 81 7F C1 0C
             E3 8C E8 E9 3E F4 C8 9E 65 37 07 6A F8 64 64 04
             E3 E8 B6 81 07 B8 83 3A 5D 30 49 0A A3 34 82 35
             3F D4 AD C7 14 8E CB 78 28 55 00 3A AE BD E4 A9
             B0 92 53 19 D8 EA 1E 12 1A 60 98 21 EC 19 EF EA
             89 E6 D0 8D AE E1 66 2B 69 C8 40 28 9F 18 8B A8
             60 F5 57 60 B6 1F 82 11 4C 03 0C 97 E5 17 84 49
             60 8C CD 2C D2 D9 19 FC 78 29 FF 69 93 1A C4 D0"
        )
        .as_slice()
    );

    // KT256(M=ptn(17**4 = 83521 bytes), C=empty, 64) — exercises multi-chunk parallel tree!
    let mut out64 = [0u8; 64];
    kt256(&ptn(83_521), &[], &mut out64)?;
    assert_eq!(
        out64.as_slice(),
        hex_to_bytes(
            "B0 62 75 D2 84 CD 1C F2 05 BC BE 57 DC CD 3E C1
             FF 66 86 E3 ED 15 77 63 83 E1 F2 FA 3C 6A C8 F0
             8B F8 A1 62 82 9D B1 A4 4B 2A 43 FF 83 DD 89 C3
             CF 1C EB 61 ED E6 59 76 6D 5C CF 81 7A 62 BA 8D"
        )
        .as_slice()
    );

    // Boundary tests: 8191 B (single node) vs 8192 B (multi-node due to length_encode(0) = 1 B!)
    kt256(&ptn(8191), &[], &mut out64)?;
    assert_eq!(
        out64.as_slice(),
        hex_to_bytes(
            "30 81 43 4D 93 A4 10 8D 8D 8A 33 05 B8 96 82 CE
             BE DC 7C A4 EA 8A 3C E8 69 FB B7 3C BE 4A 58 EE
             F6 F2 4D E3 8F FC 17 05 14 C7 0E 7A B2 D0 1F 03
             81 26 16 E8 63 D7 69 AF B3 75 31 93 BA 04 5B 20"
        )
        .as_slice()
    );

    kt256(&ptn(8192), &[], &mut out64)?;
    assert_eq!(
        out64.as_slice(),
        hex_to_bytes(
            "C6 EE 8E 2A D3 20 0C 01 8A C8 7A AA 03 1C DA C2
             21 21 B4 12 D0 7D C6 E0 DC CB B5 34 23 74 7E 9A
             1C 18 83 4D 99 DF 59 6C F0 CF 4B 8D FA FB 7B F0
             2D 13 9D 0C 90 35 72 5A DC 1A 01 B7 23 0A 41 FA"
        )
        .as_slice()
    );

    // Cross-boundary customization: M=ptn(8192), C=ptn(8189) & C=ptn(8190)
    kt256(&ptn(8192), &ptn(8189), &mut out64)?;
    assert_eq!(
        out64.as_slice(),
        hex_to_bytes(
            "74 E4 78 79 F1 0A 9C 5D 11 BD 2D A7 E1 94 FE 57
             E8 63 78 BF 3C 3F 74 48 EF F3 C5 76 A0 F1 8C 5C
             AA E0 99 99 79 51 20 90 A7 F3 48 AF 42 60 D4 DE
             3C 37 F1 EC AF 8D 2C 2C 96 C1 D1 6C 64 B1 24 96"
        )
        .as_slice()
    );

    kt256(&ptn(8192), &ptn(8190), &mut out64)?;
    assert_eq!(
        out64.as_slice(),
        hex_to_bytes(
            "F4 B5 90 8B 92 9F FE 01 E0 F7 9E C2 F2 12 43 D4
             1A 39 6B 2E 73 03 A6 AF 1D 63 99 CD 6C 7A 0A 2D
             D7 C4 F6 07 E8 27 7F 9C 9B 1C B4 AB 9D DC 59 D4
             B9 2D 1F C7 55 84 41 F1 83 2C 32 79 A4 24 1B 8B"
        )
        .as_slice()
    );

    // Keyed TurboSHAKE256 state + HopMAC256 smoke & domain separation
    let key = [0x42u8; 32];
    let st1 = TurboShake256KeyedState::new(&key, b"CTAI-TURBO-RTC-v1")?;
    let st2 = TurboShake256KeyedState::new(&key, b"CTAI-TURBO-CTX-v1")?;
    let mut t1 = [0u8; 48];
    let mut t2 = [0u8; 48];
    let mut h1 = st1.hasher();
    h1.update(b"payload");
    h1.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut t1)?;
    let mut h2 = st2.hasher();
    h2.update(b"payload");
    h2.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut t2)?;
    assert_ne!(t1, t2);

    let mut mac_a = [0u8; 48];
    let mut mac_b = [0u8; 48];
    hopmac256(&key, b"msg", b"ctx-a", &mut mac_a)?;
    hopmac256(&key, b"msg", b"ctx-b", &mut mac_b)?;
    assert_ne!(mac_a, mac_b);
    Ok(())
}
