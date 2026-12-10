#![no_main]
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use ctai_combiners::{PreparedSigningKey, sig_keygen_from_seed};
use ctai_envelope::{
    MerkleInclusionProof, VerifiedMerkleRoot, sign_merkle_batch_prepared,
    verify_merkle_batch_header, verify_merkle_item_proof,
};
use ctai_primitives::drbg::{CtaiFastDrbg, EntropySource};
use ctai_primitives::{
    CtaiError, CtaiInteropXWing, CtaiSovereignMaxFrodo, ExperimentalSuiteAccess, MinimumPolicy,
    SigningSeed, VerifyingKey,
};
use libfuzzer_sys::fuzz_target;

struct FixedEntropy(u8);

impl EntropySource for FixedEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(29);
        }
        self.0 = self.0.wrapping_add(13);
        Ok(())
    }
}

struct MerkleFixture {
    xw_vk: VerifyingKey<CtaiInteropXWing>,
    xw_root: VerifiedMerkleRoot<CtaiInteropXWing>,
    frodo_vk: VerifyingKey<CtaiSovereignMaxFrodo>,
    frodo_root: VerifiedMerkleRoot<CtaiSovereignMaxFrodo>,
}

fn fixture() -> Option<&'static MerkleFixture> {
    static FIX: OnceLock<Option<MerkleFixture>> = OnceLock::new();
    FIX.get_or_init(|| {
        let mut rng = CtaiFastDrbg::new_from_entropy(FixedEntropy(7)).ok()?;
        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
        let interop = MinimumPolicy::interop_xwing(1, &exp);
        let sov = MinimumPolicy::sovereign_max(1, &exp);
        let aad = b"ctqc-fuzz-merkle";
        let msgs: [&[u8]; 5] = [b"leaf0", b"leaf1", b"leaf2", b"leaf3", b"leaf4"];

        let xw_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x71u8; 64], 1);
        let xw_prep = PreparedSigningKey::from_seed(&xw_sk).ok()?;
        let xw_vk = sig_keygen_from_seed(&xw_sk).ok()?;
        let xw_batch = sign_merkle_batch_prepared(&mut rng, &xw_prep, &msgs, aad, &interop).ok()?;
        let xw_root =
            verify_merkle_batch_header(&xw_vk, xw_batch.header_wire(), aad, &interop).ok()?;

        let frodo_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x72u8; 64], 1);
        let frodo_prep = PreparedSigningKey::from_seed(&frodo_sk).ok()?;
        let frodo_vk = sig_keygen_from_seed(&frodo_sk).ok()?;
        let frodo_batch =
            sign_merkle_batch_prepared(&mut rng, &frodo_prep, &msgs, aad, &sov).ok()?;
        let frodo_root =
            verify_merkle_batch_header(&frodo_vk, frodo_batch.header_wire(), aad, &sov).ok()?;

        Some(MerkleFixture {
            xw_vk,
            xw_root,
            frodo_vk,
            frodo_root,
        })
    })
    .as_ref()
}

fuzz_target!(|data: &[u8]| {
    let Some(f) = fixture() else {
        return;
    };

    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let mut interop = MinimumPolicy::interop_xwing(1, &exp);
    interop.max_envelope_bytes = 1024 * 1024;
    let mut sov = MinimumPolicy::sovereign_max(1, &exp);
    sov.max_envelope_bytes = 1024 * 1024;
    let aad = b"ctqc-fuzz-merkle";

    // Fuzz 0x07 MerkleBatchSigned header verification
    let _ = verify_merkle_batch_header(&f.xw_vk, data, aad, &interop);
    let _ = verify_merkle_batch_header(&f.frodo_vk, data, aad, &sov);

    // Fuzz MerkleInclusionProof wire parsing + canonical re-serialization + verification
    if let Ok(proof) = MerkleInclusionProof::from_bytes(data) {
        if let Ok(reencoded) = proof.to_bytes() {
            assert_eq!(reencoded.as_slice(), data);
        }
        let _ = verify_merkle_item_proof(&f.xw_root, b"leaf0", &proof);
        let _ = verify_merkle_item_proof(&f.frodo_root, b"leaf0", &proof);
        let _ = verify_merkle_item_proof(&f.xw_root, data, &proof);
    }
});
