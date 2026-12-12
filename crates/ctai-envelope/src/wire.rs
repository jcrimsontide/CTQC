//! Canonical `CTAI-PQ-ENV v1` common header, strict TLV parser, and transcript builders (`SPEC.md` §2.6).

use alloc::vec::Vec;

use ctai_combiners::{SharedSecretMaster, derive_cnsa2_keys_raw, derive_envelope_root_key};
use ctai_primitives::hash::sha3_512;
use ctai_primitives::{CtaiError, EncapsulationKey, MinimumPolicy, Suite, SuiteId, VerifyingKey};
use zeroize::Zeroizing;

/// Frozen 4-byte wire magic prefix (`"CTPQ"`).
pub const MAGIC: &[u8; 4] = b"CTPQ";

/// Frozen protocol wire version (`0x01`).
pub const VERSION_V1: u8 = 0x01;

/// Fixed prefix size before `header_ext` (`16 B`).
pub const COMMON_HEADER_BASE_BYTES: usize = 16;

/// Hard upper bound on `header_ext` length (`4,096 B`).
pub const MAX_HEADER_EXT_BYTES: usize = 4096;

/// Hard upper bound on `MultiRecip (0x02)` recipient count (`64`).
pub const MAX_RECIPIENTS: usize = 64;

/// Hard upper bound on `StreamChunk (0x04)` chunk ciphertext length (`16 MiB`).
pub const MAX_STREAM_CHUNK_BYTES: usize = 16 * 1024 * 1024;

/// `flags` bit 0 (`0x0001`): detached signature (`0x03 = Signed` ONLY).
pub const FLAG_DETACHED_SIG: u16 = 0x0001;

/// `flags` bit 2 (`0x0004`): Sign-then-Encrypt (`StE`) inner sender signature (`0x01` & `0x02` ONLY).
pub const FLAG_ATTACHED_SIG: u16 = 0x0004;

/// `0x05 = SessionChannel` flag bit 0 (`0x0001`): QUIC-style 1-bit symmetric Key Phase bit.
pub const FLAG_SESSION_KEY_PHASE: u16 = 0x0001;
/// `0x05 = SessionChannel` flag bit 1 (`0x0002`): 1-RTT initial KEM handshake message.
pub const FLAG_SESSION_HANDSHAKE: u16 = 0x0002;
/// `0x05 = SessionChannel` flag bit 2 (`0x0004`): async Triple-Hedge PQ PCS rekey control frame.
pub const FLAG_SESSION_REKEY: u16 = 0x0004;
/// `0x05 = SessionChannel` flag bit 3 (`0x0008`): responder 1-RTT handshake confirmation flight.
pub const FLAG_SESSION_HANDSHAKE_ACK: u16 = 0x0008;

/// `0x08 = SeekableArchive` flag bit 0 (`0x0001`): attached Dual-PQC signature over the archive
/// manifest and RFC 9162 Merkle root.
pub const FLAG_ARCHIVE_SIGNED: u16 = 0x0001;

/// Critical TLV tag threshold: unknown tags `>= 0x8000` MUST be rejected (`SPEC.md` §2.6).
pub const CRITICAL_TLV_THRESHOLD: u16 = 0x8000;

/// Frozen `CTAI-PQ-ENV v1` envelope types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EnvelopeType {
    /// Single-recipient encrypted envelope (`0x01`).
    SingleRecip = 0x01,
    /// Multi-recipient encrypted envelope (`0x02`, forbidden under `0x0301`).
    MultiRecip = 0x02,
    /// Attached or detached signed container (`0x03`).
    Signed = 0x03,
    /// Stateful streaming chunk envelope (`0x04`, `flags == 0x0000` only).
    StreamChunk = 0x04,
    /// Bidirectional high-frequency PQ session channel (`0x05`, 1-RTT KEM + QUIC Key Phase + RFC 6479 replay window + async PQ PCS rekey).
    SessionChannel = 0x05,
    /// Blinded RFC 9162 Merkle-batched Dual-PQC signature envelope (`0x07`).
    MerkleBatchSigned = 0x07,
    /// Random-access committing seekable post-quantum archive (`0x08`, `CTAI-RAAE-MERKLE-v1`).
    SeekableArchive = 0x08,
}

impl EnvelopeType {
    /// Parses a wire byte into a valid [`EnvelopeType`].
    pub const fn from_u8(raw: u8) -> Result<Self, CtaiError> {
        match raw {
            0x01 => Ok(Self::SingleRecip),
            0x02 => Ok(Self::MultiRecip),
            0x03 => Ok(Self::Signed),
            0x04 => Ok(Self::StreamChunk),
            0x05 => Ok(Self::SessionChannel),
            0x07 => Ok(Self::MerkleBatchSigned),
            0x08 => Ok(Self::SeekableArchive),
            _ => Err(CtaiError::MalformedHeader),
        }
    }

    /// Returns the exact bitmask of permitted `flags` for this envelope type (`SPEC.md` §2.6).
    pub const fn allowed_flags_mask(self) -> u16 {
        match self {
            Self::SingleRecip | Self::MultiRecip => FLAG_ATTACHED_SIG,
            Self::Signed => FLAG_DETACHED_SIG,
            Self::StreamChunk | Self::MerkleBatchSigned => 0x0000,
            Self::SessionChannel => {
                FLAG_SESSION_KEY_PHASE
                    | FLAG_SESSION_HANDSHAKE
                    | FLAG_SESSION_REKEY
                    | FLAG_SESSION_HANDSHAKE_ACK
            }
            Self::SeekableArchive => FLAG_ARCHIVE_SIGNED,
        }
    }
}

/// A canonical `header_ext` TLV entry (`u16be tag || u16be len || val`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlvEntry {
    /// 16-bit tag identifier (`>= 0x8000` denotes critical extensions).
    pub tag: u16,
    /// Opaque extension value bytes.
    pub value: Vec<u8>,
}

/// Validated `CTAI-PQ-ENV v1` common header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHeader {
    /// Envelope type (`0x01..0x04`).
    pub envelope_type: EnvelopeType,
    /// Frozen suite codepoint (`0x0101..0x0301`).
    pub suite_id: SuiteId,
    /// Wire-declared key rotation epoch.
    pub key_epoch: u32,
    /// Validated `flags` field.
    pub flags: u16,
    /// Parsed strictly ascending unique non-critical TLVs.
    pub extensions: Vec<TlvEntry>,
    /// Total byte length of the serialized header (`16 + header_ext_len`).
    pub header_len: usize,
}

/// Encodes strictly ascending unique non-critical TLV entries (`<= 4,096 B`).
pub fn encode_tlvs(entries: &[TlvEntry]) -> Result<Vec<u8>, CtaiError> {
    let mut total_len = 0usize;
    let mut prev_tag: Option<u16> = None;
    for entry in entries {
        if entry.tag >= CRITICAL_TLV_THRESHOLD {
            return Err(CtaiError::MalformedHeader);
        }
        if let Some(prev) = prev_tag
            && entry.tag <= prev
        {
            return Err(CtaiError::MalformedHeader);
        }
        let _ = u16::try_from(entry.value.len()).map_err(|_| CtaiError::MalformedHeader)?;
        total_len = total_len
            .checked_add(4)
            .and_then(|n| n.checked_add(entry.value.len()))
            .ok_or(CtaiError::MalformedHeader)?;
        if total_len > MAX_HEADER_EXT_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        prev_tag = Some(entry.tag);
    }

    let mut out = alloc::vec![0u8; total_len];
    let mut pos = 0usize;
    for entry in entries {
        let val_len = u16::try_from(entry.value.len()).map_err(|_| CtaiError::MalformedHeader)?;
        let hdr_end = pos.checked_add(4).ok_or(CtaiError::MalformedHeader)?;
        let val_end = hdr_end
            .checked_add(entry.value.len())
            .ok_or(CtaiError::MalformedHeader)?;
        let [t0, t1] = entry.tag.to_be_bytes();
        let [l0, l1] = val_len.to_be_bytes();
        out.get_mut(pos..hdr_end)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&[t0, t1, l0, l1]);
        if !entry.value.is_empty() {
            out.get_mut(hdr_end..val_end)
                .ok_or(CtaiError::MalformedHeader)?
                .copy_from_slice(&entry.value);
        }
        pos = val_end;
    }
    Ok(out)
}

/// Strictly parses `header_ext` TLVs: ascending unique tags, exact length, rejects unknown `>= 0x8000`.
pub fn parse_tlvs(mut bytes: &[u8]) -> Result<Vec<TlvEntry>, CtaiError> {
    if bytes.len() > MAX_HEADER_EXT_BYTES {
        return Err(CtaiError::MalformedHeader);
    }
    let mut out = Vec::with_capacity(bytes.len() >> 2);
    let mut prev_tag: Option<u16> = None;
    while !bytes.is_empty() {
        let tag = read_u16_be(&mut bytes)?;
        if tag >= CRITICAL_TLV_THRESHOLD {
            return Err(CtaiError::MalformedHeader);
        }
        if let Some(prev) = prev_tag
            && tag <= prev
        {
            return Err(CtaiError::MalformedHeader);
        }
        let len = usize::from(read_u16_be(&mut bytes)?);
        let val = read_exact(&mut bytes, len)?;
        out.push(TlvEntry {
            tag,
            value: val.to_vec(),
        });
        prev_tag = Some(tag);
    }
    Ok(out)
}

/// Serializes a canonical `CTAI-PQ-ENV v1` common header into `out`.
pub fn write_header(
    out: &mut Vec<u8>,
    envelope_type: EnvelopeType,
    suite_id: SuiteId,
    key_epoch: u32,
    flags: u16,
    header_ext: &[u8],
) -> Result<(), CtaiError> {
    if (flags & !envelope_type.allowed_flags_mask()) != 0 {
        return Err(CtaiError::MalformedHeader);
    }
    if header_ext.len() > MAX_HEADER_EXT_BYTES {
        return Err(CtaiError::MalformedHeader);
    }
    let ext_len = u16::try_from(header_ext.len()).map_err(|_| CtaiError::MalformedHeader)?;
    let [s0, s1] = suite_id.to_be_bytes();
    let [e0, e1, e2, e3] = key_epoch.to_be_bytes();
    let [f0, f1] = flags.to_be_bytes();
    let [x0, x1] = ext_len.to_be_bytes();
    let base = [
        MAGIC[0],
        MAGIC[1],
        MAGIC[2],
        MAGIC[3],
        VERSION_V1,
        envelope_type as u8,
        s0,
        s1,
        e0,
        e1,
        e2,
        e3,
        f0,
        f1,
        x0,
        x1,
    ];
    out.extend_from_slice(&base);
    if !header_ext.is_empty() {
        out.extend_from_slice(header_ext);
    }
    Ok(())
}

/// Parses and validates a `CTAI-PQ-ENV v1` common header against expected suite `S`.
pub fn parse_header<S: Suite>(cursor: &mut &[u8]) -> Result<ParsedHeader, CtaiError> {
    let start_len = cursor.len();
    if read_u32_be(cursor)? != u32::from_be_bytes(*MAGIC) {
        return Err(CtaiError::MalformedHeader);
    }
    let version = read_u8(cursor)?;
    if version != VERSION_V1 {
        return Err(CtaiError::UnsupportedVersion);
    }
    let envelope_type = EnvelopeType::from_u8(read_u8(cursor)?)?;
    let suite_id = SuiteId::from_u16(read_u16_be(cursor)?)?;
    if suite_id != S::ID {
        return Err(CtaiError::PolicyViolation);
    }
    let key_epoch = read_u32_be(cursor)?;
    let flags = read_u16_be(cursor)?;
    if (flags & !envelope_type.allowed_flags_mask()) != 0 {
        return Err(CtaiError::MalformedHeader);
    }
    let ext_len = usize::from(read_u16_be(cursor)?);
    if ext_len > MAX_HEADER_EXT_BYTES {
        return Err(CtaiError::MalformedHeader);
    }
    let ext_bytes = read_exact(cursor, ext_len)?;
    let extensions = parse_tlvs(ext_bytes)?;
    let header_len = start_len
        .checked_sub(cursor.len())
        .ok_or(CtaiError::MalformedHeader)?;

    Ok(ParsedHeader {
        envelope_type,
        suite_id,
        key_epoch,
        flags,
        extensions,
        header_len,
    })
}

/// Builds canonical AEAD AAD (`SPEC.md` §2.6):
/// `A_canon = "CTAI-AAD-v1" || u64be(|wire_prefix|) || wire_prefix || u64be(|ext_aad|) || ext_aad`.
pub fn build_a_canon(wire_prefix: &[u8], ext_aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(11 + 8 + wire_prefix.len() + 8 + ext_aad.len());
    out.extend_from_slice(b"CTAI-AAD-v1");
    out.extend_from_slice(&(wire_prefix.len() as u64).to_be_bytes());
    out.extend_from_slice(wire_prefix);
    out.extend_from_slice(&(ext_aad.len() as u64).to_be_bytes());
    out.extend_from_slice(ext_aad);
    out
}

/// Computes canonical recipient-set commitment for `0x02 = MultiRecip` `StE` (`SPEC.md` §2.6):
/// `SHA3-512("CTAI-RECIPSET-v1" || u16be(n) || sorted_digs[0] || ... || sorted_digs[n-1])`.
///
/// Rejects empty recipient lists or counts exceeding [`MAX_RECIPIENTS`] with [`CtaiError::MalformedHeader`].
pub fn compute_recip_set_digest(sorted_digs: &[[u8; 64]]) -> Result<[u8; 64], CtaiError> {
    if sorted_digs.is_empty() || sorted_digs.len() > MAX_RECIPIENTS {
        return Err(CtaiError::MalformedHeader);
    }
    let count_u16 = u16::try_from(sorted_digs.len()).map_err(|_| CtaiError::MalformedHeader)?;
    let mut buf = Vec::with_capacity(16 + 2 + sorted_digs.len().saturating_mul(64));
    buf.extend_from_slice(b"CTAI-RECIPSET-v1");
    buf.extend_from_slice(&count_u16.to_be_bytes());
    for dig in sorted_digs {
        buf.extend_from_slice(dig);
    }
    Ok(sha3_512(&buf))
}

/// Computes hardened `StE` attached-signature digest (`SPEC.md` §2.6):
/// `SHA3-512("CTAI-STE-v2" || u16be(suite_id) || u8(env_type) || u32be(sender_epoch) || sender_vk_dig || recip_set_dig || SHA3-512(ext_aad) || SHA3-512(plaintext))`.
pub fn compute_ste_sig_digest(
    suite_id: SuiteId,
    env_type: EnvelopeType,
    sender_epoch: u32,
    sender_vk_dig: &[u8; 64],
    recip_set_dig: &[u8; 64],
    ext_aad: &[u8],
    plaintext: &[u8],
) -> [u8; 64] {
    let aad_dig = sha3_512(ext_aad);
    let pt_dig = Zeroizing::new(sha3_512(plaintext));
    let mut buf = Zeroizing::new([0u8; 274]);
    let mut pos = 0usize;
    for chunk in [
        b"CTAI-STE-v2".as_slice(),
        &suite_id.to_be_bytes(),
        &[env_type as u8],
        &sender_epoch.to_be_bytes(),
        sender_vk_dig.as_slice(),
        recip_set_dig.as_slice(),
        aad_dig.as_slice(),
        pt_dig.as_slice(),
    ] {
        if let Some(dst) = buf.get_mut(pos..pos.saturating_add(chunk.len())) {
            dst.copy_from_slice(chunk);
        }
        pos = pos.saturating_add(chunk.len());
    }
    sha3_512(&*buf)
}

pub(crate) fn append_ste_msg_and_sig(
    out: &mut Vec<u8>,
    plaintext: &[u8],
    sig_bundle: &[u8],
) -> Result<(), CtaiError> {
    let m_len = u64::try_from(plaintext.len()).map_err(|_| CtaiError::MalformedHeader)?;
    let sig_len = u32::try_from(sig_bundle.len()).map_err(|_| CtaiError::MalformedHeader)?;
    out.extend_from_slice(&m_len.to_be_bytes());
    out.extend_from_slice(plaintext);
    out.extend_from_slice(&sig_len.to_be_bytes());
    out.extend_from_slice(sig_bundle);
    Ok(())
}

pub(crate) fn parse_ste_msg_and_sig<'a>(
    cursor: &mut &'a [u8],
) -> Result<(&'a [u8], &'a [u8]), CtaiError> {
    let m_len_u64 = read_u64_be(cursor).map_err(|_| CtaiError::AuthenticationFailed)?;
    let m_len = usize::try_from(m_len_u64).map_err(|_| CtaiError::AuthenticationFailed)?;
    let msg = read_exact(cursor, m_len).map_err(|_| CtaiError::AuthenticationFailed)?;
    let sig_len_u32 = read_u32_be(cursor).map_err(|_| CtaiError::AuthenticationFailed)?;
    let sig_len = usize::try_from(sig_len_u32).map_err(|_| CtaiError::AuthenticationFailed)?;
    let sig_bundle = read_exact(cursor, sig_len).map_err(|_| CtaiError::AuthenticationFailed)?;
    if !cursor.is_empty() {
        return Err(CtaiError::AuthenticationFailed);
    }
    Ok((msg, sig_bundle))
}

/// Computes `0x03 = Signed` message digest (`SPEC.md` §2.6):
/// `SHA3-512(bytes[0 .. end_of(header_ext)] || u64be(|payload|) || payload || u64be(|ext_aad|) || ext_aad)`.
pub fn compute_signed_env_digest(header_bytes: &[u8], payload: &[u8], ext_aad: &[u8]) -> [u8; 64] {
    let mut buf = Vec::with_capacity(header_bytes.len() + 8 + payload.len() + 8 + ext_aad.len());
    buf.extend_from_slice(header_bytes);
    buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    buf.extend_from_slice(payload);
    buf.extend_from_slice(&(ext_aad.len() as u64).to_be_bytes());
    buf.extend_from_slice(ext_aad);
    sha3_512(&buf)
}

pub(crate) fn validate_attached_sig_policy<S: Suite>(
    flags: u16,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    policy: &MinimumPolicy,
) -> Result<bool, CtaiError> {
    let has_sig = (flags & FLAG_ATTACHED_SIG) != 0;
    if policy.require_sender_signature && !has_sig {
        return Err(CtaiError::PolicyViolation);
    }
    if has_sig != expected_sender_pk.is_some() {
        return Err(CtaiError::PolicyViolation);
    }
    if let Some(spk) = expected_sender_pk
        && spk.key_epoch() < policy.min_key_epoch
    {
        return Err(CtaiError::KeyEpochExpired);
    }
    Ok(has_sig)
}

pub(crate) type RootAeadMaterial = (Zeroizing<[u8; 32]>, Option<[u8; 12]>);

/// Derives `(K_root [32 B], optional CNSA base_iv [12 B])` for `0x01`/`0x04` envelopes.
pub(crate) fn derive_root_aead_material<S: Suite>(
    ss: &SharedSecretMaster,
    envelope_type: EnvelopeType,
    ek: &EncapsulationKey<S>,
    kem_ct: &[u8],
) -> Result<RootAeadMaterial, CtaiError> {
    if S::ID == SuiteId::Cnsa2Strict {
        let (k_enc, base_iv) = derive_cnsa2_keys_raw(
            ss,
            envelope_type as u8,
            ek.key_epoch(),
            ek.as_wire_bytes(),
            kem_ct,
        )?;
        Ok((Zeroizing::new(k_enc), Some(base_iv)))
    } else {
        let k_root = derive_envelope_root_key(ss, envelope_type as u8, ek)?;
        Ok((Zeroizing::new(k_root), None))
    }
}

pub(crate) fn read_u8(cursor: &mut &[u8]) -> Result<u8, CtaiError> {
    let s = read_exact(cursor, 1)?;
    s.first().copied().ok_or(CtaiError::MalformedHeader)
}

pub(crate) fn read_u16_be(cursor: &mut &[u8]) -> Result<u16, CtaiError> {
    let s = read_exact(cursor, 2)?;
    let arr: [u8; 2] = s.try_into().map_err(|_| CtaiError::MalformedHeader)?;
    Ok(u16::from_be_bytes(arr))
}

pub(crate) fn read_u32_be(cursor: &mut &[u8]) -> Result<u32, CtaiError> {
    let s = read_exact(cursor, 4)?;
    let arr: [u8; 4] = s.try_into().map_err(|_| CtaiError::MalformedHeader)?;
    Ok(u32::from_be_bytes(arr))
}

pub(crate) fn read_u64_be(cursor: &mut &[u8]) -> Result<u64, CtaiError> {
    let s = read_exact(cursor, 8)?;
    let arr: [u8; 8] = s.try_into().map_err(|_| CtaiError::MalformedHeader)?;
    Ok(u64::from_be_bytes(arr))
}

pub(crate) fn read_exact<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], CtaiError> {
    if cursor.len() < len {
        return Err(CtaiError::MalformedHeader);
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}
