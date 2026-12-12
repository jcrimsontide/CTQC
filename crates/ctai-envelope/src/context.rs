//! `CTAI-CTX-v1` canonical required application context and typed untrusted wire header hints.
//!
//! Application context is serialized deterministically into `ext_aad` and is **never** written into
//! cleartext envelope headers. Receivers MUST reconstruct [`ExpectedContext`] from trusted local
//! application state (such as tenant ID, endpoint route, or record metadata) before opening any
//! envelope, defeating cross-tenant and cross-purpose ciphertext confusion with zero wire changes.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use ctai_primitives::{CtaiError, SuiteId};

use crate::wire::{
    EnvelopeType, FLAG_ATTACHED_SIG, MAGIC, MAX_HEADER_EXT_BYTES, ParsedHeader, VERSION_V1,
    parse_tlvs, read_exact, read_u8, read_u16_be, read_u32_be,
};

/// Canonical domain prefix for `CTAI-CTX-v1` authenticated associated data.
pub const CTAI_CTX_V1_MAGIC: &[u8; 12] = b"CTAI-CTX-v1\0";

/// Standard object-storage required context keys for schema version `1`.
pub const STANDARD_OBJECT_V1_KEYS: &[&str] = &[
    "tenant",
    "application",
    "purpose",
    "record_type",
    "object_id",
    "policy_version",
];

/// Standard RPC-message required context keys for schema version `1`.
pub const STANDARD_RPC_V1_KEYS: &[&str] = &[
    "tenant",
    "application",
    "purpose",
    "record_type",
    "object_id",
    "policy_version",
    "message_id",
    "expires_at_unix",
];

/// Declarative schema of required application context keys enforced before sealing or opening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequiredContextSchema {
    /// Application context schema version serialized into `CTAI-CTX-v1` canonical AAD.
    pub schema_version: u16,
    /// Keys that MUST be present with non-empty values when building an [`ExpectedContext`].
    pub required_keys: &'static [&'static str],
    /// When `true`, [`ExpectedContextBuilder::build`] requires `expires_at_unix_s` to be set.
    pub require_expiry_bounds: bool,
}

impl RequiredContextSchema {
    /// Constructs a custom context schema.
    #[inline]
    pub const fn new(
        schema_version: u16,
        required_keys: &'static [&'static str],
        require_expiry_bounds: bool,
    ) -> Self {
        Self {
            schema_version,
            required_keys,
            require_expiry_bounds,
        }
    }

    /// Standard enterprise object-storage schema (`schema_version = 1`, no mandatory expiry bound).
    ///
    /// Requires: `tenant`, `application`, `purpose`, `record_type`, `object_id`, `policy_version`.
    #[inline]
    pub const fn standard_object_v1() -> Self {
        Self {
            schema_version: 1,
            required_keys: STANDARD_OBJECT_V1_KEYS,
            require_expiry_bounds: false,
        }
    }

    /// Standard enterprise RPC schema (`schema_version = 1`, mandatory expiry bound).
    ///
    /// Requires all [`Self::standard_object_v1`] keys plus `message_id` and `expires_at_unix`.
    #[inline]
    pub const fn standard_rpc_v1() -> Self {
        Self {
            schema_version: 1,
            required_keys: STANDARD_RPC_V1_KEYS,
            require_expiry_bounds: true,
        }
    }
}

/// Validated, order-independent application context bound into envelope `ext_aad` (`CTAI-CTX-v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedContext {
    schema_version: u16,
    entries: BTreeMap<String, Vec<u8>>,
    expires_at_unix_s: Option<i64>,
    not_before_unix_s: Option<i64>,
}

impl ExpectedContext {
    /// Starts building an [`ExpectedContext`] validated against `schema`.
    #[inline]
    pub fn builder(schema: &RequiredContextSchema) -> ExpectedContextBuilder<'_> {
        ExpectedContextBuilder {
            schema,
            entries: BTreeMap::new(),
            expires_at_unix_s: None,
            not_before_unix_s: None,
        }
    }

    /// Returns the schema version bound into this context.
    #[inline]
    pub const fn schema_version(&self) -> u16 {
        self.schema_version
    }

    /// Returns the optional expiry bound in Unix seconds.
    #[inline]
    pub const fn expires_at_unix_s(&self) -> Option<i64> {
        self.expires_at_unix_s
    }

    /// Returns the optional not-before bound in Unix seconds.
    #[inline]
    pub const fn not_before_unix_s(&self) -> Option<i64> {
        self.not_before_unix_s
    }

    /// Looks up an entry value by key.
    #[inline]
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(Vec::as_slice)
    }

    /// Returns the sorted map of validated context entries.
    #[inline]
    pub const fn entries(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.entries
    }

    /// Returns the number of context entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the context has no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Encodes this context into deterministic canonical binary TLV `CTAI-CTX-v1`:
    ///
    /// `b"CTAI-CTX-v1\0" || u16_be(schema_version) || u16_be(entry_count) || repeat(u16_be(k.len()) || k.as_bytes() || u32_be(v.len()) || v)`
    ///
    /// Because entries are stored in a `BTreeMap`, encoding is strictly deterministic and
    /// independent of builder insertion order.
    pub fn to_canonical_aad(&self) -> Result<Vec<u8>, CtaiError> {
        if self.schema_version == 0 || self.entries.is_empty() {
            return Err(CtaiError::PolicyViolation);
        }
        let entry_count =
            u16::try_from(self.entries.len()).map_err(|_| CtaiError::PolicyViolation)?;

        let mut total_len = CTAI_CTX_V1_MAGIC.len().saturating_add(4);
        for (k, v) in &self.entries {
            let k_len = k.len();
            let v_len = v.len();
            let _ = u16::try_from(k_len).map_err(|_| CtaiError::PolicyViolation)?;
            let _ = u32::try_from(v_len).map_err(|_| CtaiError::PolicyViolation)?;
            total_len = total_len
                .checked_add(2)
                .and_then(|n| n.checked_add(k_len))
                .and_then(|n| n.checked_add(4))
                .and_then(|n| n.checked_add(v_len))
                .ok_or(CtaiError::PolicyViolation)?;
        }

        let mut out = alloc::vec![0u8; total_len];
        out.get_mut(0..12)
            .ok_or(CtaiError::PolicyViolation)?
            .copy_from_slice(CTAI_CTX_V1_MAGIC);
        out.get_mut(12..14)
            .ok_or(CtaiError::PolicyViolation)?
            .copy_from_slice(&self.schema_version.to_be_bytes());
        out.get_mut(14..16)
            .ok_or(CtaiError::PolicyViolation)?
            .copy_from_slice(&entry_count.to_be_bytes());

        let mut pos = 16usize;
        for (k, v) in &self.entries {
            let k_len = u16::try_from(k.len()).map_err(|_| CtaiError::PolicyViolation)?;
            let v_len = u32::try_from(v.len()).map_err(|_| CtaiError::PolicyViolation)?;
            let k_start = pos.checked_add(2).ok_or(CtaiError::PolicyViolation)?;
            let k_end = k_start
                .checked_add(k.len())
                .ok_or(CtaiError::PolicyViolation)?;
            let v_start = k_end.checked_add(4).ok_or(CtaiError::PolicyViolation)?;
            let v_end = v_start
                .checked_add(v.len())
                .ok_or(CtaiError::PolicyViolation)?;
            out.get_mut(pos..k_start)
                .ok_or(CtaiError::PolicyViolation)?
                .copy_from_slice(&k_len.to_be_bytes());
            out.get_mut(k_start..k_end)
                .ok_or(CtaiError::PolicyViolation)?
                .copy_from_slice(k.as_bytes());
            out.get_mut(k_end..v_start)
                .ok_or(CtaiError::PolicyViolation)?
                .copy_from_slice(&v_len.to_be_bytes());
            out.get_mut(v_start..v_end)
                .ok_or(CtaiError::PolicyViolation)?
                .copy_from_slice(v);
            pos = v_end;
        }

        Ok(out)
    }

    /// Loop-free exact 15-byte slice comparison for reserved timestamp keys.
    #[inline]
    pub(crate) fn eq_15_bytes(bytes: &[u8], expected: &[u8; 15]) -> bool {
        let Ok(
            [
                a0,
                a1,
                a2,
                a3,
                a4,
                a5,
                a6,
                a7,
                a8,
                a9,
                a10,
                a11,
                a12,
                a13,
                a14,
            ],
        ): Result<[u8; 15], _> = bytes.try_into()
        else {
            return false;
        };
        let &[
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            b8,
            b9,
            b10,
            b11,
            b12,
            b13,
            b14,
        ] = expected;
        u64::from_be_bytes([a0, a1, a2, a3, a4, a5, a6, a7])
            == u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
            && u32::from_be_bytes([a8, a9, a10, a11]) == u32::from_be_bytes([b8, b9, b10, b11])
            && u16::from_be_bytes([a12, a13]) == u16::from_be_bytes([b12, b13])
            && a14 == b14
    }

    /// Validates UTF-8 encoding of a context key slice (`core::str::from_utf8`).
    #[inline]
    pub(crate) fn validate_utf8_key(bytes: &[u8]) -> Result<&str, CtaiError> {
        core::str::from_utf8(bytes).map_err(|_| CtaiError::MalformedHeader)
    }

    /// Zero-allocation wire validator executed before populating `BTreeMap` in
    /// [`Self::from_canonical_aad`] so malformed, unsorted, non-UTF-8, or inverted-time-bound
    /// inputs fail closed without any heap allocation.
    pub(crate) fn validate_canonical_aad_wire(
        aad: &[u8],
    ) -> Result<(u16, usize, Option<i64>, Option<i64>), CtaiError> {
        let mut cursor = aad;
        let magic_hi = read_u32_be(&mut cursor)?;
        let magic_mid = read_u32_be(&mut cursor)?;
        let magic_lo = read_u32_be(&mut cursor)?;
        if magic_hi != u32::from_be_bytes(*b"CTAI")
            || magic_mid != u32::from_be_bytes(*b"-CTX")
            || magic_lo != u32::from_be_bytes(*b"-v1\0")
        {
            return Err(CtaiError::MalformedHeader);
        }
        let schema_version = read_u16_be(&mut cursor)?;
        if schema_version == 0 {
            return Err(CtaiError::PolicyViolation);
        }
        let entry_count = usize::from(read_u16_be(&mut cursor)?);
        if entry_count == 0 {
            return Err(CtaiError::PolicyViolation);
        }

        let mut prev_key: Option<&str> = None;
        let mut expires_at_unix_s: Option<i64> = None;
        let mut not_before_unix_s: Option<i64> = None;
        for _ in 0..entry_count {
            let k_len = usize::from(read_u16_be(&mut cursor)?);
            if k_len == 0 {
                return Err(CtaiError::PolicyViolation);
            }
            let k_bytes = read_exact(&mut cursor, k_len)?;
            let k_str = Self::validate_utf8_key(k_bytes)?;
            if let Some(prev) = prev_key
                && k_str <= prev
            {
                return Err(CtaiError::MalformedHeader);
            }
            let v_len = usize::try_from(read_u32_be(&mut cursor)?)
                .map_err(|_| CtaiError::MalformedHeader)?;
            if v_len == 0 {
                return Err(CtaiError::PolicyViolation);
            }
            let v_bytes = read_exact(&mut cursor, v_len)?;
            if Self::eq_15_bytes(k_str.as_bytes(), b"expires_at_unix") {
                let arr: [u8; 8] = v_bytes.try_into().map_err(|_| CtaiError::PolicyViolation)?;
                expires_at_unix_s = Some(i64::from_be_bytes(arr));
            } else if Self::eq_15_bytes(k_str.as_bytes(), b"not_before_unix") {
                let arr: [u8; 8] = v_bytes.try_into().map_err(|_| CtaiError::PolicyViolation)?;
                not_before_unix_s = Some(i64::from_be_bytes(arr));
            }
            prev_key = Some(k_str);
        }

        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }
        if let (Some(nb), Some(exp)) = (not_before_unix_s, expires_at_unix_s)
            && nb > exp
        {
            return Err(CtaiError::PolicyViolation);
        }
        Ok((
            schema_version,
            entry_count,
            expires_at_unix_s,
            not_before_unix_s,
        ))
    }

    pub(crate) fn populate_validated_entries(
        aad: &[u8],
        schema_version: u16,
        entry_count: usize,
        expires_at_unix_s: Option<i64>,
        not_before_unix_s: Option<i64>,
    ) -> Result<Self, CtaiError> {
        let mut cursor = aad
            .get(CTAI_CTX_V1_MAGIC.len() + 4..)
            .ok_or(CtaiError::MalformedHeader)?;
        let mut entries = BTreeMap::new();
        for _ in 0..entry_count {
            let k_len = usize::from(read_u16_be(&mut cursor)?);
            let k_bytes = read_exact(&mut cursor, k_len)?;
            let k_str = Self::validate_utf8_key(k_bytes)?;
            let v_len = usize::try_from(read_u32_be(&mut cursor)?)
                .map_err(|_| CtaiError::MalformedHeader)?;
            let v_bytes = read_exact(&mut cursor, v_len)?;
            entries.insert(String::from(k_str), v_bytes.to_vec());
        }

        Ok(Self {
            schema_version,
            entries,
            expires_at_unix_s,
            not_before_unix_s,
        })
    }

    #[cfg(kani)]
    pub(crate) fn from_validated_meta_for_kani(
        schema_version: u16,
        expires_at_unix_s: Option<i64>,
        not_before_unix_s: Option<i64>,
    ) -> Result<Self, CtaiError> {
        Ok(Self {
            schema_version,
            entries: BTreeMap::new(),
            expires_at_unix_s,
            not_before_unix_s,
        })
    }

    /// Parses and strictly validates a canonical `CTAI-CTX-v1` binary TLV byte slice produced by
    /// [`Self::to_canonical_aad`].
    ///
    /// Rejects invalid magic, version `0`, empty entry maps, non-UTF-8 keys, empty keys or
    /// values, unsorted or duplicate keys, truncated frames, or trailing bytes.
    pub fn from_canonical_aad(aad: &[u8]) -> Result<Self, CtaiError> {
        let (schema_version, entry_count, expires_at_unix_s, not_before_unix_s) =
            Self::validate_canonical_aad_wire(aad)?;
        Self::populate_validated_entries(
            aad,
            schema_version,
            entry_count,
            expires_at_unix_s,
            not_before_unix_s,
        )
    }

    /// Validates `now_unix_s` against optional `not_before_unix_s` and `expires_at_unix_s`
    /// bounds allowing non-negative `max_clock_skew_s`.
    ///
    /// Rejects negative `max_clock_skew_s`, timestamps earlier than `not_before - skew`,
    /// or timestamps later than `expires_at + skew` with [`CtaiError::PolicyViolation`].
    pub fn check_time_bounds(
        &self,
        now_unix_s: i64,
        max_clock_skew_s: i64,
    ) -> Result<(), CtaiError> {
        if max_clock_skew_s < 0 {
            return Err(CtaiError::PolicyViolation);
        }
        if let Some(not_before) = self.not_before_unix_s
            && now_unix_s.saturating_add(max_clock_skew_s) < not_before
        {
            return Err(CtaiError::PolicyViolation);
        }
        if let Some(expires_at) = self.expires_at_unix_s
            && now_unix_s > expires_at.saturating_add(max_clock_skew_s)
        {
            return Err(CtaiError::PolicyViolation);
        }
        Ok(())
    }
}

/// Builder that enforces [`RequiredContextSchema`] invariants before yielding [`ExpectedContext`].
#[derive(Debug, Clone)]
pub struct ExpectedContextBuilder<'a> {
    schema: &'a RequiredContextSchema,
    entries: BTreeMap<String, Vec<u8>>,
    expires_at_unix_s: Option<i64>,
    not_before_unix_s: Option<i64>,
}

impl ExpectedContextBuilder<'_> {
    /// Sets a context key/value pair. Re-setting an existing key overwrites the previous value.
    pub fn set(mut self, key: impl Into<String>, value: impl AsRef<[u8]>) -> Self {
        self.entries.insert(key.into(), value.as_ref().to_vec());
        self
    }

    /// Sets the context expiry timestamp in Unix seconds.
    ///
    /// If `"expires_at_unix"` is not explicitly set via [`Self::set`], [`Self::build`] binds
    /// `ts.to_be_bytes()` under `"expires_at_unix"` so the expiry is cryptographically committed
    /// into canonical AAD.
    #[inline]
    pub const fn expires_at_unix_s(mut self, ts: i64) -> Self {
        self.expires_at_unix_s = Some(ts);
        self
    }

    /// Sets the context not-before timestamp in Unix seconds.
    ///
    /// If `"not_before_unix"` is not explicitly set via [`Self::set`], [`Self::build`] binds
    /// `ts.to_be_bytes()` under `"not_before_unix"` so the lower bound is cryptographically
    /// committed into canonical AAD.
    #[inline]
    pub const fn not_before_unix_s(mut self, ts: i64) -> Self {
        self.not_before_unix_s = Some(ts);
        self
    }

    /// Validates all required schema keys, non-empty key/value invariants, and time bounds,
    /// returning a canonical [`ExpectedContext`].
    pub fn build(mut self) -> Result<ExpectedContext, CtaiError> {
        if self.schema.schema_version == 0 {
            return Err(CtaiError::PolicyViolation);
        }

        let resolved_expires = resolve_canonical_timestamp(
            &mut self.entries,
            "expires_at_unix",
            self.expires_at_unix_s,
        )?;
        let resolved_not_before = resolve_canonical_timestamp(
            &mut self.entries,
            "not_before_unix",
            self.not_before_unix_s,
        )?;

        if self.entries.is_empty() {
            return Err(CtaiError::PolicyViolation);
        }
        if self.schema.require_expiry_bounds && resolved_expires.is_none() {
            return Err(CtaiError::PolicyViolation);
        }
        if let (Some(nb), Some(exp)) = (resolved_not_before, resolved_expires)
            && nb > exp
        {
            return Err(CtaiError::PolicyViolation);
        }

        if u16::try_from(self.entries.len()).is_err() {
            return Err(CtaiError::PolicyViolation);
        }

        for (k, v) in &self.entries {
            if k.is_empty() || v.is_empty() {
                return Err(CtaiError::PolicyViolation);
            }
            if u16::try_from(k.len()).is_err() || u32::try_from(v.len()).is_err() {
                return Err(CtaiError::PolicyViolation);
            }
        }

        for &required_key in self.schema.required_keys {
            match self.entries.get(required_key) {
                Some(val) if !val.is_empty() => {}
                _ => return Err(CtaiError::PolicyViolation),
            }
        }

        Ok(ExpectedContext {
            schema_version: self.schema.schema_version,
            entries: self.entries,
            expires_at_unix_s: resolved_expires,
            not_before_unix_s: resolved_not_before,
        })
    }
}

fn resolve_canonical_timestamp(
    entries: &mut BTreeMap<String, Vec<u8>>,
    key: &str,
    typed: Option<i64>,
) -> Result<Option<i64>, CtaiError> {
    if let Some(raw) = entries.get(key) {
        let arr: [u8; 8] = raw
            .as_slice()
            .try_into()
            .map_err(|_| CtaiError::PolicyViolation)?;
        let parsed = i64::from_be_bytes(arr);
        if let Some(t) = typed
            && t != parsed
        {
            return Err(CtaiError::PolicyViolation);
        }
        return Ok(Some(parsed));
    }
    if let Some(t) = typed {
        entries.insert(String::from(key), t.to_be_bytes().to_vec());
        return Ok(Some(t));
    }
    Ok(None)
}

/// Typed wrapper around an **unauthenticated** `CTAI-PQ-ENV v1` common header.
///
/// Returned by [`inspect_header_untrusted`] strictly for routing (e.g., selecting the suite
/// handler or candidate key epoch in a keyring). Callers MUST NEVER make authorization or
/// trust decisions from an [`UntrustedHeaderHint`] until the envelope has been cryptographically
/// opened and authenticated.
#[must_use = "UntrustedHeaderHint contains unauthenticated routing metadata only; authenticate the envelope before trusting any fields"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedHeaderHint {
    header: ParsedHeader,
}

impl UntrustedHeaderHint {
    /// Returns the unauthenticated wire envelope type.
    #[inline]
    pub const fn envelope_type(&self) -> EnvelopeType {
        self.header.envelope_type
    }

    /// Returns the unauthenticated wire suite identifier.
    #[inline]
    pub const fn suite_id(&self) -> SuiteId {
        self.header.suite_id
    }

    /// Returns the unauthenticated wire key rotation epoch for candidate key lookup.
    #[inline]
    pub const fn key_epoch(&self) -> u32 {
        self.header.key_epoch
    }

    /// Returns the unauthenticated wire flags field.
    #[inline]
    pub const fn flags(&self) -> u16 {
        self.header.flags
    }

    /// Returns `true` if the unauthenticated header sets `FLAG_ATTACHED_SIG` on `0x01`/`0x02`.
    #[inline]
    pub const fn has_attached_signature_flag(&self) -> bool {
        matches!(
            self.header.envelope_type,
            EnvelopeType::SingleRecip | EnvelopeType::MultiRecip
        ) && (self.header.flags & FLAG_ATTACHED_SIG) != 0
    }

    /// Returns the serialized byte length of the common header (`16 + header_ext_len`).
    #[inline]
    pub const fn header_len(&self) -> usize {
        self.header.header_len
    }

    /// Exposes the underlying unauthenticated [`ParsedHeader`] for inspection/routing.
    #[inline]
    pub const fn unauthenticated_header(&self) -> &ParsedHeader {
        &self.header
    }
}

/// Parses the leading `CTAI-PQ-ENV v1` common header without cryptographic verification,
/// returning a typed [`UntrustedHeaderHint`] strictly for suite/epoch routing.
///
/// Enforces canonical magic, version `0x01`, known [`EnvelopeType`] and [`SuiteId`], valid
/// flags bitmask, and strictly ascending non-critical `header_ext` TLVs.
pub fn inspect_header_untrusted(wire: &[u8]) -> Result<UntrustedHeaderHint, CtaiError> {
    let mut cursor = wire;
    let start_len = cursor.len();

    let magic = read_exact(&mut cursor, 4)?;
    if magic != MAGIC {
        return Err(CtaiError::MalformedHeader);
    }
    let version = read_u8(&mut cursor)?;
    if version != VERSION_V1 {
        return Err(CtaiError::UnsupportedVersion);
    }
    let envelope_type = EnvelopeType::from_u8(read_u8(&mut cursor)?)?;
    let suite_id = SuiteId::from_u16(read_u16_be(&mut cursor)?)?;
    let key_epoch = read_u32_be(&mut cursor)?;
    let flags = read_u16_be(&mut cursor)?;
    if (flags & !envelope_type.allowed_flags_mask()) != 0 {
        return Err(CtaiError::MalformedHeader);
    }
    let ext_len = usize::from(read_u16_be(&mut cursor)?);
    if ext_len > MAX_HEADER_EXT_BYTES {
        return Err(CtaiError::MalformedHeader);
    }
    let ext_bytes = read_exact(&mut cursor, ext_len)?;
    let extensions = parse_tlvs(ext_bytes)?;
    let header_len = start_len
        .checked_sub(cursor.len())
        .ok_or(CtaiError::MalformedHeader)?;

    Ok(UntrustedHeaderHint {
        header: ParsedHeader {
            envelope_type,
            suite_id,
            key_epoch,
            flags,
            extensions,
            header_len,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_raw_aad(schema_version: u16, kvs: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(CTAI_CTX_V1_MAGIC);
        out.extend_from_slice(&schema_version.to_be_bytes());
        out.extend_from_slice(&(kvs.len() as u16).to_be_bytes());
        for &(k, v) in kvs {
            out.extend_from_slice(&(k.len() as u16).to_be_bytes());
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(&(v.len() as u32).to_be_bytes());
            out.extend_from_slice(v);
        }
        out
    }

    #[test]
    fn builder_rejects_schema_version_zero_and_empty_entries() {
        let ver0 = RequiredContextSchema::new(0, &[], false);
        assert_eq!(
            ExpectedContext::builder(&ver0).set("k", b"v").build(),
            Err(CtaiError::PolicyViolation)
        );

        let custom = RequiredContextSchema::new(1, &[], false);
        assert_eq!(
            ExpectedContext::builder(&custom).build(),
            Err(CtaiError::PolicyViolation)
        );
    }

    #[test]
    fn builder_validates_timestamp_entry_length_and_setter_consistency() -> Result<(), CtaiError> {
        let custom = RequiredContextSchema::new(1, &[], false);
        // Non-8-byte expires_at_unix rejected
        assert_eq!(
            ExpectedContext::builder(&custom)
                .set("expires_at_unix", b"1700003600")
                .build(),
            Err(CtaiError::PolicyViolation)
        );
        // Non-8-byte not_before_unix rejected
        assert_eq!(
            ExpectedContext::builder(&custom)
                .set("not_before_unix", b"short")
                .build(),
            Err(CtaiError::PolicyViolation)
        );
        // Conflicting raw entry vs typed setter rejected
        assert_eq!(
            ExpectedContext::builder(&custom)
                .set("expires_at_unix", 1_700_000_100i64.to_be_bytes())
                .expires_at_unix_s(1_700_000_200)
                .build(),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            ExpectedContext::builder(&custom)
                .set("not_before_unix", 1_700_000_100i64.to_be_bytes())
                .not_before_unix_s(1_700_000_200)
                .build(),
            Err(CtaiError::PolicyViolation)
        );
        // Raw 8-byte entry alone derives typed accessors and enforces not_before <= expires
        let ok_ctx = ExpectedContext::builder(&custom)
            .set("not_before_unix", 1_000i64.to_be_bytes())
            .set("expires_at_unix", 2_000i64.to_be_bytes())
            .build()?;
        assert_eq!(ok_ctx.not_before_unix_s(), Some(1_000));
        assert_eq!(ok_ctx.expires_at_unix_s(), Some(2_000));

        assert_eq!(
            ExpectedContext::builder(&custom)
                .set("not_before_unix", 3_000i64.to_be_bytes())
                .set("expires_at_unix", 2_000i64.to_be_bytes())
                .build(),
            Err(CtaiError::PolicyViolation)
        );
        Ok(())
    }

    #[test]
    fn from_canonical_aad_rejects_malformed_timestamp_length() {
        let bad_exp = encode_raw_aad(1, &[("expires_at_unix", b"bad")]);
        assert_eq!(
            ExpectedContext::from_canonical_aad(&bad_exp),
            Err(CtaiError::PolicyViolation)
        );

        let bad_nb = encode_raw_aad(1, &[("not_before_unix", b"123456789")]);
        assert_eq!(
            ExpectedContext::from_canonical_aad(&bad_nb),
            Err(CtaiError::PolicyViolation)
        );
    }
}
