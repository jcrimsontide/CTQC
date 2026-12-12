//! Frozen `AlgId` (`u16be`), `SuiteId` (`u16be`), sealed `Suite` markers, and `MinimumPolicy`.
//!
//! All numeric wire codepoints match `SPEC.md` v1.0.0 §2.1 verbatim.

use crate::error::CtaiError;

/// Canonical identifier of the narrow v1.0 Production Profile (`0x0102` and `0x0201`,
/// envelope types `0x01`–`0x04`).
pub const PRODUCTION_PROFILE_V1_ID: &str = "ctqc.prod.v1";

/// Frozen 16-bit big-endian component algorithm identifiers (`SPEC.md` §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum AlgId {
    /// RFC 7748 + RFC 9180 DH-KEM over Curve25519 (`pk=32`, `ct=32`, `ss=32`).
    X25519 = 0x0001,
    /// RFC 7748 + RFC 9180 DH-KEM over Curve448 (`pk=56`, `ct=56`, `ss=56`).
    X448 = 0x0002,
    /// NIST FIPS 203 ML-KEM-768 (`pk=1184`, `ct=1088`, `ss=32`).
    MlKem768 = 0x0010,
    /// NIST FIPS 203 ML-KEM-1024 (`pk=1568`, `ct=1568`, `ss=32`).
    MlKem1024 = 0x0011,
    /// NIST IR 8545 / FIPS 207 HQC-256 (`pk=7237`, `ct=14421`, `ss=32`).
    Hqc256 = 0x0020,
    /// ISO/IEC 18033-2 Amd 2 FrodoKEM-1344-SHAKE (`pk=21520`, `ct=21696`, `ss=32`).
    FrodoKem1344Shake = 0x0021,
    /// Classic McEliece 8192128f — gated strictly to opt-in hybrid archive mode (`GIJS 2026`).
    #[cfg(feature = "legacy-mceliece-hybrid-only")]
    ClassicMcEliece8192128f = 0x0022,
    /// RFC 8032 Ed25519 (`pk=32`, `sig=64`).
    Ed25519 = 0x0101,
    /// NIST FIPS 204 ML-DSA-65 (`pk=1952`, `sig=3309`).
    MlDsa65 = 0x0110,
    /// NIST FIPS 204 ML-DSA-87 (`pk=2592`, `sig=4627`).
    MlDsa87 = 0x0111,
    /// NIST FIPS 205 SLH-DSA-SHAKE-256s (`pk=64`, `sig=29792`).
    SlhDsaShake256s = 0x0120,
    /// NIST FIPS 205 SLH-DSA-SHAKE-256f (`pk=64`, `sig=49856`).
    SlhDsaShake256f = 0x0121,
}

impl AlgId {
    /// Returns the big-endian wire encoding of this algorithm identifier.
    #[inline]
    pub const fn to_be_bytes(self) -> [u8; 2] {
        (self as u16).to_be_bytes()
    }

    /// Parses a wire `u16` into a known `AlgId`, rejecting unknown or disabled codepoints.
    pub const fn from_u16(raw: u16) -> Result<Self, CtaiError> {
        match raw {
            0x0001 => Ok(Self::X25519),
            0x0002 => Ok(Self::X448),
            0x0010 => Ok(Self::MlKem768),
            0x0011 => Ok(Self::MlKem1024),
            0x0020 => Ok(Self::Hqc256),
            0x0021 => Ok(Self::FrodoKem1344Shake),
            #[cfg(feature = "legacy-mceliece-hybrid-only")]
            0x0022 => Ok(Self::ClassicMcEliece8192128f),
            0x0101 => Ok(Self::Ed25519),
            0x0110 => Ok(Self::MlDsa65),
            0x0111 => Ok(Self::MlDsa87),
            0x0120 => Ok(Self::SlhDsaShake256s),
            0x0121 => Ok(Self::SlhDsaShake256f),
            _ => Err(CtaiError::MalformedHeader),
        }
    }
}

/// Frozen 16-bit big-endian suite identifiers (`SPEC.md` §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum SuiteId {
    /// Non-lattice hedge profile (`0x0101`): X448 + ML-KEM-1024 + HQC-256 | ML-DSA-87 + SLH-DSA-SHAKE-256s | AES-256-GCM-SIV + RtC-384.
    CtaiSovereignMaxHqc = 0x0101,
    /// Tier-2 unaudited interim default (`0x0102`, pairing structured MLWE + unstructured plain LWE until finalized FIPS 207 `0x0111`): X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-SHAKE-256f | XChaCha20-SIV + RtC-384.
    CtaiSovereignMaxFrodo = 0x0102,
    /// Interactive balanced (non-MRAE): X25519 + ML-KEM-1024 + HQC-256 | ML-DSA-87 + Ed25519 | XChaCha20-Poly1305 + RtC-384.
    CtaiSovereignBalanced = 0x0103,
    /// IETF interop: X-Wing (X25519 + ML-KEM-768) | RFC 10073 ML-DSA-65 + Ed25519 | AES-256-GCM-SIV + RtC-384.
    CtaiInteropXWing = 0x0201,
    /// Opt-in DoD/NSS compliance: ML-KEM-1024 | ML-DSA-87 | AES-256-GCM (MultiRecip forbidden).
    Cnsa2Strict = 0x0301,
    /// High-frequency Turbo MRAE (`0x0112`): X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-SHAKE-256f | AES-256-GCM-SIV + TurboSHAKE256 RtC-384.
    CtaiSovereignTurboMrae = 0x0112,
    /// High-frequency pure-software Turbo MRAE (`0x0113`): X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-SHAKE-256f | XChaCha20-TurboSIV + TurboSHAKE256 RtC-384.
    CtaiSovereignTurboSwMrae = 0x0113,
    /// Ultra-high-frequency streaming/session suite (`0x0114`, explicitly non-MRAE): X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-SHAKE-256f | AEGIS-256 (RFC 10032) + TurboSHAKE256 CTX-384.
    CtaiSovereignStreamAegis = 0x0114,
    /// Feature-gated archive hybrid (never standalone): X448 + ML-KEM-1024 + Classic McEliece 8192128f | RtC-512.
    #[cfg(feature = "legacy-mceliece-hybrid-only")]
    CtaiArchiveMcElieceHybrid = 0x0F01,
}

impl SuiteId {
    /// Returns the big-endian wire bytes of the suite identifier.
    #[inline]
    pub const fn to_be_bytes(self) -> [u8; 2] {
        (self as u16).to_be_bytes()
    }

    /// Parses a wire `u16` into a supported `SuiteId` with zero fallback.
    pub const fn from_u16(raw: u16) -> Result<Self, CtaiError> {
        match raw {
            0x0101 => Ok(Self::CtaiSovereignMaxHqc),
            0x0102 => Ok(Self::CtaiSovereignMaxFrodo),
            0x0103 => Ok(Self::CtaiSovereignBalanced),
            0x0201 => Ok(Self::CtaiInteropXWing),
            0x0301 => Ok(Self::Cnsa2Strict),
            0x0112 => Ok(Self::CtaiSovereignTurboMrae),
            0x0113 => Ok(Self::CtaiSovereignTurboSwMrae),
            0x0114 => Ok(Self::CtaiSovereignStreamAegis),
            #[cfg(feature = "legacy-mceliece-hybrid-only")]
            0x0F01 => Ok(Self::CtaiArchiveMcElieceHybrid),
            _ => Err(CtaiError::MalformedHeader),
        }
    }
}

mod sealed {
    pub trait Sealed {}
}

mod sealed_v1 {
    pub trait Sealed {}
}

/// Sealed marker trait implemented ONLY by suites scoped to the narrow `ctqc.prod.v1` profile
/// (`0x0102 CTAI-Sovereign-Max-Frodo` and `0x0201 CTAI-Interop-XWing`).
///
/// This marker enforces profile membership at compile time; it does not assert that independent
/// third-party audits have completed (see `docs/v1-production-profile.md`).
pub trait V1ProfileSuite: Suite + sealed_v1::Sealed {}

/// Compile-time cryptographic suite contract preventing cross-suite key or envelope confusion.
pub trait Suite: sealed::Sealed + Copy + 'static {
    /// Wire `SuiteId` codepoint.
    const ID: SuiteId;
    /// Human-readable canonical suite name.
    const NAME: &'static str;
    /// Ordered KEM component algorithms for this suite.
    const KEM_ALGS: &'static [AlgId];
    /// Ordered signature component algorithms for this suite.
    const SIG_ALGS: &'static [AlgId];
    /// Number of distinct post-quantum KEM mathematical families (`2` for non-lattice PQ hedge; `1` for MLWE + plain LWE or single-PQ suites).
    const PQ_KEM_FAMILY_COUNT: u8;
    /// Whether this suite includes an unstructured plain-LWE or non-lattice post-quantum KEM hedge.
    const HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ: bool;
    /// Number of distinct post-quantum signature families (`2` for dual-PQC; `1` for single-PQ).
    const PQ_SIG_FAMILY_COUNT: u8;
    /// Minimum NIST post-quantum security category (`3` or `5`).
    const NIST_SECURITY_CATEGORY: u8;
    /// Whether this suite's AEAD satisfies formal Misuse-Resistant AE (MRAE) privacy.
    const IS_MRAE: bool;
    /// Chosen-key `CMT-4` commitment tag length in bits (`0` for `CNSA-2.0-Strict`).
    const CMT4_BITS: usize;
    /// AEAD nonce size in bytes (`12` for GCM/GCM-SIV; `24` for XChaCha20).
    const AEAD_NONCE_BYTES: usize;
    /// Total wire tag length in bytes (`T_base || P`, or `16` for raw GCM).
    const WIRE_TAG_BYTES: usize;
    /// Whether `MultiRecip (0x02)` envelopes are permitted (`false` for `CNSA-2.0-Strict`).
    const ALLOWS_MULTI_RECIPIENT: bool;
    /// Per-recipient wrapped DEK length in bytes (`0` when `ALLOWS_MULTI_RECIPIENT == false`).
    const WRAPPED_DEK_BYTES: usize;
}

/// Non-lattice hedge sovereign profile (`0x0101`): `CTAI-Sovereign-Max-HQC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtaiSovereignMaxHqc;
impl sealed::Sealed for CtaiSovereignMaxHqc {}
impl Suite for CtaiSovereignMaxHqc {
    const ID: SuiteId = SuiteId::CtaiSovereignMaxHqc;
    const NAME: &'static str = "CTAI-Sovereign-Max-HQC";
    const KEM_ALGS: &'static [AlgId] = &[AlgId::X448, AlgId::MlKem1024, AlgId::Hqc256];
    const SIG_ALGS: &'static [AlgId] = &[AlgId::MlDsa87, AlgId::SlhDsaShake256s];
    const PQ_KEM_FAMILY_COUNT: u8 = 2;
    const HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ: bool = true;
    const PQ_SIG_FAMILY_COUNT: u8 = 2;
    const NIST_SECURITY_CATEGORY: u8 = 5;
    const IS_MRAE: bool = true;
    const CMT4_BITS: usize = 384;
    const AEAD_NONCE_BYTES: usize = 12;
    const WIRE_TAG_BYTES: usize = 64; // 16 B GCM-SIV T_base + 48 B RtC-384 P
    const ALLOWS_MULTI_RECIPIENT: bool = true;
    const WRAPPED_DEK_BYTES: usize = 56; // 32 B DEK + 24 B XChaCha20-SIV tag
}

/// Tier-2 unaudited interim default profile (`0x0102`): `CTAI-Sovereign-Max-Frodo`.
///
/// Pairs structured MLWE (`ML-KEM-1024`) with unstructured plain LWE (`FrodoKEM-1344-SHAKE`),
/// `SLH-DSA-256f`, `X448`, and `XChaCha20-SIV`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtaiSovereignMaxFrodo;
impl sealed::Sealed for CtaiSovereignMaxFrodo {}
impl sealed_v1::Sealed for CtaiSovereignMaxFrodo {}
impl V1ProfileSuite for CtaiSovereignMaxFrodo {}
impl Suite for CtaiSovereignMaxFrodo {
    const ID: SuiteId = SuiteId::CtaiSovereignMaxFrodo;
    const NAME: &'static str = "CTAI-Sovereign-Max-Frodo";
    const KEM_ALGS: &'static [AlgId] = &[AlgId::X448, AlgId::MlKem1024, AlgId::FrodoKem1344Shake];
    const SIG_ALGS: &'static [AlgId] = &[AlgId::MlDsa87, AlgId::SlhDsaShake256f];
    const PQ_KEM_FAMILY_COUNT: u8 = 1;
    const HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ: bool = true;
    const PQ_SIG_FAMILY_COUNT: u8 = 2;
    const NIST_SECURITY_CATEGORY: u8 = 5;
    const IS_MRAE: bool = true;
    const CMT4_BITS: usize = 384;
    const AEAD_NONCE_BYTES: usize = 24;
    const WIRE_TAG_BYTES: usize = 72; // 24 B XChaCha20-SIV SIV + 48 B RtC-384 P
    const ALLOWS_MULTI_RECIPIENT: bool = true;
    const WRAPPED_DEK_BYTES: usize = 56; // 32 B DEK + 24 B XChaCha20-SIV tag
}

/// Tier-2 unaudited interim default sovereign cryptographic suite (`0x0102`) until finalized FIPS 207 (`0x0111`).
///
/// Explicitly pairs structured MLWE (`ML-KEM-1024`) with unstructured plain LWE (`FrodoKEM-1344-SHAKE`),
/// `SLH-DSA-256f`, `X448`, and `XChaCha20-SIV`.
pub type DefaultSovereignSuite = CtaiSovereignMaxFrodo;

/// High-throughput interactive profile (`0x0103`, explicitly non-MRAE): `CTAI-Sovereign-Balanced`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtaiSovereignBalanced;
impl sealed::Sealed for CtaiSovereignBalanced {}
impl Suite for CtaiSovereignBalanced {
    const ID: SuiteId = SuiteId::CtaiSovereignBalanced;
    const NAME: &'static str = "CTAI-Sovereign-Balanced";
    const KEM_ALGS: &'static [AlgId] = &[AlgId::X25519, AlgId::MlKem1024, AlgId::Hqc256];
    const SIG_ALGS: &'static [AlgId] = &[AlgId::MlDsa87, AlgId::Ed25519];
    const PQ_KEM_FAMILY_COUNT: u8 = 2;
    const HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ: bool = true;
    const PQ_SIG_FAMILY_COUNT: u8 = 1;
    const NIST_SECURITY_CATEGORY: u8 = 5;
    const IS_MRAE: bool = false;
    const CMT4_BITS: usize = 384;
    const AEAD_NONCE_BYTES: usize = 24;
    const WIRE_TAG_BYTES: usize = 64; // 16 B Poly1305 T_base + 48 B RtC-384 P
    const ALLOWS_MULTI_RECIPIENT: bool = true;
    const WRAPPED_DEK_BYTES: usize = 56; // 32 B DEK + 24 B XChaCha20-SIV tag
}

/// IETF interop profile (`0x0201`): `X-Wing` + exact `RFC 10073` `ML-DSA-65 + Ed25519`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtaiInteropXWing;
impl sealed::Sealed for CtaiInteropXWing {}
impl sealed_v1::Sealed for CtaiInteropXWing {}
impl V1ProfileSuite for CtaiInteropXWing {}
impl Suite for CtaiInteropXWing {
    const ID: SuiteId = SuiteId::CtaiInteropXWing;
    const NAME: &'static str = "CTAI-Interop-XWing";
    const KEM_ALGS: &'static [AlgId] = &[AlgId::X25519, AlgId::MlKem768];
    const SIG_ALGS: &'static [AlgId] = &[AlgId::MlDsa65, AlgId::Ed25519];
    const PQ_KEM_FAMILY_COUNT: u8 = 1;
    const HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ: bool = false;
    const PQ_SIG_FAMILY_COUNT: u8 = 1;
    const NIST_SECURITY_CATEGORY: u8 = 3;
    const IS_MRAE: bool = true;
    const CMT4_BITS: usize = 384;
    const AEAD_NONCE_BYTES: usize = 12;
    const WIRE_TAG_BYTES: usize = 64; // 16 B GCM-SIV T_base + 48 B RtC-384 P
    const ALLOWS_MULTI_RECIPIENT: bool = true;
    const WRAPPED_DEK_BYTES: usize = 56; // 32 B DEK + 24 B XChaCha20-SIV tag
}

/// Opt-in DoD/NSS regulatory compliance profile (`0x0301`): `CNSA-2.0-Strict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cnsa2Strict;
impl sealed::Sealed for Cnsa2Strict {}
impl Suite for Cnsa2Strict {
    const ID: SuiteId = SuiteId::Cnsa2Strict;
    const NAME: &'static str = "CNSA-2.0-Strict";
    const KEM_ALGS: &'static [AlgId] = &[AlgId::MlKem1024];
    const SIG_ALGS: &'static [AlgId] = &[AlgId::MlDsa87];
    const PQ_KEM_FAMILY_COUNT: u8 = 1;
    const HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ: bool = false;
    const PQ_SIG_FAMILY_COUNT: u8 = 1;
    const NIST_SECURITY_CATEGORY: u8 = 5;
    const IS_MRAE: bool = false;
    const CMT4_BITS: usize = 0;
    const AEAD_NONCE_BYTES: usize = 12;
    const WIRE_TAG_BYTES: usize = 16; // Raw SP 800-38D AES-256-GCM tag
    const ALLOWS_MULTI_RECIPIENT: bool = false; // Blocks Invisible Salamanders
    const WRAPPED_DEK_BYTES: usize = 0;
}

/// High-frequency Turbo MRAE sovereign profile (`0x0112`): `CTAI-Sovereign-Turbo-MRAE`.
///
/// Combines Triple-Hedge Cat 5 KEM (`X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE`) and Dual-PQC
/// signatures (`ML-DSA-87 + SLH-DSA-SHAKE-256f`) with `AES-256-GCM-SIV` + RFC 9861
/// `TurboSHAKE256 RtC-384` committing tags (`12 B` nonce, `64 B` wire tag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtaiSovereignTurboMrae;
impl sealed::Sealed for CtaiSovereignTurboMrae {}
impl Suite for CtaiSovereignTurboMrae {
    const ID: SuiteId = SuiteId::CtaiSovereignTurboMrae;
    const NAME: &'static str = "CTAI-Sovereign-Turbo-MRAE";
    const KEM_ALGS: &'static [AlgId] = &[AlgId::X448, AlgId::MlKem1024, AlgId::FrodoKem1344Shake];
    const SIG_ALGS: &'static [AlgId] = &[AlgId::MlDsa87, AlgId::SlhDsaShake256f];
    const PQ_KEM_FAMILY_COUNT: u8 = 1;
    const HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ: bool = true;
    const PQ_SIG_FAMILY_COUNT: u8 = 2;
    const NIST_SECURITY_CATEGORY: u8 = 5;
    const IS_MRAE: bool = true;
    const CMT4_BITS: usize = 384;
    const AEAD_NONCE_BYTES: usize = 12;
    const WIRE_TAG_BYTES: usize = 64; // 16 B GCM-SIV T_base + 48 B TurboSHAKE256 RtC-384 P
    const ALLOWS_MULTI_RECIPIENT: bool = true;
    const WRAPPED_DEK_BYTES: usize = 56;
}

/// High-frequency 100% software Turbo MRAE sovereign profile (`0x0113`): `CTAI-Sovereign-Turbo-SW-MRAE`.
///
/// Combines Triple-Hedge Cat 5 KEM and Dual-PQC signatures with pure-software `XChaCha20` +
/// RFC 9861 `TurboSHAKE256-SIV` + `TurboSHAKE256 RtC-384` (`24 B` nonce, `72 B` wire tag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtaiSovereignTurboSwMrae;
impl sealed::Sealed for CtaiSovereignTurboSwMrae {}
impl Suite for CtaiSovereignTurboSwMrae {
    const ID: SuiteId = SuiteId::CtaiSovereignTurboSwMrae;
    const NAME: &'static str = "CTAI-Sovereign-Turbo-SW-MRAE";
    const KEM_ALGS: &'static [AlgId] = &[AlgId::X448, AlgId::MlKem1024, AlgId::FrodoKem1344Shake];
    const SIG_ALGS: &'static [AlgId] = &[AlgId::MlDsa87, AlgId::SlhDsaShake256f];
    const PQ_KEM_FAMILY_COUNT: u8 = 1;
    const HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ: bool = true;
    const PQ_SIG_FAMILY_COUNT: u8 = 2;
    const NIST_SECURITY_CATEGORY: u8 = 5;
    const IS_MRAE: bool = true;
    const CMT4_BITS: usize = 384;
    const AEAD_NONCE_BYTES: usize = 24;
    const WIRE_TAG_BYTES: usize = 72; // 24 B TurboSIV + 48 B TurboSHAKE256 RtC-384 P
    const ALLOWS_MULTI_RECIPIENT: bool = true;
    const WRAPPED_DEK_BYTES: usize = 56;
}

/// Ultra-high-frequency streaming/session sovereign profile (`0x0114`, explicitly non-MRAE):
/// `CTAI-Sovereign-Stream-AEGIS`.
///
/// Pairs Triple-Hedge Cat 5 KEM and Dual-PQC signatures with finalized RFC 10032 `AEGIS-256`
/// wrapped in `TurboSHAKE256 CTX-384` (`32 B` nonce, `48 B` committing tag defeating FROB).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtaiSovereignStreamAegis;
impl sealed::Sealed for CtaiSovereignStreamAegis {}
impl Suite for CtaiSovereignStreamAegis {
    const ID: SuiteId = SuiteId::CtaiSovereignStreamAegis;
    const NAME: &'static str = "CTAI-Sovereign-Stream-AEGIS";
    const KEM_ALGS: &'static [AlgId] = &[AlgId::X448, AlgId::MlKem1024, AlgId::FrodoKem1344Shake];
    const SIG_ALGS: &'static [AlgId] = &[AlgId::MlDsa87, AlgId::SlhDsaShake256f];
    const PQ_KEM_FAMILY_COUNT: u8 = 1;
    const HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ: bool = true;
    const PQ_SIG_FAMILY_COUNT: u8 = 2;
    const NIST_SECURITY_CATEGORY: u8 = 5;
    const IS_MRAE: bool = false; // Nonce-respecting high-frequency streaming/session AEAD
    const CMT4_BITS: usize = 384;
    const AEAD_NONCE_BYTES: usize = 32;
    const WIRE_TAG_BYTES: usize = 48; // 48 B TurboSHAKE256 CTX-384 tag replacing raw AEGIS tag
    const ALLOWS_MULTI_RECIPIENT: bool = true;
    const WRAPPED_DEK_BYTES: usize = 56;
}

/// Feature-gated archive hybrid (`0x0F01`): never standalone (`GIJS Aug 2026 / BSI Oct 2026`).
#[cfg(feature = "legacy-mceliece-hybrid-only")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtaiArchiveMcElieceHybrid;
#[cfg(feature = "legacy-mceliece-hybrid-only")]
impl sealed::Sealed for CtaiArchiveMcElieceHybrid {}
#[cfg(feature = "legacy-mceliece-hybrid-only")]
impl Suite for CtaiArchiveMcElieceHybrid {
    const ID: SuiteId = SuiteId::CtaiArchiveMcElieceHybrid;
    const NAME: &'static str = "CTAI-Archive-McEliece-Hybrid";
    const KEM_ALGS: &'static [AlgId] = &[
        AlgId::X448,
        AlgId::MlKem1024,
        AlgId::ClassicMcEliece8192128f,
    ];
    const SIG_ALGS: &'static [AlgId] = &[AlgId::MlDsa87, AlgId::SlhDsaShake256s];
    const PQ_KEM_FAMILY_COUNT: u8 = 2;
    const HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ: bool = true;
    const PQ_SIG_FAMILY_COUNT: u8 = 2;
    const NIST_SECURITY_CATEGORY: u8 = 5;
    const IS_MRAE: bool = true;
    const CMT4_BITS: usize = 512;
    const AEAD_NONCE_BYTES: usize = 12;
    const WIRE_TAG_BYTES: usize = 80; // 16 B GCM-SIV T_base + 64 B RtC-512 P
    const ALLOWS_MULTI_RECIPIENT: bool = true;
    const WRAPPED_DEK_BYTES: usize = 56; // 32 B DEK + 24 B XChaCha20-SIV tag
}

/// Explicit suite allowlist enforced before capability predicates in [`MinimumPolicy::check_suite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteAllowlist {
    /// Evaluate suite eligibility solely via capability predicates (general-purpose presets).
    PredicateOnly,
    /// Narrow `ctqc.prod.v1` sovereign profile: permits ONLY `0x0102` (`CTAI-Sovereign-Max-Frodo`).
    ProductionV1Sovereign,
    /// Narrow `ctqc.prod.v1` compact interop profile: permits ONLY `0x0201` (`CTAI-Interop-XWing`).
    ProductionV1Compact,
    /// Narrow `ctqc.prod.v1` allowlist: permits ONLY `0x0102` and `0x0201`.
    ProductionV1Any,
}

/// Zero-sized audit capability token explicitly acknowledging use of suites or envelope
/// protocols outside the narrow `ctqc.prod.v1` production profile.
///
/// Designed to be restricted across enterprise repositories via `clippy::disallowed_methods`
/// on [`ExperimentalSuiteAccess::acknowledge_non_v1_profile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExperimentalSuiteAccess {
    _private: (),
}

impl ExperimentalSuiteAccess {
    /// Explicitly acknowledges opt-in access to suites or protocols outside `ctqc.prod.v1`.
    #[inline]
    pub const fn acknowledge_non_v1_profile() -> Self {
        Self { _private: () }
    }
}

/// Zero-sized audit capability token explicitly acknowledging cleartext secret-seed export.
///
/// Designed to be restricted across enterprise repositories via `clippy::disallowed_methods`
/// on [`RawSeedExportAccess::acknowledge_cleartext_secret_export`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawSeedExportAccess {
    _private: (),
}

impl RawSeedExportAccess {
    /// Explicitly acknowledges export of raw cleartext secret seed bytes.
    #[inline]
    pub const fn acknowledge_cleartext_secret_export() -> Self {
        Self { _private: () }
    }
}

/// Zero-sized audit capability token explicitly acknowledging read access to historical
/// or archive-only cryptographic suites.
///
/// Designed to be restricted across enterprise repositories via `clippy::disallowed_methods`
/// on [`ArchiveReadCapability::acknowledge_historical_archive_read`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveReadCapability {
    _private: (),
}

impl ArchiveReadCapability {
    /// Explicitly acknowledges historical archive decryption or verification access.
    #[inline]
    pub const fn acknowledge_historical_archive_read() -> Self {
        Self { _private: () }
    }
}

/// Symmetric security policy enforced on BOTH seal and open operations (`SPEC.md` §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinimumPolicy {
    /// Explicit suite allowlist enforced prior to capability predicates (sealed against struct-update bypass).
    suite_allowlist: SuiteAllowlist,
    /// Minimum number of distinct post-quantum KEM mathematical families (`1` allows `0x0102` interim; `2` requires non-lattice PQ).
    pub min_pq_kem_families: u8,
    /// Require an unstructured plain-LWE or non-lattice post-quantum KEM hedge (blocks `0x0201` and `0x0301`).
    pub require_unstructured_or_non_lattice_pq: bool,
    /// Minimum number of distinct post-quantum signature mathematical families (`2` for dual-PQC).
    pub min_pq_sig_families: u8,
    /// Minimum NIST post-quantum security category (`5` by default; `3` for `0x0201` interop).
    pub min_nist_security_category: u8,
    /// Minimum chosen-key `CMT-4` commitment tag width in bits (`384` by default).
    pub require_cmt4_min_bits: usize,
    /// Require formal Misuse-Resistant AE (blocks `0x0103`, `0x0114`, and `0x0301` by default).
    pub require_mrae: bool,
    /// Explicitly permit the non-MRAE high-frequency streaming suite `0x0114` (`CTAI-Sovereign-Stream-AEGIS`).
    pub allow_hft_stream_aegis: bool,
    /// Require a verified attached signature against an explicit trusted `VerifyingKey`.
    pub require_sender_signature: bool,
    /// Minimum accepted key rotation epoch (checked against BOTH wire epoch AND bound key epoch).
    pub min_key_epoch: u32,
    /// Hard upper bound on envelope allocation size (default `64 MiB`).
    pub max_envelope_bytes: usize,
    /// Hard upper bound on aggregate streaming plaintext bytes (default `1 GiB`).
    pub max_stream_bytes: u64,
}

impl MinimumPolicy {
    const fn sovereign_max_inner(min_key_epoch: u32, suite_allowlist: SuiteAllowlist) -> Self {
        Self {
            suite_allowlist,
            min_pq_kem_families: 1,
            require_unstructured_or_non_lattice_pq: true,
            min_pq_sig_families: 2,
            min_nist_security_category: 5,
            require_cmt4_min_bits: 384,
            require_mrae: true,
            allow_hft_stream_aegis: false,
            require_sender_signature: false,
            min_key_epoch,
            max_envelope_bytes: 64 * 1024 * 1024,
            max_stream_bytes: 1024 * 1024 * 1024,
        }
    }

    const fn interop_xwing_inner(min_key_epoch: u32, suite_allowlist: SuiteAllowlist) -> Self {
        Self {
            suite_allowlist,
            min_pq_kem_families: 1,
            require_unstructured_or_non_lattice_pq: false,
            min_pq_sig_families: 1,
            min_nist_security_category: 3,
            require_cmt4_min_bits: 384,
            require_mrae: true,
            allow_hft_stream_aegis: false,
            require_sender_signature: false,
            min_key_epoch,
            max_envelope_bytes: 64 * 1024 * 1024,
            max_stream_bytes: 1024 * 1024 * 1024,
        }
    }

    /// Strict `ctqc.prod.v1` sovereign production policy accepting ONLY `0x0102`
    /// (`CTAI-Sovereign-Max-Frodo`) over core envelope types `0x01`–`0x04`.
    pub const fn production_v1_sovereign(min_key_epoch: u32) -> Self {
        Self::sovereign_max_inner(min_key_epoch, SuiteAllowlist::ProductionV1Sovereign)
    }

    /// Strict `ctqc.prod.v1` compact interop production policy accepting ONLY `0x0201`
    /// (`CTAI-Interop-XWing`) over core envelope types `0x01`–`0x04`.
    pub const fn production_v1_compact(min_key_epoch: u32) -> Self {
        Self::interop_xwing_inner(min_key_epoch, SuiteAllowlist::ProductionV1Compact)
    }

    /// Strict `ctqc.prod.v1` production policy accepting ONLY `0x0102` (`CTAI-Sovereign-Max-Frodo`)
    /// or `0x0201` (`CTAI-Interop-XWing`) over core envelope types `0x01`–`0x04`.
    pub const fn production_v1_any(min_key_epoch: u32) -> Self {
        Self::interop_xwing_inner(min_key_epoch, SuiteAllowlist::ProductionV1Any)
    }

    /// Returns the immutable suite allowlist sealed into this policy.
    #[inline]
    pub const fn suite_allowlist(&self) -> SuiteAllowlist {
        self.suite_allowlist
    }

    /// Returns `true` when this policy enforces the narrow `ctqc.prod.v1` suite and envelope allowlist.
    #[inline]
    pub const fn is_production_v1_only(&self) -> bool {
        !matches!(self.suite_allowlist, SuiteAllowlist::PredicateOnly)
    }

    /// Returns a copy of this policy with an updated `min_key_epoch`, preserving `suite_allowlist`.
    #[inline]
    pub const fn with_min_key_epoch(mut self, min_key_epoch: u32) -> Self {
        self.min_key_epoch = min_key_epoch;
        self
    }

    /// Returns a copy of this policy with an updated `require_sender_signature`, preserving `suite_allowlist`.
    #[inline]
    pub const fn with_require_sender_signature(mut self, require_sender_signature: bool) -> Self {
        self.require_sender_signature = require_sender_signature;
        self
    }

    /// Returns a copy of this policy with an updated `max_envelope_bytes`, preserving `suite_allowlist`.
    #[inline]
    pub const fn with_max_envelope_bytes(mut self, max_envelope_bytes: usize) -> Self {
        self.max_envelope_bytes = max_envelope_bytes;
        self
    }

    /// Returns a copy of this policy with an updated `max_stream_bytes`, preserving `suite_allowlist`.
    #[inline]
    pub const fn with_max_stream_bytes(mut self, max_stream_bytes: u64) -> Self {
        self.max_stream_bytes = max_stream_bytes;
        self
    }

    /// Returns a copy of this policy with an updated `min_pq_kem_families`, preserving `suite_allowlist`.
    #[inline]
    pub const fn with_min_pq_kem_families(mut self, min_pq_kem_families: u8) -> Self {
        self.min_pq_kem_families = min_pq_kem_families;
        self
    }

    /// Returns a copy of this policy with an updated `require_unstructured_or_non_lattice_pq`, preserving `suite_allowlist`.
    #[inline]
    pub const fn with_require_unstructured_or_non_lattice_pq(
        mut self,
        require_unstructured_or_non_lattice_pq: bool,
    ) -> Self {
        self.require_unstructured_or_non_lattice_pq = require_unstructured_or_non_lattice_pq;
        self
    }

    /// Returns a copy of this policy with an updated `min_pq_sig_families`, preserving `suite_allowlist`.
    #[inline]
    pub const fn with_min_pq_sig_families(mut self, min_pq_sig_families: u8) -> Self {
        self.min_pq_sig_families = min_pq_sig_families;
        self
    }

    /// Returns a copy of this policy with an updated `min_nist_security_category`, preserving `suite_allowlist`.
    #[inline]
    pub const fn with_min_nist_security_category(mut self, min_nist_security_category: u8) -> Self {
        self.min_nist_security_category = min_nist_security_category;
        self
    }

    /// Returns a copy of this policy with an updated `require_cmt4_min_bits`, preserving `suite_allowlist`.
    #[inline]
    pub const fn with_require_cmt4_min_bits(mut self, require_cmt4_min_bits: usize) -> Self {
        self.require_cmt4_min_bits = require_cmt4_min_bits;
        self
    }

    /// Returns a copy of this policy with an updated `require_mrae`, preserving `suite_allowlist`.
    #[inline]
    pub const fn with_require_mrae(mut self, require_mrae: bool) -> Self {
        self.require_mrae = require_mrae;
        self
    }

    /// Returns a copy of this policy with an updated `allow_hft_stream_aegis`, preserving `suite_allowlist`.
    #[inline]
    pub const fn with_allow_hft_stream_aegis(mut self, allow_hft_stream_aegis: bool) -> Self {
        self.allow_hft_stream_aegis = allow_hft_stream_aegis;
        self
    }

    /// Interim `CTAI-Sovereign-Max` predicate-only policy (accepts `0x0101`, `0x0102`, `0x0112`,
    /// and `0x0113`; rejects `0x0114`, `0x0201`, `0x0103`, and `0x0301`).
    ///
    /// Requires an explicit [`ExperimentalSuiteAccess`] token acknowledging opt-in outside `ctqc.prod.v1`.
    pub const fn sovereign_max(min_key_epoch: u32, _access: &ExperimentalSuiteAccess) -> Self {
        Self::sovereign_max_inner(min_key_epoch, SuiteAllowlist::PredicateOnly)
    }

    /// Strict non-lattice PQ diversity policy (accepts `0x0101` / `0x0F01`; rejects `0x0102` structured+unstructured LWE).
    ///
    /// Requires an explicit [`ExperimentalSuiteAccess`] token acknowledging opt-in outside `ctqc.prod.v1`.
    pub const fn sovereign_max_non_lattice(
        min_key_epoch: u32,
        _access: &ExperimentalSuiteAccess,
    ) -> Self {
        Self {
            suite_allowlist: SuiteAllowlist::PredicateOnly,
            min_pq_kem_families: 2,
            require_unstructured_or_non_lattice_pq: true,
            min_pq_sig_families: 2,
            min_nist_security_category: 5,
            require_cmt4_min_bits: 384,
            require_mrae: true,
            allow_hft_stream_aegis: false,
            require_sender_signature: false,
            min_key_epoch,
            max_envelope_bytes: 64 * 1024 * 1024,
            max_stream_bytes: 1024 * 1024 * 1024,
        }
    }

    /// Explicit IETF interop predicate-only policy permitting `CTAI-Interop-XWing (0x0201)` (Category 3, single-PQ family, MRAE + CMT-4).
    ///
    /// Requires an explicit [`ExperimentalSuiteAccess`] token acknowledging opt-in outside `ctqc.prod.v1`.
    pub const fn interop_xwing(min_key_epoch: u32, _access: &ExperimentalSuiteAccess) -> Self {
        Self::interop_xwing_inner(min_key_epoch, SuiteAllowlist::PredicateOnly)
    }

    /// Explicit opt-in high-frequency streaming/session policy permitting `0x0114` (`AEGIS-256 + CTX-384`)
    /// while preserving full Category 5 Triple-Hedge PQ KEM, Dual-PQC signatures, and 384-bit `CMT-4`.
    ///
    /// Requires an explicit [`ExperimentalSuiteAccess`] token acknowledging opt-in outside `ctqc.prod.v1`.
    pub const fn sovereign_stream_hft(
        min_key_epoch: u32,
        _access: &ExperimentalSuiteAccess,
    ) -> Self {
        Self {
            require_mrae: false,
            allow_hft_stream_aegis: true,
            ..Self::sovereign_max_inner(min_key_epoch, SuiteAllowlist::PredicateOnly)
        }
    }

    /// Explicit opt-in DoD/NSS compliance policy permitting `CNSA-2.0-Strict (0x0301)`.
    ///
    /// Requires an explicit [`ExperimentalSuiteAccess`] token acknowledging opt-in outside `ctqc.prod.v1`.
    pub const fn cnsa2_strict_opt_in(
        min_key_epoch: u32,
        _access: &ExperimentalSuiteAccess,
    ) -> Self {
        Self {
            suite_allowlist: SuiteAllowlist::PredicateOnly,
            min_pq_kem_families: 1,
            require_unstructured_or_non_lattice_pq: false,
            min_pq_sig_families: 1,
            min_nist_security_category: 5,
            require_cmt4_min_bits: 0,
            require_mrae: false,
            allow_hft_stream_aegis: false,
            require_sender_signature: false,
            min_key_epoch,
            max_envelope_bytes: 64 * 1024 * 1024,
            max_stream_bytes: 1024 * 1024 * 1024,
        }
    }

    /// Validates whether `S` and `key_epoch` satisfy this policy (zero silent downgrade).
    pub const fn check_suite<S: Suite>(
        &self,
        key_epoch: u32,
        is_multi_recipient: bool,
    ) -> Result<(), CtaiError> {
        if key_epoch < self.min_key_epoch {
            return Err(CtaiError::KeyEpochExpired);
        }
        match self.suite_allowlist {
            SuiteAllowlist::PredicateOnly => {}
            SuiteAllowlist::ProductionV1Sovereign => {
                if !matches!(S::ID, SuiteId::CtaiSovereignMaxFrodo) {
                    return Err(CtaiError::PolicyViolation);
                }
            }
            SuiteAllowlist::ProductionV1Compact => {
                if !matches!(S::ID, SuiteId::CtaiInteropXWing) {
                    return Err(CtaiError::PolicyViolation);
                }
            }
            SuiteAllowlist::ProductionV1Any => {
                if !matches!(
                    S::ID,
                    SuiteId::CtaiSovereignMaxFrodo | SuiteId::CtaiInteropXWing
                ) {
                    return Err(CtaiError::PolicyViolation);
                }
            }
        }
        if matches!(S::ID, SuiteId::CtaiSovereignStreamAegis) && !self.allow_hft_stream_aegis {
            return Err(CtaiError::PolicyViolation);
        }
        if is_multi_recipient && !S::ALLOWS_MULTI_RECIPIENT {
            return Err(CtaiError::PolicyViolation);
        }
        if S::PQ_KEM_FAMILY_COUNT < self.min_pq_kem_families {
            return Err(CtaiError::PolicyViolation);
        }
        if self.require_unstructured_or_non_lattice_pq && !S::HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ {
            return Err(CtaiError::PolicyViolation);
        }
        if S::PQ_SIG_FAMILY_COUNT < self.min_pq_sig_families {
            return Err(CtaiError::PolicyViolation);
        }
        if S::NIST_SECURITY_CATEGORY < self.min_nist_security_category {
            return Err(CtaiError::PolicyViolation);
        }
        if self.require_mrae && !S::IS_MRAE {
            return Err(CtaiError::PolicyViolation);
        }
        if S::CMT4_BITS < self.require_cmt4_min_bits {
            return Err(CtaiError::PolicyViolation);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sovereign_default_accepts_hqc_and_frodo_but_rejects_cnsa_and_balanced() {
        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
        let pol = MinimumPolicy::sovereign_max(1, &exp);
        assert_eq!(DefaultSovereignSuite::ID, SuiteId::CtaiSovereignMaxFrodo);
        assert_eq!(pol.check_suite::<CtaiSovereignMaxHqc>(1, true), Ok(()));
        assert_eq!(pol.check_suite::<CtaiSovereignMaxFrodo>(2, true), Ok(()));
        assert_eq!(
            pol.check_suite::<CtaiInteropXWing>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            pol.check_suite::<CtaiSovereignBalanced>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            pol.check_suite::<Cnsa2Strict>(1, false),
            Err(CtaiError::PolicyViolation)
        );
    }

    #[test]
    fn sovereign_max_non_lattice_accepts_hqc_and_rejects_frodo() {
        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
        let pol = MinimumPolicy::sovereign_max_non_lattice(1, &exp);
        assert_eq!(pol.check_suite::<CtaiSovereignMaxHqc>(1, true), Ok(()));
        assert_eq!(
            pol.check_suite::<CtaiSovereignMaxFrodo>(1, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            pol.check_suite::<CtaiInteropXWing>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            pol.check_suite::<CtaiSovereignBalanced>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            pol.check_suite::<Cnsa2Strict>(1, false),
            Err(CtaiError::PolicyViolation)
        );
    }

    #[test]
    fn interop_xwing_accepts_xwing_and_rejects_cnsa_and_balanced() {
        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
        let pol = MinimumPolicy::interop_xwing(1, &exp);
        assert_eq!(pol.check_suite::<CtaiInteropXWing>(1, true), Ok(()));
        assert_eq!(pol.check_suite::<CtaiSovereignMaxFrodo>(1, true), Ok(()));
        assert_eq!(pol.check_suite::<CtaiSovereignMaxHqc>(1, true), Ok(()));
        assert_eq!(
            pol.check_suite::<CtaiSovereignBalanced>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            pol.check_suite::<Cnsa2Strict>(1, false),
            Err(CtaiError::PolicyViolation)
        );
    }

    #[test]
    fn granular_policy_fields_enforce_each_dimension_independently() {
        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
        let base = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);

        // 1. min_pq_kem_families = 2 rejects 0x0102 (1 PQ KEM family) while accepting 0x0101 (2)
        let kem_fam_pol = base.with_min_pq_kem_families(2);
        assert_eq!(
            kem_fam_pol.check_suite::<CtaiSovereignMaxFrodo>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            kem_fam_pol.check_suite::<CtaiSovereignMaxHqc>(1, false),
            Ok(())
        );

        // 2. require_unstructured_or_non_lattice_pq = true rejects 0x0201/0x0301 while accepting 0x0102
        let unstruct_pol = base
            .with_require_unstructured_or_non_lattice_pq(true)
            .with_min_nist_security_category(3);
        assert_eq!(
            unstruct_pol.check_suite::<CtaiInteropXWing>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            unstruct_pol.check_suite::<Cnsa2Strict>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            unstruct_pol.check_suite::<CtaiSovereignMaxFrodo>(1, false),
            Ok(())
        );

        // 3. min_pq_sig_families = 2 rejects 0x0103 (1 PQ sig + Ed25519) even when MRAE is not required
        let sig_fam_pol = base.with_min_pq_sig_families(2);
        assert_eq!(
            sig_fam_pol.check_suite::<CtaiSovereignBalanced>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            sig_fam_pol.check_suite::<CtaiSovereignMaxFrodo>(1, false),
            Ok(())
        );

        // 4. min_nist_security_category = 5 rejects Cat-3 0x0201 even when MRAE/CMT4 match
        let cat5_pol = MinimumPolicy::interop_xwing(1, &exp).with_min_nist_security_category(5);
        assert_eq!(
            cat5_pol.check_suite::<CtaiInteropXWing>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            cat5_pol.check_suite::<CtaiSovereignMaxFrodo>(1, false),
            Ok(())
        );
    }

    #[test]
    fn cnsa2_strict_always_forbids_multi_recipient_even_under_opt_in_policy() {
        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
        let pol = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);
        assert_eq!(pol.check_suite::<Cnsa2Strict>(1, false), Ok(()));
        assert_eq!(
            pol.check_suite::<Cnsa2Strict>(1, true),
            Err(CtaiError::PolicyViolation)
        );
    }

    #[test]
    fn expired_key_epoch_is_rejected() {
        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
        let pol = MinimumPolicy::sovereign_max(10, &exp);
        assert_eq!(
            pol.check_suite::<CtaiSovereignMaxHqc>(9, false),
            Err(CtaiError::KeyEpochExpired)
        );
        assert_eq!(pol.check_suite::<CtaiSovereignMaxHqc>(10, false), Ok(()));
    }

    #[test]
    fn unknown_wire_ids_fail_closed() {
        assert_eq!(SuiteId::from_u16(0x9999), Err(CtaiError::MalformedHeader));
        assert_eq!(AlgId::from_u16(0xFFFF), Err(CtaiError::MalformedHeader));
        assert_eq!(SuiteId::from_u16(0x0101), Ok(SuiteId::CtaiSovereignMaxHqc));
    }

    #[test]
    fn turbo_and_stream_suites_policy_enforcement() {
        assert_eq!(
            SuiteId::from_u16(0x0112),
            Ok(SuiteId::CtaiSovereignTurboMrae)
        );
        assert_eq!(
            SuiteId::from_u16(0x0113),
            Ok(SuiteId::CtaiSovereignTurboSwMrae)
        );
        assert_eq!(
            SuiteId::from_u16(0x0114),
            Ok(SuiteId::CtaiSovereignStreamAegis)
        );

        const {
            assert!(CtaiSovereignTurboMrae::IS_MRAE);
            assert!(CtaiSovereignTurboSwMrae::IS_MRAE);
            assert!(!CtaiSovereignStreamAegis::IS_MRAE);
        }
        assert_eq!(CtaiSovereignTurboMrae::CMT4_BITS, 384);
        assert_eq!(CtaiSovereignTurboSwMrae::CMT4_BITS, 384);
        assert_eq!(CtaiSovereignStreamAegis::CMT4_BITS, 384);
        assert_eq!(CtaiSovereignTurboMrae::AEAD_NONCE_BYTES, 12);
        assert_eq!(CtaiSovereignTurboSwMrae::AEAD_NONCE_BYTES, 24);
        assert_eq!(CtaiSovereignStreamAegis::AEAD_NONCE_BYTES, 32);
        assert_eq!(CtaiSovereignTurboMrae::WIRE_TAG_BYTES, 64);
        assert_eq!(CtaiSovereignTurboSwMrae::WIRE_TAG_BYTES, 72);
        assert_eq!(CtaiSovereignStreamAegis::WIRE_TAG_BYTES, 48);

        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();

        // sovereign_max accepts 0x0112 & 0x0113 (MRAE) and rejects 0x0114 (non-MRAE)
        let sov_max = MinimumPolicy::sovereign_max(1, &exp);
        assert_eq!(
            sov_max.check_suite::<CtaiSovereignTurboMrae>(1, true),
            Ok(())
        );
        assert_eq!(
            sov_max.check_suite::<CtaiSovereignTurboSwMrae>(1, true),
            Ok(())
        );
        assert_eq!(
            sov_max.check_suite::<CtaiSovereignStreamAegis>(1, false),
            Err(CtaiError::PolicyViolation)
        );

        // sovereign_max_non_lattice rejects 0x0112/0x0113/0x0114 (single PQ KEM family)
        let non_lat = MinimumPolicy::sovereign_max_non_lattice(1, &exp);
        assert_eq!(
            non_lat.check_suite::<CtaiSovereignTurboMrae>(1, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            non_lat.check_suite::<CtaiSovereignTurboSwMrae>(1, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            non_lat.check_suite::<CtaiSovereignStreamAegis>(1, false),
            Err(CtaiError::PolicyViolation)
        );

        // sovereign_stream_hft permits 0x0114 alongside MRAE Cat-5 Dual-PQC suites,
        // while still rejecting 0x0103 (single PQ sig), 0x0201 (Cat-3), 0x0301 (no CMT-4),
        // and enforcing min_key_epoch.
        let hft = MinimumPolicy::sovereign_stream_hft(5, &exp);
        assert_eq!(hft.check_suite::<CtaiSovereignStreamAegis>(5, true), Ok(()));
        assert_eq!(hft.check_suite::<CtaiSovereignTurboMrae>(5, true), Ok(()));
        assert_eq!(hft.check_suite::<CtaiSovereignTurboSwMrae>(5, true), Ok(()));
        assert_eq!(hft.check_suite::<CtaiSovereignMaxFrodo>(5, true), Ok(()));
        assert_eq!(hft.check_suite::<CtaiSovereignMaxHqc>(5, true), Ok(()));
        assert_eq!(
            hft.check_suite::<CtaiSovereignStreamAegis>(4, false),
            Err(CtaiError::KeyEpochExpired)
        );
        assert_eq!(
            hft.check_suite::<CtaiSovereignBalanced>(5, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            hft.check_suite::<CtaiInteropXWing>(5, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            hft.check_suite::<Cnsa2Strict>(5, false),
            Err(CtaiError::PolicyViolation)
        );

        // Explicit HFT AEGIS-256 opt-in: every other preset MUST reject 0x0114, including
        // cnsa2_strict_opt_in (despite require_mrae == false and require_cmt4_min_bits == 0)
        // and interop_xwing.
        assert_eq!(
            MinimumPolicy::cnsa2_strict_opt_in(1, &exp)
                .check_suite::<CtaiSovereignStreamAegis>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            MinimumPolicy::interop_xwing(1, &exp).check_suite::<CtaiSovereignStreamAegis>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            MinimumPolicy::sovereign_max(1, &exp).check_suite::<CtaiSovereignStreamAegis>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            MinimumPolicy::sovereign_max_non_lattice(1, &exp)
                .check_suite::<CtaiSovereignStreamAegis>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        let relaxed_no_opt_in = MinimumPolicy::sovereign_max(1, &exp)
            .with_require_mrae(false)
            .with_allow_hft_stream_aegis(false);
        assert_eq!(
            relaxed_no_opt_in.check_suite::<CtaiSovereignStreamAegis>(1, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            MinimumPolicy::sovereign_stream_hft(1, &exp)
                .check_suite::<CtaiSovereignStreamAegis>(1, true),
            Ok(())
        );
    }

    #[cfg(feature = "legacy-mceliece-hybrid-only")]
    #[test]
    fn mceliece_archive_suite_requires_512bit_cmt4_and_hybrid_bundle() {
        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
        let pol = MinimumPolicy::sovereign_max(1, &exp);
        let non_lat = MinimumPolicy::sovereign_max_non_lattice(1, &exp);
        assert_eq!(
            SuiteId::from_u16(0x0F01),
            Ok(SuiteId::CtaiArchiveMcElieceHybrid)
        );
        assert_eq!(CtaiArchiveMcElieceHybrid::CMT4_BITS, 512);
        assert_eq!(CtaiArchiveMcElieceHybrid::KEM_ALGS.len(), 3);
        assert_eq!(
            pol.check_suite::<CtaiArchiveMcElieceHybrid>(1, true),
            Ok(())
        );
        assert_eq!(
            non_lat.check_suite::<CtaiArchiveMcElieceHybrid>(1, true),
            Ok(())
        );
    }

    fn assert_v1_profile_suite<S: V1ProfileSuite>() {}

    #[test]
    fn production_v1_allowlist_profiles_and_capability_tokens() {
        assert_eq!(PRODUCTION_PROFILE_V1_ID, "ctqc.prod.v1");
        assert_v1_profile_suite::<CtaiSovereignMaxFrodo>();
        assert_v1_profile_suite::<CtaiInteropXWing>();

        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();

        // Legacy predicate-only presets preserve existing behavior (gated by ExperimentalSuiteAccess)
        for legacy in [
            MinimumPolicy::sovereign_max(1, &exp),
            MinimumPolicy::sovereign_max_non_lattice(1, &exp),
            MinimumPolicy::interop_xwing(1, &exp),
            MinimumPolicy::sovereign_stream_hft(1, &exp),
            MinimumPolicy::cnsa2_strict_opt_in(1, &exp),
        ] {
            assert_eq!(legacy.suite_allowlist(), SuiteAllowlist::PredicateOnly);
            assert!(!legacy.is_production_v1_only());
        }

        // 1. production_v1_sovereign accepts ONLY 0x0102
        let v1_sov = MinimumPolicy::production_v1_sovereign(2);
        assert_eq!(
            v1_sov.suite_allowlist(),
            SuiteAllowlist::ProductionV1Sovereign
        );
        assert!(v1_sov.is_production_v1_only());
        assert_eq!(v1_sov.check_suite::<CtaiSovereignMaxFrodo>(2, true), Ok(()));
        assert_eq!(
            v1_sov.check_suite::<CtaiSovereignMaxFrodo>(1, false),
            Err(CtaiError::KeyEpochExpired)
        );
        assert_eq!(
            v1_sov.check_suite::<CtaiSovereignTurboMrae>(2, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_sov.check_suite::<CtaiSovereignTurboSwMrae>(2, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_sov.check_suite::<CtaiSovereignStreamAegis>(2, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_sov.check_suite::<CtaiSovereignMaxHqc>(2, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_sov.check_suite::<CtaiSovereignBalanced>(2, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_sov.check_suite::<CtaiInteropXWing>(2, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_sov.check_suite::<Cnsa2Strict>(2, false),
            Err(CtaiError::PolicyViolation)
        );

        // 2. production_v1_compact accepts ONLY 0x0201
        let v1_compact = MinimumPolicy::production_v1_compact(2);
        assert_eq!(
            v1_compact.suite_allowlist(),
            SuiteAllowlist::ProductionV1Compact
        );
        assert!(v1_compact.is_production_v1_only());
        assert_eq!(v1_compact.check_suite::<CtaiInteropXWing>(2, true), Ok(()));
        assert_eq!(
            v1_compact.check_suite::<CtaiInteropXWing>(1, false),
            Err(CtaiError::KeyEpochExpired)
        );
        assert_eq!(
            v1_compact.check_suite::<CtaiSovereignMaxFrodo>(2, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_compact.check_suite::<CtaiSovereignMaxHqc>(2, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_compact.check_suite::<CtaiSovereignBalanced>(2, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_compact.check_suite::<CtaiSovereignTurboMrae>(2, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_compact.check_suite::<CtaiSovereignTurboSwMrae>(2, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_compact.check_suite::<CtaiSovereignStreamAegis>(2, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_compact.check_suite::<Cnsa2Strict>(2, false),
            Err(CtaiError::PolicyViolation)
        );

        // 3. production_v1_any accepts ONLY 0x0102 and 0x0201
        let v1_any = MinimumPolicy::production_v1_any(2);
        assert_eq!(v1_any.suite_allowlist(), SuiteAllowlist::ProductionV1Any);
        assert!(v1_any.is_production_v1_only());
        assert_eq!(v1_any.check_suite::<CtaiSovereignMaxFrodo>(2, true), Ok(()));
        assert_eq!(v1_any.check_suite::<CtaiInteropXWing>(2, true), Ok(()));
        assert_eq!(
            v1_any.check_suite::<CtaiSovereignMaxHqc>(2, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_any.check_suite::<CtaiSovereignBalanced>(2, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_any.check_suite::<CtaiSovereignTurboMrae>(2, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_any.check_suite::<CtaiSovereignTurboSwMrae>(2, true),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_any.check_suite::<CtaiSovereignStreamAegis>(2, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_any.check_suite::<Cnsa2Strict>(2, false),
            Err(CtaiError::PolicyViolation)
        );

        #[cfg(feature = "legacy-mceliece-hybrid-only")]
        {
            assert_eq!(
                v1_sov.check_suite::<CtaiArchiveMcElieceHybrid>(2, true),
                Err(CtaiError::PolicyViolation)
            );
            assert_eq!(
                v1_compact.check_suite::<CtaiArchiveMcElieceHybrid>(2, true),
                Err(CtaiError::PolicyViolation)
            );
            assert_eq!(
                v1_any.check_suite::<CtaiArchiveMcElieceHybrid>(2, true),
                Err(CtaiError::PolicyViolation)
            );
        }

        // 4. Zero-sized audit capability tokens
        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
        let raw = RawSeedExportAccess::acknowledge_cleartext_secret_export();
        let arc = ArchiveReadCapability::acknowledge_historical_archive_read();
        assert_eq!(core::mem::size_of_val(&exp), 0);
        assert_eq!(core::mem::size_of_val(&raw), 0);
        assert_eq!(core::mem::size_of_val(&arc), 0);
        assert_eq!(exp, ExperimentalSuiteAccess::acknowledge_non_v1_profile());
        assert_eq!(
            raw,
            RawSeedExportAccess::acknowledge_cleartext_secret_export()
        );
        assert_eq!(
            arc,
            ArchiveReadCapability::acknowledge_historical_archive_read()
        );
    }

    #[test]
    fn with_builders_preserve_sealed_suite_allowlist_and_tokens_gate_non_v1_presets() {
        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();

        let v1_sov = MinimumPolicy::production_v1_sovereign(1)
            .with_min_key_epoch(5)
            .with_require_sender_signature(true)
            .with_max_envelope_bytes(1024)
            .with_max_stream_bytes(2048)
            .with_min_pq_kem_families(1)
            .with_require_unstructured_or_non_lattice_pq(false)
            .with_min_pq_sig_families(1)
            .with_min_nist_security_category(3)
            .with_require_cmt4_min_bits(0)
            .with_require_mrae(false)
            .with_allow_hft_stream_aegis(true);

        // Even with every predicate relaxed, sealed allowlist still permits ONLY 0x0102
        assert_eq!(
            v1_sov.suite_allowlist(),
            SuiteAllowlist::ProductionV1Sovereign
        );
        assert!(v1_sov.is_production_v1_only());
        assert_eq!(v1_sov.min_key_epoch, 5);
        assert!(v1_sov.require_sender_signature);
        assert_eq!(v1_sov.max_envelope_bytes, 1024);
        assert_eq!(v1_sov.max_stream_bytes, 2048);
        assert_eq!(v1_sov.check_suite::<CtaiSovereignMaxFrodo>(5, true), Ok(()));
        assert_eq!(
            v1_sov.check_suite::<CtaiSovereignStreamAegis>(5, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_sov.check_suite::<CtaiInteropXWing>(5, false),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            v1_sov.check_suite::<Cnsa2Strict>(5, false),
            Err(CtaiError::PolicyViolation)
        );

        let v1_compact =
            MinimumPolicy::production_v1_compact(3).with_require_sender_signature(true);
        assert_eq!(
            v1_compact.suite_allowlist(),
            SuiteAllowlist::ProductionV1Compact
        );
        assert_eq!(
            v1_compact.check_suite::<CtaiSovereignMaxFrodo>(3, false),
            Err(CtaiError::PolicyViolation)
        );

        // All 5 non-v1 / PredicateOnly constructors require &ExperimentalSuiteAccess
        let presets = [
            MinimumPolicy::sovereign_max(1, &exp),
            MinimumPolicy::sovereign_max_non_lattice(1, &exp),
            MinimumPolicy::interop_xwing(1, &exp),
            MinimumPolicy::sovereign_stream_hft(1, &exp),
            MinimumPolicy::cnsa2_strict_opt_in(1, &exp),
        ];
        for pol in presets {
            assert_eq!(pol.suite_allowlist(), SuiteAllowlist::PredicateOnly);
            assert!(!pol.is_production_v1_only());
        }
    }
}
