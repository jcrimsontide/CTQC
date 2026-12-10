#!/usr/bin/env python3
"""Offline verifiable CTQC release bundle checker and dogfooded 0x03 Dual-PQC signer.

Zero external Python dependencies (Python 3.9+ stdlib + bindings/python/ctqc).

Verifies a CTQC release directory offline:
  1. Checks `SHA256SUMS` against every listed artifact (rejecting path traversal,
     duplicates, missing files, or single-byte mismatches).
  2. Verifies that `ctqc-v1-sbom-cbom-cdxa.cdx.json` and `release-inventory-v1.json`
     are explicitly covered by `SHA256SUMS` and pass structural & cross-document
     integrity checks (CycloneDX 1.7 + CBOM + CDXA + matching Cargo.lock digest & version).
  3. Verifies the dogfooded CTQC `0x03 Signed` detached Dual-PQC (`0x0102`
     `ML-DSA-87 + SLH-DSA-SHAKE-256f`) signature over `SHA256SUMS` using
     `ctqc.verify_signed_fault_hardened`, strictly enforcing
     `Policy.production_v1_sovereign(min_key_epoch=...)` and canonical `CTAI-CTX-v1`
     release-signing context.

Usage:
  # Offline self-test (proves valid bundle PASS + tamper/key/context/epoch FAIL CLOSED)
  PYTHONPATH=bindings/python python3 ci/ctqc_verify_release.py --self-test

  # Verify an offline release directory using an independently provisioned trust anchor
  # (and/or pinned --expected-vk-sha256 digest; also verify Sigstore OIDC identity via
  # `sigstore verify identity --bundle dist/release/SHA256SUMS.sigstore.json ... dist/release/SHA256SUMS`)
  PYTHONPATH=bindings/python python3 ci/ctqc_verify_release.py \\
      --release-dir dist/release \\
      --vk /trusted/ctqc-release-signing-vk.bin \\
      --expected-vk-sha256 <64-hex-sha256> \\
      --tag v0.2.0-alpha.1 \\
      --min-key-epoch 1

  # Sign SHA256SUMS in CI release workflow (reads 64-byte hex seed from env var
  # and mandatorily post-verifies the detached signature against --vk + --expected-vk-sha256)
  CTQC_RELEASE_SIGNING_SEED_HEX=... PYTHONPATH=bindings/python \\
      python3 ci/ctqc_verify_release.py --sign \\
      --release-dir dist/release \\
      --vk dist/release/ctqc-release-signing-vk.bin \\
      --expected-vk-sha256 <64-hex-sha256> \\
      --tag v0.2.0-alpha.1 \\
      --signing-epoch 1
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import io
import json
import os
import re
import sys
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
PYTHON_BINDINGS_DIR = REPO_ROOT / "bindings" / "python"
if str(PYTHON_BINDINGS_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_BINDINGS_DIR))

import ctqc  # noqa: E402

SHA256SUMS_NAME = "SHA256SUMS"
DETACHED_SIG_NAME = "SHA256SUMS.ctqc.sig"
CDX_FILENAME = "ctqc-v1-sbom-cbom-cdxa.cdx.json"
INVENTORY_FILENAME = "release-inventory-v1.json"
OSCAL_FILENAME = "ctqc-v1-oscal-assessment.json"

ALLOWED_UNLISTED_METADATA_FILES = frozenset(
    {
        SHA256SUMS_NAME,
        DETACHED_SIG_NAME,
        "SHA256SUMS.sigstore.json",
        "SHA256SUMS.sig",
        "SHA256SUMS.crt",
        "ctqc-release-signing-vk.bin",
    }
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class ReleaseVerificationError(Exception):
    """Raised whenever any release integrity, schema, or cryptographic check fails."""


def build_release_signing_context(release_tag: str) -> ctqc.ExpectedContext:
    """Build canonical CTAI-CTX-v1 AAD binding the release tag and profile."""
    if not release_tag or not release_tag.strip():
        raise ReleaseVerificationError("release_tag must be a non-empty string")
    return ctqc.ExpectedContext.standard_object_v1(
        {
            "tenant": "crimsontide-ctqc",
            "application": "ctqc-release-signing",
            "purpose": "release-sha256sums-detached-signature",
            "record_type": "SHA256SUMS",
            "object_id": release_tag.strip(),
            "policy_version": "ctqc.prod.v1",
        }
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def load_and_validate_vk(
    vk_path: Path,
    release_dir: Path,
    *,
    expected_vk_sha256: Optional[str] = None,
    allow_in_bundle_vk: bool = False,
) -> bytes:
    """Load verifying key bytes while enforcing independent trust-anchor provenance.

    Fails closed if:
      - `vk_path` is missing, non-regular, or a symlink.
      - `expected_vk_sha256` is supplied and malformed or does not match the exact SHA-256
        of `vk_path` bytes.
      - `vk_path` resolves inside `release_dir` and neither `expected_vk_sha256` nor
        `allow_in_bundle_vk` was explicitly provided.
    """
    if vk_path.is_symlink() or not vk_path.is_file():
        raise ReleaseVerificationError(
            f"Verifying key file is missing, non-regular, or a symlink: {vk_path}"
        )

    expected_pin: Optional[str] = None
    if expected_vk_sha256 is not None:
        expected_pin = expected_vk_sha256.strip().lower()
        if not HEX64_RE.fullmatch(expected_pin):
            raise ReleaseVerificationError(
                f"--expected-vk-sha256 must be a 64-character hex SHA-256 digest "
                f"(got {expected_vk_sha256!r})"
            )

    release_root_resolved = release_dir.resolve()
    vk_resolved = vk_path.resolve()
    try:
        vk_resolved.relative_to(release_root_resolved)
        vk_inside_bundle = True
    except ValueError:
        vk_inside_bundle = False

    if vk_inside_bundle and expected_pin is None and not allow_in_bundle_vk:
        raise ReleaseVerificationError(
            f"Refusing unpinned verifying key inside untrusted release directory ({vk_path}): "
            "--vk MUST be independently provisioned outside --release-dir or pinned via "
            "--expected-vk-sha256 <64-hex> (use --allow-in-bundle-vk ONLY for internal "
            "consistency checks or self-tests)"
        )

    vk_bytes = vk_path.read_bytes()
    if expected_pin is not None:
        actual_sha256 = hashlib.sha256(vk_bytes).hexdigest()
        if not hmac.compare_digest(actual_sha256, expected_pin):
            raise ReleaseVerificationError(
                f"Verifying key SHA-256 mismatch for {vk_path}: "
                f"expected {expected_pin}, got {actual_sha256}"
            )
    return vk_bytes


def parse_sha256sums(raw_text: str) -> List[Tuple[str, str]]:
    """Strictly parse GNU sha256sum manifest lines `<hex64>  <relpath>`."""
    entries: List[Tuple[str, str]] = []
    seen_paths: set[str] = set()
    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.strip("\r\n")
        if not line:
            continue
        match = re.match(r"^([0-9a-fA-F]{64}) [ *](.+)$", line)
        if not match:
            raise ReleaseVerificationError(
                f"Malformed SHA256SUMS entry at line {lineno}: {line!r}"
            )
        digest = match.group(1).lower()
        rel_str = match.group(2)
        if not HEX64_RE.fullmatch(digest):
            raise ReleaseVerificationError(f"Invalid SHA-256 hex digest at line {lineno}")

        # Reject NULs, surrounding whitespace, absolute paths, backslashes, drive prefixes,
        # parent traversal, `./` prefixes, duplicate slashes, or any non-canonical POSIX path.
        if (
            "\x00" in rel_str
            or rel_str != rel_str.strip()
            or rel_str.startswith("/")
            or rel_str.startswith("\\")
            or "\\" in rel_str
            or ":" in rel_str
        ):
            raise ReleaseVerificationError(
                f"Unsafe path in SHA256SUMS at line {lineno}: {rel_str!r}"
            )
        raw_segments = rel_str.split("/")
        if not raw_segments or any(seg in ("", ".", "..") for seg in raw_segments):
            raise ReleaseVerificationError(
                f"Path traversal or non-canonical path in SHA256SUMS at line {lineno}: {rel_str!r}"
            )
        canonical = PurePosixPath(rel_str).as_posix()
        if canonical != rel_str:
            raise ReleaseVerificationError(
                f"Non-canonical path in SHA256SUMS at line {lineno}: {rel_str!r} (expected {canonical!r})"
            )
        if canonical in seen_paths:
            raise ReleaseVerificationError(
                f"Duplicate path in SHA256SUMS at line {lineno}: {canonical!r}"
            )
        seen_paths.add(canonical)
        entries.append((digest, canonical))

    if not entries:
        raise ReleaseVerificationError("SHA256SUMS manifest contains zero entries")
    return entries


def _check_no_symlink_components(release_dir: Path, rel_posix: str) -> None:
    """Reject any symlink along `release_dir` down to `release_dir / rel_posix`."""
    cur = release_dir
    if cur.is_symlink():
        raise ReleaseVerificationError(f"Release directory itself must not be a symlink: {release_dir}")
    for part in PurePosixPath(rel_posix).parts:
        cur = cur / part
        if cur.is_symlink():
            raise ReleaseVerificationError(
                f"Symlink forbidden in release bundle path: {rel_posix!r}"
            )


def _check_release_dir_completeness_and_symlinks(
    release_dir: Path,
    covered_paths: set[str],
) -> None:
    """Walk release_dir without following symlinks; reject symlinks and any unlisted extra files."""
    if release_dir.is_symlink():
        raise ReleaseVerificationError(f"Release directory itself must not be a symlink: {release_dir}")

    def _walk(cur_dir: Path) -> int:
        covered_in_subtree = 0
        with os.scandir(cur_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            entry_path = Path(entry.path)
            rel_posix = entry_path.relative_to(release_dir).as_posix()
            if entry.is_symlink() or entry_path.is_symlink():
                raise ReleaseVerificationError(
                    f"Symlink forbidden in release directory: {rel_posix!r}"
                )
            if entry.is_dir(follow_symlinks=False):
                sub_count = _walk(entry_path)
                if sub_count == 0:
                    raise ReleaseVerificationError(
                        f"Unexpected empty or unlisted directory in release bundle: {rel_posix!r}"
                    )
                covered_in_subtree += sub_count
            elif entry.is_file(follow_symlinks=False):
                if rel_posix in covered_paths:
                    covered_in_subtree += 1
                elif rel_posix in ALLOWED_UNLISTED_METADATA_FILES:
                    continue
                else:
                    raise ReleaseVerificationError(
                        f"Unlisted extra unsigned file in release directory "
                        f"(not covered by {SHA256SUMS_NAME}): {rel_posix!r}"
                    )
            else:
                raise ReleaseVerificationError(
                    f"Non-regular file forbidden in release directory: {rel_posix!r}"
                )
        return covered_in_subtree

    _walk(release_dir)


def _verify_cdx_and_inventory_integrity(
    release_dir: Path,
    covered_paths: set[str],
    *,
    allow_missing_oscal: bool = False,
) -> Dict[str, Any]:
    """Validate structural and cross-document integrity of CBOM/CDXA and release inventory."""
    cdx_path = release_dir / CDX_FILENAME
    inv_path = release_dir / INVENTORY_FILENAME

    if CDX_FILENAME not in covered_paths:
        raise ReleaseVerificationError(
            f"{CDX_FILENAME} is not covered by {SHA256SUMS_NAME}"
        )
    if INVENTORY_FILENAME not in covered_paths:
        raise ReleaseVerificationError(
            f"{INVENTORY_FILENAME} is not covered by {SHA256SUMS_NAME}"
        )
    if not cdx_path.is_file():
        raise ReleaseVerificationError(f"Missing required bundle file: {cdx_path}")
    if not inv_path.is_file():
        raise ReleaseVerificationError(f"Missing required bundle file: {inv_path}")

    try:
        cdx = json.loads(cdx_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ReleaseVerificationError(f"Invalid JSON in {CDX_FILENAME}: {exc}") from exc

    try:
        inv = json.loads(inv_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ReleaseVerificationError(f"Invalid JSON in {INVENTORY_FILENAME}: {exc}") from exc

    if cdx.get("bomFormat") != "CycloneDX" or cdx.get("specVersion") != "1.7":
        raise ReleaseVerificationError(
            f"{CDX_FILENAME} must be CycloneDX 1.7 "
            f"(got bomFormat={cdx.get('bomFormat')!r}, specVersion={cdx.get('specVersion')!r})"
        )

    components = cdx.get("components")
    if not isinstance(components, list) or not components:
        raise ReleaseVerificationError(f"{CDX_FILENAME} has missing or empty components list")

    crypto_assets = [c for c in components if c.get("type") == "cryptographic-asset"]
    if len(crypto_assets) < 17:
        raise ReleaseVerificationError(
            f"{CDX_FILENAME} must declare CBOM cryptographic-asset entries (found {len(crypto_assets)})"
        )

    declarations = cdx.get("declarations")
    if not isinstance(declarations, dict):
        raise ReleaseVerificationError(f"{CDX_FILENAME} missing CycloneDX 1.7 declarations (CDXA)")
    for req_decl in ("targets", "claims", "evidence", "affirmation", "attestations"):
        if not declarations.get(req_decl):
            raise ReleaseVerificationError(
                f"{CDX_FILENAME} declarations missing required field {req_decl!r}"
            )
    standards = cdx.get("definitions", {}).get("standards")
    if not isinstance(standards, list) or not standards:
        raise ReleaseVerificationError(f"{CDX_FILENAME} missing definitions.standards")

    if inv.get("profile_id") != "ctqc.prod.v1":
        raise ReleaseVerificationError(
            f"{INVENTORY_FILENAME} profile_id must be 'ctqc.prod.v1' (got {inv.get('profile_id')!r})"
        )

    inv_ws = inv.get("workspace", {})
    inv_version = str(inv_ws.get("version", ""))
    cdx_version = str(cdx.get("metadata", {}).get("component", {}).get("version", ""))
    if not inv_version or inv_version != cdx_version:
        raise ReleaseVerificationError(
            f"Version mismatch between {INVENTORY_FILENAME} ({inv_version!r}) "
            f"and {CDX_FILENAME} ({cdx_version!r})"
        )

    cdx_props = {
        p.get("name"): p.get("value")
        for p in cdx.get("metadata", {}).get("properties", [])
        if isinstance(p, dict)
    }
    inv_lock_sha = str(inv_ws.get("cargo_lock_lf_sha256", ""))
    cdx_lock_sha = str(cdx_props.get("ctqc:cargo_lock_lf_sha256", ""))
    if not inv_lock_sha or inv_lock_sha != cdx_lock_sha:
        raise ReleaseVerificationError(
            f"Cargo.lock SHA-256 mismatch between {INVENTORY_FILENAME} ({inv_lock_sha!r}) "
            f"and {CDX_FILENAME} ({cdx_lock_sha!r})"
        )

    # Mandatory OSCAL 1.1.3 structural check (fail-closed unless --allow-missing-oscal is set)
    oscal_path = release_dir / OSCAL_FILENAME
    oscal_findings_count = 0
    if not allow_missing_oscal:
        if OSCAL_FILENAME not in covered_paths:
            raise ReleaseVerificationError(
                f"Mandatory {OSCAL_FILENAME} is missing from {SHA256SUMS_NAME} "
                "(pass --allow-missing-oscal only for explicit opt-out)"
            )
        if oscal_path.is_symlink() or not oscal_path.is_file():
            raise ReleaseVerificationError(f"Missing mandatory bundle file: {oscal_path}")

    if oscal_path.is_file():
        if oscal_path.is_symlink():
            raise ReleaseVerificationError(f"Symlink forbidden for {OSCAL_FILENAME}")
        if OSCAL_FILENAME not in covered_paths:
            raise ReleaseVerificationError(
                f"{OSCAL_FILENAME} is present in bundle but NOT covered by {SHA256SUMS_NAME}"
            )
        try:
            oscal = json.loads(oscal_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ReleaseVerificationError(f"Invalid JSON in {OSCAL_FILENAME}: {exc}") from exc
        ar = oscal.get("assessment-results", {})
        if ar.get("metadata", {}).get("oscal-version") != "1.1.3":
            raise ReleaseVerificationError(f"{OSCAL_FILENAME} must declare oscal-version '1.1.3'")
        results = ar.get("results", [])
        if not results or not results[0].get("findings"):
            raise ReleaseVerificationError(f"{OSCAL_FILENAME} has no assessment findings")
        oscal_findings_count = len(results[0]["findings"])

    return {
        "version": inv_version,
        "cargo_lock_lf_sha256": inv_lock_sha,
        "cbom_crypto_asset_count": len(crypto_assets),
        "cdxa_claim_count": len(declarations["claims"]),
        "oscal_findings_count": oscal_findings_count,
    }


def verify_release_dir(
    release_dir: Path,
    sender_vk: bytes,
    release_tag: str,
    *,
    min_key_epoch: int = 1,
    sig_path: Optional[Path] = None,
    allow_missing_oscal: bool = False,
) -> Dict[str, Any]:
    """Verify an offline CTQC release bundle directory end-to-end (fail-closed)."""
    if release_dir.is_symlink():
        raise ReleaseVerificationError(f"Release directory must not be a symlink: {release_dir}")
    if not release_dir.is_dir():
        raise ReleaseVerificationError(f"Release directory does not exist: {release_dir}")

    sums_path = release_dir / SHA256SUMS_NAME
    if sums_path.is_symlink() or not sums_path.is_file():
        raise ReleaseVerificationError(f"Missing or invalid {SHA256SUMS_NAME} in {release_dir}")

    resolved_sig_path = sig_path if sig_path is not None else (release_dir / DETACHED_SIG_NAME)
    if resolved_sig_path.is_symlink() or not resolved_sig_path.is_file():
        raise ReleaseVerificationError(
            f"Missing or invalid detached CTQC signature file: {resolved_sig_path}"
        )

    sums_bytes = sums_path.read_bytes()
    sig_bytes = resolved_sig_path.read_bytes()

    # 1. Inspect header and verify dogfooded CTQC 0x03 detached Dual-PQC (0x0102) signature
    #    BEFORE trusting any manifest contents.
    try:
        hdr = ctqc.inspect_header(sig_bytes)
    except ctqc.CtaiError as exc:
        raise ReleaseVerificationError(
            f"Invalid CTQC signature header in {resolved_sig_path.name}: {exc}"
        ) from exc

    if hdr.suite_id != ctqc.Suite.SOVEREIGN_MAX_FRODO:
        raise ReleaseVerificationError(
            f"Release signature MUST use 0x0102 Sovereign Max Frodo (got {hdr.suite_id!r})"
        )
    if hdr.envelope_type != ctqc.EnvelopeType.SIGNED:
        raise ReleaseVerificationError(
            f"Release signature MUST be 0x03 Signed envelope (got {hdr.envelope_type!r})"
        )
    if (hdr.flags & ctqc.FLAG_DETACHED_SIG) == 0:
        raise ReleaseVerificationError("Release signature MUST be detached (FLAG_DETACHED_SIG)")

    policy = ctqc.Policy.production_v1_sovereign(min_key_epoch=min_key_epoch)
    ctx = build_release_signing_context(release_tag)

    try:
        recovered = ctqc.verify_signed_fault_hardened(
            suite_id=ctqc.Suite.SOVEREIGN_MAX_FRODO,
            sender_vk=sender_vk,
            envelope=sig_bytes,
            aad=ctx,
            policy=policy,
            detached_payload=sums_bytes,
        )
    except ctqc.CtaiError as exc:
        raise ReleaseVerificationError(
            f"CTQC 0x03 fault-hardened Dual-PQC signature verification FAILED: {exc}"
        ) from exc

    if recovered != b"":
        raise ReleaseVerificationError(
            "Expected empty payload return for detached 0x03 signature verification"
        )

    # 2. Parse SHA256SUMS and verify every single bundled artifact byte-for-byte
    try:
        sums_text = sums_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReleaseVerificationError(f"{SHA256SUMS_NAME} is not valid UTF-8: {exc}") from exc

    entries = parse_sha256sums(sums_text)
    release_root_resolved = release_dir.resolve()
    covered_paths: set[str] = set()
    for expected_sha, rel_str in entries:
        _check_no_symlink_components(release_dir, rel_str)
        raw_artifact = release_dir / rel_str
        if raw_artifact.is_symlink():
            raise ReleaseVerificationError(f"Symlink forbidden in SHA256SUMS target: {rel_str!r}")
        artifact_path = raw_artifact.resolve()
        try:
            artifact_path.relative_to(release_root_resolved)
        except ValueError as exc:
            raise ReleaseVerificationError(
                f"SHA256SUMS path escapes release directory: {rel_str!r}"
            ) from exc
        if not artifact_path.is_file():
            raise ReleaseVerificationError(f"Bundled artifact listed in SHA256SUMS is missing: {rel_str}")
        actual_sha = sha256_file(artifact_path)
        if actual_sha != expected_sha:
            raise ReleaseVerificationError(
                f"SHA-256 mismatch for {rel_str}: expected {expected_sha}, got {actual_sha}"
            )
        covered_paths.add(rel_str)

    # 2b. Enforce strict manifest completeness & reject any symlinks or unlisted extra files
    _check_release_dir_completeness_and_symlinks(release_dir, covered_paths)

    # 3. Verify CycloneDX 1.7 SBOM+CBOM+CDXA, mandatory OSCAL 1.1.3 & release-inventory-v1.json
    doc_summary = _verify_cdx_and_inventory_integrity(
        release_dir,
        covered_paths,
        allow_missing_oscal=allow_missing_oscal,
    )

    return {
        "release_tag": release_tag,
        "key_epoch": hdr.key_epoch,
        "suite_id": "0x0102",
        "artifacts_verified": len(entries),
        **doc_summary,
    }


def sign_release_sha256sums(
    release_dir: Path,
    release_tag: str,
    *,
    signing_epoch: int = 1,
    seed_hex_env: str = "CTQC_RELEASE_SIGNING_SEED_HEX",
    vk_path: Optional[Path] = None,
    expected_vk_sha256: Optional[str] = None,
    allow_missing_oscal: bool = False,
) -> Path:
    """Sign release_dir/SHA256SUMS with a detached 0x03 Dual-PQC (0x0102) signature.

    Fail-closed: requires a valid `--vk` VerifyingKey file and immediately verifies
    the produced detached signature + full bundle before returning.
    """
    if vk_path is None:
        raise ReleaseVerificationError(
            "--sign mode requires --vk <path> for mandatory post-sign verification (fail-closed)"
        )
    vk_bytes = load_and_validate_vk(
        vk_path,
        release_dir,
        expected_vk_sha256=expected_vk_sha256,
        allow_in_bundle_vk=True,
    )

    raw_hex = os.environ.get(seed_hex_env, "").strip()
    if not raw_hex:
        raise ReleaseVerificationError(
            f"Missing required signing seed environment variable: {seed_hex_env}"
        )
    try:
        seed_bytes = bytearray(bytes.fromhex(raw_hex))
    except ValueError as exc:
        raise ReleaseVerificationError(f"{seed_hex_env} is not valid hex: {exc}") from exc

    try:
        if len(seed_bytes) != ctqc.SEED_BYTES:
            raise ReleaseVerificationError(
                f"{seed_hex_env} must decode to exactly {ctqc.SEED_BYTES} bytes, got {len(seed_bytes)}"
            )
        if release_dir.is_symlink() or not release_dir.is_dir():
            raise ReleaseVerificationError(f"Invalid release directory: {release_dir}")
        sums_path = release_dir / SHA256SUMS_NAME
        if sums_path.is_symlink() or not sums_path.is_file():
            raise ReleaseVerificationError(f"Missing or invalid {SHA256SUMS_NAME} in {release_dir}")
        sums_bytes = sums_path.read_bytes()

        policy = ctqc.Policy.production_v1_sovereign(min_key_epoch=signing_epoch)
        ctx = build_release_signing_context(release_tag)

        with ctqc.prepare_sig_key(
            ctqc.Suite.SOVEREIGN_MAX_FRODO,
            seed_bytes,
            epoch=signing_epoch,
        ) as prepared:
            sig_bytes = ctqc.sign_prepared(
                sender_key=prepared,
                message=sums_bytes,
                aad=ctx.to_canonical_aad(),
                detached=True,
                policy=policy,
            )

        out_sig = release_dir / DETACHED_SIG_NAME
        out_sig.write_bytes(sig_bytes)

        verify_release_dir(
            release_dir,
            vk_bytes,
            release_tag,
            min_key_epoch=signing_epoch,
            sig_path=out_sig,
            allow_missing_oscal=allow_missing_oscal,
        )
        return out_sig
    finally:
        seed_bytes[:] = bytes(len(seed_bytes))


def _write_sha256sums(release_dir: Path, rel_paths: List[str]) -> Path:
    lines: List[str] = []
    for rel in sorted(rel_paths):
        digest = sha256_file(release_dir / rel)
        lines.append(f"{digest}  {rel}")
    sums_path = release_dir / SHA256SUMS_NAME
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return sums_path


def run_self_test() -> int:
    """Create a synthetic release bundle, sign it with 0x0102 0x03, and prove fail-closed tampering."""
    cdx_src = REPO_ROOT / "docs" / "assurance" / CDX_FILENAME
    oscal_src = REPO_ROOT / "docs" / "assurance" / OSCAL_FILENAME
    inv_src = REPO_ROOT / "docs" / INVENTORY_FILENAME
    for src in (cdx_src, oscal_src, inv_src):
        if not src.is_file():
            raise ReleaseVerificationError(
                f"Self-test requires generated assurance file: {src}. "
                "Run `python ci/generate_cbom_cdxa.py --write` first."
            )

    tag = "v0.2.0-alpha.1-selftest"
    with tempfile.TemporaryDirectory(prefix="ctqc-release-selftest-") as tmp:
        bundle_dir = Path(tmp)
        (bundle_dir / CDX_FILENAME).write_bytes(cdx_src.read_bytes())
        (bundle_dir / OSCAL_FILENAME).write_bytes(oscal_src.read_bytes())
        (bundle_dir / INVENTORY_FILENAME).write_bytes(inv_src.read_bytes())
        artifact_path = bundle_dir / "ctai_wasm.wasm"
        artifact_path.write_bytes(b"\x00asm\x01\x00\x00\x00CTQC-SYNTHETIC-RELEASE-ARTIFACT")

        _write_sha256sums(
            bundle_dir,
            [CDX_FILENAME, OSCAL_FILENAME, INVENTORY_FILENAME, artifact_path.name],
        )

        with ctqc.sig_keygen(ctqc.Suite.SOVEREIGN_MAX_FRODO, key_epoch=1) as release_signer, (
            ctqc.sig_keygen(ctqc.Suite.SOVEREIGN_MAX_FRODO, key_epoch=1)
        ) as wrong_signer:
            policy = ctqc.Policy.production_v1_sovereign(min_key_epoch=1)
            ctx = build_release_signing_context(tag)
            sums_bytes = (bundle_dir / SHA256SUMS_NAME).read_bytes()

            with ctqc.PreparedSigKey.from_keypair(release_signer) as prepared:
                sig_bytes = ctqc.sign_prepared(
                    sender_key=prepared,
                    message=sums_bytes,
                    aad=ctx.to_canonical_aad(),
                    detached=True,
                    policy=policy,
                )

            sig_path = bundle_dir / DETACHED_SIG_NAME
            sig_path.write_bytes(sig_bytes)

            # 1. Valid bundle MUST PASS
            summary = verify_release_dir(
                bundle_dir,
                release_signer.vk,
                tag,
                min_key_epoch=1,
            )
            assert summary["artifacts_verified"] == 4
            assert summary["suite_id"] == "0x0102"
            print(
                f"[self-test] 1/13 PASS: intact bundle verified "
                f"(artifacts={summary['artifacts_verified']}, "
                f"cbom_assets={summary['cbom_crypto_asset_count']}, "
                f"oscal_findings={summary['oscal_findings_count']}, "
                f"sig_bytes={len(sig_bytes)})."
            )

            # 2. Tamper 1 byte in a bundled artifact -> MUST FAIL CLOSED
            orig_artifact = artifact_path.read_bytes()
            tampered_artifact = bytearray(orig_artifact)
            tampered_artifact[-1] ^= 0x01
            artifact_path.write_bytes(bytes(tampered_artifact))
            try:
                verify_release_dir(bundle_dir, release_signer.vk, tag, min_key_epoch=1)
            except ReleaseVerificationError as exc:
                assert "SHA-256 mismatch" in str(exc), f"Unexpected error: {exc}"
                print(f"[self-test] 2/13 PASS: 1-byte artifact tamper rejected ({exc}).")
            else:
                raise AssertionError("1-byte artifact tamper was NOT rejected!")
            finally:
                artifact_path.write_bytes(orig_artifact)

            # 3. Tamper 1 byte in the 0x03 Dual-PQC signature -> MUST FAIL CLOSED
            tampered_sig = bytearray(sig_bytes)
            tampered_sig[-1] ^= 0x01
            sig_path.write_bytes(bytes(tampered_sig))
            try:
                verify_release_dir(bundle_dir, release_signer.vk, tag, min_key_epoch=1)
            except ReleaseVerificationError as exc:
                print(f"[self-test] 3/13 PASS: 1-byte signature tamper rejected ({exc}).")
            else:
                raise AssertionError("1-byte signature tamper was NOT rejected!")
            finally:
                sig_path.write_bytes(sig_bytes)

            # 4. Wrong signing key -> MUST FAIL CLOSED
            try:
                verify_release_dir(bundle_dir, wrong_signer.vk, tag, min_key_epoch=1)
            except ReleaseVerificationError as exc:
                print(f"[self-test] 4/13 PASS: wrong verifying key rejected ({exc}).")
            else:
                raise AssertionError("Wrong signing key was NOT rejected!")

            # 5. Wrong release tag (CTAI-CTX-v1 context swap) & expired epoch -> MUST FAIL CLOSED
            try:
                verify_release_dir(
                    bundle_dir,
                    release_signer.vk,
                    "v9.9.9-wrong-tag",
                    min_key_epoch=1,
                )
            except ReleaseVerificationError as exc:
                print(f"[self-test] 5/13 PASS: release-tag CTAI-CTX-v1 swap rejected ({exc}).")
            else:
                raise AssertionError("Wrong release tag CTAI-CTX-v1 context was NOT rejected!")

            try:
                verify_release_dir(bundle_dir, release_signer.vk, tag, min_key_epoch=2)
            except ReleaseVerificationError:
                pass
            else:
                raise AssertionError("Expired key epoch (epoch 1 < min_key_epoch 2) was NOT rejected!")

            # 6. Extra unsigned file dropped in release_dir -> MUST FAIL CLOSED
            rogue_file = bundle_dir / "unsigned_extra.bin"
            rogue_file.write_bytes(b"rogue-unlisted-payload")
            try:
                verify_release_dir(bundle_dir, release_signer.vk, tag, min_key_epoch=1)
            except ReleaseVerificationError as exc:
                assert "Unlisted extra unsigned file" in str(exc), f"Unexpected error: {exc}"
                print(f"[self-test] 6/13 PASS: extra unsigned file rejected ({exc}).")
            else:
                raise AssertionError("Extra unsigned file in release_dir was NOT rejected!")
            finally:
                rogue_file.unlink(missing_ok=True)

            # 7. Symlink inside release_dir -> MUST FAIL CLOSED
            symlink_target = bundle_dir / "symlinked_artifact.wasm"
            created_real_symlink = False
            try:
                os.symlink(artifact_path, symlink_target)
                created_real_symlink = True
            except OSError:
                created_real_symlink = False

            if created_real_symlink:
                try:
                    verify_release_dir(bundle_dir, release_signer.vk, tag, min_key_epoch=1)
                except ReleaseVerificationError as exc:
                    assert "Symlink forbidden" in str(exc), f"Unexpected error: {exc}"
                    print(f"[self-test] 7/13 PASS: real symlink rejected ({exc}).")
                else:
                    raise AssertionError("Real symlink in release_dir was NOT rejected!")
                finally:
                    symlink_target.unlink(missing_ok=True)
            else:
                orig_is_symlink = Path.is_symlink

                def _mock_is_symlink(self_path: Path) -> bool:
                    if self_path.name == artifact_path.name:
                        return True
                    return orig_is_symlink(self_path)

                with mock.patch.object(Path, "is_symlink", _mock_is_symlink):
                    try:
                        verify_release_dir(bundle_dir, release_signer.vk, tag, min_key_epoch=1)
                    except ReleaseVerificationError as exc:
                        assert "Symlink forbidden" in str(exc), f"Unexpected error: {exc}"
                        print(f"[self-test] 7/13 PASS: symlink rejected (mocked on unprivileged Windows: {exc}).")
                    else:
                        raise AssertionError("Mocked symlink in release_dir was NOT rejected!")

            # 8. Non-canonical `./file` & duplicate path in SHA256SUMS -> MUST FAIL CLOSED
            sample_hex = sha256_file(artifact_path)
            for bad_manifest in (
                f"{sample_hex}  ./{artifact_path.name}\n",
                f"{sample_hex}  {artifact_path.name}\n{sample_hex}  ./{artifact_path.name}\n",
            ):
                try:
                    parse_sha256sums(bad_manifest)
                except ReleaseVerificationError:
                    continue
                raise AssertionError(f"Non-canonical / duplicate manifest accepted: {bad_manifest!r}")
            print("[self-test] 8/13 PASS: non-canonical './' and duplicate SHA256SUMS paths rejected.")

            # 9. Missing mandatory OSCAL assessment -> MUST FAIL CLOSED by default
            with tempfile.TemporaryDirectory(prefix="ctqc-release-no-oscal-") as tmp_no_oscal:
                no_oscal_dir = Path(tmp_no_oscal)
                (no_oscal_dir / CDX_FILENAME).write_bytes(cdx_src.read_bytes())
                (no_oscal_dir / INVENTORY_FILENAME).write_bytes(inv_src.read_bytes())
                (no_oscal_dir / artifact_path.name).write_bytes(orig_artifact)
                _write_sha256sums(
                    no_oscal_dir,
                    [CDX_FILENAME, INVENTORY_FILENAME, artifact_path.name],
                )
                no_oscal_sums = (no_oscal_dir / SHA256SUMS_NAME).read_bytes()
                with ctqc.PreparedSigKey.from_keypair(release_signer) as prepared:
                    no_oscal_sig = ctqc.sign_prepared(
                        sender_key=prepared,
                        message=no_oscal_sums,
                        aad=ctx.to_canonical_aad(),
                        detached=True,
                        policy=policy,
                    )
                (no_oscal_dir / DETACHED_SIG_NAME).write_bytes(no_oscal_sig)
                try:
                    verify_release_dir(no_oscal_dir, release_signer.vk, tag, min_key_epoch=1)
                except ReleaseVerificationError as exc:
                    assert OSCAL_FILENAME in str(exc), f"Unexpected error: {exc}"
                    print(f"[self-test] 9/13 PASS: missing mandatory OSCAL rejected ({exc}).")
                else:
                    raise AssertionError("Bundle missing OSCAL was NOT rejected by default!")
                # Explicit opt-out allows verification when OSCAL is intentionally absent
                opt_summary = verify_release_dir(
                    no_oscal_dir,
                    release_signer.vk,
                    tag,
                    min_key_epoch=1,
                    allow_missing_oscal=True,
                )
                assert opt_summary["oscal_findings_count"] == 0

            # 10. --sign without --vk -> MUST FAIL CLOSED; --sign with --vk -> PASSES post-verify
            seed_env = "CTQC_SELFTEST_SIGNING_SEED_HEX"
            os.environ[seed_env] = bytes(release_signer.sk_seed).hex()
            try:
                try:
                    sign_release_sha256sums(
                        bundle_dir,
                        tag,
                        signing_epoch=1,
                        seed_hex_env=seed_env,
                        vk_path=None,
                    )
                except ReleaseVerificationError as exc:
                    assert "--vk" in str(exc), f"Unexpected error: {exc}"
                else:
                    raise AssertionError("--sign without --vk was NOT rejected!")

                vk_file = bundle_dir / "ctqc-release-signing-vk.bin"
                vk_file.write_bytes(release_signer.vk)
                signed_out = sign_release_sha256sums(
                    bundle_dir,
                    tag,
                    signing_epoch=1,
                    seed_hex_env=seed_env,
                    vk_path=vk_file,
                )
                assert signed_out.is_file()
                print("[self-test] 10/13 PASS: --sign fails closed without --vk and post-verifies with --vk.")

                # 11. In-bundle --vk without --expected-vk-sha256 or --allow-in-bundle-vk -> MUST FAIL CLOSED
                buf_err = io.StringIO()
                buf_out = io.StringIO()
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    rc_unpinned = main(
                        [
                            "--release-dir",
                            str(bundle_dir),
                            "--vk",
                            str(vk_file),
                            "--tag",
                            tag,
                            "--min-key-epoch",
                            "1",
                        ]
                    )
                assert rc_unpinned != 0, "In-bundle --vk without pin or --allow-in-bundle-vk was NOT rejected!"
                assert "--expected-vk-sha256" in buf_err.getvalue(), f"Unexpected error: {buf_err.getvalue()!r}"
                print("[self-test] 11/13 PASS: unpinned in-bundle --vk rejected fail-closed.")

                # 12. Wrong (or malformed) --expected-vk-sha256 -> MUST FAIL CLOSED
                exact_vk_sha256 = hashlib.sha256(release_signer.vk).hexdigest()
                wrong_first = "0" if exact_vk_sha256[0] != "0" else "1"
                wrong_vk_sha256 = wrong_first + exact_vk_sha256[1:]
                for bad_pin in (wrong_vk_sha256, "not-a-sha256"):
                    buf_err = io.StringIO()
                    buf_out = io.StringIO()
                    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                        rc_bad_pin = main(
                            [
                                "--release-dir",
                                str(bundle_dir),
                                "--vk",
                                str(vk_file),
                                "--expected-vk-sha256",
                                bad_pin,
                                "--tag",
                                tag,
                                "--min-key-epoch",
                                "1",
                            ]
                        )
                    assert rc_bad_pin != 0, f"Invalid --expected-vk-sha256 {bad_pin!r} was NOT rejected!"
                print("[self-test] 12/13 PASS: mismatched and malformed --expected-vk-sha256 rejected.")

                # 13. Exact matching --expected-vk-sha256 (and out-of-bundle --vk / --allow-in-bundle-vk) -> PASS
                buf_err = io.StringIO()
                buf_out = io.StringIO()
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    rc_pinned = main(
                        [
                            "--release-dir",
                            str(bundle_dir),
                            "--vk",
                            str(vk_file),
                            "--expected-vk-sha256",
                            exact_vk_sha256,
                            "--tag",
                            tag,
                            "--min-key-epoch",
                            "1",
                        ]
                    )
                assert rc_pinned == 0, f"Exact --expected-vk-sha256 failed: {buf_err.getvalue()}"

                with tempfile.TemporaryDirectory(prefix="ctqc-trusted-vk-") as tmp_vk_dir:
                    trusted_vk = Path(tmp_vk_dir) / "ctqc-release-signing-vk.bin"
                    trusted_vk.write_bytes(release_signer.vk)
                    buf_err = io.StringIO()
                    buf_out = io.StringIO()
                    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                        rc_external = main(
                            [
                                "--release-dir",
                                str(bundle_dir),
                                "--vk",
                                str(trusted_vk),
                                "--tag",
                                tag,
                                "--min-key-epoch",
                                "1",
                            ]
                        )
                    assert rc_external == 0, f"External trusted --vk failed: {buf_err.getvalue()}"

                buf_err = io.StringIO()
                buf_out = io.StringIO()
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    rc_optin = main(
                        [
                            "--release-dir",
                            str(bundle_dir),
                            "--vk",
                            str(vk_file),
                            "--allow-in-bundle-vk",
                            "--tag",
                            tag,
                            "--min-key-epoch",
                            "1",
                        ]
                    )
                assert rc_optin == 0, f"Explicit --allow-in-bundle-vk failed: {buf_err.getvalue()}"
                print(
                    "[self-test] 13/13 PASS: exact --expected-vk-sha256, external --vk, "
                    "and --allow-in-bundle-vk verified."
                )
            finally:
                os.environ.pop(seed_env, None)

    print("[ctqc_verify_release] SELF-TEST PASS (all 13 positive and fail-closed checks succeeded).")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline CTQC release bundle verifier (SHA256SUMS + CBOM/CDXA + 0x03 Dual-PQC)."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline synthetic release bundle + tamper fail-closed self-test.",
    )
    parser.add_argument(
        "--sign",
        action="store_true",
        help="Sign release-dir/SHA256SUMS with 0x03 Dual-PQC (0x0102) using CTQC_RELEASE_SIGNING_SEED_HEX.",
    )
    parser.add_argument("--release-dir", type=Path, help="Path to unpacked release bundle directory.")
    parser.add_argument(
        "--vk",
        type=Path,
        help=(
            "Path to independently provisioned CTQC 0x0102 release VerifyingKey file "
            "(if inside --release-dir, --expected-vk-sha256 is required unless --allow-in-bundle-vk is passed)."
        ),
    )
    parser.add_argument(
        "--expected-vk-sha256",
        type=str,
        default=None,
        help="Expected 64-hex SHA-256 digest of the --vk file bytes verified before signature verification.",
    )
    parser.add_argument(
        "--allow-in-bundle-vk",
        action="store_true",
        help="Explicit opt-in allowing an unpinned --vk inside --release-dir (internal consistency checks/self-tests ONLY).",
    )
    parser.add_argument("--sig", type=Path, help="Optional override path to detached signature file.")
    parser.add_argument("--tag", type=str, help="Release tag bound into canonical CTAI-CTX-v1 context.")
    parser.add_argument(
        "--min-key-epoch",
        type=int,
        default=1,
        help="Minimum accepted key_epoch under Policy.production_v1_sovereign (default: 1).",
    )
    parser.add_argument(
        "--signing-epoch",
        type=int,
        default=1,
        help="Key epoch for --sign mode (default: 1).",
    )
    parser.add_argument(
        "--allow-missing-oscal",
        action="store_true",
        help="Explicit opt-out allowing verification when ctqc-v1-oscal-assessment.json is absent.",
    )
    args = parser.parse_args(argv)

    try:
        if args.self_test:
            return run_self_test()

        if args.sign:
            if not args.release_dir or not args.tag or not args.vk:
                parser.error("--sign requires --release-dir, --tag, and --vk for mandatory post-sign verification")
            out_sig = sign_release_sha256sums(
                args.release_dir,
                args.tag,
                signing_epoch=args.signing_epoch,
                vk_path=args.vk,
                expected_vk_sha256=args.expected_vk_sha256,
                allow_missing_oscal=args.allow_missing_oscal,
            )
            print(f"[ctqc_verify_release] SIGNED & VERIFIED {out_sig} (suite=0x0102, tag={args.tag}).")
            return 0

        if not args.release_dir or not args.vk or not args.tag:
            parser.error("Verification requires --release-dir, --vk, and --tag (or pass --self-test)")

        vk_bytes = load_and_validate_vk(
            args.vk,
            args.release_dir,
            expected_vk_sha256=args.expected_vk_sha256,
            allow_in_bundle_vk=args.allow_in_bundle_vk,
        )
        summary = verify_release_dir(
            args.release_dir,
            vk_bytes,
            args.tag,
            min_key_epoch=args.min_key_epoch,
            sig_path=args.sig,
            allow_missing_oscal=args.allow_missing_oscal,
        )
        print(
            f"[ctqc_verify_release] VERIFY PASS: tag={summary['release_tag']} "
            f"version={summary['version']} suite={summary['suite_id']} "
            f"epoch={summary['key_epoch']} artifacts={summary['artifacts_verified']} "
            f"cbom_assets={summary['cbom_crypto_asset_count']}."
        )
        return 0
    except (ReleaseVerificationError, AssertionError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
