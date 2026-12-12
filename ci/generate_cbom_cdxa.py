#!/usr/bin/env python3
"""Deterministic CTQC v1.0 CBOM + CDXA (CycloneDX 1.7), OSCAL 1.1.3 & Claim Matrix Generator.

Zero external Python dependencies (Python 3.9+ stdlib only).

Reads and live-validates:
  - assurance/claims-v1.yaml          (GSN v3 machine-verifiable claim-to-evidence graph)
  - docs/release-inventory-v1.json    (locked v1.0 release inventory)
  - Cargo.toml                        (workspace version & metadata)
  - Cargo.lock                        (exact crate versions & SHA-256 checksums)
  - formal/*.pv                       (live LF-normalized SHA-256 verification)
  - Every `code_refs` file & symbol   (live existence & symbol check)

Emits deterministic, byte-reproducible artifacts (zero wall-clock timestamp drift):
  - docs/assurance/ctqc-v1-sbom-cbom-cdxa.cdx.json   (CycloneDX 1.7 SBOM + CBOM + CDXA)
  - docs/assurance/ctqc-v1-oscal-assessment.json     (NIST OSCAL 1.1.3 assessment-results)
  - docs/assurance/claim-to-evidence-matrix-v1.md    (Human-readable Claim-to-Evidence matrix)

Modes:
  --write    Run all live graph & lockfile validations and write all 3 artifacts.
  --verify   Run all live graph & lockfile validations, recompute all 3 artifacts
             in memory, and fail non-zero with a unified diff on any drift or mismatch.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.9 / 3.10 fallback
    tomllib = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent
CLAIMS_YAML_REL = Path("assurance/claims-v1.yaml")
INVENTORY_JSON_REL = Path("docs/release-inventory-v1.json")
CARGO_TOML_REL = Path("Cargo.toml")
CARGO_LOCK_REL = Path("Cargo.lock")

CDX_OUT_REL = Path("docs/assurance/ctqc-v1-sbom-cbom-cdxa.cdx.json")
OSCAL_OUT_REL = Path("docs/assurance/ctqc-v1-oscal-assessment.json")
MATRIX_OUT_REL = Path("docs/assurance/claim-to-evidence-matrix-v1.md")

CTQC_UUID_NAMESPACE = uuid.uuid5(
    uuid.NAMESPACE_DNS,
    "assurance.ctqc.crimsontide.ai",
)

ALLOWED_EVIDENCE_STATUSES = frozenset(
    {
        "verified_in_ci",
        "verified_locally_docker",
        "harness_ready_linux_ci_pending",
        "pending_external_audit",
    }
)


# ---------------------------------------------------------------------------
# Strict Zero-Dependency YAML 1.2 Block-Subset Parser (Python 3.9+ stdlib)
# ---------------------------------------------------------------------------


def _parse_yaml_scalar(raw: str, lineno: int) -> Any:
    text = raw.strip()
    if not text:
        return ""
    if text.startswith('"'):
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid double-quoted YAML scalar at line {lineno}: {exc}") from exc
    if text.startswith("'"):
        if len(text) < 2 or not text.endswith("'"):
            raise ValueError(f"Unterminated single-quoted YAML scalar at line {lineno}")
        return text[1:-1].replace("''", "'")
    # Strict YAML 1.2 JSON/core scalar rules: only lowercase true/false/null/~ and
    # canonical base-10 integers without leading zeros. Unquoted strings with leading
    # zeros (e.g. `0102`), hex (`0x0102`), capitalized `True`/`False`, or dotted
    # version/float-like tokens (`1.10`) remain strings without implicit coercion.
    if text == "true":
        return True
    if text == "false":
        return False
    if text in ("null", "~"):
        return None
    if re.fullmatch(r"0|-?[1-9][0-9]*", text):
        return int(text)
    if text.startswith("[") and text.endswith("]"):
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid flow list at line {lineno}: {exc}") from exc
    if text.startswith("{") and text.endswith("}"):
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid flow mapping at line {lineno}: {exc}") from exc
    return text


def _split_yaml_key_value(content: str, lineno: int) -> Tuple[str, Optional[str]]:
    """Split a YAML mapping entry `key: value` respecting quotes."""
    in_double = False
    in_single = False
    escaped = False
    for idx, ch in enumerate(content):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == ":":
            next_ch = content[idx + 1] if idx + 1 < len(content) else ""
            if next_ch == "" or next_ch == " ":
                key = content[:idx].strip()
                if not key:
                    raise ValueError(f"Empty YAML mapping key at line {lineno}")
                if (key.startswith('"') and key.endswith('"')) or (
                    key.startswith("'") and key.endswith("'")
                ):
                    key = str(_parse_yaml_scalar(key, lineno))
                rest = content[idx + 1 :].strip()
                return key, (rest if rest != "" else None)
    raise ValueError(f"Expected YAML key: value pair at line {lineno}: {content!r}")


def _strip_yaml_comment(line: str) -> str:
    in_double = False
    in_single = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip()
    return line.rstrip()


def parse_yaml_subset(text: str) -> Any:
    """Parse canonical 2-space indented single-document YAML 1.2 block documents using stdlib only."""
    tokens: List[Tuple[int, int, str]] = []
    seen_doc_start = False
    seen_doc_end = False
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise ValueError(f"Tab indentation is forbidden in YAML at line {lineno}")
        stripped = _strip_yaml_comment(raw_line)
        content_trim = stripped.strip()
        if not content_trim:
            continue
        if content_trim == "---":
            if tokens or seen_doc_start or seen_doc_end:
                raise ValueError(
                    f"Multi-document YAML separator '---' is forbidden at line {lineno}"
                )
            seen_doc_start = True
            continue
        if content_trim == "...":
            if seen_doc_end:
                raise ValueError(
                    f"Duplicate YAML document end marker '...' at line {lineno}"
                )
            seen_doc_end = True
            continue
        if seen_doc_end:
            raise ValueError(
                f"Unexpected YAML content after document end marker '...' at line {lineno}"
            )
        indent = len(stripped) - len(stripped.lstrip(" "))
        tokens.append((lineno, indent, stripped.lstrip(" ")))

    if not tokens:
        return {}

    def parse_block(idx: int, expected_indent: int) -> Tuple[Any, int]:
        lineno, indent, content = tokens[idx]
        if indent != expected_indent:
            raise ValueError(
                f"Unexpected indentation {indent} (expected {expected_indent}) at line {lineno}"
            )
        if content == "-" or content.startswith("- "):
            return parse_seq(idx, expected_indent)
        return parse_map(idx, expected_indent)

    def parse_seq(idx: int, seq_indent: int) -> Tuple[List[Any], int]:
        items: List[Any] = []
        while idx < len(tokens):
            lineno, indent, content = tokens[idx]
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise ValueError(f"Unexpected over-indent in YAML sequence at line {lineno}")
            if not (content == "-" or content.startswith("- ")):
                break

            rest = content[1:].strip() if len(content) > 1 else ""
            idx += 1
            if not rest:
                if idx < len(tokens) and tokens[idx][1] > seq_indent:
                    val, idx = parse_block(idx, tokens[idx][1])
                    items.append(val)
                else:
                    items.append(None)
                continue

            # Detect inline mapping start: `- key: value` or `- key:`
            has_mapping_colon = False
            try:
                if not (rest.startswith('"') or rest.startswith("'") or rest.startswith("[") or rest.startswith("{")):
                    _split_yaml_key_value(rest, lineno)
                    has_mapping_colon = True
            except ValueError:
                has_mapping_colon = False

            if has_mapping_colon:
                key, val_str = _split_yaml_key_value(rest, lineno)
                entry_indent = seq_indent + 2
                mapping: Dict[str, Any] = {}
                if val_str is not None:
                    mapping[key] = _parse_yaml_scalar(val_str, lineno)
                else:
                    if idx < len(tokens) and tokens[idx][1] > entry_indent:
                        mapping[key], idx = parse_block(idx, tokens[idx][1])
                    elif idx < len(tokens) and tokens[idx][1] == entry_indent and (
                        tokens[idx][2] == "-" or tokens[idx][2].startswith("- ")
                    ):
                        mapping[key], idx = parse_seq(idx, entry_indent)
                    else:
                        mapping[key] = None

                while idx < len(tokens) and tokens[idx][1] == entry_indent:
                    sub_lineno, _, sub_content = tokens[idx]
                    if sub_content == "-" or sub_content.startswith("- "):
                        break
                    sub_key, sub_val_str = _split_yaml_key_value(sub_content, sub_lineno)
                    if sub_key in mapping:
                        raise ValueError(
                            f"Duplicate YAML mapping key {sub_key!r} at line {sub_lineno}"
                        )
                    idx += 1
                    if sub_val_str is not None:
                        mapping[sub_key] = _parse_yaml_scalar(sub_val_str, sub_lineno)
                    else:
                        if idx < len(tokens) and tokens[idx][1] > entry_indent:
                            mapping[sub_key], idx = parse_block(idx, tokens[idx][1])
                        elif idx < len(tokens) and tokens[idx][1] == entry_indent and (
                            tokens[idx][2] == "-" or tokens[idx][2].startswith("- ")
                        ):
                            mapping[sub_key], idx = parse_seq(idx, entry_indent)
                        else:
                            mapping[sub_key] = None
                items.append(mapping)
            else:
                items.append(_parse_yaml_scalar(rest, lineno))
        return items, idx

    def parse_map(idx: int, map_indent: int) -> Tuple[Dict[str, Any], int]:
        mapping: Dict[str, Any] = {}
        while idx < len(tokens):
            lineno, indent, content = tokens[idx]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise ValueError(f"Unexpected over-indent in YAML mapping at line {lineno}")
            if content == "-" or content.startswith("- "):
                break
            key, val_str = _split_yaml_key_value(content, lineno)
            if key in mapping:
                raise ValueError(f"Duplicate YAML mapping key {key!r} at line {lineno}")
            idx += 1
            if val_str is not None:
                mapping[key] = _parse_yaml_scalar(val_str, lineno)
            else:
                if idx < len(tokens) and tokens[idx][1] > map_indent:
                    mapping[key], idx = parse_block(idx, tokens[idx][1])
                elif idx < len(tokens) and tokens[idx][1] == map_indent and (
                    tokens[idx][2] == "-" or tokens[idx][2].startswith("- ")
                ):
                    mapping[key], idx = parse_seq(idx, map_indent)
                else:
                    mapping[key] = None
        return mapping, idx

    result, next_idx = parse_block(0, tokens[0][1])
    if next_idx != len(tokens):
        bad_lineno = tokens[next_idx][0]
        raise ValueError(f"Unparsed trailing YAML content starting at line {bad_lineno}")
    return result


# ---------------------------------------------------------------------------
# Cargo.toml / Cargo.lock Helpers (Python 3.9+ stdlib fallback)
# ---------------------------------------------------------------------------


def _strip_toml_comment(line: str) -> str:
    in_double = False
    in_single = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#":
            return line[:idx].rstrip()
    return line.rstrip()


def _split_toml_key_path(raw_key: str, lineno: int) -> List[str]:
    """Split a dotted TOML key/header path respecting basic and literal quoted segments."""
    parts: List[str] = []
    i = 0
    n = len(raw_key)
    while i < n:
        while i < n and raw_key[i].isspace():
            i += 1
        if i >= n:
            break
        ch = raw_key[i]
        if ch == '"':
            j = i + 1
            esc = False
            while j < n:
                c = raw_key[j]
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    break
                j += 1
            if j >= n or raw_key[j] != '"':
                raise ValueError(f"Unterminated double-quoted TOML key at line {lineno}")
            parts.append(json.loads(raw_key[i : j + 1]))
            i = j + 1
        elif ch == "'":
            j = raw_key.find("'", i + 1)
            if j == -1:
                raise ValueError(f"Unterminated single-quoted TOML key at line {lineno}")
            parts.append(raw_key[i + 1 : j])
            i = j + 1
        else:
            j = i
            while j < n and raw_key[j] != ".":
                j += 1
            seg = raw_key[i:j].strip()
            if not seg:
                raise ValueError(f"Empty TOML key segment in {raw_key!r} at line {lineno}")
            parts.append(seg)
            i = j
        while i < n and raw_key[i].isspace():
            i += 1
        if i < n:
            if raw_key[i] != ".":
                raise ValueError(f"Expected '.' in TOML key path {raw_key!r} at line {lineno}")
            i += 1
    if not parts:
        raise ValueError(f"Empty TOML key path at line {lineno}")
    return parts


def _split_toml_top_level(expr: str, sep: str, lineno: int) -> List[str]:
    """Split a TOML array/inline-table body on `sep` at nesting depth 0."""
    items: List[str] = []
    buf: List[str] = []
    in_double = False
    in_single = False
    escaped = False
    depth = 0
    for ch in expr:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == "'":
            in_single = True
            buf.append(ch)
        elif ch in ("[", "{"):
            depth += 1
            buf.append(ch)
        elif ch in ("]", "}"):
            depth -= 1
            if depth < 0:
                raise ValueError(f"Unbalanced closing bracket in TOML at line {lineno}")
            buf.append(ch)
        elif ch == sep and depth == 0:
            items.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if in_double or in_single or depth != 0:
        raise ValueError(f"Unterminated string or bracket in TOML expression at line {lineno}")
    items.append("".join(buf))
    return items


def _find_toml_eq(expr: str, lineno: int) -> int:
    in_double = False
    in_single = False
    escaped = False
    for idx, ch in enumerate(expr):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "=":
            return idx
    raise ValueError(f"Expected '=' in TOML assignment at line {lineno}: {expr!r}")


def _parse_toml_value(raw_val: str, lineno: int) -> Any:
    val = raw_val.strip()
    if not val:
        raise ValueError(f"Empty TOML value at line {lineno}")
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return json.loads(val)
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1]
    if val == "true":
        return True
    if val == "false":
        return False
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        result: List[Any] = []
        for elem in _split_toml_top_level(inner, ",", lineno):
            elem_s = elem.strip()
            if not elem_s:
                continue
            result.append(_parse_toml_value(elem_s, lineno))
        return result
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        table: Dict[str, Any] = {}
        if not inner:
            return table
        for entry in _split_toml_top_level(inner, ",", lineno):
            entry_s = entry.strip()
            if not entry_s:
                continue
            eq_idx = _find_toml_eq(entry_s, lineno)
            key_parts = _split_toml_key_path(entry_s[:eq_idx], lineno)
            parsed_val = _parse_toml_value(entry_s[eq_idx + 1 :], lineno)
            target = table
            for part in key_parts[:-1]:
                target = target.setdefault(part, {})
            target[key_parts[-1]] = parsed_val
        return table
    if re.fullmatch(r"[+-]?(?:0|[1-9](?:_?[0-9])*)", val):
        return int(val.replace("_", ""))
    if re.fullmatch(r"[+-]?(?:0|[1-9](?:_?[0-9])*)\.[0-9](?:_?[0-9])*(?:[eE][+-]?[0-9]+)?", val):
        return float(val.replace("_", ""))
    raise ValueError(f"Unsupported TOML value at line {lineno}: {val!r}")


def _toml_bracket_balance(text: str) -> int:
    in_double = False
    in_single = False
    escaped = False
    depth = 0
    for ch in text:
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in ("[", "{"):
            depth += 1
        elif ch in ("]", "}"):
            depth -= 1
    return depth


def _parse_toml_fallback(text: str) -> Dict[str, Any]:
    """Stdlib TOML parser fallback for Cargo.toml / Cargo.lock on Python 3.9 / 3.10."""
    root: Dict[str, Any] = {}
    current: Dict[str, Any] = root
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        lineno = idx + 1
        line = _strip_toml_comment(lines[idx]).strip()
        idx += 1
        if not line:
            continue
        if line.startswith("[[") and line.endswith("]]"):
            path_parts = _split_toml_key_path(line[2:-2].strip(), lineno)
            target = root
            for part in path_parts[:-1]:
                nxt = target.setdefault(part, {})
                if isinstance(nxt, list):
                    nxt = nxt[-1]
                target = nxt
            lst = target.setdefault(path_parts[-1], [])
            if not isinstance(lst, list):
                raise ValueError(f"Expected array-of-tables for {line!r} at line {lineno}")
            entry: Dict[str, Any] = {}
            lst.append(entry)
            current = entry
            continue
        if line.startswith("[") and line.endswith("]"):
            path_parts = _split_toml_key_path(line[1:-1].strip(), lineno)
            target = root
            for part in path_parts:
                nxt = target.setdefault(part, {})
                if isinstance(nxt, list):
                    nxt = nxt[-1]
                target = nxt
            current = target
            continue

        eq_idx = _find_toml_eq(line, lineno)
        key_parts = _split_toml_key_path(line[:eq_idx], lineno)
        val_buf = line[eq_idx + 1 :].strip()
        balance = _toml_bracket_balance(val_buf)
        while balance > 0:
            if idx >= len(lines):
                raise ValueError(f"Unterminated multiline TOML value starting at line {lineno}")
            cont = _strip_toml_comment(lines[idx]).strip()
            idx += 1
            if not cont:
                continue
            val_buf = f"{val_buf} {cont}"
            balance = _toml_bracket_balance(val_buf)
        parsed_val = _parse_toml_value(val_buf, lineno)
        target = current
        for part in key_parts[:-1]:
            target = target.setdefault(part, {})
        target[key_parts[-1]] = parsed_val
    return root


def load_toml_compat(path: Path) -> Dict[str, Any]:
    if tomllib is not None:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    return _parse_toml_fallback(path.read_text(encoding="utf-8"))


def normalized_lf_sha256_and_lines(path: Path) -> Tuple[str, int]:
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest(), len(raw.splitlines())


def deterministic_uuid(seed_prefix: str, key: str) -> str:
    return str(uuid.uuid5(CTQC_UUID_NAMESPACE, f"{seed_prefix}|{key}"))


# ---------------------------------------------------------------------------
# Live Repository Validation
# ---------------------------------------------------------------------------


def validate_inputs(
    repo_root: Path,
    claims_doc: Dict[str, Any],
    inventory: Dict[str, Any],
    cargo_toml: Dict[str, Any],
    cargo_lock: Dict[str, Any],
) -> Dict[str, Any]:
    """Enforce hard-fail invariants across Cargo.lock, inventory, formal/*.pv, and claims."""
    errors: List[str] = []

    ws_version = str(cargo_toml.get("workspace", {}).get("package", {}).get("version", ""))
    inv_version = str(inventory.get("workspace", {}).get("version", ""))
    claims_version = str(claims_doc.get("workspace_version", ""))
    if not ws_version or ws_version != inv_version or ws_version != claims_version:
        errors.append(
            f"Workspace version mismatch: Cargo.toml={ws_version!r}, "
            f"release-inventory-v1.json={inv_version!r}, claims-v1.yaml={claims_version!r}"
        )

    if claims_doc.get("profile_id") != inventory.get("profile_id"):
        errors.append(
            f"Profile ID mismatch: claims={claims_doc.get('profile_id')!r}, "
            f"inventory={inventory.get('profile_id')!r}"
        )

    if claims_doc.get("external_audit_status") != "pending_independent_external_audit":
        errors.append(
            "external_audit_status must remain 'pending_independent_external_audit' "
            "until an independent external audit report is published."
        )

    scope_doc_rel = str(claims_doc.get("external_audit_scope_doc", ""))
    if not scope_doc_rel or not (repo_root / scope_doc_rel).is_file():
        errors.append(f"external_audit_scope_doc missing on disk: {scope_doc_rel!r}")

    # 1. Cargo.lock live LF SHA-256 and exact crate/checksum match
    live_lock_sha, _ = normalized_lf_sha256_and_lines(repo_root / CARGO_LOCK_REL)
    inv_lock_sha = str(inventory.get("workspace", {}).get("cargo_lock_lf_sha256", ""))
    if live_lock_sha != inv_lock_sha:
        errors.append(
            f"Cargo.lock LF SHA-256 drift: live={live_lock_sha}, inventory={inv_lock_sha}"
        )

    lock_pkgs_by_name_ver: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for pkg in cargo_lock.get("package", []):
        lock_pkgs_by_name_ver[(str(pkg["name"]), str(pkg["version"]))] = pkg

    for crate in inventory.get("release_crates", []):
        key = (str(crate["name"]), str(crate["version"]))
        if key not in lock_pkgs_by_name_ver:
            errors.append(f"Release crate {key[0]}@{key[1]} missing from Cargo.lock")
        manifest_path = repo_root / str(crate["manifest_path"])
        if not manifest_path.is_file():
            errors.append(f"Release crate manifest missing: {crate['manifest_path']}")

    for dep in inventory.get("pinned_third_party_crates", []):
        key = (str(dep["name"]), str(dep["version"]))
        lock_entry = lock_pkgs_by_name_ver.get(key)
        if lock_entry is None:
            errors.append(f"Pinned third-party crate {key[0]}@{key[1]} missing from Cargo.lock")
            continue
        lock_checksum = str(lock_entry.get("checksum", ""))
        inv_checksum = str(dep.get("checksum", ""))
        if not lock_checksum or lock_checksum != inv_checksum:
            errors.append(
                f"Checksum mismatch for {key[0]}@{key[1]}: "
                f"Cargo.lock={lock_checksum!r}, inventory={inv_checksum!r}"
            )

    # 2. Live formal/*.pv SHA-256 verification
    live_formal: Dict[str, Tuple[str, int]] = {}
    for model in inventory.get("formal_models", []):
        model_rel = str(model["path"])
        model_path = repo_root / model_rel
        if not model_path.is_file():
            errors.append(f"Formal model missing on disk: {model_rel}")
            continue
        sha, lines = normalized_lf_sha256_and_lines(model_path)
        live_formal[model_rel] = (sha, lines)
        if sha != str(model["sha256"]):
            errors.append(
                f"Formal model SHA-256 mismatch for {model_rel}: "
                f"live={sha}, inventory={model['sha256']}"
            )
        if lines != int(model["lines"]):
            errors.append(
                f"Formal model line count mismatch for {model_rel}: "
                f"live={lines}, inventory={model['lines']}"
            )

    # 3. Validate GSN v3 claims, code_refs files & symbols, evidence_refs, and formal hashes
    claims = claims_doc.get("claims", [])
    if not isinstance(claims, list) or len(claims) < 10:
        errors.append(f"Expected >= 10 GSN sub-claims (G1.1..G1.10), found {len(claims)}")

    seen_claim_ids: set[str] = set()
    file_cache: Dict[str, str] = {}
    code_ref_count = 0
    symbol_check_count = 0

    for claim in claims:
        cid = str(claim.get("id", ""))
        if not cid or cid in seen_claim_ids:
            errors.append(f"Missing or duplicate claim id: {cid!r}")
            continue
        seen_claim_ids.add(cid)

        for req_field in (
            "title",
            "property",
            "spec_refs",
            "code_refs",
            "evidence_refs",
            "assumptions",
            "supported_configurations",
        ):
            val = claim.get(req_field)
            if not val:
                errors.append(f"Claim {cid} is missing required non-empty field {req_field!r}")

        for cref in claim.get("code_refs", []):
            rel = str(cref.get("path", ""))
            symbols = cref.get("symbols", [])
            if not rel or not symbols:
                errors.append(f"Claim {cid} has empty code_ref path or symbols")
                continue
            code_ref_count += 1
            full = repo_root / rel
            if not full.is_file():
                errors.append(f"Claim {cid} cites non-existent source file: {rel}")
                continue
            if rel not in file_cache:
                file_cache[rel] = full.read_text(encoding="utf-8")
            content = file_cache[rel]
            for sym in symbols:
                symbol_check_count += 1
                if str(sym) not in content:
                    errors.append(
                        f"Claim {cid} cites symbol {sym!r} not found in {rel}"
                    )

        for eref in claim.get("evidence_refs", []):
            status = str(eref.get("status", ""))
            if status not in ALLOWED_EVIDENCE_STATUSES:
                errors.append(
                    f"Claim {cid} evidence {eref.get('gate')!r} has invalid status {status!r}"
                )
            artifact = str(eref.get("artifact_or_test", ""))
            if "/" in artifact and " " not in artifact:
                if not (repo_root / artifact).is_file():
                    errors.append(
                        f"Claim {cid} evidence artifact file missing on disk: {artifact}"
                    )
            formal_rel = eref.get("formal_model_path")
            if formal_rel:
                f_path = repo_root / str(formal_rel)
                if not f_path.is_file():
                    errors.append(f"Claim {cid} formal_model_path missing: {formal_rel}")
                else:
                    live_sha, _ = normalized_lf_sha256_and_lines(f_path)
                    expected_sha = str(eref.get("expected_sha256", ""))
                    if live_sha != expected_sha:
                        errors.append(
                            f"Claim {cid} formal model SHA-256 mismatch for {formal_rel}: "
                            f"live={live_sha}, claims={expected_sha}"
                        )
                    if str(formal_rel) in live_formal and live_formal[str(formal_rel)][0] != live_sha:
                        errors.append(
                            f"Claim {cid} formal model SHA-256 disagrees with inventory: {formal_rel}"
                        )

    # Verify strategies cover every claim
    strategy_children: set[str] = set()
    for strat in claims_doc.get("strategies", []):
        for child_id in strat.get("children", []):
            if str(child_id) not in seen_claim_ids:
                errors.append(
                    f"Strategy {strat.get('id')!r} references unknown claim {child_id!r}"
                )
            strategy_children.add(str(child_id))
    orphan_claims = sorted(seen_claim_ids - strategy_children)
    if orphan_claims:
        errors.append(f"Claims not attached to any GSN strategy: {orphan_claims}")

    # Verify context refs exist
    for ctx in claims_doc.get("contexts", []):
        ref_rel = str(ctx.get("ref", ""))
        if ref_rel and not (repo_root / ref_rel).is_file():
            errors.append(f"Context {ctx.get('id')!r} cites missing file: {ref_rel}")

    if errors:
        raise RuntimeError(
            "Assurance graph validation failed:\n" + "\n".join(f"  - {e}" for e in errors)
        )

    claims_sha, _ = normalized_lf_sha256_and_lines(repo_root / CLAIMS_YAML_REL)
    inv_sha, _ = normalized_lf_sha256_and_lines(repo_root / INVENTORY_JSON_REL)
    return {
        "workspace_version": ws_version,
        "cargo_lock_lf_sha256": live_lock_sha,
        "claims_lf_sha256": claims_sha,
        "inventory_lf_sha256": inv_sha,
        "live_formal": live_formal,
        "code_ref_count": code_ref_count,
        "symbol_check_count": symbol_check_count,
    }


# ---------------------------------------------------------------------------
# CBOM Cryptographic Asset Catalog (ctqc.prod.v1 exact algorithms & protocols)
# ---------------------------------------------------------------------------


def build_cbom_crypto_components() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return CycloneDX 1.7 cryptographic-asset components and their dependency edges."""
    algo_specs: List[Dict[str, Any]] = [
        {
            "bom_ref": "crypto-alg-ml-kem-1024",
            "name": "ML-KEM-1024",
            "description": "NIST FIPS 203 ML-KEM-1024 post-quantum key encapsulation mechanism (Category 5, F*-verified via libcrux-ml-kem).",
            "oid": "2.16.840.1.101.3.4.4.3",
            "algorithm_family": "ML-KEM",
            "algorithmProperties": {
                "primitive": "kem",
                "parameterSetIdentifier": "1024",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 5,
            },
            "suites": "0x0102",
            "standard": "NIST FIPS 203",
            "audit_tier": "Tier-1 (libcrux-ml-kem F*-verified)",
            "impl": "crates/ctai-primitives/src/kem/ml_kem.rs",
        },
        {
            "bom_ref": "crypto-alg-ml-kem-768",
            "name": "ML-KEM-768",
            "description": "NIST FIPS 203 ML-KEM-768 post-quantum key encapsulation mechanism used in X-Wing (Category 3, F*-verified via libcrux-ml-kem).",
            "oid": "2.16.840.1.101.3.4.4.2",
            "algorithm_family": "ML-KEM",
            "algorithmProperties": {
                "primitive": "kem",
                "parameterSetIdentifier": "768",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"],
                "classicalSecurityLevel": 192,
                "nistQuantumSecurityLevel": 3,
            },
            "suites": "0x0201",
            "standard": "NIST FIPS 203",
            "audit_tier": "Tier-1 (libcrux-ml-kem F*-verified)",
            "impl": "crates/ctai-primitives/src/kem/ml_kem.rs",
        },
        {
            "bom_ref": "crypto-alg-frodokem-1344-shake",
            "name": "FrodoKEM-1344-SHAKE",
            "description": "ISO/IEC 18033-2:2006/Amd 2:2026 unstructured plain-LWE post-quantum KEM (Category 5, owned #![no_std] constant-time Rust implementation).",
            "algorithm_family": "FrodoKEM",
            "algorithmProperties": {
                "primitive": "kem",
                "parameterSetIdentifier": "1344-SHAKE",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 5,
            },
            "suites": "0x0102",
            "standard": "ISO/IEC 18033-2 Amd 2",
            "audit_tier": "Tier-2 (owned CT Rust; pending independent external audit)",
            "impl": "crates/ctai-primitives/src/kem/frodokem.rs",
        },
        {
            "bom_ref": "crypto-alg-ml-dsa-87",
            "name": "ML-DSA-87",
            "description": "NIST FIPS 204 ML-DSA-87 lattice digital signature (Category 5, libcrux-ml-dsa with fixed-hedged dual-exec and verify-after-sign).",
            "oid": "2.16.840.1.101.3.4.3.19",
            "algorithm_family": "ML-DSA",
            "algorithmProperties": {
                "primitive": "signature",
                "parameterSetIdentifier": "87",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["keygen", "sign", "verify"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 5,
            },
            "suites": "0x0102",
            "standard": "NIST FIPS 204",
            "audit_tier": "Tier-1.5 (libcrux-ml-dsa core F*-verified)",
            "impl": "crates/ctai-primitives/src/sig/ml_dsa.rs",
        },
        {
            "bom_ref": "crypto-alg-ml-dsa-65",
            "name": "ML-DSA-65",
            "description": "NIST FIPS 204 ML-DSA-65 lattice digital signature used in RFC 10073 composite signing (Category 3, libcrux-ml-dsa).",
            "oid": "2.16.840.1.101.3.4.3.18",
            "algorithm_family": "ML-DSA",
            "algorithmProperties": {
                "primitive": "signature",
                "parameterSetIdentifier": "65",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["keygen", "sign", "verify"],
                "classicalSecurityLevel": 192,
                "nistQuantumSecurityLevel": 3,
            },
            "suites": "0x0201",
            "standard": "NIST FIPS 204",
            "audit_tier": "Tier-1.5 (libcrux-ml-dsa core F*-verified)",
            "impl": "crates/ctai-primitives/src/sig/ml_dsa.rs",
        },
        {
            "bom_ref": "crypto-alg-slh-dsa-shake-256f",
            "name": "SLH-DSA-SHAKE-256f",
            "description": "NIST FIPS 205 stateless hash-based post-quantum signature (Category 5, owned #![no_std] fast implementation with verify-after-sign).",
            "oid": "2.16.840.1.101.3.4.3.31",
            "algorithm_family": "SLH-DSA",
            "algorithmProperties": {
                "primitive": "signature",
                "parameterSetIdentifier": "SHAKE-256f",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["keygen", "sign", "verify"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 5,
            },
            "suites": "0x0102",
            "standard": "NIST FIPS 205",
            "audit_tier": "Tier-2 (owned CT Rust; pending independent external audit)",
            "impl": "crates/ctai-primitives/src/sig/slh_dsa_fast.rs",
        },
        {
            "bom_ref": "crypto-alg-x448",
            "name": "X448",
            "description": "RFC 7748 Curve448 ECDH instantiated as RFC 9180 DH-KEM with constant-time KMAC256 implicit rejection (classical hedge leg in 0x0102).",
            "oid": "1.3.101.111",
            "algorithm_family": "X448",
            "elliptic_curve": "curve448",
            "algorithmProperties": {
                "primitive": "key-agree",
                "parameterSetIdentifier": "448",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["keygen", "keyderive"],
                "classicalSecurityLevel": 224,
                "nistQuantumSecurityLevel": 0,
            },
            "suites": "0x0102",
            "standard": "RFC 7748 / RFC 9180",
            "audit_tier": "Tier-2 (x448 0.14.0-pre.12; pending independent external audit)",
            "impl": "crates/ctai-primitives/src/kem/dh_kem.rs",
        },
        {
            "bom_ref": "crypto-alg-x25519",
            "name": "X25519",
            "description": "RFC 7748 Curve25519 ECDH used as the raw classical leg inside X-Wing (0x0201).",
            "oid": "1.3.101.110",
            "algorithm_family": "X25519",
            "elliptic_curve": "curve25519",
            "algorithmProperties": {
                "primitive": "key-agree",
                "parameterSetIdentifier": "25519",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["keygen", "keyderive"],
                "classicalSecurityLevel": 128,
                "nistQuantumSecurityLevel": 0,
            },
            "suites": "0x0201",
            "standard": "RFC 7748",
            "audit_tier": "Tier-1 (x25519-dalek 3.0.0 externally audited)",
            "impl": "crates/ctai-primitives/src/kem/dh_kem.rs",
        },
        {
            "bom_ref": "crypto-alg-ed25519",
            "name": "Ed25519",
            "description": "RFC 8032 Ed25519 classical signature component inside RFC 10073 ML-DSA-65 + Ed25519 (0x0201).",
            "oid": "1.3.101.112",
            "algorithm_family": "EdDSA",
            "elliptic_curve": "edwards25519",
            "algorithmProperties": {
                "primitive": "signature",
                "parameterSetIdentifier": "Ed25519",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["keygen", "sign", "verify"],
                "classicalSecurityLevel": 128,
                "nistQuantumSecurityLevel": 0,
            },
            "suites": "0x0201",
            "standard": "RFC 8032",
            "audit_tier": "Tier-1 (ed25519-dalek 3.0.0 externally audited)",
            "impl": "crates/ctai-primitives/src/sig/ed25519.rs",
        },
        {
            "bom_ref": "crypto-alg-xchacha20-siv",
            "name": "XChaCha20-SIV",
            "description": "100% software constant-time MRAE composition (KMAC256 192-bit SIV + XChaCha20) with Bellare-Hoang §7 RtC-384 CMT-4 commitment (0x0102 payload AEAD and unified 56 B MultiRecip DEK wrap).",
            "algorithm_family": "XChaCha20-SIV",
            "algorithmProperties": {
                "primitive": "ae",
                "parameterSetIdentifier": "256",
                "mode": "other",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["encrypt", "decrypt", "tag"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 1,
            },
            "suites": "0x0102 (payload & DEK wrap), 0x0201 (DEK wrap)",
            "standard": "SPEC.md §2.4 (CTAI-XSIV-v1 + RtC-384 CMT-4)",
            "audit_tier": "Tier-2 (bespoke CTAI SIV composition; pending independent external audit)",
            "impl": "crates/ctai-aead/src/xchacha_siv.rs",
        },
        {
            "bom_ref": "crypto-alg-aes-256-gcm-siv",
            "name": "AES-256-GCM-SIV",
            "description": "RFC 8452 Q1 MRAE authenticated encryption paired with Bellare-Hoang §7 RtC-384 CMT-4 commitment and blind_tag_on_p_mismatch (0x0201 payload AEAD).",
            "algorithm_family": "AES",
            "algorithmProperties": {
                "primitive": "ae",
                "parameterSetIdentifier": "256",
                "mode": "other",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["encrypt", "decrypt", "tag"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 1,
            },
            "suites": "0x0201",
            "standard": "RFC 8452 + SPEC.md §2.4 (RtC-384 CMT-4)",
            "audit_tier": "Tier-1.5 (aes-gcm-siv 0.12.1 composition unaudited upstream)",
            "impl": "crates/ctai-aead/src/rtc_cmt4.rs",
        },
        {
            "bom_ref": "crypto-alg-kmac256",
            "name": "KMAC256",
            "description": "NIST SP 800-185 Keccak Message Authentication Code used for CTAI-KEM-COMB-v1 Stage-1 PRF extraction, subkey derivation, RtC-384 CMT-4 commitment, and XChaCha20-SIV tagging.",
            "oid": "2.16.840.1.101.3.4.2.22",
            "algorithm_family": "KMAC",
            "algorithmProperties": {
                "primitive": "mac",
                "parameterSetIdentifier": "256",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["tag", "keyderive"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 5,
            },
            "suites": "0x0102, 0x0201",
            "standard": "NIST SP 800-185",
            "audit_tier": "Tier-2 (owned ZeroizeOnDrop Kmac256Hasher in ctai-primitives/src/hash.rs; libcrux-kmac 0.0.3 dev-only oracle)",
            "impl": "crates/ctai-primitives/src/hash.rs",
        },
        {
            "bom_ref": "crypto-alg-sha3-512",
            "name": "SHA3-512",
            "description": "NIST FIPS 202 SHA3-512 cryptographic hash used for epoch-bound public key digests, recipient-set commitments, and StE/Signed envelope message digests.",
            "oid": "2.16.840.1.101.3.4.2.10",
            "algorithm_family": "SHA-3",
            "algorithmProperties": {
                "primitive": "hash",
                "parameterSetIdentifier": "512",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["digest"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 5,
            },
            "suites": "0x0102, 0x0201",
            "standard": "NIST FIPS 202",
            "audit_tier": "Tier-1 (libcrux-sha3 0.0.12 F*-verified)",
            "impl": "crates/ctai-primitives/src/hash.rs",
        },
        {
            "bom_ref": "crypto-alg-sha3-256",
            "name": "SHA3-256",
            "description": "NIST FIPS 202 SHA3-256 cryptographic hash used in X-Wing combiner (draft-connolly-cfrg-xwing-kem-11) and PreparedSigningKey DRAM integrity digests.",
            "oid": "2.16.840.1.101.3.4.2.8",
            "algorithm_family": "SHA-3",
            "algorithmProperties": {
                "primitive": "hash",
                "parameterSetIdentifier": "256",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["digest"],
                "classicalSecurityLevel": 128,
                "nistQuantumSecurityLevel": 3,
            },
            "suites": "0x0102, 0x0201",
            "standard": "NIST FIPS 202",
            "audit_tier": "Tier-1 (libcrux-sha3 0.0.12 F*-verified)",
            "impl": "crates/ctai-primitives/src/hash.rs",
        },
        {
            "bom_ref": "crypto-alg-shake256",
            "name": "SHAKE256",
            "description": "NIST FIPS 202 SHAKE256 extendable-output function used for CTAI-KEM-COMB-v1 Stage-2 QROM binding, X-Wing seed expansion, FrodoKEM-1344-SHAKE, and SLH-DSA-SHAKE-256f.",
            "oid": "2.16.840.1.101.3.4.2.12",
            "algorithm_family": "SHA-3",
            "algorithmProperties": {
                "primitive": "xof",
                "parameterSetIdentifier": "256",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["digest", "keyderive"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 5,
            },
            "suites": "0x0102, 0x0201",
            "standard": "NIST FIPS 202",
            "audit_tier": "Tier-1 (libcrux-sha3 0.0.12 F*-verified; incremental/SIMD zeroization gap tracked)",
            "impl": "crates/ctai-primitives/src/hash.rs",
        },
        {
            "bom_ref": "crypto-alg-ctai-drbg-v1",
            "name": "CTAI-DRBG-v1",
            "description": "Per-draw fork-safe dual-PRNG (Keccak1600-SpongePRNG with post-draw forget() XOR ChaCha20-FastKeyErasure with SHA-512 decoupled reseed), mixing 32 B OS entropy per call on all ctqc.prod.v1 paths.",
            "algorithm_family": "CTAI-DRBG-v1",
            "algorithmProperties": {
                "primitive": "drbg",
                "parameterSetIdentifier": "Keccak1600-SpongePRNG-XOR-ChaCha20-FKE",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["generate"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 5,
            },
            "suites": "0x0102, 0x0201",
            "standard": "SPEC.md §2.5 (defense-in-depth dual-PRNG; distinct from SP 800-90C certification)",
            "audit_tier": "Tier-2 (owned Rust; pending independent external audit)",
            "impl": "crates/ctai-primitives/src/drbg.rs",
        },
        {
            "bom_ref": "crypto-alg-ctai-kem-comb-v1",
            "name": "CTAI-KEM-COMB-v1",
            "description": "Two-stage hybrid KEM combiner: Stage-1 GHP18 Split-Key XOR-of-KMAC256 followed by Stage-2 QROM collision-resistant SHAKE256 outer binding over full transcript.",
            "algorithm_family": "CTAI-KEM-COMB-v1",
            "algorithmProperties": {
                "primitive": "combiner",
                "parameterSetIdentifier": "GHP18-KMAC256-XOR-SHAKE256-Bind",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["encapsulate", "decapsulate", "keyderive"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 5,
            },
            "suites": "0x0102",
            "standard": "SPEC.md §2.2",
            "audit_tier": "Tier-2 (owned Rust; ProVerif 2.05 verified; pending independent external audit)",
            "impl": "crates/ctai-combiners/src/kem_combiner.rs",
        },
        {
            "bom_ref": "crypto-alg-x-wing",
            "name": "X-Wing",
            "description": "IETF draft-connolly-cfrg-xwing-kem-11 hybrid KEM combiner pairing ML-KEM-768 and raw X25519 via SHA3-256 and XWingLabel.",
            "algorithm_family": "X-Wing",
            "algorithmProperties": {
                "primitive": "combiner",
                "parameterSetIdentifier": "X25519-ML-KEM-768",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"],
                "classicalSecurityLevel": 192,
                "nistQuantumSecurityLevel": 3,
            },
            "suites": "0x0201",
            "standard": "draft-connolly-cfrg-xwing-kem-11",
            "audit_tier": "Tier-2 (owned combiner; Appendix C KAT verified; pending independent external audit)",
            "impl": "crates/ctai-combiners/src/xwing.rs",
        },
        {
            "bom_ref": "crypto-alg-rfc10073-mldsa65-ed25519",
            "name": "RFC-10073-MLDSA65-Ed25519",
            "description": "Exact IETF RFC 10073 id-MLDSA65-Ed25519-SHA512 composite signature scheme used by 0x0201 CTAI-Interop-XWing.",
            "oid": "1.3.6.1.5.5.7.6.48",
            "algorithm_family": "Composite-ML-DSA-Ed25519",
            "algorithmProperties": {
                "primitive": "combiner",
                "parameterSetIdentifier": "id-MLDSA65-Ed25519-SHA512",
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["sign", "verify"],
                "classicalSecurityLevel": 192,
                "nistQuantumSecurityLevel": 3,
            },
            "suites": "0x0201",
            "standard": "IETF RFC 10073",
            "audit_tier": "Tier-2 (owned combiner; KAT verified; pending independent external audit)",
            "impl": "crates/ctai-combiners/src/rfc10073.rs",
        },
    ]

    components: List[Dict[str, Any]] = []
    for spec in algo_specs:
        crypto_props: Dict[str, Any] = {
            "assetType": "algorithm",
            "algorithmProperties": spec["algorithmProperties"],
        }
        if "oid" in spec:
            crypto_props["oid"] = spec["oid"]
        comp_props: List[Dict[str, str]] = [
            {"name": "ctqc:algorithm_family", "value": spec["algorithm_family"]},
            {"name": "ctqc:profile_scope", "value": "ctqc.prod.v1"},
            {"name": "ctqc:suites", "value": spec["suites"]},
            {"name": "ctqc:standard_ref", "value": spec["standard"]},
            {"name": "ctqc:audit_tier", "value": spec["audit_tier"]},
            {"name": "ctqc:implementation_module", "value": spec["impl"]},
        ]
        if "elliptic_curve" in spec:
            comp_props.insert(1, {"name": "ctqc:elliptic_curve", "value": spec["elliptic_curve"]})
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": spec["bom_ref"],
                "name": spec["name"],
                "description": spec["description"],
                "cryptoProperties": crypto_props,
                "properties": comp_props,
            }
        )

    # Protocol asset: CTAI-PQ-ENV-v1
    suite_0102_refs = [
        "crypto-alg-x448",
        "crypto-alg-ml-kem-1024",
        "crypto-alg-frodokem-1344-shake",
        "crypto-alg-ctai-kem-comb-v1",
        "crypto-alg-ml-dsa-87",
        "crypto-alg-slh-dsa-shake-256f",
        "crypto-alg-xchacha20-siv",
        "crypto-alg-kmac256",
        "crypto-alg-sha3-512",
        "crypto-alg-sha3-256",
        "crypto-alg-shake256",
        "crypto-alg-ctai-drbg-v1",
    ]
    suite_0201_refs = [
        "crypto-alg-x25519",
        "crypto-alg-ml-kem-768",
        "crypto-alg-x-wing",
        "crypto-alg-ml-dsa-65",
        "crypto-alg-ed25519",
        "crypto-alg-rfc10073-mldsa65-ed25519",
        "crypto-alg-aes-256-gcm-siv",
        "crypto-alg-xchacha20-siv",
        "crypto-alg-kmac256",
        "crypto-alg-sha3-512",
        "crypto-alg-sha3-256",
        "crypto-alg-shake256",
        "crypto-alg-ctai-drbg-v1",
    ]

    components.append(
        {
            "type": "cryptographic-asset",
            "bom-ref": "crypto-proto-ctai-pq-env-v1",
            "name": "CTAI-PQ-ENV-v1",
            "version": "1",
            "description": "Frozen canonical binary post-quantum envelope protocol (0x01 SingleRecip, 0x02 MultiRecip, 0x03 Signed, 0x04 StreamChunk) for ctqc.prod.v1.",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "other",
                    "version": "1",
                    "cipherSuites": [
                        {
                            "name": "CTAI-Sovereign-Max-Frodo",
                            "identifiers": ["0x0102"],
                            "algorithms": suite_0102_refs,
                        },
                        {
                            "name": "CTAI-Interop-XWing",
                            "identifiers": ["0x0201"],
                            "algorithms": suite_0201_refs,
                        },
                    ],
                },
            },
            "properties": [
                {"name": "ctqc:profile_scope", "value": "ctqc.prod.v1"},
                {"name": "ctqc:operations", "value": "0x01, 0x02, 0x03, 0x04"},
                {"name": "ctqc:formal_model", "value": "formal/ctai_envelope_v1.pv"},
                {"name": "ctqc:audit_tier", "value": "Tier-2 (pending independent external audit)"},
            ],
        }
    )

    # Related cryptographic material asset: 64-byte root/component seeds under GuardedSecretBox
    components.append(
        {
            "type": "cryptographic-asset",
            "bom-ref": "crypto-mat-ctqc-root-seed",
            "name": "CTQC-Epoch-Bound-Seed-Material",
            "description": "64-byte epoch-bound DecapsulationSeed/SigningSeed (CTAI-SEED-EXP-v1) and independent per-component Split Custody ComponentSeed (CTAI-SPLIT-COMP-v1) stored in GuardedSecretBox<T> with ZeroizeOnDrop.",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {
                    "type": "private-key",
                    "size": 512,
                    "state": "active",
                    "securedBy": {
                        "mechanism": "Software",
                        "algorithmRef": "crypto-alg-kmac256",
                    },
                },
            },
            "properties": [
                {"name": "ctqc:profile_scope", "value": "ctqc.prod.v1"},
                {"name": "ctqc:custody_container", "value": "GuardedSecretBox<T> / ZeroizeOnDrop"},
                {"name": "ctqc:export_gate", "value": "RawSeedExportAccess"},
                {
                    "name": "ctqc:audit_tier",
                    "value": "Tier-2 (GuardedSecretBox / ZeroizeOnDrop; pending independent external audit)",
                },
            ],
        }
    )

    all_algo_refs = sorted(set(suite_0102_refs) | set(suite_0201_refs) | {"crypto-mat-ctqc-root-seed"})
    crypto_deps = [
        {
            "ref": "crypto-proto-ctai-pq-env-v1",
            "dependsOn": all_algo_refs,
        }
    ]
    return components, crypto_deps


# ---------------------------------------------------------------------------
# Artifact 1: CycloneDX 1.7 SBOM + CBOM + CDXA
# ---------------------------------------------------------------------------


def build_cyclonedx_17(
    claims_doc: Dict[str, Any],
    inventory: Dict[str, Any],
    meta: Dict[str, Any],
) -> Dict[str, Any]:
    ws_version = meta["workspace_version"]
    profile_id = str(claims_doc["profile_id"])
    seed_prefix = (
        f"{profile_id}|{ws_version}|{meta['cargo_lock_lf_sha256']}|{meta['claims_lf_sha256']}"
    )

    root_bom_ref = f"pkg:cargo/ctqc@{ws_version}?profile={profile_id}"
    target_bom_ref = f"ctqc-core-target@{ws_version}"
    components: List[Dict[str, Any]] = []
    dependencies: List[Dict[str, Any]] = []

    workspace_refs: List[str] = []
    for crate in inventory["release_crates"]:
        name = str(crate["name"])
        ver = str(crate["version"])
        bom_ref = f"pkg:cargo/{name}@{ver}"
        workspace_refs.append(bom_ref)
        components.append(
            {
                "type": "library",
                "bom-ref": bom_ref,
                "group": "ai.crimsontide",
                "name": name,
                "version": ver,
                "description": str(crate["description"]),
                "purl": bom_ref,
                "scope": "required",
                "licenses": [{"expression": str(crate["license"])}],
                "properties": [
                    {"name": "ctqc:manifest_path", "value": str(crate["manifest_path"])},
                    {"name": "ctqc:crate_types", "value": ",".join(crate["crate_types"])},
                    {"name": "ctqc:edition", "value": str(crate["edition"])},
                    {"name": "ctqc:rust_version", "value": str(crate["rust_version"])},
                ],
            }
        )
        dep_refs: List[str] = []
        for rdep in crate.get("runtime_dependencies", []):
            dep_refs.append(f"pkg:cargo/{rdep['name']}@{rdep['version']}")
        dependencies.append({"ref": bom_ref, "dependsOn": sorted(set(dep_refs))})

    # Pinned third-party crates from Cargo.lock
    for dep in inventory["pinned_third_party_crates"]:
        name = str(dep["name"])
        ver = str(dep["version"])
        bom_ref = f"pkg:cargo/{name}@{ver}"
        usage = str(dep.get("usage", "runtime"))
        scope = "excluded" if usage == "dev-only" else "required"
        components.append(
            {
                "type": "library",
                "bom-ref": bom_ref,
                "name": name,
                "version": ver,
                "purl": bom_ref,
                "scope": scope,
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": str(dep["checksum"]),
                    }
                ],
                "properties": [
                    {"name": "ctqc:usage", "value": usage},
                    {"name": "ctqc:used_by", "value": ",".join(dep.get("used_by", []))},
                    {"name": "ctqc:source", "value": str(dep.get("source", ""))},
                ],
            }
        )

    crypto_components, crypto_deps = build_cbom_crypto_components()
    components.extend(crypto_components)

    dependencies.insert(
        0,
        {
            "ref": root_bom_ref,
            "dependsOn": sorted(workspace_refs + ["crypto-proto-ctai-pq-env-v1"]),
        },
    )
    dependencies.extend(crypto_deps)

    # Definitions: Standards (ctqc.prod.v1 assurance standard with G1.1..G1.10 + EXT-AUDIT-V1)
    requirements: List[Dict[str, Any]] = []
    cdxa_claims: List[Dict[str, Any]] = []
    cdxa_evidence: List[Dict[str, Any]] = []
    attestation_map_internal: List[Dict[str, Any]] = []

    for claim in claims_doc["claims"]:
        cid = str(claim["id"])
        req_ref = f"req-{cid.lower().replace('.', '-')}"
        claim_ref = f"claim-{cid.lower().replace('.', '-')}"

        requirements.append(
            {
                "bom-ref": req_ref,
                "identifier": cid,
                "title": str(claim["title"]),
                "text": str(claim["property"]),
                "descriptions": list(claim["spec_refs"]),
            }
        )

        ev_refs_for_claim: List[str] = []
        non_ext_statuses: List[str] = []
        for idx, eref in enumerate(claim["evidence_refs"], start=1):
            ev_ref = f"ev-{cid.lower().replace('.', '-')}-{idx}"
            ev_refs_for_claim.append(ev_ref)
            status = str(eref["status"])
            if status != "pending_external_audit":
                non_ext_statuses.append(status)

            data_items: List[Dict[str, Any]] = [
                {
                    "name": "verification-record",
                    "classification": "public",
                    "contents": {
                        "attachment": {
                            "contentType": "application/json",
                            "content": json.dumps(
                                {
                                    "gate": str(eref["gate"]),
                                    "artifact_or_test": str(eref["artifact_or_test"]),
                                    "status": status,
                                    "summary": str(eref["summary"]),
                                    **(
                                        {
                                            "formal_model_path": str(eref["formal_model_path"]),
                                            "sha256": str(eref["expected_sha256"]),
                                        }
                                        if eref.get("formal_model_path")
                                        else {}
                                    ),
                                },
                                sort_keys=True,
                            ),
                        }
                    },
                }
            ]
            cdxa_evidence.append(
                {
                    "bom-ref": ev_ref,
                    "propertyName": str(eref["gate"]),
                    "description": f"[{status}] {eref['artifact_or_test']}: {eref['summary']}",
                    "data": data_items,
                    "created": str(claims_doc["assessment_epoch"]),
                    "author": {
                        "name": "CTQC Automated Assurance Pipeline",
                    },
                }
            )

        cdxa_claims.append(
            {
                "bom-ref": claim_ref,
                "target": target_bom_ref,
                "predicate": str(claim["property"]),
                "reasoning": (
                    f"Backed by {len(claim['code_refs'])} verified source files and "
                    f"{len(claim['evidence_refs'])} evidence records. "
                    f"Assumptions: {'; '.join(claim['assumptions'])}"
                ),
                "evidence": ev_refs_for_claim,
            }
        )

        has_pending_linux = any(s == "harness_ready_linux_ci_pending" for s in non_ext_statuses)
        conf_score = 0.8 if has_pending_linux else 1.0
        conf_rationale = (
            "All automated CI and local Docker verification gates pass; Linux CI Kani/BINSEC/libFuzzer harness execution remains open, and independent external audit is pending."
            if has_pending_linux
            else "All automated CI and local Docker verification gates for this claim pass; independent external third-party audit remains pending."
        )
        attestation_map_internal.append(
            {
                "requirement": req_ref,
                "claims": [claim_ref],
                "conformance": {
                    "score": conf_score,
                    "rationale": conf_rationale,
                },
                "confidence": {
                    "score": 0.7 if has_pending_linux else 0.85,
                    "rationale": "First-party automated verification only; third-party independent audit has not yet been completed.",
                },
            }
        )

    # Explicit external third-party audit requirement & claim (honestly score 0.0 / pending)
    ext_req_ref = "req-ext-audit-v1"
    ext_claim_ref = "claim-ext-audit-v1"
    ext_ev_ref = "ev-ext-audit-v1-pending"
    requirements.append(
        {
            "bom-ref": ext_req_ref,
            "identifier": "EXT-AUDIT-V1",
            "title": "Independent Third-Party Cryptographic and Implementation Audit",
            "text": "Publish an independent external cryptographic and Rust/FFI implementation audit report covering docs/v1-production-profile.md §5.1 with all Critical and High findings remediated.",
            "descriptions": ["docs/v1-production-profile.md §5.2", "docs/tier2-audit-checklist.md"],
        }
    )
    cdxa_evidence.append(
        {
            "bom-ref": ext_ev_ref,
            "propertyName": "External Third-Party Audit Status",
            "description": "[pending_independent_external_audit] No independent third-party audit report has been completed or published yet for ctqc.prod.v1.",
            "created": str(claims_doc["assessment_epoch"]),
            "author": {"name": "CTQC Automated Assurance Pipeline"},
        }
    )
    cdxa_claims.append(
        {
            "bom-ref": ext_claim_ref,
            "target": target_bom_ref,
            "predicate": "Independent third-party audit over ctqc.prod.v1 is pending_independent_external_audit and MUST be completed before removing the alpha label for v1.0.0.",
            "reasoning": "Honest release transparency: internal automated gates do not substitute for external cryptographic review.",
            "evidence": [ext_ev_ref],
        }
    )

    # Mitigation strategy claims referenced by bom-ref in conformance.mitigationStrategies
    mit_ext_ref = "mitigation-external-audit-v1"
    mit_zeroize_ci_ref = "mitigation-upstream-zeroize-and-linux-ci"
    cdxa_claims.extend(
        [
            {
                "bom-ref": mit_ext_ref,
                "target": target_bom_ref,
                "predicate": "Complete independent third-party cryptographic and Rust/FFI implementation audit scoped to docs/v1-production-profile.md §5.1 prior to tagging v1.0.0.",
                "reasoning": "Tracked as OPEN-1 in assurance/claims-v1.yaml and docs/v1-production-profile.md.",
                "evidence": [ext_ev_ref],
            },
            {
                "bom-ref": mit_zeroize_ci_ref,
                "target": target_bom_ref,
                "predicate": "Close upstream libcrux-sha3 0.0.12 sponge/SIMD stack zeroization and execute Linux CI Kani/Miri/BINSEC and sustained libFuzzer campaigns prior to tagging v1.0.0.",
                "reasoning": "Tracked as OPEN-2, OPEN-3, and OPEN-4 in assurance/claims-v1.yaml.",
                "evidence": [ext_ev_ref],
            },
        ]
    )

    bom: Dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{deterministic_uuid(seed_prefix, 'cdx-serial')}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "bom-ref": "tool-ctqc-generate-cbom-cdxa",
                        "name": "ci/generate_cbom_cdxa.py",
                        "version": ws_version,
                        "description": "Zero-dependency deterministic CTQC CycloneDX 1.7 SBOM+CBOM+CDXA and OSCAL 1.1.3 generator.",
                    }
                ]
            },
            "component": {
                "type": "library",
                "bom-ref": root_bom_ref,
                "group": "ai.crimsontide",
                "name": "ctqc",
                "version": ws_version,
                "description": str(claims_doc["top_goal"]["statement"]),
                "purl": root_bom_ref,
                "licenses": [{"expression": str(inventory["workspace"]["license"])}],
            },
            "properties": [
                {"name": "ctqc:profile_id", "value": profile_id},
                {"name": "ctqc:assessment_epoch", "value": str(claims_doc["assessment_epoch"])},
                {"name": "ctqc:cargo_lock_lf_sha256", "value": meta["cargo_lock_lf_sha256"]},
                {"name": "ctqc:claims_graph_lf_sha256", "value": meta["claims_lf_sha256"]},
                {"name": "ctqc:release_inventory_lf_sha256", "value": meta["inventory_lf_sha256"]},
                {
                    "name": "ctqc:external_audit_status",
                    "value": str(claims_doc["external_audit_status"]),
                },
            ],
        },
        "components": components,
        "dependencies": dependencies,
        "definitions": {
            "standards": [
                {
                    "bom-ref": "std-ctqc-prod-v1",
                    "name": "CTQC v1.0 Production Profile Assurance Standard (ctqc.prod.v1)",
                    "version": ws_version,
                    "description": str(claims_doc["top_goal"]["statement"]),
                    "owner": "CrimsontideAI Limited",
                    "requirements": requirements,
                }
            ]
        },
        "declarations": {
            "assessors": [
                {
                    "bom-ref": "assessor-ctqc-internal-ci",
                    "thirdParty": False,
                    "organization": {
                        "name": "CrimsontideAI Limited (Automated CI & Internal Assurance)",
                    },
                },
                {
                    "bom-ref": "assessor-pending-external-auditor",
                    "thirdParty": True,
                    "organization": {
                        "name": "Pending Independent Third-Party Cryptographic Auditor",
                    },
                },
            ],
            "attestations": [
                {
                    "summary": "First-party automated verification across CI, 4-lineage independent oracles, Gate 3/4/5 TIMECOP, and ProVerif 2.05 (external audit pending).",
                    "assessor": "assessor-ctqc-internal-ci",
                    "map": attestation_map_internal,
                },
                {
                    "summary": "Independent external third-party cryptographic and implementation audit (NOT YET COMPLETED — pending_independent_external_audit).",
                    "assessor": "assessor-pending-external-auditor",
                    "map": [
                        {
                            "requirement": ext_req_ref,
                            "claims": [ext_claim_ref],
                            "conformance": {
                                "score": 0.0,
                                "rationale": "Independent external third-party cryptographic and Rust/FFI implementation audit has not yet been performed (pending_independent_external_audit).",
                                "mitigationStrategies": [
                                    mit_ext_ref,
                                    mit_zeroize_ci_ref,
                                ],
                            },
                            "confidence": {
                                "score": 1.0,
                                "rationale": "Verified transparently that no external audit report is claimed or attached.",
                            },
                        }
                    ],
                },
            ],
            "claims": cdxa_claims,
            "evidence": cdxa_evidence,
            "targets": {
                "components": [
                    {
                        "type": "library",
                        "bom-ref": target_bom_ref,
                        "name": "ctqc",
                        "version": ws_version,
                        "purl": root_bom_ref,
                    }
                ]
            },
            "affirmation": {
                "statement": (
                    "Internal automated verification gates (CI clippy/no_std/tests, 5-language conformance, "
                    "4-lineage independent oracles, Gate 3 disassembly, Gate 4 SILENT/RTLF + Welch, Gate 5 "
                    "Docker Valgrind TIMECOP, and ProVerif 2.05 proofs) are verified as recorded in "
                    "assurance/claims-v1.yaml. Independent third-party cryptographic and implementation audit "
                    "is EXPLICITLY PENDING (pending_independent_external_audit) and Linux CI execution of "
                    "Kani/Miri/BINSEC and sustained libFuzzer campaigns remain open pre-v1.0.0 exit criteria."
                ),
                "signatories": [
                    {
                        "name": "CTQC Release Engineering (Automated First-Party Declaration)",
                        "role": "First-Party Assurance Automation — External Audit Pending",
                    }
                ],
            },
        },
    }
    return bom


# ---------------------------------------------------------------------------
# Artifact 2: NIST OSCAL 1.1.3 Assessment Results
# ---------------------------------------------------------------------------


def build_oscal_113(
    claims_doc: Dict[str, Any],
    meta: Dict[str, Any],
) -> Dict[str, Any]:
    ws_version = meta["workspace_version"]
    profile_id = str(claims_doc["profile_id"])
    epoch = str(claims_doc["assessment_epoch"])
    seed_prefix = (
        f"{profile_id}|{ws_version}|{meta['cargo_lock_lf_sha256']}|{meta['claims_lf_sha256']}"
    )

    observations: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    include_controls: List[Dict[str, str]] = []

    for claim in claims_doc["claims"]:
        cid = str(claim["id"])
        control_id = cid.lower().replace(".", "-")
        include_controls.append({"control-id": control_id})

        claim_auto_obs_uuids: List[str] = []
        claim_all_obs_uuids: List[str] = []
        non_ext_statuses: List[str] = []

        for idx, eref in enumerate(claim["evidence_refs"], start=1):
            obs_uuid = deterministic_uuid(seed_prefix, f"oscal-obs-{cid}-{idx}")
            status = str(eref["status"])
            claim_all_obs_uuids.append(obs_uuid)
            if status != "pending_external_audit":
                claim_auto_obs_uuids.append(obs_uuid)
                non_ext_statuses.append(status)

            # Only gates executed automatically in per-PR CI are classified as TEST.
            # Manual local/Docker campaigns, unexecuted pending harnesses, and pending
            # external audits are recorded honestly as EXAMINE with explicit remarks.
            if status == "verified_in_ci":
                methods = ["TEST"]
                obs_remarks: Optional[str] = None
            elif status == "verified_locally_docker":
                methods = ["EXAMINE"]
                obs_remarks = (
                    "Verified via manually invoked local/Docker verification campaign; "
                    "not executed automatically on per-PR GitHub Actions CI."
                )
            elif status == "harness_ready_linux_ci_pending":
                methods = ["EXAMINE"]
                obs_remarks = (
                    "Verification harness implemented and syntax/dry-run checked, "
                    "but full execution in Linux CI is pending (unexecuted)."
                )
            else:
                methods = ["EXAMINE"]
                obs_remarks = (
                    "Independent third-party external audit has not yet been executed "
                    "(pending_independent_external_audit)."
                )

            props: List[Dict[str, str]] = [
                {"name": "claim-id", "value": cid},
                {"name": "gate", "value": str(eref["gate"])},
                {"name": "verification-status", "value": status},
                {"name": "artifact-or-test", "value": str(eref["artifact_or_test"])},
            ]
            if eref.get("formal_model_path"):
                props.append(
                    {"name": "formal-model-sha256", "value": str(eref["expected_sha256"])}
                )

            obs_entry: Dict[str, Any] = {
                "uuid": obs_uuid,
                "title": f"{cid} — {eref['gate']}",
                "description": str(eref["summary"]),
                "methods": methods,
                "collected": epoch,
                "relevant-evidence": [
                    {
                        "href": f"../../{eref['artifact_or_test']}"
                        if "/" in str(eref["artifact_or_test"])
                        else str(eref["artifact_or_test"]),
                        "description": f"{eref['gate']} ({status})",
                    }
                ],
                "props": props,
            }
            if obs_remarks is not None:
                obs_entry["remarks"] = obs_remarks
            observations.append(obs_entry)

        # Finding A: Per-PR CI automated verification objective for claim G1.x.
        # Satisfied ONLY when every non-external gate for the claim is verified_in_ci.
        ci_all_verified = bool(non_ext_statuses) and all(
            s == "verified_in_ci" for s in non_ext_statuses
        )
        has_pending_harness = any(
            s == "harness_ready_linux_ci_pending" for s in non_ext_statuses
        )
        has_local_docker = any(
            s == "verified_locally_docker" for s in non_ext_statuses
        )
        auto_state = "satisfied" if ci_all_verified else "not-satisfied"
        if ci_all_verified:
            auto_reason = "all-per-pr-ci-gates-verified"
            auto_desc_tail = "All automated per-PR CI verification gates for this claim passed."
        elif has_pending_harness and has_local_docker:
            auto_reason = "manual-local-docker-and-pending-linux-ci-gates"
            auto_desc_tail = (
                "Per-PR CI gates passed, while local/Docker campaigns are manual (not per-PR CI) "
                "and Linux CI harness execution (Kani/BINSEC/libFuzzer) remains pending."
            )
        elif has_pending_harness:
            auto_reason = "harness-ready-linux-ci-pending"
            auto_desc_tail = (
                "Per-PR CI gates passed, while Linux CI harness execution "
                "(Kani/BINSEC/libFuzzer) remains pending (unexecuted)."
            )
        else:
            auto_reason = "manual-local-docker-not-in-per-pr-ci"
            auto_desc_tail = (
                "Per-PR CI gates passed, while additional assurance evidence relies on "
                "manually invoked local/Docker verification campaigns rather than per-PR CI."
            )

        findings.append(
            {
                "uuid": deterministic_uuid(seed_prefix, f"oscal-finding-{cid}-auto"),
                "title": f"{cid} Automated Per-PR CI Verification Gates ({claim['title']})",
                "description": (
                    f"Evaluates automated per-PR CI verification evidence for {cid}. "
                    + auto_desc_tail
                ),
                "target": {
                    "type": "objective-id",
                    "target-id": f"{control_id}-automated",
                    "status": {
                        "state": auto_state,
                        "reason": auto_reason,
                    },
                },
                "related-observations": [
                    {"observation-uuid": u} for u in claim_auto_obs_uuids
                ],
                "props": [
                    {"name": "gsn-claim-id", "value": cid},
                    {"name": "scope", "value": "automated-per-pr-ci-gates"},
                ],
            }
        )

        # Finding B: Full v1.0 release-readiness objective (requires external audit)
        findings.append(
            {
                "uuid": deterministic_uuid(seed_prefix, f"oscal-finding-{cid}-v1-release"),
                "title": f"{cid} Full v1.0 Production Readiness (External Audit Gate)",
                "description": (
                    f"Full v1.0 production certification for {cid} remains not-satisfied until "
                    f"independent third-party external audit (pending_independent_external_audit) "
                    f"and any pending Linux CI formal/symbolic gates complete."
                ),
                "target": {
                    "type": "objective-id",
                    "target-id": control_id,
                    "status": {
                        "state": "not-satisfied",
                        "reason": "pending-independent-external-audit",
                    },
                },
                "related-observations": [
                    {"observation-uuid": u} for u in claim_all_obs_uuids
                ],
                "props": [
                    {"name": "gsn-claim-id", "value": cid},
                    {"name": "scope", "value": "v1-production-release-gate"},
                ],
            }
        )

    # Open pre-v1.0 exit criteria observations + top-level external audit finding
    include_controls.append({"control-id": "ext-audit-v1"})
    open_obs_uuids: List[str] = []
    for item in claims_doc.get("open_audit_items", []):
        oid = str(item["id"])
        obs_uuid = deterministic_uuid(seed_prefix, f"oscal-obs-open-{oid}")
        open_obs_uuids.append(obs_uuid)
        observations.append(
            {
                "uuid": obs_uuid,
                "title": f"{oid} — {item['title']}",
                "description": str(item["description"]),
                "methods": ["EXAMINE"],
                "collected": epoch,
                "relevant-evidence": [
                    {
                        "href": f"../../{item['tracking_ref']}",
                        "description": f"{item['category']} ({item['status']})",
                    }
                ],
                "props": [
                    {"name": "open-item-id", "value": oid},
                    {"name": "category", "value": str(item["category"])},
                    {"name": "verification-status", "value": str(item["status"])},
                ],
            }
        )

    findings.append(
        {
            "uuid": deterministic_uuid(seed_prefix, "oscal-finding-ext-audit-v1"),
            "title": "EXT-AUDIT-V1 Independent Third-Party Audit and Pre-v1.0 Exit Criteria",
            "description": (
                "Top-level release gate tracking independent third-party cryptographic and "
                "implementation audit (pending_independent_external_audit), upstream libcrux-sha3 "
                "sponge/SIMD stack zeroization, Linux CI Miri/Kani/BINSEC execution, and sustained "
                "libFuzzer campaigns."
            ),
            "target": {
                "type": "objective-id",
                "target-id": "ext-audit-v1",
                "status": {
                    "state": "not-satisfied",
                    "reason": "pending-independent-external-audit",
                },
            },
            "related-observations": [{"observation-uuid": u} for u in open_obs_uuids],
            "props": [
                {"name": "gsn-claim-id", "value": "G1"},
                {"name": "external-audit-status", "value": str(claims_doc["external_audit_status"])},
            ],
        }
    )

    return {
        "assessment-results": {
            "uuid": deterministic_uuid(seed_prefix, "oscal-doc-uuid"),
            "metadata": {
                "title": f"CTQC ({profile_id}) Automated Assurance & Pre-v1.0 Assessment Results",
                "last-modified": epoch,
                "version": ws_version,
                "oscal-version": "1.1.3",
                "roles": [
                    {"id": "first-party-assessor", "title": "CTQC Automated First-Party Assessor"},
                    {
                        "id": "external-auditor",
                        "title": "Independent Third-Party Cryptographic Auditor (Pending)",
                    },
                ],
                "parties": [
                    {
                        "uuid": deterministic_uuid(seed_prefix, "party-crimsontide"),
                        "type": "organization",
                        "name": "CrimsontideAI Limited",
                    }
                ],
                "props": [
                    {"name": "profile-id", "value": profile_id},
                    {"name": "cargo-lock-lf-sha256", "value": meta["cargo_lock_lf_sha256"]},
                    {"name": "claims-graph-lf-sha256", "value": meta["claims_lf_sha256"]},
                    {
                        "name": "external-audit-status",
                        "value": str(claims_doc["external_audit_status"]),
                    },
                ],
            },
            "import-ap": {
                "href": "#ctqc-v1-assessment-plan",
                "remarks": "References the internal back-matter resource describing the CTQC v1.0 GSN v3 assurance plan (assurance/claims-v1.yaml).",
            },
            "results": [
                {
                    "uuid": deterministic_uuid(seed_prefix, "oscal-result-v1"),
                    "title": f"{profile_id} v{ws_version} Claim-to-Evidence Assessment",
                    "description": str(claims_doc["top_goal"]["statement"]),
                    "start": epoch,
                    "end": epoch,
                    "reviewed-controls": {
                        "control-selections": [
                            {
                                "description": "CTQC ctqc.prod.v1 GSN v3 claims G1.1-G1.10 and EXT-AUDIT-V1.",
                                "include-controls": include_controls,
                            }
                        ]
                    },
                    "observations": observations,
                    "findings": findings,
                }
            ],
            "back-matter": {
                "resources": [
                    {
                        "uuid": deterministic_uuid(seed_prefix, "oscal-ap-resource"),
                        "title": "CTQC v1.0 Production Profile Assurance Plan (GSN v3 Claim Graph)",
                        "description": (
                            "Canonical machine-verifiable claim-to-evidence graph (assurance/claims-v1.yaml) "
                            "defining ctqc.prod.v1 assurance objectives G1.1-G1.10 and pre-v1.0 exit criteria."
                        ),
                        "props": [
                            {"name": "id", "value": "ctqc-v1-assessment-plan"},
                            {"name": "profile-id", "value": profile_id},
                            {"name": "source-path", "value": CLAIMS_YAML_REL.as_posix()},
                        ],
                        "rlinks": [
                            {
                                "href": CLAIMS_YAML_REL.as_posix(),
                                "media-type": "application/yaml",
                                "hashes": [
                                    {
                                        "algorithm": "SHA-256",
                                        "value": meta["claims_lf_sha256"],
                                    }
                                ],
                            }
                        ],
                    }
                ]
            },
        }
    }


# ---------------------------------------------------------------------------
# Artifact 3: Human-Readable Claim-to-Evidence Matrix Markdown
# ---------------------------------------------------------------------------


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def build_matrix_markdown(
    claims_doc: Dict[str, Any],
    cdx_doc: Dict[str, Any],
    oscal_doc: Dict[str, Any],
    meta: Dict[str, Any],
) -> str:
    ws_version = meta["workspace_version"]
    profile_id = str(claims_doc["profile_id"])
    crypto_assets = [
        c for c in cdx_doc["components"] if c.get("type") == "cryptographic-asset"
    ]
    third_party_crates = [
        c
        for c in cdx_doc["components"]
        if c.get("type") == "library" and c.get("group") != "ai.crimsontide"
    ]
    oscal_findings = oscal_doc["assessment-results"]["results"][0]["findings"]
    satisfied_auto = sum(
        1
        for f in oscal_findings
        if f["target"]["target-id"].endswith("-automated")
        and f["target"]["status"]["state"] == "satisfied"
    )
    total_auto = sum(
        1 for f in oscal_findings if f["target"]["target-id"].endswith("-automated")
    )

    lines: List[str] = [
        "# CTQC v1.0 Claim-to-Evidence Matrix (GSN v3)",
        "",
        "> **Machine-Generated Artifact** — Do not hand-edit. Generated deterministically by `ci/generate_cbom_cdxa.py --write` from [`assurance/claims-v1.yaml`](../../assurance/claims-v1.yaml), [`docs/release-inventory-v1.json`](../release-inventory-v1.json), `Cargo.lock`, and live repository verification.",
        "> **External Audit Status:** `pending_independent_external_audit` — Internal automated gates and local Docker formal/side-channel proofs pass as recorded below; independent third-party cryptographic and implementation audit remains a mandatory pre-v1.0.0 release exit criterion.",
        "",
        "## 1. Snapshot Metadata & Assurance Summary",
        "",
        "| Metric | Verified Value |",
        "|---|---|",
        f"| **Profile ID** | `{profile_id}` (`0x01`–`0x04` over `0x0102` and `0x0201`) |",
        f"| **Workspace Version** | `{ws_version}` |",
        f"| **GSN v3 Sub-Claims** | `{len(claims_doc['claims'])}` (`G1.1`–`G1.10`) |",
        f"| **Verified Source Files / Symbols** | `{meta['code_ref_count']}` file references / `{meta['symbol_check_count']}` live symbol assertions |",
        f"| **Per-PR CI-Only Claim Findings Satisfied** | `{satisfied_auto} / {total_auto}` (`{total_auto - satisfied_auto}` include manual local/Docker campaigns or pending Linux CI Kani/BINSEC/libFuzzer harnesses) |",
        f"| **CycloneDX 1.7 Cryptographic Assets (CBOM)** | `{len(crypto_assets)}` (`docs/assurance/ctqc-v1-sbom-cbom-cdxa.cdx.json`) |",
        f"| **Pinned Third-Party Crates (`Cargo.lock`)** | `{len(third_party_crates)}` (exact SHA-256 verified) |",
        f"| **`Cargo.lock` LF SHA-256** | `{meta['cargo_lock_lf_sha256']}` |",
        f"| **`assurance/claims-v1.yaml` LF SHA-256** | `{meta['claims_lf_sha256']}` |",
        f"| **External Audit Status** | `{claims_doc['external_audit_status']}` |",
        "",
        "## 2. GSN v3 Top Goal, Strategies & Global Assumptions",
        "",
        f"- **Top Goal `{claims_doc['top_goal']['id']}`:** {claims_doc['top_goal']['statement']}",
        "",
        "### Argument Strategies",
        "",
    ]

    for strat in claims_doc["strategies"]:
        children = ", ".join(f"`{c}`" for c in strat["children"])
        lines.append(f"- **`{strat['id']}`** (*parent `{strat['parent']}`*): {strat['title']} -> {children}")

    lines.extend(["", "### Global Assumptions", ""])
    for assump in claims_doc["global_assumptions"]:
        lines.append(f"- **`{assump['id']}`:** {assump['description']}")

    lines.extend(
        [
            "",
            "## 3. Claim-to-Evidence Traceability Matrix (`G1.1`–`G1.10`)",
            "",
            "| Claim | Title | Spec Refs | Live Code Files | Gate Status Summary |",
            "|---|---|---|---|---|",
        ]
    )

    for claim in claims_doc["claims"]:
        cid = str(claim["id"])
        specs = ", ".join(f"`{_md_escape(s)}`" for s in claim["spec_refs"])
        total_syms = sum(len(cr["symbols"]) for cr in claim["code_refs"])
        code_summary = f"{len(claim['code_refs'])} files ({total_syms} syms)"
        status_counts: dict[str, int] = {}
        for er in claim["evidence_refs"]:
            st = str(er["status"])
            status_counts[st] = status_counts.get(st, 0) + 1
        status_str = ", ".join(f"`{k}` x{v}" for k, v in status_counts.items())
        lines.append(
            f"| **`{cid}`** "
            f"| {_md_escape(claim['title'])} "
            f"| {specs} "
            f"| {code_summary} "
            f"| {status_str} |"
        )

    lines.extend(["", "### Detailed Claim Cards (`G1.1`–`G1.10`)", ""])
    for claim in claims_doc["claims"]:
        cid = str(claim["id"])
        lines.append(f"#### `{cid}` — {_md_escape(claim['title'])}")
        lines.append("")
        lines.append(f"- **Property:** {_md_escape(claim['property'])}")
        specs = ", ".join(f"`{_md_escape(s)}`" for s in claim["spec_refs"])
        lines.append(f"- **Spec Refs:** {specs}")
        codes = ", ".join(
            f"`{_md_escape(cr['path'])}` ({len(cr['symbols'])} syms)"
            for cr in claim["code_refs"]
        )
        lines.append(f"- **Live Code Refs:** {codes}")
        lines.append("- **Evidence & Status:**")
        for er in claim["evidence_refs"]:
            lines.append(
                f"  - **{_md_escape(er['gate'])}**: `{_md_escape(er['status'])}` "
                f"(`{_md_escape(er['artifact_or_test'])}`)"
            )
        lines.append("- **Key Assumptions:**")
        for a in claim["assumptions"]:
            lines.append(f"  - {_md_escape(a)}")
        lines.append("- **Supported Configurations:**")
        for c in claim["supported_configurations"]:
            lines.append(f"  - {_md_escape(c)}")
        lines.append("")

    lines.extend(
        [
            "",
            "## 4. Live-Verified Formal Model Digests",
            "",
            "| Formal Model | LF SHA-256 | Lines |",
            "|---|---|---:|",
        ]
    )
    for model_rel, (sha, lcount) in sorted(meta["live_formal"].items()):
        lines.append(f"| `{model_rel}` | `{sha}` | `{lcount}` |")

    lines.extend(
        [
            "",
            "## 5. CycloneDX 1.7 Cryptographic Bill of Materials (CBOM) Summary",
            "",
            "| Asset | Type | Primitive / Role | Parameter Set | Classical / NIST PQ Level | OID | Audit Tier |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for comp in crypto_assets:
        cp = comp["cryptoProperties"]
        atype = cp["assetType"]
        oid = cp.get("oid", "—")
        props_map = {p["name"]: p["value"] for p in comp.get("properties", [])}
        tier = props_map.get("ctqc:audit_tier", "—")
        if atype == "algorithm":
            ap = cp["algorithmProperties"]
            prim = ap.get("primitive", "—")
            pset = ap.get("parameterSetIdentifier", "—")
            sec = f"{ap.get('classicalSecurityLevel', '—')}b / Cat {ap.get('nistQuantumSecurityLevel', '—')}"
        elif atype == "protocol":
            prim = "protocol"
            pset = "0x0102, 0x0201 (0x01–0x04)"
            sec = "Cat 5 (0x0102) / Cat 3 (0x0201)"
        else:
            prim = cp["relatedCryptoMaterialProperties"].get("type", "material")
            pset = f"{cp['relatedCryptoMaterialProperties'].get('size', '—')}-bit"
            sec = "GuardedSecretBox / ZeroizeOnDrop"
        lines.append(
            f"| **`{_md_escape(comp['name'])}`** | `{atype}` | `{prim}` | `{_md_escape(str(pset))}` | {sec} | `{oid}` | {_md_escape(tier)} |"
        )

    lines.extend(
        [
            "",
            "## 6. Open Pre-v1.0 Audit & Verification Exit Criteria",
            "",
            "| ID | Category | Status | Item | Tracking Reference |",
            "|---|---|---|---|---|",
        ]
    )
    for item in claims_doc.get("open_audit_items", []):
        lines.append(
            f"| **`{item['id']}`** | `{item['category']}` | `{item['status']}` | "
            f"**{_md_escape(item['title'])}** | "
            f"`{item['tracking_ref']}` |"
        )
    lines.extend(["", "### Open Exit Criteria Details", ""])
    for item in claims_doc.get("open_audit_items", []):
        lines.append(
            f"- **`{item['id']}` ({_md_escape(item['title'])}):** {_md_escape(item['description'])}"
        )

    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Serialization, Diffing & CLI
# ---------------------------------------------------------------------------


CDX_VALID_PRIMITIVES = frozenset(
    {
        "drbg",
        "mac",
        "block-cipher",
        "stream-cipher",
        "signature",
        "hash",
        "pke",
        "xof",
        "kdf",
        "key-agree",
        "kem",
        "ae",
        "combiner",
        "other",
        "unknown",
    }
)

CDX_VALID_CRYPTO_FUNCTIONS = frozenset(
    {
        "generate",
        "keygen",
        "encrypt",
        "decrypt",
        "digest",
        "tag",
        "keyderive",
        "sign",
        "verify",
        "encapsulate",
        "decapsulate",
        "other",
        "unknown",
    }
)

BOM_REF_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")


def _collect_bom_refs(obj: Any, acc: List[str]) -> None:
    if isinstance(obj, dict):
        if "bom-ref" in obj:
            acc.append(str(obj["bom-ref"]))
        for val in obj.values():
            _collect_bom_refs(val, acc)
    elif isinstance(obj, list):
        for item in obj:
            _collect_bom_refs(item, acc)


def validate_generated_artifacts(
    cdx_doc: Dict[str, Any],
    oscal_doc: Dict[str, Any],
    repo_root: Path,
) -> None:
    """Enforce CycloneDX 1.7 schema validity, OSCAL 1.1.3 honesty, and TOML fallback parity."""
    errors: List[str] = []

    cdx_raw = json.dumps(cdx_doc)
    if "key-agreement" in cdx_raw:
        errors.append("CycloneDX 1.7 violation: invalid enum 'key-agreement' present (must use 'key-agree')")

    # 1. Global bom-ref uniqueness across metadata.component, components[], targets[], declarations
    all_refs: List[str] = []
    _collect_bom_refs(cdx_doc, all_refs)
    seen_refs: set[str] = set()
    dup_refs: set[str] = set()
    for ref in all_refs:
        if ref in seen_refs:
            dup_refs.add(ref)
        seen_refs.add(ref)
    if dup_refs:
        errors.append(f"CycloneDX 1.7 violation: duplicate bom-ref(s): {sorted(dup_refs)}")

    # 2. Algorithm properties schema compliance
    for comp in cdx_doc.get("components", []):
        if comp.get("type") != "cryptographic-asset":
            continue
        cp = comp.get("cryptoProperties", {})
        if cp.get("assetType") != "algorithm":
            continue
        ap = cp.get("algorithmProperties", {})
        if "algorithmFamily" in ap:
            errors.append(f"CycloneDX 1.7 violation: non-schema algorithmFamily in {comp.get('name')}")
        if "curve" in ap:
            errors.append(f"CycloneDX 1.7 violation: deprecated 'curve' field in {comp.get('name')}")
        prim = ap.get("primitive")
        if prim not in CDX_VALID_PRIMITIVES:
            errors.append(f"CycloneDX 1.7 violation: invalid primitive {prim!r} in {comp.get('name')}")
        for fn in ap.get("cryptoFunctions", []):
            if fn not in CDX_VALID_CRYPTO_FUNCTIONS:
                errors.append(f"CycloneDX 1.7 violation: invalid cryptoFunction {fn!r} in {comp.get('name')}")
        prop_names = {p.get("name") for p in comp.get("properties", []) if isinstance(p, dict)}
        if "ctqc:algorithm_family" not in prop_names:
            errors.append(f"CycloneDX 1.7 violation: missing ctqc:algorithm_family property in {comp.get('name')}")

    # 3. mitigationStrategies must be valid bom-ref identifiers referencing declarations.claims
    claim_refs = {c.get("bom-ref") for c in cdx_doc.get("declarations", {}).get("claims", [])}
    for att in cdx_doc.get("declarations", {}).get("attestations", []):
        for entry in att.get("map", []):
            for strat in entry.get("conformance", {}).get("mitigationStrategies", []):
                if not isinstance(strat, str) or not BOM_REF_RE.fullmatch(strat):
                    errors.append(
                        f"CycloneDX 1.7 violation: mitigationStrategies entry is not a valid bom-ref: {strat!r}"
                    )
                elif strat not in claim_refs:
                    errors.append(
                        f"CycloneDX 1.7 violation: mitigationStrategies ref {strat!r} missing from declarations.claims"
                    )

    # 4. OSCAL 1.1.3 import-ap and honest TEST/satisfied classification
    ar = oscal_doc.get("assessment-results", {})
    import_href = str(ar.get("import-ap", {}).get("href", ""))
    if not import_href or ".." in import_href or not (
        import_href.startswith("#") or import_href.startswith("https://") or import_href.startswith("urn:")
    ):
        errors.append(f"OSCAL 1.1.3 violation: invalid import-ap href {import_href!r}")
    if import_href.startswith("#"):
        bm_resources = ar.get("back-matter", {}).get("resources", [])
        if not bm_resources:
            errors.append("OSCAL 1.1.3 violation: fragment import-ap href requires back-matter.resources")

    results = ar.get("results", [])
    if results:
        obs_by_uuid = {o["uuid"]: o for o in results[0].get("observations", [])}
        for obs in results[0].get("observations", []):
            props = {p.get("name"): p.get("value") for p in obs.get("props", [])}
            status = props.get("verification-status", "")
            methods = obs.get("methods", [])
            if status == "verified_in_ci":
                if methods != ["TEST"]:
                    errors.append(f"OSCAL violation: CI gate {obs.get('title')} must use methods=['TEST']")
            else:
                if "TEST" in methods:
                    errors.append(
                        f"OSCAL violation: non-CI/pending gate {obs.get('title')} ({status}) must not claim TEST"
                    )
        for finding in results[0].get("findings", []):
            if finding.get("target", {}).get("target-id", "").endswith("-automated"):
                rel_statuses = []
                for ro in finding.get("related-observations", []):
                    obs = obs_by_uuid.get(ro.get("observation-uuid"), {})
                    props = {p.get("name"): p.get("value") for p in obs.get("props", [])}
                    rel_statuses.append(props.get("verification-status", ""))
                expected_state = (
                    "satisfied"
                    if rel_statuses and all(s == "verified_in_ci" for s in rel_statuses)
                    else "not-satisfied"
                )
                actual_state = finding.get("target", {}).get("status", {}).get("state")
                if actual_state != expected_state:
                    errors.append(
                        f"OSCAL violation: finding {finding['target']['target-id']} state={actual_state!r} "
                        f"expected={expected_state!r}"
                    )

    # 5. Python 3.9/3.10 TOML fallback parity against stdlib tomllib (when available)
    if tomllib is not None:
        for rel in (CARGO_TOML_REL, CARGO_LOCK_REL):
            raw_text = (repo_root / rel).read_text(encoding="utf-8")
            ref_parsed = tomllib.loads(raw_text)
            fb_parsed = _parse_toml_fallback(raw_text)
            if fb_parsed != ref_parsed:
                errors.append(f"TOML fallback parser diverged from tomllib on {rel.as_posix()}")

    if errors:
        raise RuntimeError(
            "Generated assurance artifact validation failed:\n" + "\n".join(f"  - {e}" for e in errors)
        )


def run_self_test(repo_root: Path) -> int:
    """Run offline self-tests covering CycloneDX 1.7, OSCAL 1.1.3, YAML 1.2, and TOML fallback parity."""
    # 1. YAML scalar & multi-document hardening checks
    sample = parse_yaml_subset(
        "suite: 0102\n"
        "hex: 0x0102\n"
        "cap_t: True\n"
        "cap_f: False\n"
        "ver: 1.10\n"
        "real_t: true\n"
        "real_f: false\n"
        "zero: 0\n"
        "num: -42\n"
        "nil: null\n"
    )
    assert sample["suite"] == "0102" and isinstance(sample["suite"], str)
    assert sample["hex"] == "0x0102" and isinstance(sample["hex"], str)
    assert sample["cap_t"] == "True" and isinstance(sample["cap_t"], str)
    assert sample["cap_f"] == "False" and isinstance(sample["cap_f"], str)
    assert sample["ver"] == "1.10" and isinstance(sample["ver"], str)
    assert sample["real_t"] is True and sample["real_f"] is False
    assert sample["zero"] == 0 and type(sample["zero"]) is int
    assert sample["num"] == -42 and type(sample["num"]) is int
    assert sample["nil"] is None

    try:
        parse_yaml_subset("first: 1\n---\nsecond: 2\n")
    except ValueError:
        pass
    else:
        raise AssertionError("Multi-document YAML mid-file '---' was NOT rejected")

    # 2. Build CycloneDX 1.7 + OSCAL 1.1.3 from live repo docs and run strict schema + TOML parity checks
    claims_doc = parse_yaml_subset((repo_root / CLAIMS_YAML_REL).read_text(encoding="utf-8"))
    inventory = json.loads((repo_root / INVENTORY_JSON_REL).read_text(encoding="utf-8"))
    cargo_toml = load_toml_compat(repo_root / CARGO_TOML_REL)
    ws_version = str(cargo_toml.get("workspace", {}).get("package", {}).get("version", ""))
    lock_sha, _ = normalized_lf_sha256_and_lines(repo_root / CARGO_LOCK_REL)
    claims_sha, _ = normalized_lf_sha256_and_lines(repo_root / CLAIMS_YAML_REL)
    inv_sha, _ = normalized_lf_sha256_and_lines(repo_root / INVENTORY_JSON_REL)
    meta = {
        "workspace_version": ws_version,
        "cargo_lock_lf_sha256": lock_sha,
        "claims_lf_sha256": claims_sha,
        "inventory_lf_sha256": inv_sha,
    }
    cdx_doc = build_cyclonedx_17(claims_doc, inventory, meta)
    oscal_doc = build_oscal_113(claims_doc, meta)
    validate_generated_artifacts(cdx_doc, oscal_doc, repo_root)

    # 3. Negative schema assertions: prove validator fails closed on known schema bugs
    import copy

    bad_cdx = copy.deepcopy(cdx_doc)
    bad_cdx["declarations"]["targets"]["components"][0]["bom-ref"] = bad_cdx["metadata"]["component"]["bom-ref"]
    try:
        validate_generated_artifacts(bad_cdx, oscal_doc, repo_root)
    except RuntimeError as exc:
        assert "duplicate bom-ref" in str(exc)
    else:
        raise AssertionError("Duplicate bom-ref was NOT rejected by validate_generated_artifacts")

    bad_cdx2 = copy.deepcopy(cdx_doc)
    bad_cdx2["declarations"]["attestations"][1]["map"][0]["conformance"]["mitigationStrategies"] = [
        "Raw prose string with spaces"
    ]
    try:
        validate_generated_artifacts(bad_cdx2, oscal_doc, repo_root)
    except RuntimeError as exc:
        assert "mitigationStrategies" in str(exc)
    else:
        raise AssertionError("Raw prose mitigationStrategies was NOT rejected")

    bad_oscal = copy.deepcopy(oscal_doc)
    for obs in bad_oscal["assessment-results"]["results"][0]["observations"]:
        props = {p["name"]: p["value"] for p in obs["props"]}
        if props.get("verification-status") == "harness_ready_linux_ci_pending":
            obs["methods"] = ["TEST"]
            break
    try:
        validate_generated_artifacts(cdx_doc, bad_oscal, repo_root)
    except RuntimeError as exc:
        assert "must not claim TEST" in str(exc)
    else:
        raise AssertionError("Pending harness marked TEST was NOT rejected")

    cbom_count = sum(1 for c in cdx_doc["components"] if c.get("type") == "cryptographic-asset")
    print(
        f"[generate_cbom_cdxa] SELF-TEST PASS "
        f"(claims={len(claims_doc['claims'])}, cbom_assets={cbom_count}, "
        f"total_components={len(cdx_doc['components'])}, toml_fallback_parity=OK)."
    )
    return 0


def render_all(repo_root: Path) -> Tuple[Dict[Path, str], Dict[str, Any]]:
    claims_text = (repo_root / CLAIMS_YAML_REL).read_text(encoding="utf-8")
    claims_doc = parse_yaml_subset(claims_text)
    if not isinstance(claims_doc, dict):
        raise RuntimeError("assurance/claims-v1.yaml root must be a YAML mapping")

    inventory = json.loads((repo_root / INVENTORY_JSON_REL).read_text(encoding="utf-8"))
    cargo_toml = load_toml_compat(repo_root / CARGO_TOML_REL)
    cargo_lock = load_toml_compat(repo_root / CARGO_LOCK_REL)

    meta = validate_inputs(repo_root, claims_doc, inventory, cargo_toml, cargo_lock)

    cdx_doc = build_cyclonedx_17(claims_doc, inventory, meta)
    oscal_doc = build_oscal_113(claims_doc, meta)
    validate_generated_artifacts(cdx_doc, oscal_doc, repo_root)
    matrix_md = build_matrix_markdown(claims_doc, cdx_doc, oscal_doc, meta)

    outputs: Dict[Path, str] = {
        CDX_OUT_REL: json.dumps(cdx_doc, indent=2, ensure_ascii=False) + "\n",
        OSCAL_OUT_REL: json.dumps(oscal_doc, indent=2, ensure_ascii=False) + "\n",
        MATRIX_OUT_REL: matrix_md,
    }
    meta["claim_count"] = len(claims_doc["claims"])
    meta["cbom_asset_count"] = sum(
        1 for c in cdx_doc["components"] if c.get("type") == "cryptographic-asset"
    )
    meta["sbom_component_count"] = len(cdx_doc["components"])
    return outputs, meta


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate and verify CTQC CycloneDX 1.7 SBOM+CBOM+CDXA, OSCAL 1.1.3, and GSN v3 matrix."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--write",
        action="store_true",
        help="Validate graph and write all 3 assurance artifacts deterministically.",
    )
    mode.add_argument(
        "--verify",
        action="store_true",
        help="Validate graph and verify committed artifacts match byte-for-byte.",
    )
    mode.add_argument(
        "--self-test",
        action="store_true",
        help="Run in-memory CycloneDX 1.7 / OSCAL 1.1.3 schema, YAML 1.2, and TOML fallback parity self-tests.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        try:
            return run_self_test(REPO_ROOT)
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    try:
        outputs, meta = render_all(REPO_ROOT)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.write:
        for rel_path, content in outputs.items():
            full_path = REPO_ROOT / rel_path
            full_path.parent.mkdir(parents=True, exist_ok=True)
            with full_path.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(content)
        print(
            f"[generate_cbom_cdxa] WROTE {len(outputs)} artifacts "
            f"(claims={meta['claim_count']}, cbom_assets={meta['cbom_asset_count']}, "
            f"total_components={meta['sbom_component_count']}, "
            f"verified_files={meta['code_ref_count']}, verified_symbols={meta['symbol_check_count']})."
        )
        return 0

    # --verify mode
    drifted = False
    for rel_path, expected in outputs.items():
        full_path = REPO_ROOT / rel_path
        if not full_path.is_file():
            print(f"ERROR: Missing generated artifact: {rel_path}", file=sys.stderr)
            drifted = True
            continue
        actual = full_path.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
        if actual != expected:
            drifted = True
            diff = difflib.unified_diff(
                actual.splitlines(keepends=True),
                expected.splitlines(keepends=True),
                fromfile=f"a/{rel_path.as_posix()}",
                tofile=f"b/{rel_path.as_posix()}",
            )
            print(f"ERROR: Artifact drift detected in {rel_path}:", file=sys.stderr)
            sys.stderr.writelines(list(diff)[:120])

    if drifted:
        print(
            "Run `python3 ci/generate_cbom_cdxa.py --write` to regenerate deterministic assurance artifacts.",
            file=sys.stderr,
        )
        return 1

    print(
        f"[generate_cbom_cdxa] VERIFY PASS "
        f"(claims={meta['claim_count']}, cbom_assets={meta['cbom_asset_count']}, "
        f"total_components={meta['sbom_component_count']}, "
        f"verified_files={meta['code_ref_count']}, verified_symbols={meta['symbol_check_count']}, "
        f"formal_models={len(meta['live_formal'])}, lock_sha256={meta['cargo_lock_lf_sha256'][:12]}...)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
