#!/usr/bin/env python3
"""Validate Markdown tables across tracked repository documentation.

Zero-dependency Python 3 checker enforcing GitHub Flavored Markdown (GFM)
table integrity:
  1. Every row in a Markdown table must have the same number of columns as
     the header row (splitting on unescaped `|` characters, matching GFM).
  2. Every table separator row must be well-formed (`^:?-{1,}:?$` per cell)
     and match the header column count.
  3. Optionally flags table cells exceeding `--max-cell-chars` (default 450),
     failing with exit code 1 when `--strict` is supplied.

Usage:
  python ci/check_markdown_tables.py
  python ci/check_markdown_tables.py --ignore docs/release-inventory-v1.md
  python ci/check_markdown_tables.py --strict --max-cell-chars 450
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

EXCLUDED_PREFIXES = ("research/", "target/", ".git/", ".openjm/")

FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
SEP_CELL_RE = re.compile(r"^:?-+:?$")
# Looks like a separator row attempt (contains pipes and hyphens/colons/spaces,
# or malformed tokens between pipes on line immediately after a pipe row).
SEP_CANDIDATE_RE = re.compile(r"^\s*\|?[\s:\-|]+(?:\|[\s:\-|]*)+\s*$")


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    kind: str  # "MISMATCHED_COLS" | "MALFORMED_SEPARATOR" | "LONG_CELL"
    severity: str  # "ERROR" | "WARN"
    detail: str


def normalize_relpath(p: str) -> str:
    return p.replace("\\", "/").lstrip("./")


def discover_markdown_files(
    repo_root: Path,
    explicit_files: Sequence[str],
    ignored: Sequence[str],
) -> List[Path]:
    ignored_norm = {normalize_relpath(p) for p in ignored}

    if explicit_files:
        candidates = [Path(f) for f in explicit_files]
    else:
        candidates = []
        try:
            proc = subprocess.run(
                ["git", "ls-files", "*.md"],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=True,
            )
            for raw in proc.stdout.splitlines():
                raw = raw.strip()
                if raw:
                    candidates.append(repo_root / raw)
        except (OSError, subprocess.CalledProcessError):
            candidates = sorted(repo_root.rglob("*.md"))

    result: List[Path] = []
    for path in candidates:
        try:
            rel = normalize_relpath(str(path.resolve().relative_to(repo_root.resolve())))
        except ValueError:
            rel = normalize_relpath(str(path))
        if any(rel.startswith(prefix) for prefix in EXCLUDED_PREFIXES):
            continue
        if rel in ignored_norm:
            continue
        if path.is_file():
            result.append(path)
    return sorted(result, key=lambda p: normalize_relpath(str(p)))


def has_unescaped_pipe(line: str) -> bool:
    bs = 0
    for ch in line:
        if ch == "\\":
            bs += 1
        elif ch == "|":
            if bs % 2 == 0:
                return True
            bs = 0
        else:
            bs = 0
    return False


def split_gfm_row(line: str) -> List[str]:
    """Split a GFM table row on unescaped `|` characters."""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    # Strip trailing unescaped pipe.
    if s.endswith("|"):
        bs = 0
        idx = len(s) - 2
        while idx >= 0 and s[idx] == "\\":
            bs += 1
            idx -= 1
        if bs % 2 == 0:
            s = s[:-1]

    cells: List[str] = []
    cur: List[str] = []
    bs = 0
    for ch in s:
        if ch == "\\":
            bs += 1
            cur.append(ch)
        elif ch == "|":
            if bs % 2 == 0:
                cells.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
            bs = 0
        else:
            bs = 0
            cur.append(ch)
    cells.append("".join(cur).strip())
    return cells


def is_valid_separator_cells(cells: Sequence[str]) -> bool:
    if not cells:
        return False
    return all(bool(SEP_CELL_RE.match(c.strip())) for c in cells)


def looks_like_separator_row(line: str) -> bool:
    s = line.strip()
    if not s or not has_unescaped_pipe(s):
        return False
    if "-" not in s:
        return False
    if SEP_CANDIDATE_RE.match(s):
        return True
    # Also catch partially malformed separator rows where >= half of cells look like `---`.
    cells = split_gfm_row(s)
    if len(cells) >= 2:
        valid_count = sum(1 for c in cells if SEP_CELL_RE.match(c.strip()))
        if valid_count >= max(1, (len(cells) + 1) // 2) and all(
            len(c.strip()) <= 16 for c in cells
        ):
            return True
    return False


def strip_blockquote_prefix(line: str) -> Tuple[int, str]:
    """Return (blockquote_depth, stripped_content)."""
    depth = 0
    rest = line
    while True:
        m = re.match(r"^\s{0,3}>\s?", rest)
        if not m:
            break
        depth += 1
        rest = rest[m.end() :]
    return depth, rest


def check_file(
    path: Path,
    repo_root: Path,
    max_cell_chars: int,
    strict_cell_length: bool,
) -> Tuple[int, List[Finding]]:
    try:
        rel = normalize_relpath(str(path.resolve().relative_to(repo_root.resolve())))
    except ValueError:
        rel = normalize_relpath(str(path))

    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    findings: List[Finding] = []
    tables_checked = 0

    in_fence = False
    fence_char = ""
    fence_len = 0

    i = 0
    n = len(lines)
    while i < n:
        raw_line = lines[i]
        bq_depth, line = strip_blockquote_prefix(raw_line)

        fence_match = FENCE_RE.match(line)
        if fence_match:
            token = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = token[0]
                fence_len = len(token)
            elif token[0] == fence_char and len(token) >= fence_len and line.strip() == token:
                in_fence = False
                fence_char = ""
                fence_len = 0
            i += 1
            continue

        if in_fence:
            i += 1
            continue

        # Detect start of a GFM table: header row with unescaped pipe + next line looks like separator.
        if i + 1 < n and has_unescaped_pipe(line):
            next_bq_depth, next_line = strip_blockquote_prefix(lines[i + 1])
            if next_bq_depth == bq_depth and looks_like_separator_row(next_line):
                tables_checked += 1
                header_line_no = i + 1
                sep_line_no = i + 2
                header_cells = split_gfm_row(line)
                sep_cells = split_gfm_row(next_line)
                expected_cols = len(sep_cells) if is_valid_separator_cells(sep_cells) else len(header_cells)

                if not is_valid_separator_cells(sep_cells):
                    findings.append(
                        Finding(
                            path=rel,
                            line=sep_line_no,
                            kind="MALFORMED_SEPARATOR",
                            severity="ERROR",
                            detail=f"Malformed table separator row ({len(sep_cells)} cells): {next_line.strip()!r}",
                        )
                    )
                if len(header_cells) != len(sep_cells):
                    findings.append(
                        Finding(
                            path=rel,
                            line=header_line_no,
                            kind="MISMATCHED_COLS",
                            severity="ERROR",
                            detail=(
                                f"Header has {len(header_cells)} column(s) but separator on line "
                                f"{sep_line_no} has {len(sep_cells)} column(s)"
                            ),
                        )
                    )

                # Check header cell lengths.
                if max_cell_chars > 0:
                    for col_idx, cell in enumerate(header_cells, start=1):
                        if len(cell) > max_cell_chars:
                            findings.append(
                                Finding(
                                    path=rel,
                                    line=header_line_no,
                                    kind="LONG_CELL",
                                    severity="ERROR" if strict_cell_length else "WARN",
                                    detail=(
                                        f"Header col {col_idx} length {len(cell)} exceeds "
                                        f"--max-cell-chars={max_cell_chars}"
                                    ),
                                )
                            )

                # Scan body rows until blank line, fence, blockquote depth change, or non-pipe line.
                j = i + 2
                while j < n:
                    body_bq_depth, body_line = strip_blockquote_prefix(lines[j])
                    if body_bq_depth != bq_depth:
                        break
                    if not body_line.strip():
                        break
                    if FENCE_RE.match(body_line):
                        break
                    if not has_unescaped_pipe(body_line):
                        break

                    body_line_no = j + 1
                    body_cells = split_gfm_row(body_line)
                    if len(body_cells) != expected_cols:
                        findings.append(
                            Finding(
                                path=rel,
                                line=body_line_no,
                                kind="MISMATCHED_COLS",
                                severity="ERROR",
                                detail=(
                                    f"Row has {len(body_cells)} column(s); expected {expected_cols} "
                                    f"(table starting at line {header_line_no})"
                                ),
                            )
                        )
                    if max_cell_chars > 0:
                        for col_idx, cell in enumerate(body_cells, start=1):
                            if len(cell) > max_cell_chars:
                                findings.append(
                                    Finding(
                                        path=rel,
                                        line=body_line_no,
                                        kind="LONG_CELL",
                                        severity="ERROR" if strict_cell_length else "WARN",
                                        detail=(
                                            f"Row col {col_idx} length {len(cell)} exceeds "
                                            f"--max-cell-chars={max_cell_chars}"
                                        ),
                                    )
                                )
                    j += 1
                i = j
                continue

        i += 1

    return tables_checked, findings


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Validate Markdown tables for column consistency, separator syntax, and cell length."
    )
    parser.add_argument(
        "files",
        nargs="*",
        help="Optional specific Markdown files to check (defaults to tracked .md files).",
    )
    parser.add_argument(
        "--max-cell-chars",
        type=int,
        default=450,
        help="Maximum recommended characters per table cell (default: 450; 0 disables).",
    )
    parser.add_argument(
        "--strict",
        "--strict-cell-length",
        dest="strict",
        action="store_true",
        help="Treat cells exceeding --max-cell-chars as fatal errors (exit 1).",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Relative file path to ignore (may be passed multiple times).",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    repo_root = Path.cwd()
    files = discover_markdown_files(repo_root, args.files, args.ignore)

    total_tables = 0
    errors: List[Finding] = []
    warnings: List[Finding] = []

    for f in files:
        tables, findings = check_file(
            f,
            repo_root=repo_root,
            max_cell_chars=args.max_cell_chars,
            strict_cell_length=args.strict,
        )
        total_tables += tables
        for finding in findings:
            if finding.severity == "ERROR":
                errors.append(finding)
            else:
                warnings.append(finding)

    for finding in errors:
        print(f"[ERROR] {finding.path}:{finding.line} ({finding.kind}): {finding.detail}")
    for finding in warnings:
        print(f"[WARN]  {finding.path}:{finding.line} ({finding.kind}): {finding.detail}")

    print(
        f"Checked {len(files)} Markdown file(s), {total_tables} table(s): "
        f"{len(errors)} error(s), {len(warnings)} warning(s)."
    )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
