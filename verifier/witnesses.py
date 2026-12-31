"""Reconstruct the known Pike (2003) upper-bound witnesses from pinned binary codes."""
import sys

sys.dont_write_bytecode = True

import hashlib
import os
import re
from pathlib import Path

_VERIFIER_DIR = os.path.dirname(os.path.abspath(__file__))
if _VERIFIER_DIR not in sys.path:
    sys.path.insert(0, _VERIFIER_DIR)

from release_guard import (
    PINNED_IMMUTABLE_SHA256,
    atomic_write_file_dir_fd,
    decode_strict_lf_text,
    format_int_bounded,
    parse_int_token,
    read_regular_file_bytes,
    require,
    require_int,
    require_path_like,
    require_sequence,
    require_str,
    resolve_safe_posix_path,
    split_lf_lines,
)

root = resolve_safe_posix_path(os.path.dirname(_VERIFIER_DIR), allow_nonexistent_leaf=False)
codes_dir = root / "certificates" / "codes"
wits_dir = root / "witnesses"

TARGETS = (
    (9, 20),
    (10, 40),
    (11, 72),
    (12, 144),
    (13, 256),
)

_BINARY_WORD_RE = re.compile(r"\A[01]+\Z")
_SYMMETRY_LINE_RE = re.compile(r"\A  - \[(-?[1-9][0-9]*(?:, -?[1-9][0-9]*)*)\]\Z")


def _parse_symmetry_mask(line, n):
    require_str(line, "symmetry line", non_empty=True)
    require_int(n, "n", min_value=1, max_value=20)
    match = _SYMMETRY_LINE_RE.fullmatch(line)
    if match is None:
        raise ValueError(f"invalid symmetry line syntax: {line!r}")
    parts = match.group(1).split(", ")
    require(len(parts) == n, "symmetry generator length mismatch")
    mask = 0
    seen_coords = set()
    for tok in parts:
        val = parse_int_token(tok, "symmetry_entry", max_digits=6, min_value=-n, max_value=n)
        require(val != 0, "symmetry entry cannot be zero")
        coord = abs(val)
        require(coord not in seen_coords, "duplicate coordinate in symmetry generator")
        seen_coords.add(coord)
        if val < 0:
            mask |= 1 << (n + val)
    return mask


def reconstruct_witness_bytes(n, target, *, source_codes_dir=None):
    require_int(n, "n", min_value=9, max_value=13)
    require_int(target, "target", min_value=1, max_value=1 << n)
    if source_codes_dir is None:
        cdir = codes_dir
    else:
        require_path_like(source_codes_dir, "source_codes_dir")
        cdir = resolve_safe_posix_path(source_codes_dir, allow_nonexistent_leaf=False)

    yml_raw = read_regular_file_bytes(cdir / f"{n}-4-lower-{target}.yml")
    yml_text = decode_strict_lf_text(yml_raw, f"{n}-4-lower-{target}.yml", require_trailing_lf=True)
    src = split_lf_lines(yml_text, f"{n}-4-lower-{target}.yml", drop_trailing_empty=True)

    words = set()
    for line in src:
        stripped = line.strip()
        if len(stripped) == n and _BINARY_WORD_RE.fullmatch(stripped) is not None:
            words.add(int(stripped, 2))

    if n == 12:
        txt_raw = read_regular_file_bytes(cdir / "binary-code-12-4-lower-144.txt")
        txt_text = decode_strict_lf_text(
            txt_raw,
            "binary-code-12-4-lower-144.txt",
            require_trailing_lf=True,
        )
        txt_lines = split_lf_lines(
            txt_text,
            "binary-code-12-4-lower-144.txt",
            drop_trailing_empty=True,
        )
        words = set()
        for line in txt_lines:
            require(
                len(line) == n and _BINARY_WORD_RE.fullmatch(line) is not None,
                "invalid binary codeword in 12-4 witness",
            )
            words.add(int(line, 2))

    if n == 13:
        for line in src:
            if line.startswith("  - ["):
                mask = _parse_symmetry_mask(line, n)
                words |= {w ^ mask for w in words}

    centers = {w // 2 * 2 + bin(w // 2).count("1") % 2 for w in words}
    require(len(centers) == target, f"Q{n} center count {len(centers)} != {target}")

    sorted_centers = sorted(centers)
    for idx, u in enumerate(sorted_centers):
        for v in sorted_centers[idx + 1 :]:
            require(bin(u ^ v).count("1") >= 4, f"Q{n} code distance below 4")

    kept = centers | {w for w in range(1 << n) if bin(w).count("1") % 2 == 1}
    expected_kept = (1 << (n - 1)) + target
    require(len(kept) == expected_kept, f"Q{n} witness size mismatch")
    payload = "".join(f"{format_int_bounded(v, 'vertex')}\n" for v in sorted(kept)).encode("utf-8")
    return payload


def run_check_only():
    for n, target in TARGETS:
        payload = reconstruct_witness_bytes(n, target)
        rel_path = f"witnesses/Q{n}.txt"
        digest = hashlib.sha256(payload).hexdigest()
        require(
            digest == PINNED_IMMUTABLE_SHA256[rel_path],
            f"reconstructed {rel_path} differs from pinned SHA-256",
        )
        existing = read_regular_file_bytes(wits_dir / f"Q{n}.txt")
        require(existing == payload, f"on-disk {rel_path} differs from reconstructed witness")
        print(f"PASS witness check Q{n} centers={target} bytes={len(payload)}")


def run_generate():
    for n, target in TARGETS:
        payload = reconstruct_witness_bytes(n, target)
        rel_path = f"witnesses/Q{n}.txt"
        digest = hashlib.sha256(payload).hexdigest()
        require(
            digest == PINNED_IMMUTABLE_SHA256[rel_path],
            f"reconstructed {rel_path} differs from pinned SHA-256",
        )
        atomic_write_file_dir_fd(wits_dir, f"Q{n}.txt", payload)


def run_selftest():
    bad_sym = "  - [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0]"
    try:
        _parse_symmetry_mask(bad_sym, 13)
    except ValueError:
        pass
    else:
        raise ValueError("zero symmetry entry accepted")

    try:
        _parse_symmetry_mask("  - [1, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]", 13)
    except ValueError:
        pass
    else:
        raise ValueError("duplicate symmetry entry accepted")

    try:
        reconstruct_witness_bytes(True, 20)
    except TypeError:
        pass
    else:
        raise ValueError("bool dimension accepted")

    run_check_only()
    print("PASS witnesses.py selftest")


def main(argv=None):
    if argv is None:
        args = sys.argv[1:]
    else:
        require_sequence(argv, "argv", allowed_types=(list, tuple))
        for idx, item in enumerate(argv):
            require_str(item, f"argv[{idx}]")
        args = list(argv)

    if len(args) == 1 and args[0] == "--selftest":
        run_selftest()
        return 0
    if len(args) == 1 and args[0] == "--check-only":
        run_check_only()
        return 0
    if len(args) > 0:
        sys.exit("REJECT usage: witnesses.py [--check-only | --selftest]")

    run_generate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
