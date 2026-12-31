"""Pure-stdlib runtime validation, safe I/O, PNG parser, and release checks."""
import sys

sys.dont_write_bytecode = True

import errno
import hashlib
import json
import math
import os
import re
import secrets
import stat
import struct
import unicodedata
import zlib
from fractions import Fraction
from pathlib import Path

_EXACT_PATH_TYPES = (Path, type(Path(".")))

MAX_INT_DIGITS = 30
MAX_TEXT_BYTES = 16 * 1024 * 1024
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_JSON_BYTES = 1 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_PNG_BYTES = 64 * 1024 * 1024
MAX_PNG_DIMENSION = 16384
MAX_PNG_PIXELS = 64 * 1000 * 1000
MAX_PNG_DECOMPRESSED_BYTES = 128 * 1024 * 1024
MAX_ICCP_DECOMPRESSED_BYTES = 4 * 1024 * 1024

INT_TOKEN_RE = re.compile(r"\A-?(?:0|[1-9][0-9]*)\Z")
FRAC_TOKEN_RE = re.compile(r"\A(-?(?:0|[1-9][0-9]*))(?:/([1-9][0-9]*))?\Z")
DEC_TOKEN_RE = re.compile(r"\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z")
SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
MANIFEST_LINE_RE = re.compile(r"\A([0-9a-f]{64})  ([^\x00\r\n]+)\Z")
ORCID_RE = re.compile(r"\A[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9X]\Z")
GIT_HEAD_REF_RE = re.compile(r"\Aref: refs/[A-Za-z0-9._/-]+\Z")
GIT_HEAD_SHA_RE = re.compile(r"\A(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
PNG_LEAF_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.png\Z")

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_KNOWN_CRITICAL_CHUNKS = frozenset({b"IHDR", b"PLTE", b"IDAT", b"IEND"})
_VALID_PNG_BIT_DEPTHS = {
    0: frozenset({1, 2, 4, 8, 16}),
    2: frozenset({8, 16}),
    3: frozenset({1, 2, 4, 8}),
    4: frozenset({8, 16}),
    6: frozenset({8, 16}),
}
_PNG_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_ADAM7_PASSES = (
    (0, 8, 0, 8),
    (4, 8, 0, 8),
    (0, 4, 4, 8),
    (2, 4, 0, 4),
    (0, 2, 2, 4),
    (1, 2, 0, 2),
    (0, 1, 1, 2),
)

_UNSUPPORTED_DIR_FSYNC_ERRNOS = frozenset(
    {
        errno.EINVAL,
        errno.ENOTSUP,
        errno.EOPNOTSUPP,
    }
)

EXPECTED_LEDGER_HEADER = (
    "run",
    "graph",
    "prior_lb",
    "prior_ub",
    "lb",
    "ub",
    "forest_lb",
    "forest_ub",
    "outcome",
)

PINNED_IMMUTABLE_SHA256 = {
    ".zenodo.json": "2deb105dea2a50f281e6ae83562329448042f82004a4909b64d2d40de1343d7f",
    "LICENSE": "87139eeaa93ec7b45b301588027b7eac36bbdf2a43389ce15e93724649624c5b",
    "README.md": "00ad52cd0e7af9981f3d1499873a06263c77c1949af036cde37d92283617ca3e",
    "certificates/Q10.cnf": "9f3e90b2c26c74863492a50f3e0bc83bc6a07bf87d160a854863d44ce534a43a",
    "certificates/Q10.drat": "f2e6ae70e83dbe7cd597a1a129f955d4aeabba7174adc4eb114fafb40336aea9",
    "certificates/Q11.cnf": "c31135c4a3256ae4fabc71da48234f63baaa1574c19d58f5f39d079dad522b5b",
    "certificates/Q11.drat": "d0b8378fb41fdf92eac30f9cedd63c584004c61c4703a7508698bc3ff371a4a5",
    "certificates/Q12.cnf": "deada1ce55d04328a850483efd54ec36bdb6af6d7d616bdee3ce1c2a8a5e395f",
    "certificates/Q12.drat": "a68b5cc7379a65401b446af1686d9bd42e431307bbcf54abadd0c8f25423e9f7",
    "certificates/Q13.cnf": "558e9c701ac87ed76a9f0767ba980ff6345ac329c6e53727a038457a0203ab94",
    "certificates/Q13.drat": "4b152d9370c5f29b08bd07556f7745a298384c6516c6dd57216d2a96c31b3341",
    "certificates/Q9.cnf": "626b1d8b698801620bfe90f2a1bafa69829ef27b0b53c4154063295f5b0c52c5",
    "certificates/Q9.drat": "e579d20892cebb8642e5517760781094ddd7e391527ec8b92f476899cbe97ff8",
    "certificates/certificate.txt": "bb1622c82c2ada5fbb4cd34d85950d3fabb66f5737a0792dc615e304d4bf2e00",
    "certificates/codes/10-4-lower-40.yml": "ac52a17503a762dc8b4f448b7b3995ee36953f1992a9f0d97b42de140de2ca09",
    "certificates/codes/11-4-lower-72.yml": "3f6d96416f58eb5a2450578fcb9ed400877f92c4edd187d1165659225b930444",
    "certificates/codes/12-4-lower-144.yml": "13d765b737d4c46dbc69f8e6bbbc1800d0c78cc228a05dd713403ad6de7bcd9c",
    "certificates/codes/13-4-lower-256.yml": "2d972af9128eb9fa3836fbe54fd7f3aede344a6b0ca41a932eb72230bdfa3fb2",
    "certificates/codes/9-4-lower-20.yml": "27cc5cafed251792cdfb76c8f848b533417eb9e07058cee72244edc7796146c2",
    "certificates/codes/binary-code-12-4-lower-144.txt": "4ec7919b8dfbb46e886c97024a179d695c5d68740de00edc96f286efa4e0c13f",
    "certificates/weights.txt": "546398142050bd3ff7f80e4bebc58f590efd3b3b2036f469306bdef6b012f606",
    "data/dead_end_ledger.csv": "ce357e8e65b5cd451fa0eaf6aec0fc25ce90646ad7406ffb7d52648505d21647",
    "figures/diagnostic.png": "e4fa1b52ecc9c5496ac382ac229e3358472087ca4dd88a2f8dd89027678b3f5d",
    "paper/prior_art.md": "7fab48a408aeca18b9cfed4d2205decb84a0520b57c7e808a8446880a2e90e83",
    "paper/proof.md": "6c4dcff290f7a198e8dba11f730c1f5e27a8653f55e3ff547a9585317b4a2430",
    "paper/summary.md": "bcda4d10c63b4967333b901daa1568a02bc5bc690118d8062ed94f15a0b27d36",
    "verifier/first_pass.cpp": "b414b1bab2852c44dbb5b0c377e0f4815f7f785c9fdcc17bdccbf35a447aec0b",
    "verifier/replay.sh": "3d273b78d43ee3ba13d565fcc5d9f23bcfbab443a9e418bb7df8dd9ffe74065e",
    "verifier/solve.cpp": "b58b758209964e13352bb8906e27eb8ff32a8c3cc214b5c162c98615557c7328",
    "witnesses/Q10.txt": "95cced6eb6dd53fe043f58b6ff4328d634d810f0f4de5631b0feb508179c8e53",
    "witnesses/Q11.txt": "f00463035375b5b1ef537fc307952942e2d1bdfb09e2cee132c0fc6c9a3c2389",
    "witnesses/Q12.txt": "c5cc68f2269f3cee1acf6f45d3c0dae45f97184c9d99df201e2f128fe7ac042c",
    "witnesses/Q13.txt": "158b03bb8265c9059c36918ab2a48a6ae4923964f5b70292a74c6a1296340d89",
    "witnesses/Q8.txt": "3f46a9f6f7c2daff05a83b91c0bc8c4f018ee0144cc0f315085264c7f27a396d",
    "witnesses/Q8_bad.txt": "d8c660a89e7d37b26fc81ee151bfaa3fcfc5b7f902baa0130561c82d36c8d6a3",
    "witnesses/Q9.txt": "c84eedd3874d782e0bcdaa754700d979fcc060ffd50fa91c4093a62f27729460",
}

TRACKED_PYTHON_FILES = frozenset(
    {
        "figures/figure.py",
        "verifier/release_guard.py",
        "verifier/search_weights.py",
        "verifier/stress.py",
        "verifier/verify.py",
        "verifier/witnesses.py",
    }
)

MANIFEST_RELPATH = "SHA256SUMS.txt"
CANONICAL_PNG_RELPATH = "figures/diagnostic.png"
CANONICAL_PNG_SHA256 = PINNED_IMMUTABLE_SHA256[CANONICAL_PNG_RELPATH]

EXPECTED_MANIFEST_FILES = frozenset(PINNED_IMMUTABLE_SHA256.keys()) | TRACKED_PYTHON_FILES
EXPECTED_REPO_FILES = EXPECTED_MANIFEST_FILES | frozenset({MANIFEST_RELPATH})
EXPECTED_REPO_DIRS = frozenset(
    {
        "certificates",
        "certificates/codes",
        "data",
        "figures",
        "paper",
        "verifier",
        "witnesses",
    }
)


def require(condition, message):
    if type(message) is not str:
        raise TypeError("message must be exact str")
    if type(condition) is not bool:
        raise TypeError("condition must be exact bool")
    if not condition:
        raise ValueError(message)


def require_bool(val, name):
    if type(name) is not str:
        raise TypeError("name must be exact str")
    if type(val) is not bool:
        raise TypeError(f"{name} must be exact bool")
    return val


def require_int(val, name, *, min_value=None, max_value=None, max_digits=None):
    if type(name) is not str:
        raise TypeError("name must be exact str")
    if type(val) is not int:
        raise TypeError(f"{name} must be exact int")
    if min_value is not None:
        if type(min_value) is not int:
            raise TypeError("min_value must be exact int")
    if max_value is not None:
        if type(max_value) is not int:
            raise TypeError("max_value must be exact int")
    if max_digits is not None:
        if type(max_digits) is not int:
            raise TypeError("max_digits must be exact int")
        if max_digits < 1 or max_digits > 4096:
            raise ValueError("max_digits out of supported bounds")
        if abs(val) >= 10**max_digits:
            raise ValueError(f"{name} exceeds {max_digits} base-10 digits")
    if min_value is not None and val < min_value:
        raise ValueError(f"{name} below minimum {min_value}")
    if max_value is not None and val > max_value:
        raise ValueError(f"{name} above maximum {max_value}")
    return val


def require_str(val, name, *, non_empty=False, min_len=None, max_len=None):
    if type(name) is not str:
        raise TypeError("name must be exact str")
    require_bool(non_empty, "non_empty")
    if min_len is not None:
        require_int(min_len, "min_len", min_value=0)
    if max_len is not None:
        require_int(max_len, "max_len", min_value=0)
    if type(val) is not str:
        raise TypeError(f"{name} must be exact str")
    if non_empty and len(val) == 0:
        raise ValueError(f"{name} must be non-empty")
    if min_len is not None and len(val) < min_len:
        raise ValueError(f"{name} shorter than min length {min_len}")
    if max_len is not None and len(val) > max_len:
        raise ValueError(f"{name} exceeds max length {max_len}")
    return val


def require_bytes(val, name, *, non_empty=False, min_len=None, max_len=None):
    if type(name) is not str:
        raise TypeError("name must be exact str")
    require_bool(non_empty, "non_empty")
    if min_len is not None:
        require_int(min_len, "min_len", min_value=0)
    if max_len is not None:
        require_int(max_len, "max_len", min_value=0)
    if type(val) is not bytes:
        raise TypeError(f"{name} must be exact bytes")
    if non_empty and len(val) == 0:
        raise ValueError(f"{name} must be non-empty")
    if min_len is not None and len(val) < min_len:
        raise ValueError(f"{name} shorter than min length {min_len}")
    if max_len is not None and len(val) > max_len:
        raise ValueError(f"{name} exceeds max length {max_len}")
    return val


def require_fraction(val, name, *, min_value=None, max_value=None, max_digits=None):
    if type(name) is not str:
        raise TypeError("name must be exact str")
    if type(val) is not Fraction:
        raise TypeError(f"{name} must be exact Fraction")
    if max_digits is not None:
        require_int(val.numerator, f"{name}.numerator", max_digits=max_digits)
        require_int(val.denominator, f"{name}.denominator", min_value=1, max_digits=max_digits)
    if min_value is not None:
        if type(min_value) not in (int, Fraction):
            raise TypeError("min_value must be exact int or Fraction")
        if val < min_value:
            raise ValueError(f"{name} below minimum")
    if max_value is not None:
        if type(max_value) not in (int, Fraction):
            raise TypeError("max_value must be exact int or Fraction")
        if val > max_value:
            raise ValueError(f"{name} above maximum")
    return val


def require_real(val, name, *, min_value=None, max_value=None, max_digits=None):
    if type(name) is not str:
        raise TypeError("name must be exact str")
    if max_digits is not None:
        require_int(max_digits, "max_digits", min_value=1, max_value=10000)
    if min_value is not None:
        if type(min_value) not in (int, float, Fraction):
            raise TypeError("min_value must be exact real")
        if type(min_value) is float and not math.isfinite(min_value):
            raise ValueError("min_value must be finite")
    if max_value is not None:
        if type(max_value) not in (int, float, Fraction):
            raise TypeError("max_value must be exact real")
        if type(max_value) is float and not math.isfinite(max_value):
            raise ValueError("max_value must be finite")
    if min_value is not None and max_value is not None and min_value > max_value:
        raise ValueError("min_value must not exceed max_value")
    vtype = type(val)
    if vtype is int:
        if max_digits is not None:
            require_int(val, name, max_digits=max_digits)
    elif vtype is float:
        if not math.isfinite(val):
            raise ValueError(f"{name} must be finite float")
    elif vtype is Fraction:
        if max_digits is not None:
            require_fraction(val, name, max_digits=max_digits)
    else:
        raise TypeError(f"{name} must be finite real (exact int, float, or Fraction)")
    if min_value is not None and val < min_value:
        raise ValueError(f"{name} below minimum")
    if max_value is not None and val > max_value:
        raise ValueError(f"{name} above maximum")
    return val


def require_sequence(val, name, *, allowed_types=(list, tuple), min_len=None, max_len=None):
    if type(name) is not str:
        raise TypeError("name must be exact str")
    if type(allowed_types) is not tuple or len(allowed_types) == 0:
        raise TypeError("allowed_types must be non-empty exact tuple of types")
    for item_type in allowed_types:
        if type(item_type) is not type:
            raise TypeError("allowed_types entries must be types")
    if min_len is not None:
        require_int(min_len, "min_len", min_value=0)
    if max_len is not None:
        require_int(max_len, "max_len", min_value=0)
    if type(val) not in allowed_types:
        raise TypeError(f"{name} has disallowed sequence type")
    if min_len is not None and len(val) < min_len:
        raise ValueError(f"{name} shorter than minimum {min_len}")
    if max_len is not None and len(val) > max_len:
        raise ValueError(f"{name} longer than maximum {max_len}")
    return val


def require_dict(val, name):
    if type(name) is not str:
        raise TypeError("name must be exact str")
    if type(val) is not dict:
        raise TypeError(f"{name} must be exact dict")
    return val


def require_path_like(val, name):
    if type(name) is not str:
        raise TypeError("name must be exact str")
    if type(val) is str or type(val) in _EXACT_PATH_TYPES:
        return val
    raise TypeError(f"{name} must be exact str or Path")


def require_inode_pair(val, name):
    require_sequence(val, name, allowed_types=(tuple,), min_len=2, max_len=2)
    require_int(val[0], f"{name}[0]", min_value=0)
    require_int(val[1], f"{name}[1]", min_value=0)
    return val


def python_subprocess_prefix():
    cmd = [sys.executable]
    if sys.dont_write_bytecode or sys.flags.dont_write_bytecode:
        cmd.append("-B")
    if sys.flags.optimize >= 2:
        cmd.append("-OO")
    elif sys.flags.optimize == 1:
        cmd.append("-O")
    if sys.flags.no_site:
        cmd.append("-S")
    return cmd


def parse_int_token(token, name, *, max_digits=MAX_INT_DIGITS, min_value=None, max_value=None):
    require_int(max_digits, "max_digits", min_value=1, max_value=4096)
    require_str(token, name, non_empty=True, max_len=max_digits + 1)
    if INT_TOKEN_RE.fullmatch(token) is None:
        raise ValueError(f"invalid base-10 integer token for {name}: {token!r}")
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > max_digits:
        raise ValueError(f"{name} exceeds {max_digits} base-10 digits")
    val = int(token)
    return require_int(
        val,
        name,
        min_value=min_value,
        max_value=max_value,
        max_digits=max_digits,
    )


def parse_decimal_token(token, name, *, max_digits=MAX_INT_DIGITS):
    require_int(max_digits, "max_digits", min_value=1, max_value=4096)
    require_str(token, name, non_empty=True, max_len=max_digits + 2)
    if DEC_TOKEN_RE.fullmatch(token) is None:
        raise ValueError(f"invalid decimal token for {name}: {token!r}")
    body = token[1:] if token.startswith("-") else token
    digits = body.replace(".", "")
    if len(digits) > max_digits:
        raise ValueError(f"{name} exceeds {max_digits} base-10 digits")
    return Fraction(token)


def parse_fraction_token(token, name, *, max_digits=MAX_INT_DIGITS, min_value=None, max_value=None):
    require_int(max_digits, "max_digits", min_value=1, max_value=4096)
    require_str(token, name, non_empty=True, max_len=2 * max_digits + 2)
    match = FRAC_TOKEN_RE.fullmatch(token)
    if match is None:
        raise ValueError(f"invalid rational token for {name}: {token!r}")
    num_tok = match.group(1)
    den_tok = match.group(2)
    num_digits = num_tok[1:] if num_tok.startswith("-") else num_tok
    if len(num_digits) > max_digits:
        raise ValueError(f"{name} numerator exceeds {max_digits} base-10 digits")
    num_val = int(num_tok)
    if den_tok is None:
        den_val = 1
    else:
        if len(den_tok) > max_digits:
            raise ValueError(f"{name} denominator exceeds {max_digits} base-10 digits")
        den_val = int(den_tok)
    return require_fraction(
        Fraction(num_val, den_val),
        name,
        min_value=min_value,
        max_value=max_value,
        max_digits=max_digits,
    )


def format_int_bounded(val, name, *, max_digits=MAX_INT_DIGITS):
    require_int(val, name, max_digits=max_digits)
    return str(val)


def format_fraction_bounded(val, name, *, max_digits=MAX_INT_DIGITS):
    require_fraction(val, name, max_digits=max_digits)
    return str(val)


def has_disallowed_control_char(text):
    require_str(text, "text")
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
            return True
        if unicodedata.category(ch) in ("Cc", "Zl", "Zp"):
            return True
    return False


def decode_strict_lf_text(
    raw,
    name,
    *,
    require_trailing_lf=True,
    allow_empty=False,
    max_bytes=MAX_TEXT_BYTES,
):
    require_str(name, "name", non_empty=True)
    require_bool(require_trailing_lf, "require_trailing_lf")
    require_bool(allow_empty, "allow_empty")
    require_int(max_bytes, "max_bytes", min_value=1)
    require_bytes(raw, name, max_len=max_bytes)
    if raw.startswith(b"\xef\xbb\xbf") or raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        raise ValueError(f"{name} contains disallowed BOM")
    if b"\x00" in raw:
        raise ValueError(f"{name} contains NUL byte")
    if b"\r" in raw:
        raise ValueError(f"{name} contains CR/CRLF line ending")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{name} is not valid UTF-8: {exc}") from exc
    if "\u0085" in text or "\u2028" in text or "\u2029" in text:
        raise ValueError(f"{name} contains disallowed Unicode line break")
    if not allow_empty and len(text) == 0:
        raise ValueError(f"{name} must be non-empty")
    if require_trailing_lf and len(text) > 0 and not text.endswith("\n"):
        raise ValueError(f"{name} must end with LF")
    return text


def split_lf_lines(text, name, *, drop_trailing_empty=True):
    require_str(name, "name", non_empty=True)
    require_bool(drop_trailing_empty, "drop_trailing_empty")
    require_str(text, name)
    if "\x00" in text or "\r" in text or "\u0085" in text or "\u2028" in text or "\u2029" in text:
        raise ValueError(f"{name} contains disallowed control or line-break character")
    if len(text) == 0:
        return []
    if drop_trailing_empty and text.endswith("\n"):
        return text[:-1].split("\n")
    return text.split("\n")


def _no_duplicate_json_keys(pairs):
    require_sequence(pairs, "pairs", allowed_types=(list,))
    result = {}
    for pair in pairs:
        require_sequence(pair, "pair", allowed_types=(tuple,), min_len=2, max_len=2)
        key = require_str(pair[0], "json key")
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = pair[1]
    return result


def _reject_json_constant(token):
    require_str(token, "json constant")
    raise ValueError(f"disallowed JSON constant: {token!r}")


def _scan_json_nesting_depth(text, max_depth):
    require_str(text, "json text")
    require_int(max_depth, "max_depth", min_value=1, max_value=256)
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
        elif ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced JSON closing delimiter")


def _validate_json_value(obj, max_depth):
    require_int(max_depth, "max_depth", min_value=1, max_value=256)
    stack = [(obj, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds {max_depth}")
        ntype = type(node)
        if node is None or ntype is bool or ntype is int or ntype is str:
            continue
        if ntype is float:
            if not math.isfinite(node):
                raise ValueError("JSON float must be finite")
            continue
        if ntype is list:
            if depth + 1 > max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
            for item in node:
                stack.append((item, depth + 1))
            continue
        if ntype is dict:
            if depth + 1 > max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
            for k, v in node.items():
                require_str(k, "json key")
                stack.append((v, depth + 1))
            continue
        raise TypeError(f"unsupported JSON value type: {ntype.__name__}")


def parse_strict_json(raw_or_text, name, *, max_bytes=MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH):
    require_str(name, "name", non_empty=True)
    require_int(max_bytes, "max_bytes", min_value=1, max_value=16 * 1024 * 1024)
    require_int(max_depth, "max_depth", min_value=1, max_value=256)
    if type(raw_or_text) is bytes:
        text = decode_strict_lf_text(
            raw_or_text,
            name,
            require_trailing_lf=False,
            allow_empty=False,
            max_bytes=max_bytes,
        )
    elif type(raw_or_text) is str:
        require_str(raw_or_text, name, non_empty=True, max_len=max_bytes)
        if raw_or_text.startswith("\ufeff"):
            raise ValueError(f"{name} contains BOM")
        if "\x00" in raw_or_text or "\r" in raw_or_text:
            raise ValueError(f"{name} contains NUL or CR")
        if "\u0085" in raw_or_text or "\u2028" in raw_or_text or "\u2029" in raw_or_text:
            raise ValueError(f"{name} contains disallowed Unicode line break")
        text = raw_or_text
    else:
        raise TypeError(f"{name} must be exact bytes or str")
    _scan_json_nesting_depth(text, max_depth)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"{name} is not valid JSON: {exc}") from exc
    _validate_json_value(parsed, max_depth)
    return parsed


def serialize_strict_json(obj, *, max_depth=MAX_JSON_DEPTH):
    _validate_json_value(obj, max_depth)
    return json.dumps(obj, allow_nan=False, indent=2) + "\n"


def _parse_rfc4180_line(line, line_no, name):
    require_str(line, name)
    require_int(line_no, "line_no", min_value=1)
    require_str(name, "name", non_empty=True)
    if has_disallowed_control_char(line):
        raise ValueError(f"{name}:{line_no} contains disallowed control character")
    fields = []
    idx = 0
    length = len(line)
    while True:
        if idx < length and line[idx] == '"':
            idx += 1
            buf = []
            closed = False
            while idx < length:
                ch = line[idx]
                if ch == '"':
                    if idx + 1 < length and line[idx + 1] == '"':
                        buf.append('"')
                        idx += 2
                        continue
                    idx += 1
                    closed = True
                    break
                buf.append(ch)
                idx += 1
            if not closed:
                raise ValueError(f"{name}:{line_no} unterminated quoted CSV field")
            fields.append("".join(buf))
            if idx == length:
                break
            if line[idx] != ",":
                raise ValueError(f"{name}:{line_no} unexpected character after closing quote")
            idx += 1
            if idx == length:
                fields.append("")
                break
        else:
            start = idx
            while idx < length and line[idx] != ",":
                if line[idx] == '"':
                    raise ValueError(f"{name}:{line_no} bare quote in unquoted CSV field")
                idx += 1
            fields.append(line[start:idx])
            if idx == length:
                break
            idx += 1
            if idx == length:
                fields.append("")
                break
    return fields


def parse_strict_csv(
    raw_or_text,
    name,
    *,
    expected_header=None,
    max_bytes=MAX_JSON_BYTES,
    max_rows=100000,
    reject_duplicate_rows=True,
):
    require_str(name, "name", non_empty=True)
    require_int(max_bytes, "max_bytes", min_value=1)
    require_int(max_rows, "max_rows", min_value=1)
    require_bool(reject_duplicate_rows, "reject_duplicate_rows")
    if expected_header is not None:
        require_sequence(expected_header, "expected_header", allowed_types=(tuple, list), min_len=1)
        for col in expected_header:
            require_str(col, "expected_header entry", non_empty=True)
    if type(raw_or_text) is bytes:
        text = decode_strict_lf_text(
            raw_or_text,
            name,
            require_trailing_lf=True,
            allow_empty=False,
            max_bytes=max_bytes,
        )
    elif type(raw_or_text) is str:
        require_str(raw_or_text, name, non_empty=True, max_len=max_bytes)
        if not raw_or_text.endswith("\n"):
            raise ValueError(f"{name} must end with LF")
        text = raw_or_text
    else:
        raise TypeError(f"{name} must be exact bytes or str")
    lines = split_lf_lines(text, name, drop_trailing_empty=True)
    if len(lines) == 0:
        raise ValueError(f"{name} has no header row")
    if len(lines) - 1 > max_rows:
        raise ValueError(f"{name} exceeds maximum row count {max_rows}")
    header = _parse_rfc4180_line(lines[0], 1, name)
    if len(header) == 0 or any(len(col) == 0 for col in header):
        raise ValueError(f"{name} contains empty header column")
    if len(set(header)) != len(header):
        raise ValueError(f"{name} contains duplicate header columns")
    if expected_header is not None and tuple(header) != tuple(expected_header):
        raise ValueError(f"{name} header mismatch: expected {tuple(expected_header)!r}")
    rows = []
    seen = set()
    for offset, line in enumerate(lines[1:], 2):
        if len(line) == 0:
            raise ValueError(f"{name}:{offset} empty CSV row")
        fields = _parse_rfc4180_line(line, offset, name)
        if len(fields) != len(header):
            raise ValueError(f"{name}:{offset} field count {len(fields)} != header {len(header)}")
        key = tuple(fields)
        if reject_duplicate_rows:
            if key in seen:
                raise ValueError(f"{name}:{offset} duplicate CSV row")
            seen.add(key)
        rows.append(dict(zip(header, fields)))
    return tuple(header), rows


def _is_git_component(comp):
    require_str(comp, "path component")
    if comp.casefold() == ".git":
        return True
    if unicodedata.normalize("NFC", comp).casefold() == ".git":
        return True
    if unicodedata.normalize("NFD", comp).casefold() == ".git":
        return True
    return False


def _resolve_macos_root_symlink(comp):
    require_str(comp, "comp", non_empty=True)
    if sys.platform != "darwin" or comp not in ("tmp", "var", "etc"):
        return None
    link_path = "/" + comp
    link_target = os.readlink(link_path)
    expected = "private/" + comp
    if link_target != expected:
        raise ValueError(f"unexpected macOS root symlink target for {link_path}: {link_target!r}")
    priv_st = os.lstat("/private")
    if stat.S_ISLNK(priv_st.st_mode) or not stat.S_ISDIR(priv_st.st_mode):
        raise ValueError("/private is not a real directory")
    real_dir = "/private/" + comp
    real_st = os.lstat(real_dir)
    if stat.S_ISLNK(real_st.st_mode) or not stat.S_ISDIR(real_st.st_mode):
        raise ValueError(f"{real_dir} is not a real directory")
    return real_dir


def _walk_safe_components(start_dir, parts, *, allow_nonexistent_leaf):
    require_str(start_dir, "start_dir", non_empty=True)
    require_sequence(parts, "parts", allowed_types=(list, tuple), min_len=1)
    require_bool(allow_nonexistent_leaf, "allow_nonexistent_leaf")
    cur = start_dir
    last_idx = len(parts) - 1
    for idx, comp in enumerate(parts):
        require_str(comp, "path component")
        is_last = idx == last_idx
        if comp == "" or comp == ".":
            raise ValueError(f"disallowed path component {comp!r}")
        if _is_git_component(comp):
            raise ValueError("path component references .git")
        if comp == "..":
            if cur == "/":
                raise ValueError("path traversal above filesystem root")
            cur_st = os.lstat(cur)
            if stat.S_ISLNK(cur_st.st_mode) or not stat.S_ISDIR(cur_st.st_mode):
                raise ValueError(f"cannot traverse '..' from non-directory {cur}")
            parent = os.path.dirname(cur)
            cur = parent if parent else "/"
            continue
        candidate = "/" + comp if cur == "/" else cur + "/" + comp
        try:
            st = os.lstat(candidate)
        except FileNotFoundError as exc:
            if is_last and allow_nonexistent_leaf:
                cur = candidate
                continue
            raise ValueError(f"missing path component: {candidate}") from exc
        except OSError as exc:
            raise ValueError(f"cannot stat path component {candidate}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            if cur == "/":
                mac_real = _resolve_macos_root_symlink(comp)
                if mac_real is not None:
                    cur = mac_real
                    continue
            raise ValueError(f"symlink rejected in path: {candidate}")
        if not is_last:
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"non-directory intermediate path component: {candidate}")
        cur = candidate
    return cur


def resolve_safe_posix_path(raw_path, *, base_dir=None, allow_nonexistent_leaf=False):
    require_path_like(raw_path, "raw_path")
    require_bool(allow_nonexistent_leaf, "allow_nonexistent_leaf")
    if base_dir is not None:
        require_path_like(base_dir, "base_dir")
    raw_str = raw_path if type(raw_path) is str else str(raw_path)
    if len(raw_str) == 0:
        raise ValueError("path must be non-empty")
    if has_disallowed_control_char(raw_str):
        raise ValueError("path contains disallowed control character")
    if "//" in raw_str:
        raise ValueError("path contains empty component '//'")
    if raw_str == "/" or raw_str.endswith("/"):
        raise ValueError("path must not have trailing '/'")
    if raw_str == "." or raw_str.endswith("/.") or "/./" in raw_str or raw_str.startswith("./"):
        raise ValueError("path must not contain '.' component")
    if raw_str.startswith("/"):
        parts = raw_str[1:].split("/")
        resolved = _walk_safe_components("/", parts, allow_nonexistent_leaf=allow_nonexistent_leaf)
        return Path(resolved)
    if base_dir is None:
        base_str = os.getcwd()
    else:
        base_str = base_dir if type(base_dir) is str else str(base_dir)
    if not base_str.startswith("/"):
        raise ValueError("base_dir must be absolute POSIX path")
    if base_str == "/":
        resolved_base = "/"
    else:
        if base_str.endswith("/") or "//" in base_str:
            raise ValueError("base_dir has invalid slash syntax")
        resolved_base = _walk_safe_components(
            "/",
            base_str[1:].split("/"),
            allow_nonexistent_leaf=False,
        )
        base_st = os.lstat(resolved_base)
        if stat.S_ISLNK(base_st.st_mode) or not stat.S_ISDIR(base_st.st_mode):
            raise ValueError("base_dir is not a real directory")
    parts = raw_str.split("/")
    resolved = _walk_safe_components(
        resolved_base,
        parts,
        allow_nonexistent_leaf=allow_nonexistent_leaf,
    )
    return Path(resolved)


def read_regular_file_bytes(
    raw_path,
    *,
    base_dir=None,
    max_bytes=MAX_FILE_BYTES,
    bytes_cache=None,
    cache_key=None,
):
    require_path_like(raw_path, "raw_path")
    require_int(max_bytes, "max_bytes", min_value=1, max_value=256 * 1024 * 1024)
    if bytes_cache is not None:
        require_dict(bytes_cache, "bytes_cache")
    if cache_key is not None:
        require_str(cache_key, "cache_key", non_empty=True)
    resolved = resolve_safe_posix_path(
        raw_path,
        base_dir=base_dir,
        allow_nonexistent_leaf=False,
    )
    key = cache_key if cache_key is not None else str(resolved)
    if bytes_cache is not None and key in bytes_cache:
        return require_bytes(bytes_cache[key], f"bytes_cache[{key!r}]", max_len=max_bytes)
    path_str = str(resolved)
    try:
        lst = os.lstat(path_str)
    except OSError as exc:
        raise ValueError(f"cannot stat {path_str}: {exc}") from exc
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"path is not a regular file: {path_str}")
    if lst.st_size > max_bytes:
        raise ValueError(f"file exceeds size limit {max_bytes}: {path_str}")
    open_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path_str, open_flags)
    except OSError as exc:
        raise ValueError(f"cannot open regular file {path_str}: {exc}") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"opened descriptor is not a regular file: {path_str}")
        if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
            raise ValueError(f"file identity changed during open: {path_str}")
        if fst.st_size > max_bytes:
            raise ValueError(f"opened file exceeds size limit {max_bytes}: {path_str}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file grew past size limit {max_bytes}: {path_str}")
            chunks.append(chunk)
        data = b"".join(chunks)
        if len(data) != fst.st_size:
            raise ValueError(f"file size changed during read: {path_str}")
    finally:
        os.close(fd)
    if bytes_cache is not None:
        bytes_cache[key] = data
    return data


def _read_regular_fd_nonblock(path_str, max_bytes):
    require_str(path_str, "path_str", non_empty=True)
    require_int(max_bytes, "max_bytes", min_value=1, max_value=16 * 1024 * 1024)
    lst = os.lstat(path_str)
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"expected regular file: {path_str}")
    if lst.st_size > max_bytes:
        raise ValueError(f"file exceeds size limit: {path_str}")
    fd = os.open(path_str, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"expected regular file: {path_str}")
        if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
            raise ValueError(f"file identity changed: {path_str}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds size limit: {path_str}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def validate_git_dir(git_path):
    require_path_like(git_path, "git_path")
    git_str = git_path if type(git_path) is str else str(git_path)
    st = os.lstat(git_str)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(".git must be a real directory")
    for req_file in ("HEAD", "config"):
        fp = os.path.join(git_str, req_file)
        try:
            fst = os.lstat(fp)
        except OSError as exc:
            raise ValueError(f".git missing required file {req_file}") from exc
        if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
            raise ValueError(f".git/{req_file} must be a regular file")
    for req_dir in ("objects", "refs"):
        dp = os.path.join(git_str, req_dir)
        try:
            dst = os.lstat(dp)
        except OSError as exc:
            raise ValueError(f".git missing required directory {req_dir}") from exc
        if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
            raise ValueError(f".git/{req_dir} must be a real directory")
    head_bytes = _read_regular_fd_nonblock(os.path.join(git_str, "HEAD"), 4096)
    head_text = decode_strict_lf_text(head_bytes, ".git/HEAD", require_trailing_lf=True)
    head_lines = split_lf_lines(head_text, ".git/HEAD", drop_trailing_empty=True)
    if len(head_lines) != 1:
        raise ValueError(".git/HEAD must be a single line")
    head_line = head_lines[0]
    if GIT_HEAD_REF_RE.fullmatch(head_line) is not None:
        if ".." in head_line or "//" in head_line or head_line.endswith("/"):
            raise ValueError(".git/HEAD ref path is invalid")
    elif GIT_HEAD_SHA_RE.fullmatch(head_line) is None:
        raise ValueError(f"invalid .git/HEAD content: {head_line!r}")
    stack = [(git_str, 0)]
    seen_entries = 0
    while stack:
        cur_dir, depth = stack.pop()
        if depth > 16:
            raise ValueError(".git directory nesting depth exceeded")
        with os.scandir(cur_dir) as it:
            for entry in it:
                seen_entries += 1
                if seen_entries > 20000:
                    raise ValueError(".git entry limit exceeded")
                est = os.lstat(entry.path)
                if stat.S_ISLNK(est.st_mode):
                    raise ValueError(f"symlink disallowed inside .git: {entry.path}")
                if stat.S_ISDIR(est.st_mode):
                    stack.append((entry.path, depth + 1))
                elif stat.S_ISREG(est.st_mode):
                    continue
                else:
                    raise ValueError(f"special file disallowed inside .git: {entry.path}")


def validate_zenodo_metadata(raw_bytes):
    require_bytes(raw_bytes, ".zenodo.json", non_empty=True, max_len=MAX_JSON_BYTES)
    meta = parse_strict_json(raw_bytes, ".zenodo.json")
    if type(meta) is not dict:
        raise ValueError(".zenodo.json root must be a JSON object")
    if "version" in meta:
        raise ValueError(".zenodo.json must omit version field")
    if meta.get("upload_type") != "software":
        raise ValueError(".zenodo.json upload_type must be 'software'")
    if meta.get("license") != "MIT":
        raise ValueError(".zenodo.json license must be 'MIT'")
    creators = meta.get("creators")
    require_sequence(creators, ".zenodo.json creators", allowed_types=(list,), min_len=1)
    found_author = False
    for idx, creator in enumerate(creators):
        require_dict(creator, f".zenodo.json creators[{idx}]")
        cname = require_str(creator.get("name"), f"creators[{idx}].name", non_empty=True)
        if "orcid" in creator:
            orcid = require_str(creator["orcid"], f"creators[{idx}].orcid", non_empty=True)
            if ORCID_RE.fullmatch(orcid) is None:
                raise ValueError(f"invalid ORCID format in creators[{idx}]")
        if cname == "Lyle, Wayde":
            if creator.get("orcid") != "0009-0002-3379-4540":
                raise ValueError("Lyle, Wayde creator missing expected ORCID")
            found_author = True
    require(found_author, ".zenodo.json missing creator Lyle, Wayde with pinned ORCID")
    return meta


def _days_in_month(year, month):
    require_int(year, "year", min_value=0, max_value=65535)
    require_int(month, "month", min_value=1, max_value=12)
    if month in (1, 3, 5, 7, 8, 10, 12):
        return 31
    if month in (4, 6, 9, 11):
        return 30
    is_leap = (year % 4 == 0) and ((year % 100 != 0) or (year % 400 == 0))
    return 29 if is_leap else 28


def _validate_iccp_chunk(cdata, color_type):
    require_bytes(cdata, "iCCP data")
    require_int(color_type, "color_type", min_value=0, max_value=6)
    nul_idx = cdata.find(b"\x00")
    if nul_idx < 1 or nul_idx > 79:
        raise ValueError("iCCP profile name length must be 1..79 bytes")
    profile_name = cdata[:nul_idx]
    if profile_name[0] == 0x20 or profile_name[-1] == 0x20 or b"  " in profile_name:
        raise ValueError("iCCP profile name has invalid spacing")
    for b in profile_name:
        if not (0x20 <= b <= 0x7E or 0xA1 <= b <= 0xFF):
            raise ValueError("iCCP profile name contains disallowed byte")
    if nul_idx + 2 > len(cdata):
        raise ValueError("iCCP missing compression method or profile data")
    comp_method = cdata[nul_idx + 1]
    if comp_method != 0:
        raise ValueError("iCCP compression method must be 0")
    compressed = cdata[nul_idx + 2 :]
    if len(compressed) == 0:
        raise ValueError("iCCP compressed profile is empty")
    decomp = zlib.decompressobj()
    try:
        profile = decomp.decompress(compressed, MAX_ICCP_DECOMPRESSED_BYTES + 1)
        if len(profile) > MAX_ICCP_DECOMPRESSED_BYTES:
            raise ValueError("iCCP decompressed profile exceeds size cap")
        tail = decomp.flush(MAX_ICCP_DECOMPRESSED_BYTES + 1 - len(profile))
    except zlib.error as exc:
        raise ValueError(f"iCCP zlib decompression failed: {exc}") from exc
    profile = profile + tail
    if len(profile) > MAX_ICCP_DECOMPRESSED_BYTES or len(profile) < 132:
        raise ValueError("iCCP decompressed profile has invalid ICC header length")
    if not decomp.eof or len(decomp.unused_data) != 0 or len(decomp.unconsumed_tail) != 0:
        raise ValueError("iCCP zlib stream incomplete or has trailing data")
    profile_size = struct.unpack(">I", profile[0:4])[0]
    if profile_size != len(profile):
        raise ValueError(f"iCCP header size {profile_size} != decompressed length {len(profile)}")
    if profile[36:40] != b"acsp":
        raise ValueError("iCCP missing required 'acsp' ICC profile signature")
    data_cs = profile[16:20]
    if color_type in (0, 4):
        if data_cs != b"GRAY":
            raise ValueError(f"iCCP color space {data_cs!r} incompatible with grayscale PNG")
    elif color_type in (2, 3, 6):
        if data_cs != b"RGB ":
            raise ValueError(f"iCCP color space {data_cs!r} incompatible with RGB/indexed PNG")
    pcs = profile[20:24]
    if pcs not in (b"XYZ ", b"Lab "):
        raise ValueError(f"iCCP invalid profile connection space: {pcs!r}")
    tag_count = struct.unpack(">I", profile[128:132])[0]
    tag_table_end = 132 + 12 * tag_count
    if tag_table_end > len(profile):
        raise ValueError("iCCP tag table exceeds profile length")
    for idx in range(tag_count):
        base = 132 + 12 * idx
        _sig, offset, size = struct.unpack(">4sII", profile[base : base + 12])
        if offset < tag_table_end or offset + size > len(profile):
            raise ValueError(f"iCCP tag {idx} range out of bounds")


def _paeth_predictor(a, b, c):
    if type(a) is not int or type(b) is not int or type(c) is not int:
        raise TypeError("_paeth_predictor arguments must be exact ints")
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _validate_indexed_scanlines(raw_scanlines, pass_dims, bit_depth, palette_entries):
    """Unfilter every PNG scanline and verify every decoded palette index < palette_entries."""
    pos = 0
    for pw, ph in pass_dims:
        row_bytes = (pw * bit_depth + 7) // 8
        prev = bytearray(row_bytes)
        for _y in range(ph):
            ftype = raw_scanlines[pos]
            pos += 1
            if ftype > 4:
                raise ValueError(f"invalid PNG scanline filter byte {ftype}")
            cur = bytearray(raw_scanlines[pos : pos + row_bytes])
            pos += row_bytes
            if ftype == 1:
                for i in range(1, row_bytes):
                    cur[i] = (cur[i] + cur[i - 1]) & 0xFF
            elif ftype == 2:
                for i in range(row_bytes):
                    cur[i] = (cur[i] + prev[i]) & 0xFF
            elif ftype == 3:
                for i in range(row_bytes):
                    left = cur[i - 1] if i > 0 else 0
                    cur[i] = (cur[i] + ((left + prev[i]) >> 1)) & 0xFF
            elif ftype == 4:
                for i in range(row_bytes):
                    left = cur[i - 1] if i > 0 else 0
                    up = prev[i]
                    up_left = prev[i - 1] if i > 0 else 0
                    cur[i] = (cur[i] + _paeth_predictor(left, up, up_left)) & 0xFF

            if bit_depth == 8:
                for px in cur:
                    if px >= palette_entries:
                        raise ValueError(f"PNG indexed pixel {px} >= palette size {palette_entries}")
            elif bit_depth == 4:
                seen_px = 0
                for byte in cur:
                    hi = (byte >> 4) & 0x0F
                    if hi >= palette_entries:
                        raise ValueError(f"PNG indexed pixel {hi} >= palette size {palette_entries}")
                    seen_px += 1
                    if seen_px < pw:
                        lo = byte & 0x0F
                        if lo >= palette_entries:
                            raise ValueError(f"PNG indexed pixel {lo} >= palette size {palette_entries}")
                        seen_px += 1
            elif bit_depth == 2:
                seen_px = 0
                for byte in cur:
                    for shift in (6, 4, 2, 0):
                        if seen_px >= pw:
                            break
                        px = (byte >> shift) & 0x03
                        if px >= palette_entries:
                            raise ValueError(f"PNG indexed pixel {px} >= palette size {palette_entries}")
                        seen_px += 1
            elif bit_depth == 1:
                seen_px = 0
                for byte in cur:
                    for shift in range(7, -1, -1):
                        if seen_px >= pw:
                            break
                        px = (byte >> shift) & 0x01
                        if px >= palette_entries:
                            raise ValueError(f"PNG indexed pixel {px} >= palette size {palette_entries}")
                        seen_px += 1
            prev = cur
    if pos != len(raw_scanlines):
        raise ValueError("PNG scanline length mismatch during indexed validation")


def validate_png_bytes(
    data,
    *,
    max_file_bytes=MAX_PNG_BYTES,
    max_dimension=MAX_PNG_DIMENSION,
    max_pixels=MAX_PNG_PIXELS,
    max_decompressed_bytes=MAX_PNG_DECOMPRESSED_BYTES,
):
    require_int(max_file_bytes, "max_file_bytes", min_value=64)
    require_int(max_dimension, "max_dimension", min_value=1, max_value=65536)
    require_int(max_pixels, "max_pixels", min_value=1)
    require_int(max_decompressed_bytes, "max_decompressed_bytes", min_value=1)
    require_bytes(data, "png_bytes", non_empty=True, max_len=max_file_bytes)
    if len(data) < 33 or data[:8] != PNG_SIGNATURE:
        raise ValueError("invalid PNG signature")

    pos = 8
    total_len = len(data)
    chunk_types = []
    seen_ihdr = False
    seen_plte = False
    seen_trns = False
    seen_idat = False
    idat_finished = False
    seen_iend = False
    seen_ancillary = set()
    palette_entries = None
    width = height = bit_depth = color_type = interlace = 0
    idat_chunks = []

    while pos < total_len:
        if seen_iend:
            raise ValueError("trailing bytes after IEND chunk")
        if pos + 12 > total_len:
            raise ValueError("truncated PNG chunk header")
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        if length > 0x7FFFFFFF:
            raise ValueError("PNG chunk length exceeds 2^31 - 1")
        if pos + 12 + length > total_len:
            raise ValueError("truncated PNG chunk payload or CRC")
        ctype = data[pos + 4 : pos + 8]
        for b in ctype:
            if not ((65 <= b <= 90) or (97 <= b <= 122)):
                raise ValueError(f"invalid PNG chunk type bytes: {ctype!r}")
        cdata = data[pos + 8 : pos + 8 + length]
        stored_crc = struct.unpack(">I", data[pos + 8 + length : pos + 12 + length])[0]
        computed_crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        if computed_crc != stored_crc:
            raise ValueError(f"PNG CRC mismatch in chunk {ctype.decode('ascii')}")
        pos += 12 + length

        if not seen_ihdr:
            if ctype != b"IHDR":
                raise ValueError("first PNG chunk must be IHDR")
            if length != 13:
                raise ValueError("IHDR length must be 13")
            width, height, bit_depth, color_type, compression, filter_method, interlace = (
                struct.unpack(">IIBBBBB", cdata)
            )
            if width < 1 or width > max_dimension or height < 1 or height > max_dimension:
                raise ValueError("IHDR dimensions out of bounds")
            if width * height > max_pixels:
                raise ValueError("IHDR pixel count exceeds limit")
            if color_type not in _VALID_PNG_BIT_DEPTHS:
                raise ValueError(f"invalid PNG color_type {color_type}")
            if bit_depth not in _VALID_PNG_BIT_DEPTHS[color_type]:
                raise ValueError(f"invalid PNG bit_depth {bit_depth} for color_type {color_type}")
            if compression != 0 or filter_method != 0 or interlace not in (0, 1):
                raise ValueError("invalid PNG compression, filter, or interlace method")
            seen_ihdr = True
            chunk_types.append("IHDR")
            continue

        if ctype == b"IHDR":
            raise ValueError("duplicate IHDR chunk")

        is_critical = (ctype[0] & 0x20) == 0
        if is_critical and ctype not in _KNOWN_CRITICAL_CHUNKS:
            raise ValueError(f"unknown critical PNG chunk: {ctype.decode('ascii')}")

        if ctype == b"IDAT":
            if idat_finished:
                raise ValueError("non-consecutive IDAT chunks")
            seen_idat = True
            idat_chunks.append(cdata)
            chunk_types.append("IDAT")
            continue
        elif seen_idat:
            idat_finished = True

        if ctype == b"IEND":
            if length != 0:
                raise ValueError("IEND chunk must have zero length")
            seen_iend = True
            chunk_types.append("IEND")
            continue

        if ctype == b"PLTE":
            if color_type in (0, 4):
                raise ValueError(f"PLTE forbidden for color_type {color_type}")
            if seen_plte:
                raise ValueError("duplicate PLTE chunk")
            if seen_idat:
                raise ValueError("PLTE must appear before IDAT")
            if seen_trns:
                raise ValueError("PLTE must appear before tRNS")
            if b"bKGD" in seen_ancillary or b"hIST" in seen_ancillary:
                raise ValueError("PLTE must appear before bKGD and hIST")
            if length == 0 or (length % 3) != 0:
                raise ValueError("PLTE length must be a positive multiple of 3")
            palette_entries = length // 3
            if palette_entries > 256:
                raise ValueError("PLTE cannot exceed 256 entries")
            if color_type == 3 and palette_entries > (1 << bit_depth):
                raise ValueError("PLTE entries exceed 2^bit_depth for indexed PNG")
            seen_plte = True
            chunk_types.append("PLTE")
            continue

        if ctype == b"tRNS":
            if seen_trns:
                raise ValueError("duplicate tRNS chunk")
            if seen_idat:
                raise ValueError("tRNS must appear before IDAT")
            if color_type in (4, 6):
                raise ValueError(f"tRNS forbidden for color_type {color_type}")
            if color_type == 0:
                if length != 2:
                    raise ValueError("tRNS length must be 2 for grayscale PNG")
                sample = struct.unpack(">H", cdata)[0]
                if sample >= (1 << bit_depth):
                    raise ValueError("tRNS grayscale sample out of bit_depth range")
            elif color_type == 2:
                if length != 6:
                    raise ValueError("tRNS length must be 6 for RGB PNG")
                r, g, b = struct.unpack(">HHH", cdata)
                limit = 1 << bit_depth
                if r >= limit or g >= limit or b >= limit:
                    raise ValueError("tRNS RGB sample out of bit_depth range")
            elif color_type == 3:
                if not seen_plte or palette_entries is None:
                    raise ValueError("tRNS must appear after PLTE for indexed PNG")
                if length > palette_entries:
                    raise ValueError("tRNS length exceeds PLTE entry count")
            seen_trns = True
            chunk_types.append("tRNS")
            continue

        if ctype == b"gAMA":
            if b"gAMA" in seen_ancillary:
                raise ValueError("duplicate gAMA chunk")
            if seen_plte or seen_idat:
                raise ValueError("gAMA must appear before PLTE and IDAT")
            if length != 4:
                raise ValueError("gAMA length must be 4")
            gamma = struct.unpack(">I", cdata)[0]
            if gamma == 0 or gamma > 0x7FFFFFFF:
                raise ValueError("gAMA value must be positive and <= 2^31 - 1")
            seen_ancillary.add(b"gAMA")
        elif ctype == b"sRGB":
            if b"sRGB" in seen_ancillary:
                raise ValueError("duplicate sRGB chunk")
            if b"iCCP" in seen_ancillary:
                raise ValueError("sRGB and iCCP must not both be present")
            if seen_plte or seen_idat:
                raise ValueError("sRGB must appear before PLTE and IDAT")
            if length != 1:
                raise ValueError("sRGB length must be 1")
            if cdata[0] > 3:
                raise ValueError("sRGB rendering intent must be 0..3")
            seen_ancillary.add(b"sRGB")
        elif ctype == b"cHRM":
            if b"cHRM" in seen_ancillary:
                raise ValueError("duplicate cHRM chunk")
            if seen_plte or seen_idat:
                raise ValueError("cHRM must appear before PLTE and IDAT")
            if length != 32:
                raise ValueError("cHRM length must be 32")
            coords = struct.unpack(">8I", cdata)
            if any(v > 0x7FFFFFFF for v in coords):
                raise ValueError("cHRM coordinate exceeds 2^31 - 1")
            seen_ancillary.add(b"cHRM")
        elif ctype == b"iCCP":
            if b"iCCP" in seen_ancillary:
                raise ValueError("duplicate iCCP chunk")
            if b"sRGB" in seen_ancillary:
                raise ValueError("iCCP and sRGB must not both be present")
            if seen_plte or seen_idat:
                raise ValueError("iCCP must appear before PLTE and IDAT")
            _validate_iccp_chunk(cdata, color_type)
            seen_ancillary.add(b"iCCP")
        elif ctype == b"sBIT":
            if b"sBIT" in seen_ancillary:
                raise ValueError("duplicate sBIT chunk")
            if seen_plte or seen_idat:
                raise ValueError("sBIT must appear before PLTE and IDAT")
            expected_len = {0: 1, 2: 3, 3: 3, 4: 2, 6: 4}[color_type]
            if length != expected_len:
                raise ValueError(f"sBIT length must be {expected_len} for color_type {color_type}")
            max_bits = 8 if color_type == 3 else bit_depth
            for sbit in cdata:
                if sbit < 1 or sbit > max_bits:
                    raise ValueError("sBIT significant bit count out of range")
            seen_ancillary.add(b"sBIT")
        elif ctype == b"pHYs":
            if b"pHYs" in seen_ancillary:
                raise ValueError("duplicate pHYs chunk")
            if seen_idat:
                raise ValueError("pHYs must appear before IDAT")
            if length != 9:
                raise ValueError("pHYs length must be 9")
            ppux, ppuy, unit = struct.unpack(">IIB", cdata)
            if ppux > 0x7FFFFFFF or ppuy > 0x7FFFFFFF or unit not in (0, 1):
                raise ValueError("invalid pHYs values")
            seen_ancillary.add(b"pHYs")
        elif ctype == b"bKGD":
            if b"bKGD" in seen_ancillary:
                raise ValueError("duplicate bKGD chunk")
            if seen_idat:
                raise ValueError("bKGD must appear before IDAT")
            if color_type in (0, 4):
                if length != 2:
                    raise ValueError("bKGD length must be 2 for grayscale PNG")
                gray = struct.unpack(">H", cdata)[0]
                if gray >= (1 << bit_depth):
                    raise ValueError("bKGD grayscale value out of bit_depth range")
            elif color_type in (2, 6):
                if length != 6:
                    raise ValueError("bKGD length must be 6 for RGB PNG")
                r, g, b = struct.unpack(">HHH", cdata)
                limit = 1 << bit_depth
                if r >= limit or g >= limit or b >= limit:
                    raise ValueError("bKGD RGB sample out of bit_depth range")
            elif color_type == 3:
                if not seen_plte or palette_entries is None:
                    raise ValueError("bKGD must appear after PLTE for indexed PNG")
                if length != 1:
                    raise ValueError("bKGD length must be 1 for indexed PNG")
                if cdata[0] >= palette_entries:
                    raise ValueError("bKGD palette index out of range")
            seen_ancillary.add(b"bKGD")
        elif ctype == b"hIST":
            if b"hIST" in seen_ancillary:
                raise ValueError("duplicate hIST chunk")
            if not seen_plte or palette_entries is None:
                raise ValueError("hIST must appear after PLTE")
            if seen_idat:
                raise ValueError("hIST must appear before IDAT")
            if length != 2 * palette_entries:
                raise ValueError(
                    f"hIST length {length} != 2 * palette_entries ({2 * palette_entries})"
                )
            seen_ancillary.add(b"hIST")
        elif ctype == b"tIME":
            if b"tIME" in seen_ancillary:
                raise ValueError("duplicate tIME chunk")
            if length != 7:
                raise ValueError("tIME length must be 7")
            year, month, day, hour, minute, second = struct.unpack(">HBBBBB", cdata)
            if not (1 <= month <= 12):
                raise ValueError("tIME month out of range")
            if not (1 <= day <= _days_in_month(year, month)):
                raise ValueError("tIME day out of range")
            if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 60):
                raise ValueError("tIME clock field out of range")
            seen_ancillary.add(b"tIME")
        chunk_types.append(ctype.decode("ascii"))

    if not seen_ihdr or not seen_iend:
        raise ValueError("PNG missing IHDR or IEND")
    if color_type == 3 and not seen_plte:
        raise ValueError("indexed PNG missing required PLTE chunk")
    if not seen_idat:
        raise ValueError("PNG missing required IDAT chunk")

    bpp_bits = _PNG_CHANNELS[color_type] * bit_depth
    scanline_offsets = []
    pass_dims = []
    expected_raw_len = 0
    if interlace == 0:
        row_bytes = (width * bpp_bits + 7) // 8
        stride = 1 + row_bytes
        expected_raw_len = height * stride
        if expected_raw_len > max_decompressed_bytes:
            raise ValueError("PNG scanline buffer exceeds decompressed size cap")
        pass_dims.append((width, height))
        for row_idx in range(height):
            scanline_offsets.append(row_idx * stride)
    else:
        for x0, dx, y0, dy in _ADAM7_PASSES:
            pw = (width - x0 + dx - 1) // dx if width > x0 else 0
            ph = (height - y0 + dy - 1) // dy if height > y0 else 0
            if pw > 0 and ph > 0:
                row_bytes = (pw * bpp_bits + 7) // 8
                stride = 1 + row_bytes
                pass_dims.append((pw, ph))
                for row_idx in range(ph):
                    scanline_offsets.append(expected_raw_len + row_idx * stride)
                expected_raw_len += ph * stride
                if expected_raw_len > max_decompressed_bytes:
                    raise ValueError("interlaced PNG scanline buffer exceeds size cap")

    idat_payload = b"".join(idat_chunks)
    require_bytes(idat_payload, "idat_payload")
    decomp = zlib.decompressobj()
    try:
        raw_scanlines = decomp.decompress(idat_payload, expected_raw_len + 1)
        if len(raw_scanlines) > expected_raw_len:
            raise ValueError("PNG IDAT decompressed data exceeds expected scanline length")
        tail = decomp.flush(expected_raw_len + 1 - len(raw_scanlines))
    except zlib.error as exc:
        raise ValueError(f"PNG IDAT decompression failed: {exc}") from exc
    raw_scanlines = raw_scanlines + tail
    require_bytes(raw_scanlines, "raw_scanlines")
    if not decomp.eof or len(decomp.unused_data) != 0 or len(decomp.unconsumed_tail) != 0:
        raise ValueError("PNG IDAT zlib stream incomplete or has trailing data")
    if len(raw_scanlines) != expected_raw_len:
        raise ValueError(
            f"PNG IDAT decompressed length {len(raw_scanlines)} != expected {expected_raw_len}"
        )
    if color_type == 3:
        _validate_indexed_scanlines(raw_scanlines, pass_dims, bit_depth, palette_entries)
    else:
        for offset in scanline_offsets:
            if raw_scanlines[offset] > 4:
                raise ValueError(f"invalid PNG scanline filter byte {raw_scanlines[offset]}")

    return {
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "color_type": color_type,
        "interlace": interlace,
        "chunks": tuple(chunk_types),
    }


def _fsync_dir_fd(dir_fd):
    require_int(dir_fd, "dir_fd", min_value=0)
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno in _UNSUPPORTED_DIR_FSYNC_ERRNOS:
            return
        raise


def is_spelling_alias(name_a, name_b):
    require_str(name_a, "name_a", non_empty=True)
    require_str(name_b, "name_b", non_empty=True)
    if name_a == name_b:
        return True
    if unicodedata.normalize("NFC", name_a).casefold() == unicodedata.normalize("NFC", name_b).casefold():
        return True
    if unicodedata.normalize("NFD", name_a).casefold() == unicodedata.normalize("NFD", name_b).casefold():
        return True
    return False


def _restore_backup(dir_fd, bak_name, orig_name):
    require_int(dir_fd, "dir_fd", min_value=0)
    require_str(bak_name, "bak_name", non_empty=True)
    require_str(orig_name, "orig_name", non_empty=True)
    try:
        os.replace(bak_name, orig_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        return
    except OSError as replace_exc:
        try:
            try:
                os.link(bak_name, orig_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            except FileExistsError:
                os.unlink(orig_name, dir_fd=dir_fd)
                os.link(bak_name, orig_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            try:
                os.unlink(bak_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            return
        except OSError as fallback_exc:
            raise OSError(
                f"restore of {orig_name!r} from {bak_name!r} failed: "
                f"replace={replace_exc}; fallback={fallback_exc}"
            ) from fallback_exc


def atomic_write_file_dir_fd(parent_dir, leaf_name, content_bytes, *, forbidden_inode=None):
    require_path_like(parent_dir, "parent_dir")
    require_str(leaf_name, "leaf_name", non_empty=True)
    require_bytes(content_bytes, "content_bytes")
    if forbidden_inode is not None:
        require_inode_pair(forbidden_inode, "forbidden_inode")
    if "/" in leaf_name or leaf_name in (".", "..") or _is_git_component(leaf_name):
        raise ValueError(f"disallowed leaf filename: {leaf_name!r}")
    if has_disallowed_control_char(leaf_name):
        raise ValueError("leaf filename contains disallowed control character")

    resolved_parent = resolve_safe_posix_path(parent_dir, allow_nonexistent_leaf=False)
    p_st = os.lstat(str(resolved_parent))
    if stat.S_ISLNK(p_st.st_mode) or not stat.S_ISDIR(p_st.st_mode):
        raise ValueError("parent_dir must be a real directory")

    open_dir_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_DIRECTORY", 0)
    dir_fd = os.open(str(resolved_parent), open_dir_flags)
    temp_name = None
    backups = {}
    removed_aliases = []
    swapped = False
    committed = False

    try:
        try:
            entries = sorted(os.listdir(dir_fd))
            matching_entries = [
                entry for entry in entries if is_spelling_alias(entry, leaf_name)
            ]
            for entry_name in matching_entries:
                est = os.lstat(entry_name, dir_fd=dir_fd)
                if not stat.S_ISREG(est.st_mode):
                    raise ValueError(f"target spelling matches non-regular file: {entry_name!r}")
                if forbidden_inode is not None and (est.st_dev, est.st_ino) == forbidden_inode:
                    raise ValueError("refusing to overwrite hardlink to protected canonical file")

            create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            tfd = None
            for _ in range(64):
                cand = f".tmp.{os.getpid()}.{secrets.token_hex(8)}.part"
                try:
                    tfd = os.open(cand, create_flags, 0o644, dir_fd=dir_fd)
                except FileExistsError:
                    continue
                temp_name = cand
                break
            if tfd is None:
                raise OSError("failed to allocate unique temporary file")
            try:
                view = memoryview(content_bytes)
                written = 0
                total_size = len(content_bytes)
                while written < total_size:
                    count = os.write(tfd, view[written:])
                    if count <= 0:
                        raise OSError("short write while staging temporary file")
                    written += count
                os.fsync(tfd)
            finally:
                os.close(tfd)

            for orig_name in matching_entries:
                linked = False
                for _ in range(64):
                    bak_cand = f".bak.{os.getpid()}.{secrets.token_hex(8)}.orig"
                    try:
                        os.link(orig_name, bak_cand, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                    except FileExistsError:
                        continue
                    backups[orig_name] = bak_cand
                    linked = True
                    break
                if not linked:
                    raise OSError(f"failed to allocate hardlink backup for {orig_name!r}")

            for orig_name in matching_entries:
                if orig_name != leaf_name:
                    os.unlink(orig_name, dir_fd=dir_fd)
                    removed_aliases.append(orig_name)

            os.replace(temp_name, leaf_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            swapped = True
            temp_name = None

            _fsync_dir_fd(dir_fd)
            committed = True
        except BaseException as primary_exc:
            if not committed:
                rollback_errors = []
                if temp_name is not None:
                    try:
                        os.unlink(temp_name, dir_fd=dir_fd)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        rollback_errors.append(f"unlink temp {temp_name!r}: {exc}")
                if swapped:
                    if leaf_name in backups:
                        bak_name = backups.pop(leaf_name)
                        try:
                            _restore_backup(dir_fd, bak_name, leaf_name)
                        except OSError as exc:
                            rollback_errors.append(str(exc))
                    else:
                        try:
                            os.unlink(leaf_name, dir_fd=dir_fd)
                        except FileNotFoundError:
                            pass
                        except OSError as exc:
                            rollback_errors.append(f"unlink staged target {leaf_name!r}: {exc}")
                for alias_name in reversed(removed_aliases):
                    bak_name = backups.pop(alias_name, None)
                    if bak_name is not None:
                        try:
                            _restore_backup(dir_fd, bak_name, alias_name)
                        except OSError as exc:
                            rollback_errors.append(str(exc))
                for leftover_orig, bak_name in list(backups.items()):
                    try:
                        os.unlink(bak_name, dir_fd=dir_fd)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        rollback_errors.append(
                            f"unlink unused backup {bak_name!r} for {leftover_orig!r}: {exc}"
                        )
                try:
                    _fsync_dir_fd(dir_fd)
                except OSError as exc:
                    rollback_errors.append(f"rollback dir fsync: {exc}")
                if rollback_errors:
                    raise OSError(
                        f"atomic write failed ({primary_exc}); rollback errors: "
                        + "; ".join(rollback_errors)
                    ) from primary_exc
            raise

        leftover_backups = []
        for bak_name in backups.values():
            last_exc = None
            for _attempt in range(3):
                try:
                    os.unlink(bak_name, dir_fd=dir_fd)
                    last_exc = None
                    break
                except FileNotFoundError:
                    last_exc = None
                    break
                except OSError as exc:
                    last_exc = exc
            if last_exc is not None:
                leftover_backups.append((bak_name, str(last_exc)))
        cleanup_fsync_exc = None
        try:
            _fsync_dir_fd(dir_fd)
        except OSError as exc:
            cleanup_fsync_exc = exc
        if leftover_backups or cleanup_fsync_exc is not None:
            parts = []
            if leftover_backups:
                details = ", ".join(f"{name} ({err})" for name, err in leftover_backups)
                parts.append(f"unrecoverable leftover backup files: {details}")
            if cleanup_fsync_exc is not None:
                parts.append(f"post-cleanup directory fsync failed: {cleanup_fsync_exc}")
            raise OSError("; ".join(parts))
    finally:
        os.close(dir_fd)


def verify_release_integrity(repo_root, *, bytes_cache=None):
    require_path_like(repo_root, "repo_root")
    if bytes_cache is not None:
        require_dict(bytes_cache, "bytes_cache")
    resolved_root = resolve_safe_posix_path(repo_root, allow_nonexistent_leaf=False)
    root_str = str(resolved_root)
    root_st = os.lstat(root_str)
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise ValueError("repo_root must be a real directory")

    cache = bytes_cache if bytes_cache is not None else {}
    discovered_files = set()
    discovered_dirs = set()

    stack = [(root_str, "")]
    while stack:
        cur_dir, rel_prefix = stack.pop()
        with os.scandir(cur_dir) as it:
            for entry in it:
                name = entry.name
                rel_path = name if rel_prefix == "" else rel_prefix + "/" + name
                est = os.lstat(entry.path)
                if rel_prefix == "" and name == ".git":
                    validate_git_dir(entry.path)
                    continue
                if _is_git_component(name):
                    raise ValueError(f"disallowed git directory or alias: {rel_path}")
                if stat.S_ISLNK(est.st_mode):
                    raise ValueError(f"symlink disallowed in repository: {rel_path}")
                if stat.S_ISDIR(est.st_mode):
                    if rel_path not in EXPECTED_REPO_DIRS:
                        raise ValueError(f"unexpected directory in repository: {rel_path}")
                    discovered_dirs.add(rel_path)
                    stack.append((entry.path, rel_path))
                elif stat.S_ISREG(est.st_mode):
                    if rel_path not in EXPECTED_REPO_FILES:
                        raise ValueError(f"unexpected file in repository: {rel_path}")
                    discovered_files.add(rel_path)
                else:
                    raise ValueError(f"special file disallowed in repository: {rel_path}")

    if discovered_dirs != EXPECTED_REPO_DIRS:
        missing_dirs = sorted(EXPECTED_REPO_DIRS - discovered_dirs)
        raise ValueError(f"missing expected repository directories: {missing_dirs}")
    if discovered_files != EXPECTED_REPO_FILES:
        missing_files = sorted(EXPECTED_REPO_FILES - discovered_files)
        raise ValueError(f"missing expected repository files: {missing_files}")

    manifest_raw = read_regular_file_bytes(
        resolved_root / MANIFEST_RELPATH,
        bytes_cache=cache,
        cache_key=MANIFEST_RELPATH,
    )
    manifest_text = decode_strict_lf_text(manifest_raw, MANIFEST_RELPATH, require_trailing_lf=True)
    manifest_lines = split_lf_lines(manifest_text, MANIFEST_RELPATH, drop_trailing_empty=True)

    manifest_entries = {}
    ordered_paths = []
    for line_no, line in enumerate(manifest_lines, 1):
        match = MANIFEST_LINE_RE.fullmatch(line)
        if match is None:
            raise ValueError(f"{MANIFEST_RELPATH}:{line_no} invalid SHA256SUMS line")
        digest, rel_path = match.group(1), match.group(2)
        if rel_path in manifest_entries:
            raise ValueError(f"{MANIFEST_RELPATH}:{line_no} duplicate entry {rel_path}")
        if rel_path == MANIFEST_RELPATH:
            raise ValueError(f"{MANIFEST_RELPATH} must not list itself")
        manifest_entries[rel_path] = digest
        ordered_paths.append(rel_path)

    if ordered_paths != sorted(ordered_paths):
        raise ValueError(f"{MANIFEST_RELPATH} entries must be strictly sorted")
    if frozenset(manifest_entries.keys()) != EXPECTED_MANIFEST_FILES:
        raise ValueError(f"{MANIFEST_RELPATH} file set does not match tracked inventory")

    for rel_path in ordered_paths:
        raw = read_regular_file_bytes(
            resolved_root / rel_path,
            bytes_cache=cache,
            cache_key=rel_path,
        )
        digest = hashlib.sha256(raw).hexdigest()
        if digest != manifest_entries[rel_path]:
            raise ValueError(f"SHA-256 mismatch against {MANIFEST_RELPATH} for {rel_path}")
        if rel_path in PINNED_IMMUTABLE_SHA256:
            if digest != PINNED_IMMUTABLE_SHA256[rel_path]:
                raise ValueError(f"pinned immutable SHA-256 mismatch for {rel_path}")

    validate_zenodo_metadata(cache[".zenodo.json"])
    parse_strict_csv(
        cache["data/dead_end_ledger.csv"],
        "data/dead_end_ledger.csv",
        expected_header=EXPECTED_LEDGER_HEADER,
        reject_duplicate_rows=True,
    )
    validate_png_bytes(cache[CANONICAL_PNG_RELPATH])
    return cache
