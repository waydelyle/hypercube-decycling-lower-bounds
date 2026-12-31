"""Independent certificate checker. Only Python 3 standard library required."""
import sys

sys.dont_write_bytecode = True

import os
import re
import tempfile
from collections import deque
from fractions import Fraction as F
from itertools import combinations_with_replacement
from pathlib import Path

_VERIFIER_DIR = os.path.dirname(os.path.abspath(__file__))
if _VERIFIER_DIR not in sys.path:
    sys.path.insert(0, _VERIFIER_DIR)

from release_guard import (
    EXPECTED_LEDGER_HEADER,
    MAX_FILE_BYTES,
    MAX_INT_DIGITS,
    decode_strict_lf_text,
    format_fraction_bounded,
    format_int_bounded,
    parse_decimal_token,
    parse_fraction_token,
    parse_int_token,
    parse_strict_csv,
    parse_strict_json,
    read_regular_file_bytes,
    require,
    require_bool,
    require_bytes,
    require_dict,
    require_fraction,
    require_int,
    require_path_like,
    require_real,
    require_sequence,
    require_str,
    resolve_safe_posix_path,
    serialize_strict_json,
    split_lf_lines,
    validate_png_bytes,
    verify_release_integrity,
)

root = resolve_safe_posix_path(os.path.dirname(_VERIFIER_DIR), allow_nonexistent_leaf=False)
certs = root / "certificates"
wits = root / "witnesses"

LEAN_FALLBACK_A = {11: 80, 12: 160}
DIMENSIONS = (9, 10, 11, 12, 13)
A_BOUNDS = (20, 40, 72, 144, 256)

_CNF_HEADER_RE = re.compile(r"\Ap cnf ([1-9][0-9]*) ([1-9][0-9]*)\Z")
_CLAUSE_LINE_RE = re.compile(r"\A(?:-?[1-9][0-9]* )*0\Z")
_SPACE_SEPARATED_RE = re.compile(r"\A[^\s]+(?: [^\s]+)*\Z")


def need(test, message):
    require(test, message)


def forest(path, n=8, target=144, *, bytes_cache=None, cache_key=None):
    require_path_like(path, "path")
    require_int(n, "n", min_value=1, max_value=20)
    require_int(target, "target", min_value=1, max_value=1 << n)
    if bytes_cache is not None:
        require_dict(bytes_cache, "bytes_cache")
    if cache_key is not None:
        require_str(cache_key, "cache_key", non_empty=True)

    raw = read_regular_file_bytes(
        path,
        max_bytes=MAX_FILE_BYTES,
        bytes_cache=bytes_cache,
        cache_key=cache_key,
    )
    text = decode_strict_lf_text(raw, "witness file", require_trailing_lf=True, allow_empty=False)
    lines = split_lf_lines(text, "witness file", drop_trailing_empty=True)
    limit = 1 << n
    vs = []
    for line in lines:
        try:
            v = parse_int_token(line, "vertex", max_digits=10, min_value=0, max_value=limit - 1)
        except ValueError as exc:
            raise ValueError("invalid vertex list") from exc
        vs.append(v)
    need(
        len(vs) == len(set(vs)) == target and len(vs) > 0 and min(vs) >= 0 and max(vs) < limit,
        "invalid vertex list",
    )
    adj = {x: [] for x in vs}
    for u in vs:
        for j in range(n):
            step = 1 << j
            if (u // step) % 2 == 0 and (u + step) in adj:
                adj[u].append(u + step)
                adj[u + step].append(u)
    seen = set()
    comps = 0
    for start in vs:
        if start in seen:
            continue
        comps += 1
        seen.add(start)
        todo = deque([(start, None)])
        while todo:
            u, p = todo.popleft()
            for v in adj[u]:
                if v == p:
                    continue
                need(v not in seen, f"Q{n} cycle detected at edge {u},{v}")
                seen.add(v)
                todo.append((v, u))
    edge_count = sum(len(neighbors) for neighbors in adj.values()) // 2
    print(
        f"PASS Q{format_int_bounded(n, 'n')} "
        f"retained={format_int_bounded(len(seen), 'retained')} "
        f"deleted={format_int_bounded(limit - len(seen), 'deleted')} "
        f"edges={format_int_bounded(edge_count, 'edges')} "
        f"components={format_int_bounded(comps, 'components')}"
    )


def _parse_dimacs_clause(line, nv):
    require_str(line, "clause line", non_empty=True)
    require_int(nv, "nv", min_value=1, max_value=1000000)
    if _CLAUSE_LINE_RE.fullmatch(line) is None:
        raise ValueError("literal")
    tokens = line.split(" ")
    row = [parse_int_token(tok, "literal", max_digits=10) for tok in tokens]
    need(row[-1] == 0 and all(0 < abs(i) <= nv for i in row[:-1]), "literal")
    return tuple(row[:-1])


def rup(n, *, certs_dir=None, bytes_cache=None):
    """Check the saved CaDiCaL traces in their unit-only RUP sublanguage."""
    require_int(n, "n", min_value=1, max_value=20)
    if certs_dir is not None:
        require_path_like(certs_dir, "certs_dir")
        target_certs = resolve_safe_posix_path(certs_dir, allow_nonexistent_leaf=False)
        cnf_key = None
        drat_key = None
    else:
        target_certs = certs
        cnf_key = f"certificates/Q{n}.cnf"
        drat_key = f"certificates/Q{n}.drat"
    if bytes_cache is not None:
        require_dict(bytes_cache, "bytes_cache")

    cnf_raw = read_regular_file_bytes(
        target_certs / f"Q{n}.cnf",
        bytes_cache=bytes_cache,
        cache_key=cnf_key,
    )
    cnf_text = decode_strict_lf_text(cnf_raw, f"Q{n}.cnf", require_trailing_lf=True)
    lines = split_lf_lines(cnf_text, f"Q{n}.cnf", drop_trailing_empty=True)
    need(len(lines) >= 3, "CNF header")
    header_match = _CNF_HEADER_RE.fullmatch(lines[0])
    need(header_match is not None, "CNF header")
    nv = parse_int_token(header_match.group(1), "nv", max_digits=10, min_value=2, max_value=1000000)
    nc = parse_int_token(header_match.group(2), "nc", max_digits=10, min_value=2, max_value=10000000)
    need(nc == len(lines) - 1, "CNF header")

    first = _parse_dimacs_clause(lines[1], nv)
    second = _parse_dimacs_clause(lines[2], nv)
    need(sorted(first + second) == list(range(1, nv + 1)), "half selectors")

    binary = {_parse_dimacs_clause(clause_line, nv) for clause_line in lines[3:]}
    need(binary == {(-x, -y) for x in first for y in second}, "incomplete exclusions")

    drat_raw = read_regular_file_bytes(
        target_certs / f"Q{n}.drat",
        bytes_cache=bytes_cache,
        cache_key=drat_key,
    )
    drat_text = decode_strict_lf_text(drat_raw, f"Q{n}.drat", require_trailing_lf=True)
    proof = split_lf_lines(drat_text, f"Q{n}.drat", drop_trailing_empty=True)
    need(len(proof) > 0, "missing contradiction")

    forced = set()
    for step, line in enumerate(proof):
        clause = _parse_dimacs_clause(line, nv)
        need(
            len(clause) <= 1 and (bool(clause) == (step + 1 < len(proof))),
            "unexpected DRAT syntax",
        )
        assigned = forced.union(-u for u in clause)
        while True:
            if any(-x in assigned for x in assigned):
                break
            more = set()
            for side, opposite in ((first, second), (second, first)):
                if any(x in assigned for x in side):
                    more.update(-i for i in opposite)
                else:
                    remaining = [i for i in side if -i not in assigned]
                    if not remaining:
                        break
                    if len(remaining) == 1:
                        more.add(remaining[0])
            else:
                need(bool(more - assigned), "RUP failure")
                assigned.update(more)
                continue
            break
        forced.update(clause)
    need(proof[-1] == "0", "missing contradiction")
    return len(proof)


def check(n, A, ws, row, *, certs_dir=None, bytes_cache=None):
    require_int(n, "n", min_value=3, max_value=20)
    require_int(A, "A", min_value=1, max_value=1 << n)
    require_sequence(ws, "ws", allowed_types=(list, tuple), min_len=4, max_len=32)
    require_sequence(row, "row", allowed_types=(list, tuple), min_len=5, max_len=32)
    if certs_dir is not None:
        require_path_like(certs_dir, "certs_dir")
    if bytes_cache is not None:
        require_dict(bytes_cache, "bytes_cache")
    for idx, weight in enumerate(ws):
        require_fraction(weight, f"ws[{idx}]", min_value=0, max_digits=MAX_INT_DIGITS)
    for idx, item in enumerate(row):
        require_int(item, f"row[{idx}]", max_digits=MAX_INT_DIGITS)

    need(len(ws) == n + 1 and all(x >= 0 for x in ws), "weight schema")
    P = {i: v for i, v in enumerate(ws[:-3], 2)}
    P[1] = F(0)
    low, high, cap = ws[-3:]
    need(10 * (n - 2) * low + (n - 1) * high <= n + 1 - cap, "packing budget")
    need(cap >= F(2 * n - 1, n - 1), "pair and small-component budget")
    obs, lb, unit, cost, *maxima = row
    need(
        obs == n and len(maxima) == n - 1 and unit > 0 and F(cost, unit) == cap,
        "certificate header",
    )

    rate = [F(0)] * n
    for other in range(1, n):
        for left in range(1, other + 1):
            u, v = left + 1, other - left + 1
            if u == n:
                continue
            tax = high if n - 1 in (u, v) else low if n - 2 in (u, v) else 0
            pay = 1 + P[u] - P[v] * (v - 1) - tax
            d = n - 1 - other
            if d == 0:
                need(pay <= 0, "unfunded tight edge")
            else:
                rate[d] = max(rate[d], pay / d)

    count = 0
    for k in range(1, n):
        values = [max(rate[k - t :]) for t in range(k)]
        scaled = [int(p * unit) for p in values]
        need(all(w == v * unit for w, v in zip(scaled, values)), "roundoff")
        best = 0
        for seq in combinations_with_replacement(range(k), k):
            r = k - seq.count(0)
            if r and sum(seq) > 2 * r - 2:
                continue
            count += 1
            best = max(best, sum(scaled[i] for i in seq))
        need(best == maxima[k - 1] and best <= cap * unit, f"local cap k={k}")

    half = 1 << (n - 1)
    possibles = [
        x
        for x in range(half + 1)
        if n * x <= (cap - 1) * (half - (n - 1) * x) + (n + 1 - cap) * A
    ]
    need(len(possibles) > 0 and half - max(possibles) == lb, "incorrect rounding")
    gap = (
        n * (half - lb + 1)
        - (cap - 1) * (half - (n - 1) * (half - lb + 1))
        - (n + 1 - cap) * A
    )
    need(gap > 0, "strict exclusion")
    rup_lines = rup(n, certs_dir=certs_dir, bytes_cache=bytes_cache)
    print(
        f"PASS Q{format_int_bounded(n, 'n')} "
        f"profiles={format_int_bounded(count, 'profiles')} "
        f"RUP={format_int_bounded(rup_lines, 'rup_lines')} "
        f"cap={format_fraction_bounded(cap, 'cap')} "
        f"first_excluded_margin={format_fraction_bounded(gap, 'gap')} "
        f"phi>={format_int_bounded(lb, 'lb')} "
        f"forest<={format_int_bounded(2 * half - lb, 'forest_ub')}"
    )
    if n in LEAN_FALLBACK_A:
        A_lean = LEAN_FALLBACK_A[n]
        poss_lean = [
            x
            for x in range(half + 1)
            if n * x <= (cap - 1) * (half - (n - 1) * x) + (n + 1 - cap) * A_lean
        ]
        need(len(poss_lean) > 0, "empty lean fallback feasible set")
        lb_lean = half - max(poss_lean)
        gap_lean = (
            n * (half - lb_lean + 1)
            - (cap - 1) * (half - (n - 1) * (half - lb_lean + 1))
            - (n + 1 - cap) * A_lean
        )
        need(gap_lean > 0, "strict lean fallback exclusion")
        print(
            f"PASS Q{format_int_bounded(n, 'n')} "
            f"lean_fallback A={format_int_bounded(A_lean, 'A_lean')} "
            f"first_excluded_margin={format_fraction_bounded(gap_lean, 'gap_lean')} "
            f"phi>={format_int_bounded(lb_lean, 'lb_lean')} "
            f"forest<={format_int_bounded(2 * half - lb_lean, 'forest_lean_ub')}"
        )


def _parse_weight_line(line):
    require_str(line, "weight line", non_empty=True)
    need(_SPACE_SEPARATED_RE.fullmatch(line) is not None, "weight schema")
    parts = line.split(" ")
    need(len(parts) >= 6, "weight schema")
    n_val = parse_int_token(parts[0], "n", max_digits=6, min_value=3, max_value=20)
    a_val = parse_int_token(parts[1], "A", max_digits=10, min_value=1, max_value=1 << n_val)
    ws = [
        parse_fraction_token(tok, "weight", max_digits=MAX_INT_DIGITS, min_value=0)
        for tok in parts[2:]
    ]
    return n_val, a_val, ws


def _parse_certificate_line(line):
    require_str(line, "certificate line", non_empty=True)
    need(_SPACE_SEPARATED_RE.fullmatch(line) is not None, "certificate header")
    parts = line.split(" ")
    need(len(parts) >= 5, "certificate header")
    return [parse_int_token(tok, "cert_int", max_digits=MAX_INT_DIGITS) for tok in parts]


def verify_all(repo_root=None):
    if repo_root is None:
        target_root = root
    else:
        require_path_like(repo_root, "repo_root")
        target_root = resolve_safe_posix_path(repo_root, allow_nonexistent_leaf=False)

    cache = verify_release_integrity(target_root)
    target_certs = target_root / "certificates"
    target_wits = target_root / "witnesses"

    forest(target_wits / "Q8.txt", 8, 144, bytes_cache=cache, cache_key="witnesses/Q8.txt")
    try:
        forest(
            target_wits / "Q8_bad.txt",
            8,
            144,
            bytes_cache=cache,
            cache_key="witnesses/Q8_bad.txt",
        )
    except ValueError as err:
        need("cycle detected" in str(err), "wrong rejection reason")
        print("PASS negative control:", err)
    else:
        raise ValueError("bad control accepted")

    cert_text = decode_strict_lf_text(
        cache["certificates/certificate.txt"],
        "certificates/certificate.txt",
        require_trailing_lf=True,
    )
    weight_text = decode_strict_lf_text(
        cache["certificates/weights.txt"],
        "certificates/weights.txt",
        require_trailing_lf=True,
    )
    records = split_lf_lines(cert_text, "certificates/certificate.txt", drop_trailing_empty=True)
    data = split_lf_lines(weight_text, "certificates/weights.txt", drop_trailing_empty=True)
    need(len(data) == len(records) == 5, "dimension coverage")
    for n, A, line, cert in zip(DIMENSIONS, A_BOUNDS, data, records):
        a, b, ws = _parse_weight_line(line)
        need((a, b) == (n, A), "external A(n,4) value")
        forest(
            target_wits / f"Q{n}.txt",
            n,
            (1 << (n - 1)) + A,
            bytes_cache=cache,
            cache_key=f"witnesses/Q{n}.txt",
        )
        check(
            n,
            A,
            ws,
            _parse_certificate_line(cert),
            certs_dir=target_certs,
            bytes_cache=cache,
        )


def _expect_error(exc_types, fn, *args, **kwargs):
    if type(exc_types) is type:
        if not issubclass(exc_types, BaseException):
            raise TypeError("exc_types must be exception class")
        allowed = (exc_types,)
    else:
        require_sequence(exc_types, "exc_types", allowed_types=(tuple,), min_len=1)
        for item in exc_types:
            if type(item) is not type or not issubclass(item, BaseException):
                raise TypeError("exc_types entries must be exception classes")
        allowed = exc_types
    if not callable(fn):
        raise TypeError("fn must be callable")
    try:
        fn(*args, **kwargs)
    except allowed:
        return
    raise ValueError(f"expected {allowed} from {fn}")


def run_selftest():
    class _IntSub(int):
        pass

    class _StrSub(str):
        pass

    class _BytesSub(bytes):
        pass

    class _FracSub(F):
        pass

    _expect_error(TypeError, require, 1, "not bool")
    _expect_error(TypeError, require, True, _StrSub("sub"))
    _expect_error(ValueError, require, False, "expected failure")

    _expect_error(TypeError, require_bool, 1, "b")
    _expect_error(TypeError, require_int, True, "i")
    _expect_error(TypeError, require_int, _IntSub(5), "i")
    _expect_error(ValueError, require_int, 10**30, "i", max_digits=30)
    _expect_error(ValueError, format_int_bounded, 10**30, "i", max_digits=30)
    _expect_error(TypeError, require_str, _StrSub("abc"), "s")
    _expect_error(TypeError, require_bytes, bytearray(b"abc"), "b")
    _expect_error(TypeError, require_bytes, _BytesSub(b"abc"), "b")
    _expect_error(TypeError, require_fraction, _FracSub(1, 2), "f")
    _expect_error(TypeError, require_real, True, "r")
    _expect_error(ValueError, require_real, float("nan"), "r")
    _expect_error(ValueError, require_real, float("inf"), "r")
    _expect_error(TypeError, require_sequence, "abc", "seq")

    _expect_error(ValueError, parse_int_token, "01", "tok")
    _expect_error(ValueError, parse_int_token, "+1", "tok")
    _expect_error(ValueError, parse_int_token, "1" * 31, "tok", max_digits=30)
    _expect_error(ValueError, parse_decimal_token, "1." + "0" * 30, "dec", max_digits=30)
    _expect_error(ValueError, parse_fraction_token, "1/0", "frac")
    _expect_error(ValueError, parse_fraction_token, "1/" + "9" * 31, "frac", max_digits=30)

    _expect_error(ValueError, decode_strict_lf_text, b"\xef\xbb\xbfok\n", "bom")
    _expect_error(ValueError, decode_strict_lf_text, b"a\r\n", "crlf")
    _expect_error(ValueError, decode_strict_lf_text, b"a\x00\n", "nul")
    _expect_error(ValueError, decode_strict_lf_text, "a\u2028\n".encode("utf-8"), "u2028")
    _expect_error(ValueError, decode_strict_lf_text, "a\u0085\n".encode("utf-8"), "u0085")

    _expect_error(ValueError, parse_strict_json, b'{"a":1,"a":2}\n', "dup")
    _expect_error(ValueError, parse_strict_json, b'{"a":NaN}\n', "nan")
    _expect_error(ValueError, parse_strict_json, b'{"a":Infinity}\n', "inf")
    _expect_error(ValueError, parse_strict_json, b'{"a":1} trailing\n', "trail")
    _expect_error(ValueError, parse_strict_json, b"[" * 40 + b"]" * 40, "depth", max_depth=8)
    _expect_error(ValueError, serialize_strict_json, {"a": float("nan")})

    _expect_error(ValueError, parse_strict_csv, b'a,b\n1,2"3\n', "bare_quote")
    _expect_error(ValueError, parse_strict_csv, b'a,b\n1,"unterminated\n', "multiline")
    _expect_error(ValueError, parse_strict_csv, b"a,b\n1,2\x07\n", "ctrl")
    _expect_error(ValueError, parse_strict_csv, b"a,b\n1,2\n1,2\n", "dup_row")
    _expect_error(
        ValueError,
        parse_strict_csv,
        b"x,y\n1,2\n",
        "bad_header",
        expected_header=("a", "b"),
    )
    header, rows = parse_strict_csv(b'a,b\n1,"hello ""world"""\n', "ok_csv")
    need(header == ("a", "b") and rows == [{"a": "1", "b": 'hello "world"'}], "csv parse check")

    with tempfile.TemporaryDirectory() as td:
        base = resolve_safe_posix_path(td, allow_nonexistent_leaf=False)
        reg = base / "file.txt"
        reg.write_bytes(b"0\n")
        sub = base / "sub"
        sub.mkdir()
        sym_file = base / "sym_file.txt"
        os.symlink(str(reg), str(sym_file))
        sym_dir = base / "sym_dir"
        os.symlink(str(sub), str(sym_dir))
        fifo_path = base / "pipe.fifo"
        os.mkfifo(str(fifo_path))

        _expect_error(ValueError, resolve_safe_posix_path, str(base) + "/")
        _expect_error(ValueError, resolve_safe_posix_path, str(base) + "/.")
        _expect_error(ValueError, resolve_safe_posix_path, str(base) + "//file.txt")
        _expect_error(ValueError, resolve_safe_posix_path, str(reg) + "/../file.txt")
        _expect_error(ValueError, resolve_safe_posix_path, str(sym_dir) + "/../file.txt")
        _expect_error(ValueError, resolve_safe_posix_path, str(sym_file))
        _expect_error(ValueError, resolve_safe_posix_path, str(base) + "/.git/HEAD")
        _expect_error(ValueError, resolve_safe_posix_path, str(base) + "/.GIT/HEAD")
        _expect_error(ValueError, read_regular_file_bytes, str(fifo_path))
        _expect_error(ValueError, read_regular_file_bytes, str(sym_file))

        cache = {}
        first_read = read_regular_file_bytes(str(reg), bytes_cache=cache, cache_key="k1")
        need(first_read == b"0\n", "regular read check")
        reg.write_bytes(b"99\n")
        second_read = read_regular_file_bytes(str(reg), bytes_cache=cache, cache_key="k1")
        need(second_read == b"0\n", "single-read cache check")
        _expect_error(TypeError, read_regular_file_bytes, _StrSub(str(reg)), bytes_cache=cache, cache_key="k1")

    _expect_error(TypeError, forest, wits / "Q8.txt", True, 144)
    _expect_error(TypeError, check, 9, 20, "bad", [9, 232, 1, 1, 1])

    png_meta = validate_png_bytes(read_regular_file_bytes(root / "figures" / "diagnostic.png"))
    need(png_meta["width"] > 0 and png_meta["height"] > 0, "canonical png meta")

    print("PASS verify.py selftest")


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

    if len(args) > 0:
        if len(args) > 3:
            sys.exit("REJECT usage: verify.py [--selftest | witness_path [n] [target]]")
        try:
            n_arg = parse_int_token(args[1], "n", max_digits=6, min_value=1, max_value=20) if len(args) > 1 else 8
            t_arg = (
                parse_int_token(args[2], "target", max_digits=10, min_value=1, max_value=1 << n_arg)
                if len(args) > 2
                else 144
            )
            forest(args[0], n_arg, t_arg)
        except (ValueError, TypeError) as ex:
            sys.exit("REJECT " + str(ex))
        return 0

    verify_all(root)
    return 0


if __name__ == "__main__":
    sys.exit(main())
