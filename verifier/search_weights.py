"""Optional discovery pass only. Never use LP floats as the proof."""
import sys

sys.dont_write_bytecode = True

import math
import os
from fractions import Fraction

_VERIFIER_DIR = os.path.dirname(os.path.abspath(__file__))
if _VERIFIER_DIR not in sys.path:
    sys.path.insert(0, _VERIFIER_DIR)

from release_guard import (
    MAX_INT_DIGITS,
    format_fraction_bounded,
    format_int_bounded,
    require,
    require_int,
    require_sequence,
    require_str,
)

_PARTITION_CACHE = {}
_MAX_PARTITION_CACHE_SIZE = 4096

DIMENSIONS = (
    (9, 20),
    (10, 40),
    (11, 72),
    (12, 144),
    (13, 256),
)


def partitions(length, total, top):
    require_int(length, "length", min_value=0, max_value=32)
    require_int(total, "total", min_value=0, max_value=128)
    require_int(top, "top", min_value=0, max_value=32)
    key = (length, total, top)
    cached = _PARTITION_CACHE.get(key)
    if cached is not None:
        return cached
    if length == 0:
        result = ((),) if total == 0 else ()
    else:
        items = []
        upper = min(top, total)
        for x in range(1, upper + 1):
            for tail in partitions(length - 1, total - x, x):
                items.append((x,) + tail)
        result = tuple(items)
    if len(_PARTITION_CACHE) < _MAX_PARTITION_CACHE_SIZE:
        _PARTITION_CACHE[key] = result
    return result


def _require_real_ndarray(arr, name, np_mod, *, expected_ndim=None, expected_shape=None):
    require_str(name, "name", non_empty=True)
    if expected_ndim is not None:
        require_int(expected_ndim, "expected_ndim", min_value=1, max_value=4)
    if expected_shape is not None:
        require_sequence(expected_shape, "expected_shape", allowed_types=(tuple,), min_len=1)
        for idx, dim in enumerate(expected_shape):
            require_int(dim, f"expected_shape[{idx}]", min_value=0)
    if type(arr) is not np_mod.ndarray:
        raise TypeError(f"{name} must be exact numpy.ndarray")
    if arr.dtype.kind not in ("i", "u", "f"):
        raise TypeError(f"{name} must have integer or floating-point real dtype, got {arr.dtype}")
    if expected_ndim is not None:
        require(arr.ndim == expected_ndim, f"{name} ndim mismatch")
    if expected_shape is not None:
        require(arr.shape == expected_shape, f"{name} shape mismatch")
    if not bool(np_mod.all(np_mod.isfinite(arr))):
        raise ValueError(f"{name} contains non-finite value")
    return arr


def _discover_dimension(n, size, np_mod, linprog_fn):
    require_int(n, "n", min_value=9, max_value=13)
    require_int(size, "size", min_value=1, max_value=1 << n)

    def vector():
        return np_mod.zeros(n + 1, dtype=np_mod.float64)

    rows = []
    rhs = []
    packing = vector()
    packing[-3:] = [10 * (n - 2), n - 1, 1]
    rows.append(packing)
    rhs.append(float(n + 1))

    profiles = [
        (k, (0,) * (k - m) + p)
        for k in range(1, n)
        for m in [0] + list(range(2, k + 1))
        for p in partitions(m, max(0, 2 * m - 2), max(0, m - 1))
    ]

    options = [[(vector(), 0.0)] for _ in range(n)]
    for a in range(2, n):
        for b in range(1, n + 2 - a):
            q = n + 1 - a - b
            row = vector()
            row[a - 2] += 1.0
            if b > 1:
                row[b - 2] -= float(b - 1)
            if max(a, b) == n - 1:
                row[-2] -= 1.0
            if max(a, b) == n - 2:
                row[-3] -= 1.0
            if not q:
                rows.append(row)
                rhs.append(-1.0)
            else:
                scaled_row = row / float(q)
                offset = 1.0 / float(q)
                for j in range(1, q + 1):
                    options[j].append((scaled_row, offset))

    objective = np_mod.zeros(n + 1, dtype=np_mod.float64)
    objective[-1] = 1.0

    for _iteration in range(90):
        a_ub = np_mod.asarray(rows, dtype=np_mod.float64)
        b_ub = np_mod.asarray(rhs, dtype=np_mod.float64)
        _require_real_ndarray(a_ub, "a_ub", np_mod, expected_ndim=2)
        _require_real_ndarray(b_ub, "b_ub", np_mod, expected_ndim=1)
        answer = linprog_fn(objective, a_ub, b_ub, method="highs")
        if not bool(answer.success):
            raise RuntimeError(str(answer.message))
        x = _require_real_ndarray(answer.x, "answer.x", np_mod, expected_shape=(n + 1,))
        best = [max(group, key=lambda t: float(t[0] @ x) + t[1]) for group in options]
        before = len(rows)
        for k, profile in profiles:
            row = vector()
            row[-1] = -1.0
            const = 0.0
            for t in profile:
                coeff, offset = best[k - t]
                row += coeff
                const += offset
            if float(row @ x) + const > 1e-7:
                rows.append(row)
                rhs.append(-const)
        if len(rows) == before:
            break
    else:
        raise RuntimeError("cut iteration limit")

    rationals = []
    for entry in x:
        fval = float(entry)
        require(math.isfinite(fval), "LP solution entry is non-finite")
        frac = Fraction(fval).limit_denominator(1000000000)
        rationals.append(format_fraction_bounded(frac, "weight", max_digits=MAX_INT_DIGITS))
    return f"{format_int_bounded(n, 'n')} {format_int_bounded(size, 'size')} " + " ".join(rationals)


def run_discovery():
    import numpy as np
    from scipy.optimize import linprog

    for n, size in DIMENSIONS:
        print(_discover_dimension(n, size, np, linprog))


def run_selftest():
    class _IntSub(int):
        pass

    p = partitions(2, 4, 3)
    require(p == ((2, 2), (3, 1)), "partitions(2, 4, 3) mismatch")
    for bad_args in (
        (True, 2, 2),
        (_IntSub(2), 2, 2),
        (-1, 2, 2),
        (2, -1, 2),
        (2, 2, 99),
    ):
        try:
            partitions(*bad_args)
        except (TypeError, ValueError):
            pass
        else:
            raise ValueError(f"partitions accepted invalid args {bad_args!r}")

    if not sys.flags.no_site:
        try:
            import numpy as np
        except ImportError:
            np = None
        if np is not None:
            class _ArrSub(np.ndarray):
                pass

            good = np.array([1.0, 2.0], dtype=np.float64)
            _require_real_ndarray(good, "good", np, expected_shape=(2,))
            for bad_arr, expected_exc in (
                (np.ma.array([1.0, 2.0]), TypeError),
                (good.view(_ArrSub), TypeError),
                (np.array([True, False], dtype=bool), TypeError),
                (np.array([1.0, float("nan")], dtype=np.float64), ValueError),
                (np.array([1.0, float("inf")], dtype=np.float64), ValueError),
            ):
                try:
                    _require_real_ndarray(bad_arr, "bad_arr", np)
                except expected_exc:
                    pass
                else:
                    raise ValueError(f"ndarray guard accepted {type(bad_arr)}")

    print("PASS search_weights.py selftest")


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
        sys.exit("REJECT usage: search_weights.py [--selftest]")

    run_discovery()
    return 0


if __name__ == "__main__":
    sys.exit(main())
