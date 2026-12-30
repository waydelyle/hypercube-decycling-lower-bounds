"""Optional discovery pass only. Never use LP floats as the proof."""
from functools import lru_cache
from fractions import Fraction
import numpy as np
from scipy.optimize import linprog


@lru_cache(None)
def partitions(length, total, top):
    if length == 0:
        return [()] if total == 0 else []
    return [
        (x,) + tail
        for x in range(1, min(top, total) + 1)
        for tail in partitions(length - 1, total - x, x)
    ]


for n, size in enumerate((20, 40, 72, 144, 256), 9):
    # LP columns are P(2)..P(n-1), B, H, C.
    rows, rhs = [], []

    def vector():
        return np.zeros(n + 1)

    packing = vector()
    packing[-3:] = [10 * (n - 2), n - 1, 1]
    rows.append(packing)
    rhs.append(n + 1)
    profiles = [
        (k, (0,) * (k - m) + p)
        for k in range(1, n)
        for m in [0] + list(range(2, k + 1))
        for p in partitions(m, max(0, 2 * m - 2), m - 1)
    ]
    # Larger link degrees can only increase allowed prices, so saturate
    # the degree sum here. The independent check includes smaller sums.
    options = [[(vector(), 0)] for _ in range(n)]
    for a in range(2, n):
        for b in range(1, n + 2 - a):
            q = n + 1 - a - b
            row = vector()
            row[a - 2] += 1
            if b > 1:
                row[b - 2] -= b - 1
            if max(a, b) == n - 1:
                row[-2] -= 1
            if max(a, b) == n - 2:
                row[-3] -= 1
            if not q:
                rows.append(row)
                rhs.append(-1)
            else:
                for j in range(1, q + 1):
                    options[j].append((row / q, 1 / q))
    for iteration in range(90):
        answer = linprog([0] * n + [1], rows, rhs, method="highs")
        if not answer.success:
            raise RuntimeError(answer.message)
        x = answer.x
        best = [max(group, key=lambda t: t[0] @ x + t[1]) for group in options]
        before = len(rows)
        for k, profile in profiles:
            row = vector()
            row[-1] = -1
            const = 0
            for t in profile:
                coeff, offset = best[k - t]
                row += coeff
                const += offset
            if row @ x + const > 1e-7:
                rows.append(row)
                rhs.append(-const)
        if len(rows) == before:
            break
    else:
        raise RuntimeError("cut iteration limit")
    print(n, size, *[str(Fraction(float(u)).limit_denominator(1000000000)) for u in x])
