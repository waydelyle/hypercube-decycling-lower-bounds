"""Independent certificate checker. Only Python 3 standard library required."""
import sys
from pathlib import Path
from collections import deque
from fractions import Fraction as F
from itertools import combinations_with_replacement

root = Path(__file__).resolve().parent.parent
certs = root / "certificates"
wits = root / "witnesses"

LEAN_FALLBACK_A = {11: 80, 12: 160}


def need(test, message):
    if not test:
        raise ValueError(message)


def forest(path, n=8, target=144):
    vs = [int(line) for line in Path(path).read_text().splitlines()]
    need(
        len(vs) == len(set(vs)) == target and min(vs) >= 0 and max(vs) < 2**n,
        "invalid vertex list",
    )
    adj = {x: [] for x in vs}
    for u in vs:
        for j in range(n):
            step = 2**j
            if (u // step) % 2 == 0 and u + step in adj:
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
    print(
        f"PASS Q{n} retained={len(seen)} deleted={2**n - len(seen)} "
        f"edges={sum(map(len, adj.values())) // 2} components={comps}"
    )


def rup(n):
    """Check the saved CaDiCaL traces in their unit-only RUP sublanguage."""
    lines = (certs / f"Q{n}.cnf").read_text().splitlines()
    p, cnf, nv, nc = lines[0].split()
    need((p, cnf) == ("p", "cnf") and int(nc) == len(lines) - 1, "CNF header")

    def parse(s):
        row = list(map(int, s.split()))
        need(row[-1] == 0 and all(0 < abs(i) <= int(nv) for i in row[:-1]), "literal")
        return tuple(row[:-1])

    first, second = map(parse, lines[1:3])
    need(sorted(first + second) == list(range(1, int(nv) + 1)), "half selectors")
    # Each forbidden pair must be present. Independently certified maxima
    # below imply that no pair can be allowed, even after quotienting.
    binary = {parse(l) for l in lines[3:]}
    need(binary == {(-x, -y) for x in first for y in second}, "incomplete exclusions")
    forced = set()
    proof = (certs / f"Q{n}.drat").read_text().splitlines()
    for step, line in enumerate(proof):
        clause = parse(line)
        need(
            len(clause) <= 1 and (bool(clause) == (step + 1 < len(proof))),
            "unexpected DRAT syntax",
        )
        # Unit propagation on the two positive clauses and all cross pairs.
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
    need(proof and proof[-1].strip() == "0", "missing contradiction")
    return len(proof)


def check(n, A, ws, row):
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
    # Enumerate oriented endpoint types by the total number of adjacent
    # retained vertices off the edge. Include unused positions at zero cost.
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
        # Exhaust all multisets. This includes impossible forest degree
        # lists and makes no assumption about adjacency or root symmetry.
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
    half = 2 ** (n - 1)
    # Optimize directly by testing integer savings against the inequality.
    possibles = [
        x for x in range(half + 1) if n * x <= (cap - 1) * (half - (n - 1) * x) + (n + 1 - cap) * A
    ]
    need(half - max(possibles) == lb, "incorrect rounding")
    gap = n * (half - lb + 1) - (cap - 1) * (half - (n - 1) * (half - lb + 1)) - (n + 1 - cap) * A
    need(gap > 0, "strict exclusion")
    print(
        f"PASS Q{n} profiles={count} RUP={rup(n)} cap={cap} "
        f"first_excluded_margin={gap} phi>={lb} forest<={2 * half - lb}"
    )
    if n in LEAN_FALLBACK_A:
        A_lean = LEAN_FALLBACK_A[n]
        poss_lean = [
            x
            for x in range(half + 1)
            if n * x <= (cap - 1) * (half - (n - 1) * x) + (n + 1 - cap) * A_lean
        ]
        lb_lean = half - max(poss_lean)
        gap_lean = (
            n * (half - lb_lean + 1)
            - (cap - 1) * (half - (n - 1) * (half - lb_lean + 1))
            - (n + 1 - cap) * A_lean
        )
        need(gap_lean > 0, "strict lean fallback exclusion")
        print(
            f"PASS Q{n} lean_fallback A={A_lean} first_excluded_margin={gap_lean} "
            f"phi>={lb_lean} forest<={2 * half - lb_lean}"
        )


if __name__ == "__main__":
    if len(sys.argv) > 1:
        try:
            n_arg = int(sys.argv[2]) if len(sys.argv) > 2 else 8
            t_arg = int(sys.argv[3]) if len(sys.argv) > 3 else 144
            forest(sys.argv[1], n_arg, t_arg)
        except ValueError as ex:
            sys.exit("REJECT " + str(ex))
        sys.exit(0)

    forest(wits / "Q8.txt")
    try:
        forest(wits / "Q8_bad.txt")
    except ValueError as err:
        need("cycle detected" in str(err), "wrong rejection reason")
        print("PASS negative control:", err)
    else:
        raise ValueError("bad control accepted")
    records = (certs / "certificate.txt").read_text().splitlines()
    data = (certs / "weights.txt").read_text().splitlines()
    need(len(data) == len(records) == 5, "dimension coverage")
    for n, A, line, cert in zip(range(9, 14), (20, 40, 72, 144, 256), data, records):
        a, b, *ws = line.split()
        need((int(a), int(b)) == (n, A), "external A(n,4) value")
        forest(wits / f"Q{n}.txt", n, 2 ** (n - 1) + A)
        check(n, A, list(map(F, ws)), list(map(int, cert.split())))
