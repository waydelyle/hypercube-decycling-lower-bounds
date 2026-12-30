"""Independent tiny-cube exhaustive test and hostile certificate mutations."""
from pathlib import Path
from itertools import combinations
import subprocess
import sys
import tempfile
import shutil

root = Path(__file__).resolve().parent.parent

# Exhaust induced subgraphs of Q4 by leaf stripping.
V = set(range(16))
adj = [{v for v in V if bin(v ^ u).count("1") == 1} for u in V]
count = best = 0
for mask in range(65536):
    F = {u for u in V if (mask >> u) & 1}
    left = F
    while left:
        new = {u for u in left if len(left & adj[u]) >= 2}
        if len(new) == len(left):
            break
        left = new
    if left:
        continue
    count += 1
    best = max(best, len(F))
    D = V - F
    m = sum(len(adj[u] & F) for u in F) // 2
    e = sum(len(adj[u] & D) for u in D) // 2
    assert m - e == 4 * (len(F) - 8)
    for u, v in combinations(V, 2):
        if v not in adj[u]:
            continue
        directions = [w ^ u for w in adj[u] - {v}]
        if u in F and v in F:
            assert (
                sum((u ^ d) in D and (v ^ d) in D for d in directions)
                == 5 - len(adj[u] & F) - len(adj[v] & F)
            )
        if u in D and v in D:
            K = {d for d in directions if u ^ d in F and v ^ d in F}
            if not K:
                continue
            deg = {d: 0 for d in K}
            for i, j in combinations(K, 2):
                links = int(u ^ i ^ j in F) + int(v ^ i ^ j in F)
                assert links <= 1
                deg[i] += links
                deg[j] += links
            assert sum(deg.values()) <= max(0, 2 * sum(t > 0 for t in deg.values()) - 2)
            for d in K:
                assert 5 - len(adj[u ^ d] & F) - len(adj[v ^ d] & F) >= len(K) - deg[d]
assert best == 10
print(f"PASS Q4 masks=65536 forests={count} max={best} phi={16 - best}")

with tempfile.TemporaryDirectory() as td:
    dst = Path(td)
    shutil.copytree(root / "certificates", dst / "certificates")
    shutil.copytree(root / "witnesses", dst / "witnesses")
    (dst / "verifier").mkdir()
    shutil.copy(root / "verifier" / "verify.py", dst / "verifier" / "verify.py")

    for relpath, change, reason in [
        ("certificates/certificate.txt", lambda s: s.replace("9 232", "9 233", 1), "incorrect rounding"),
        ("certificates/weights.txt", lambda s: s.replace("19846/8885", "19845/8885", 1), "certificate header"),
        ("certificates/Q9.cnf", lambda s: s.replace("-1 -52 0", "-1 -53 0", 1), "incomplete exclusions"),
        ("certificates/Q9.drat", lambda s: "0\n", "RUP failure"),
        ("witnesses/Q9.txt", lambda s: "0\n" + s, "invalid vertex list"),
    ]:
        f = dst / relpath
        old = f.read_text()
        f.write_text(change(old))
        p = subprocess.run([sys.executable, str(dst / "verifier" / "verify.py")], capture_output=True, text=True)
        assert p.returncode and reason in p.stderr, (relpath, p.stderr)
        print("PASS rejected", relpath, reason)
        f.write_text(old)
