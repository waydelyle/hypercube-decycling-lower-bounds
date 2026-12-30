"""Reconstruct the known Pike (2003) upper-bound witnesses from pinned binary codes."""
from pathlib import Path
from ast import literal_eval

root = Path(__file__).resolve().parent.parent
codes_dir = root / "certificates" / "codes"
wits_dir = root / "witnesses"

for n, target in enumerate([20, 40, 72, 144, 256], 9):
    src = (codes_dir / f"{n}-4-lower-{target}.yml").read_text().splitlines()
    words = {
        int(line, 2)
        for line in src
        if len(line.strip()) == n and set(line.strip()) <= {"0", "1"}
    }
    if n == 12:
        words = {
            int(s, 2)
            for s in (codes_dir / "binary-code-12-4-lower-144.txt").read_text().split()
        }
    if n == 13:
        for line in src:
            if line.startswith("  - ["):
                mask = sum(1 << (n + v) for v in literal_eval(line[4:]) if v < 0)
                words |= {w ^ mask for w in words}
    # Puncture then append parity, keeping minimum distance four.
    centers = {w // 2 * 2 + bin(w // 2).count("1") % 2 for w in words}
    assert len(centers) == target
    kept = centers | {w for w in range(2**n) if bin(w).count("1") % 2}
    (wits_dir / f"Q{n}.txt").write_text("".join(f"{v}\n" for v in sorted(kept)))
