# Exact Rational Discharging and Code-Packing Lower Bounds on Hypercube Decycling Numbers (Q_9 to Q_13)

This repository contains an elementary structural proof, exact rational local certificates, SAT/DRAT traces, reproduced upper-bound induced-forest witnesses, and standalone zero-dependency verification code establishing new lower bounds on the decycling number `phi(Q_n)` (equivalently, upper bounds on the maximum induced forest order `f(Q_n) = 2^n - phi(Q_n)`) of the `n`-dimensional binary hypercube `Q_n` for `n = 9, 10, 11, 12, 13`.

## Headline Results

| Cube | Pike (2003) / Zou (2006) lower | Hertz (2021) lower | Proved lower `phi(Q_n) >=` | Lean-certified fallback `phi(Q_n) >=` | Known upper (Pike 2003) | Maximum induced forest `f(Q_n)` interval | Gain over Pike / Zou |
|---|---:|---:|---:|---:|---:|---:|---:|
| `Q_9` | 226 | 225 | **232** | 232 (`A <= 20`) | 236 | 276 to 280 | +6 (60% of gap) |
| `Q_10` | 457 | 456 | **466** | 466 (`A <= 40`) | 472 | 552 to 558 | +9 (60% of gap) |
| `Q_11` | 923 | 922 | **941** | 937 (`A <= 80`) | 952 | 1096 to 1107 (fallback `<= 1111`) | +18 (+14 fallback) |
| `Q_12` | 1863 | 1862 | **1890** | 1883 (`A <= 160`) | 1904 | 2192 to 2206 (fallback `<= 2213`) | +27 (+20 fallback) |
| `Q_13` | 3756 | 3755 | **3808** | 3808 (`A <= 256`) | 3840 | 4352 to 4384 | +52 (62% of gap) |

All five exact decycling numbers remain open.

![Diagnostic summary of published gap closed and worst local discharging load](figures/diagnostic.png)

## Priority, Baselines, and Scope Notes

1. **Unpublished `Q_9` uphill-paths bound and priority framing:** In September 2026, the BAINSA hackathon problem P2 ("Uphill paths on the hypercube") stated the unpublished organizers' bound `2368 <= U(Q_9) <= 2400`. Public write-ups establish `U(Q_9) >= 512 + 8 * phi(Q_9)`, and `2368 = 512 + 8 * 232` matches `phi(Q_9) >= 232` numerically. The organizers do not state a decycling bound, so any connection to `phi(Q_9) >= 232` is an unconfirmed arithmetic inference. Accordingly, we frame `phi(Q_9) >= 232` as the **first public proof we could locate** rather than claiming unconditional global priority. For `Q_10` to `Q_13`, our bounds (`466, 941, 1890, 3808`) strictly beat both published baselines and simple doubling of smaller dimensions (`464, 932, 1882, 3780`) and represent novel improvements over all located public literature.
2. **Explanation of the 1-unit Zou (2006) vs. Hertz (2021) baseline gap:** The two widely cited tables print lower bounds differing by 1 because they round up two distinct closed-form formulas:
   - **Pike (2003) formula**, tabulated by Zou (2006, Table 2.2): `ceil(2^(n-1) - (2^(n-1) - (n + 1)) / (n - 1))` gives `226, 457, 923, 1863, 3756`. We credit this stronger baseline to Pike (2003, *Graphs and Combinatorics*, DOI `10.1007/s00373-003-0529-9`) as tabulated by Zou (2006).
   - **Older weaker formula** (also matching Theorem 1.3 of Morrison and Noel, 2015, for `(n - 1)`-neighbor bootstrap percolation): `ceil(2^(n-1) - (2^(n-1) - 1) / (n - 1))` gives `225, 456, 922, 1862, 3755`. Hertz (2021, *JGAA* 25(1), pp. 461 to 480, DOI `10.7155/jgaa.00567`, Table 4) prints these weaker numbers while citing Pike.
3. **External `A(n, 4)` coding bounds and Lean-certified fallbacks:** Our proof uses the classical exact upper bounds on `A(n, 4)` (maximum binary code of length `n` and minimum Hamming distance `4`) from peer-reviewed coding theory:
   - `A(9, 4) <= 20`, `A(10, 4) <= 40`, and `A(13, 4) <= 256`: Best, Brouwer, MacWilliams, Odlyzko, and Sloane (1978, *IEEE Trans. Inform. Theory* 24(1), 81 to 93, DOI `10.1109/TIT.1978.1055827`). (Best 1980, DOI `10.1109/TIT.1980.1056269`, established the matching lower bound `A(10, 4) >= 40`.)
   - `A(11, 4) <= 72` and `A(12, 4) <= 144` (by halving): Ostergard, Baicheva, and Kolev (1999, *IEEE Trans. Inform. Theory* 45(4), 1229 to 1231, DOI `10.1109/18.761273`).
   - On [Leaps in Bounds](https://leapsinbounds.org/families/binary-code/), Lean certificates currently exist for `A(9, 4) <= 20`, `A(10, 4) <= 40`, and `A(13, 4) <= 256`, but **not** for `72` or `144` (where the currently Lean-certified upper bounds are `A(11, 4) <= 80` and `A(12, 4) <= 160`). Substituting those Lean-certified fallback inputs into our exact rational certificates immediately gives `phi(Q_11) >= 937` (`f(Q_11) <= 1111`, +14 over Pike/Zou) and `phi(Q_12) >= 1883` (`f(Q_12) <= 2213`, +20 over Pike/Zou).
4. **Method attribution, witness reproductions, and bootstrap percolation:** Pike (2003) established the link between `phi(Q_n)` and `A(n, 4)` as well as the upper bounds `2^(n-1) - A(n, 4) = 236, 472, 952, 1904, 3840`. The induced-forest witnesses in `witnesses/Q8.txt` through `witnesses/Q13.txt` are **reproductions** of those known upper-bound constructions for verification completeness and receive no novelty credit. The vertex link-forest and `A(9, 4)` code-deletion ingredient closely parallels an independent September 2026 write-up by `mpelteshki` (`climbing-to-the-frontier`, P2 C5, 2026-09-26); our combined method adds a rooted rational tree potential, square-translate discharging, exceptional pair-component reservation, and a contracted link forest around each deleted edge. Note also that a decycling set of `Q_n` is identical to a percolating set for `(n - 1)`-neighbor bootstrap percolation on `Q_n` (Morrison and Noel 2015, arXiv:1506.04686).

## Repository Layout

- `paper/summary.md`: Concise technical summary, results table, verification output, and reproduction notes.
- `paper/proof.md`: Complete structural proof (accounting, two packing inequalities, exceptional pair components, rational discharging and contracted link-forest bound, algebraic elimination, and machine proof boundary).
- `paper/prior_art.md`: Detailed literature, baseline, coding-bound, and public-repository survey (including `RyGuy108/conjecture-lab`, BAINSA P2, `mpelteshki`, OEIS `A390382`, and bootstrap percolation).
- `certificates/`: Exact rational weights (`weights.txt`), scaled integer local caps (`certificate.txt`), reduced local DIMACS CNFs (`Q9.cnf` to `Q13.cnf`), unit-RUP DRAT traces (`Q9.drat` to `Q13.drat`), and pinned lower-bound binary codes (`codes/`) used solely to reconstruct the known Pike upper-bound witnesses.
- `witnesses/`: Reproduced induced-forest witnesses (`Q8.txt` to `Q13.txt`) and an intentionally cyclic negative control (`Q8_bad.txt`).
- `data/dead_end_ledger.csv`: Record of controls, initial looser relaxation, final bounds, exhaustive `Q_4` check, and hostile mutation checks.
- `verifier/`: Zero-dependency Python verifier (`verify.py`), exhaustive `Q_4` and hostile mutation stress harness (`stress.py`), upper-bound witness generator (`witnesses.py`), optional HiGHS LP discovery script (`search_weights.py`), C++20 certificate/CNF generator (`solve.cpp`), initial looser baseline code (`first_pass.cpp`), and end-to-end replay script (`replay.sh`).
- `figures/`: Publication diagnostic figure (`diagnostic.png`) and plotting script (`figure.py`).
- `SHA256SUMS.txt`: SHA-256 manifest covering all repository artifacts.

## Verification and Reproduction

Run from the repository root:

```sh
# 1. Exact rational verification (2,937 local degree profiles, 855 DRAT RUP lines,
#    all witnesses, Q8 cyclic negative control, and Lean-certified Q11/Q12 fallbacks).
#    Uses Python 3 standard library only (zero floating-point dependency).
python3 verifier/verify.py

# 2. Exhaustive Q_4 leaf-stripping check (65,536 masks, 25,015 forests) + 5 hostile mutations.
python3 verifier/stress.py

# 3. Full regeneration from C++20 + CaDiCaL 3.1.1 + full verification.
./verifier/replay.sh

# 4. Integrity check of all tracked files.
shasum -a 256 -c SHA256SUMS.txt
```

To regenerate the 300 dpi figure (requires Matplotlib):

```sh
python3 figures/figure.py
```

The optional LP weight-discovery pass `python3 verifier/search_weights.py` uses NumPy and SciPy HiGHS to propose candidate rational weights; the exact proof verification in `verifier/verify.py` has no floating-point or external-package dependency.

## Proof Boundary

The exact rational verifier independently checks all 2,937 local degree profiles, all algebraic elimination inequalities, all rounding margins, the Lean-certified fallback bounds for `Q_11` and `Q_12`, all reproduced witnesses plus the cyclic negative control, and replays all 855 DRAT RUP lines. As detailed in Section 6 of `paper/proof.md`, the CNF/DRAT instances certify only the small reduced local bipartite exclusions and are redundant with the direct exact rational enumeration. The structural graph lemmas in Sections 1 to 5 of `paper/proof.md` are elementary human proofs (not formalized in Lean or Coq), and the classical `A(n, 4)` upper bounds are cited peer-reviewed coding-theory inputs.

## Author and License

- Author: Wayde Lyle, Independent (Isle of Man), ORCID `0009-0002-3379-4540`
- License: MIT (see `LICENSE`)
