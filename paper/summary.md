# Exact Rational Discharging and Code-Packing Lower Bounds on Hypercube Decycling Numbers (Q_9 to Q_13)

Five strict lower-bound improvements over the strongest published table entries for hypercube decycling numbers `phi(Q_9)` through `phi(Q_13)`, backed by an elementary structural proof, exact rational local certificates (`2,937` local degree profiles), unit-RUP DRAT traces (`855` lines), and reproduced upper-bound induced-forest witnesses. All five exact decycling numbers remain open.

| Cube | Pike (2003) / Zou (2006) lower | Hertz (2021) lower | Proved lower `phi >=` | Lean-certified fallback `phi >=` | Known upper (Pike 2003) | Maximum induced forest interval | Gain over Pike / Zou |
|---|---:|---:|---:|---:|---:|---:|---:|
| Q9 | 226 | 225 | 232 | 232 (`A <= 20`) | 236 | 276 to 280 | 6 |
| Q10 | 457 | 456 | 466 | 466 (`A <= 40`) | 472 | 552 to 558 | 9 |
| Q11 | 923 | 922 | 941 | 937 (`A <= 80`) | 952 | 1096 to 1107 (fallback `<= 1111`) | 18 (14 fallback) |
| Q12 | 1863 | 1862 | 1890 | 1883 (`A <= 160`) | 1904 | 2192 to 2206 (fallback `<= 2213`) | 27 (20 fallback) |
| Q13 | 3756 | 3755 | 3808 | 3808 (`A <= 256`) | 3840 | 4352 to 4384 | 52 |

## Baselines, Priority, and External Inputs

- **Published baselines and the 1-unit discrepancy:** The stronger baseline (`226, 457, 923, 1863, 3756`) is the Pike (2003, *Graphs and Combinatorics*, DOI `10.1007/s00373-003-0529-9`) formula `ceil(2^(n-1) - (2^(n-1) - (n + 1)) / (n - 1))`, as tabulated in [Zou (2006), Table 2.2](https://www.math.mun.ca/~dapike/publications/Theses/YuboZou_PhD.pdf#page=29). [Hertz (2021), *JGAA* 25(1), pp. 461 to 480, DOI `10.7155/jgaa.00567`, Table 4](https://jgaa.info/index.php/jgaa/article/download/paper567/2402/2209#page=17) prints values one smaller (`225, 456, 922, 1862, 3755`), which correspond to the older weaker formula `ceil(2^(n-1) - (2^(n-1) - 1) / (n - 1))` (and also to Morrison and Noel 2015, Theorem 1.3, for `(n - 1)`-neighbor bootstrap percolation). The OEIS reference [A390382](https://oeis.org/A390382/internal) ends at `Q_8` (`112`).
- **Unpublished `Q_9` uphill-paths bound:** The September 2026 BAINSA hackathon problem P2 ("Uphill paths on the hypercube") stated an unpublished lower bound `U(Q_9) >= 2368`. Because public write-ups give `U(Q_9) >= 512 + 8 * phi(Q_9)` and `512 + 8 * 232 = 2368`, an unpublished proof of `phi(Q_9) >= 232` is a plausible (though unconfirmed) source. We therefore describe `phi(Q_9) >= 232` as the **first public proof we could locate**. For `Q_10` through `Q_13`, our bounds (`466, 941, 1890, 3808`) strictly beat both published tables and doubling from smaller dimensions (`464, 932, 1882, 3780`).
- **Primary `A(n, 4)` coding bounds and Lean fallbacks:** The external inputs `A(n, 4) <= 20, 40, 72, 144, 256` are classical peer-reviewed theorems: Best, Brouwer, MacWilliams, Odlyzko, and Sloane (1978, *IEEE Trans. Inform. Theory* 24(1), 81 to 93, DOI `10.1109/TIT.1978.1055827`) for `n = 9, 10, 13`, and Ostergard, Baicheva, and Kolev (1999, *IEEE Trans. Inform. Theory* 45(4), 1229 to 1231, DOI `10.1109/18.761273`) for `n = 11, 12`. On [Leaps in Bounds](https://leapsinbounds.org/families/binary-code/), Lean certificates exist for `20`, `40`, and `256`, while `n = 11, 12` currently hold Lean-certified upper bounds `80` and `160` rather than `72` and `144`. Using only those Lean-certified fallback bounds with our identical weights yields `phi(Q_11) >= 937` (`f(Q_11) <= 1111`) and `phi(Q_12) >= 1883` (`f(Q_12) <= 2213`), both still strictly above Pike/Zou (`923` and `1863`).
- **Method attribution and witness reproductions:** Pike (2003) established both the `A(n, 4)` connection and the upper bounds `2^(n-1) - A(n, 4) = 236, 472, 952, 1904, 3840`. The induced-forest witnesses `witnesses/Q8.txt` through `witnesses/Q13.txt` are reproductions of those known upper-bound constructions. See [prior art](prior_art.md) for `RyGuy108/conjecture-lab`, `mpelteshki` P2 C5 (similar vertex link-forest and `A(9, 4)` code-deletion step), and the `(n - 1)`-neighbor bootstrap percolation equivalence.

## Result and Verification

`Q_n` has all `n`-bit strings as vertices, with an undirected edge for Hamming distance one. Deleting a feedback vertex set (decycling set) leaves an induced forest, possibly disconnected and with isolated vertices, so its maximum order is `f(Q_n) = 2^n - phi(Q_n)`. Equivalently, a decycling set of `Q_n` is a percolating set under `(n - 1)`-neighbor bootstrap percolation.

The [proof](proof.md) bounds the number of forest edges using code packings of high-degree vertices, exceptional pair-component reservation, a rooted rational tree potential, and square-translate discharging capped by a contracted link forest around each deleted edge. See the [diagnostic plot](../figures/diagnostic.png) and [ledger](../data/dead_end_ledger.csv).

The arithmetic verifier independently checks 2,937 local degree profiles across five dimensions, verifies the Lean-certified fallback bounds for `Q_11` and `Q_12`, checks all reproduced witnesses plus the cyclic negative control `Q8_bad.txt`, and replays 855 DRAT unit-RUP lines. The SAT instances certify only the reduced local bipartite exclusions and are redundant with the direct exact rational enumeration. The structural graph lemmas in Sections 1 to 5 of `proof.md` require human review, and the `A(n, 4)` upper bounds are cited peer-reviewed results. This is not an end-to-end SAT enumeration of all cube subsets.

For the `Q_8` control, `witnesses/Q8.txt` retains 144 vertices (112 deleted), 128 edges, and 16 components; replacing vertex `0` with `3` (`witnesses/Q8_bad.txt`) creates the 4-cycle `3, 7, 15, 11, 3`. Exhaustive leaf stripping of `Q_4` in `verifier/stress.py` checks all 65,536 subsets, finds 25,015 induced forests with maximum order 10 (`phi(Q_4) = 6`), and rejects all five hostile certificate mutations.

## Reproduction

Run from the repository root:

~~~sh
python3 verifier/verify.py
python3 verifier/stress.py
./verifier/replay.sh
~~~

The first two commands require only the Python 3 standard library. The third compiles `verifier/solve.cpp` (C++20), regenerates the reproduced witnesses, scaled certificate, DIMACS CNFs, and CaDiCaL 3.1.1 DRAT traces, and runs both verification suites. The saved proof checker accepts the unit-RUP subset produced by CaDiCaL 3.1.1 with `--plain --no-binary -q`. Each `witnesses/Qn.txt` lists retained vertices as unsigned decimal integers (one per line, implicit leading zero bits).

The optional discovery command `python3 verifier/search_weights.py` uses NumPy and SciPy HiGHS to propose candidate rational weights; exact verification has no floating-point dependency. The initial looser relaxation in `verifier/first_pass.cpp` is retained for provenance. Run `python3 figures/figure.py` (requires Matplotlib) to regenerate `figures/diagnostic.png` at 300 dpi.

## Independent Verifier Output

~~~text
PASS Q8 retained=144 deleted=112 edges=128 components=16
PASS negative control: Q8 cycle detected at edge 11,15
PASS Q9 retained=276 deleted=236 edges=180 components=96
PASS Q9 profiles=179 RUP=107 cap=19846/8885 first_excluded_margin=5229/8885 phi>=232 forest<=280
PASS Q10 retained=552 deleted=472 edges=400 components=152
PASS Q10 profiles=300 RUP=136 cap=30987/14167 first_excluded_margin=167510/14167 phi>=466 forest<=558
PASS Q11 retained=1096 deleted=952 edges=792 components=304
PASS Q11 profiles=488 RUP=168 cap=15226/7069 first_excluded_margin=19524/7069 phi>=941 forest<=1107
PASS Q11 lean_fallback A=80 first_excluded_margin=100024/7069 phi>=937 forest<=1111
PASS Q12 retained=2192 deleted=1904 edges=1728 components=464
PASS Q12 profiles=773 RUP=203 cap=64411/30257 first_excluded_margin=152390/30257 phi>=1890 forest<=2206
PASS Q12 lean_fallback A=160 first_excluded_margin=60956/30257 phi>=1883 forest<=2213
PASS Q13 retained=4352 deleted=3840 edges=3328 components=1024
PASS Q13 profiles=1197 RUP=241 cap=87678/41569 first_excluded_margin=680553/41569 phi>=3808 forest<=4384
~~~
