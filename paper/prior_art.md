# Literature, Baseline, and Prior-Art Audit

## Published Baselines and the Zou vs. Hertz 1-Unit Discrepancy

Two widely referenced published tables list lower bounds on `phi(Q_n)` for `n = 9` to `13` that differ by 1 in every row. That 1-unit gap is completely explained by two different closed-form formulas:

| `n` | Older weaker formula: `ceil(2^(n-1) - (2^(n-1) - 1)/(n - 1))` (Hertz 2021 Table 4; Morrison and Noel 2015 Thm. 1.3) | Pike (2003) formula: `ceil(2^(n-1) - (2^(n-1) - (n + 1))/(n - 1))` (Zou 2006 Table 2.2) | Known upper: `2^(n-1) - A(n, 4)` (Pike 2003) | Exact `A(n, 4)` |
|---:|---:|---:|---:|---:|
| 9 | 225 | 226 | 236 | 20 |
| 10 | 456 | 457 | 472 | 40 |
| 11 | 922 | 923 | 952 | 72 |
| 12 | 1862 | 1863 | 1904 | 144 |
| 13 | 3755 | 3756 | 3840 | 256 |

- **Primary lower-bound baseline:** We credit the stronger baseline `226, 457, 923, 1863, 3756` to Pike (2003, *Graphs and Combinatorics* 19(4), 547 to 550, DOI `10.1007/s00373-003-0529-9`), as tabulated in [Zou (2006), PhD thesis, Table 2.2](https://www.math.mun.ca/~dapike/publications/Theses/YuboZou_PhD.pdf#page=29). All gains reported in this repository (`+6, +9, +18, +27, +52`) are measured against this stronger Pike (2003) / Zou (2006) baseline.
- **Hertz (2021) table:** [Hertz (2021), *Journal of Graph Algorithms and Applications* 25(1), 461 to 480, DOI `10.7155/jgaa.00567`, Table 4](https://jgaa.info/index.php/jgaa/article/download/paper567/2402/2209#page=17) prints `225, 456, 922, 1862, 3755` in its lower-bound column (matching the older weaker formula) although it cites Pike. Hertz's tabu-search upper bounds match Pike's `236, 472, 952, 1904, 3840`.
- **Pike (2003) `A(n, 4)` link and upper-bound reproductions:** Pike (2003) established the upper bound `phi(Q_n) <= 2^(n-1) - A(n, 4)` (with equality whenever a minimum decycling set is independent). Our induced-forest files `witnesses/Q8.txt` through `witnesses/Q13.txt` are reproductions of these known upper-bound constructions and receive no novelty credit.
- **Bootstrap percolation equivalence:** A decycling set of `Q_n` is identical to a percolating set for `(n - 1)`-neighbor bootstrap percolation on `Q_n`. Theorem 1.3 of Morrison and Noel (2015, [arXiv:1506.04686](https://arxiv.org/abs/1506.04686)) evaluated at `r = n - 1` yields `225, 456, 922, 1862, 3755`, matching the older weaker formula (strictly below Pike's baseline). Noel (2026, [arXiv:2604.15534](https://arxiv.org/abs/2604.15534)) studies `r = 4` rather than `r = n - 1`.
- **Surveys and OEIS:** [Bau and Beineke (2002 / arXiv:math/0703544)](https://arxiv.org/abs/math/0703544) survey decycling numbers; [OEIS A390382](https://oeis.org/A390382/internal) tracks `phi(Q_n)` and currently stops at `n = 8` (`112`). Related papers treat other families, such as Focardi, Luccio, and Peleg (2000) on feedback vertex sets, [Gunderson et al. (2023, arXiv:2301.05207)](https://arxiv.org/abs/2301.05207) on induced forests in distance-regular graphs, and [Ghalavand, Klavzar, and Yang (2025, arXiv:2501.06902)](https://arxiv.org/abs/2501.06902) on Cartesian products of trees.

## Public Repositories and Recent Online Work (2026)

1. **`RyGuy108/conjecture-lab` (`problems/hypercube_decycling`, 2026-12-21):**
   URL: `https://github.com/RyGuy108/conjecture-lab/tree/main/problems/hypercube_decycling`.
   This active public repository treats hypercube decycling for `n = 9` to `13` using the same Zou (2006) baselines. It reproduces Pike's upper bounds with explicit induced forests for `n = 9, 10, 11, 13` (its `Q_12` forest is 16 vertices short), and explicitly places lower-bound improvements out of scope. It therefore does not anticipate our lower bounds `phi(Q_9) >= 232` through `phi(Q_13) >= 3808`.
2. **BAINSA Hackathon Problem P2, "Uphill paths on the hypercube" (2026-09-26):**
   Statement copy: `https://github.com/triborg0259/proof-pursuit/blob/HEAD/runs/p2_c5/problem.md`.
   Let `U(G)` denote the minimum number of uphill paths over all vertex labellings of `G`. The problem statement records `2368 <= U(Q_9) <= 2400` and states that "the lower bound is unpublished." Public participant write-ups prove `U(Q_9) >= 512 + 8 * phi(Q_9)`. Since `2368 = 512 + 8 * 232`, an unpublished proof of `phi(Q_9) >= 232` is a plausible source of that number. However, the organizers do not state a decycling bound, so this remains an unconfirmed arithmetic inference. For this reason, we frame `phi(Q_9) >= 232` cautiously as the **first public proof we could locate**. Note that simple doubling from `232` yields only `phi(Q_10) >= 464` (we prove `466`), and doubling similarly falls short on `Q_11`, `Q_12`, and `Q_13` (`932 < 941`, `1882 < 1890`, `3780 < 3808`).
3. **`mpelteshki/climbing-to-the-frontier`, P2 C5 (2026-09-26):**
   URL: `https://github.com/mpelteshki/climbing-to-the-frontier/blob/HEAD/cagent/p2/c5/submission.md`.
   This submission claims `U(Q_9) >= 2369` using a bound of the form `512 + 8b + E` (where `E >= 0` counts internal edges in the deleted set), while stating only `b >= 225` for decycling sets; thus it does not imply `phi(Q_9) >= 232`. Methodologically, however, its write-up already uses a forest on the retained neighbors of a deleted vertex (linked through common corners) together with code deletion and `A(9, 4) <= 20`, which closely parallels the vertex link-forest step in Section 2 of `proof.md`. We found no precedent for our combined rooted rational tree potential, square-translate discharging, exceptional pair-component reservation, and contracted link forest around a deleted edge.
4. **`defneirmakyurt/prooffinder_fam`, PR 3:**
   URL: `https://github.com/defneirmakyurt/prooffinder_fam/pull/3`.
   Its C5 notes list `phi(Q_9) >= 233` as open and report no lower bound above `226`.

## External `A(n, 4)` Coding Bounds and Formalization Status

All five `A(n, 4)` upper bounds used in this work are exact classical theorems in coding theory, confirmed across Brouwer's table, OEIS `A005864`, and [Leaps in Bounds](https://leapsinbounds.org/families/binary-code/):

| Input | Primary Peer-Reviewed Upper-Bound Source | Lean Certificate on `leapsinbounds.org` | Fallback Bound Using Only Lean-Certified `A(n, 4)` |
|---|---|---|---|
| `A(9, 4) <= 20` | Best, Brouwer, MacWilliams, Odlyzko, and Sloane (1978), *IEEE Trans. Inform. Theory* 24(1), 81 to 93, DOI `10.1109/TIT.1978.1055827` | Yes (`<= 20`) | `phi(Q_9) >= 232` (`f <= 280`) |
| `A(10, 4) <= 40` | Best et al. (1978), DOI `10.1109/TIT.1978.1055827` (also `2 * A(9, 4)`; matching lower bound `>= 40` in Best 1980, DOI `10.1109/TIT.1980.1056269`) | Yes (`<= 40`) | `phi(Q_10) >= 466` (`f <= 558`) |
| `A(11, 4) <= 72` | Ostergard, Baicheva, and Kolev (1999), *IEEE Trans. Inform. Theory* 45(4), 1229 to 1231, DOI `10.1109/18.761273` | **No** (currently Lean-certified only `<= 80`) | `phi(Q_11) >= 937` (`f <= 1111`, still +14 over Pike/Zou) |
| `A(12, 4) <= 144` | Ostergard, Baicheva, and Kolev (1999), DOI `10.1109/18.761273` (by halving) | **No** (currently Lean-certified only `<= 160`) | `phi(Q_12) >= 1883` (`f <= 2213`, still +20 over Pike/Zou) |
| `A(13, 4) <= 256` | Best et al. (1978), DOI `10.1109/TIT.1978.1055827` (triply shortened Hamming code) | Yes (`<= 256`) | `phi(Q_13) >= 3808` (`f <= 4384`) |

The binary code files in `certificates/codes/` are known lower-bound constructions sourced from [Daniel Munro's pinned certificate repository](https://github.com/daniel-munro/leaps-in-bounds/tree/54defdb5b0a4c709f1ea11c0d23f5485d9d9624a/certificates/binary-code) and are used solely to reconstruct the known Pike (2003) upper-bound witnesses in `witnesses/Q9.txt` through `witnesses/Q13.txt`.

## Coverage and Limitations

Literature checks covered arXiv, Crossref, DataCite/Zenodo, HAL, OEIS (`A390382`, `A005864`), GitHub repository and code searches, `leapsinbounds.org`, Brouwer's tables, MathWorld, Semantic Scholar, OpenCitations, Hexagon, rStation, and ResearchGate. No public proof of any of the five lower bounds `232, 466, 941, 1890, 3808` was located, nor any tighter published upper bound on `f(Q_n)` for `n = 9` to `13`. Unpublished work, private preprints, and unindexed articles cannot be ruled out, so global priority is not guaranteed.
