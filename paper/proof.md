# A Lower Bound on the Decycling Number of Binary Cubes

For the undirected binary cube `Q_n` in dimensions 9 through 13, the lower bounds on the decycling number `phi(Q_n)` proved here are respectively `232`, `466`, `941`, `1890`, and `3808` (equivalently, maximum induced forest order `f(Q_n) = 2^n - phi(Q_n)` at most `280`, `558`, `1107`, `2206`, and `4384`). Because a subset of `V(Q_n)` is a decycling set if and only if it percolates under `(n - 1)`-neighbor bootstrap percolation on `Q_n`, these bounds apply identically to minimum `(n - 1)`-neighbor percolating sets.

The only external numerical lemma is the classical upper bound on `A(n, 4)`, the maximum size of a binary code of length `n` with all mutual Hamming distances at least four:

- `A(9, 4) <= 20`, `A(10, 4) <= 40`, and `A(13, 4) <= 256`: Best, Brouwer, MacWilliams, Odlyzko, and Sloane (1978, *IEEE Trans. Inform. Theory* 24(1), 81 to 93, DOI `10.1109/TIT.1978.1055827`).
- `A(11, 4) <= 72` and `A(12, 4) <= 144` (by halving): Ostergard, Baicheva, and Kolev (1999, *IEEE Trans. Inform. Theory* 45(4), 1229 to 1231, DOI `10.1109/18.761273`).

On [Leaps in Bounds](https://leapsinbounds.org/families/binary-code/), Lean certificates exist for `A(9, 4) <= 20`, `A(10, 4) <= 40`, and `A(13, 4) <= 256`, whereas `n = 11` and `n = 12` currently lack Lean certificates for `72` and `144` and instead hold Lean-certified upper bounds `A(11, 4) <= 80` and `A(12, 4) <= 160`. Substituting only those Lean-certified fallback bounds into Section 5 with the exact same rational weights gives `phi(Q_11) >= 937` (`f(Q_11) <= 1111`) and `phi(Q_12) >= 1883` (`f(Q_12) <= 2213`), both still strictly above the Pike (2003) / Zou (2006) baselines `923` and `1863`.

Pike (2003, *Graphs and Combinatorics*, DOI `10.1007/s00373-003-0529-9`) connected `phi(Q_n)` to `A(n, 4)` by showing `phi(Q_n) <= 2^(n-1) - A(n, 4)` with equality whenever a minimum decycling set is independent. Our proof makes no assumption that an optimal decycling set is independent.

## 1. Accounting

Write `N = 2^(n-1)`. Let `D` be any set of deleted vertices and `F` its complement, with the induced graph on `F` a forest. Put `x = N - |D|`. Write `m` for the number of `FF` edges, `e` for the number of `DD` edges, and `c` for the number of forest components including isolates. Counting the edges lost from the `nN` cube edges and using the forest identity gives

    m = nx + e = N + x - c
    e + c = N - (n - 1)x.

Degrees `d(v)` of retained vertices always refer to the induced forest. Given an `FF` edge of direction `j` and endpoint degrees `a, b`, its `n - 1` parallel translates across coordinate squares include exactly

    q = n + 1 - a - b

`DD` edges. In each other direction at most one endpoint can have a retained neighbor, since two would give a 4-cycle. This proves the formula and `a + b <= n + 1`. A degree `n` vertex thus centers a whole star component with `n` edges. Write `h` for the number of these stars.

## 2. Two Packing Inequalities

Let `s` count degree `n - 1` vertices with no other degree `n - 1` vertex at distance two. Let `t` count degree `n - 2` vertices. Then, writing `A = A(n, 4)`,

    h + s <= A,                  h + t/10 <= A.                   (1)

To see this, no two vertices of degree at least `n - 2` are adjacent by the degree sum bound (since `2(n - 2) > n + 1` for `n >= 6`). A full center cannot be distance two from any such vertex, since the intermediate neighbors are leaves. Two vertices at distance three have shortest paths indexed by ordered pairs of distinct differing coordinates, the first flip from each end. Two vertices of degree at least `n - 1` each have at least two available flips among the three. There are at least two valid ordered pairs, giving two distinct retained paths, impossible in a forest. The same conclusion holds for degrees `n` and `n - 2`, where at least three and one flips are available. This proves the first packing inequality and separates all full centers from the degree `n - 2` vertices by distance at least four.

For the second inequality, fix a deleted vertex `z` with `l` retained neighbors. On these `l` neighbors put a link between two if their common corner other than `z` is retained. These links form a forest, since a cycle would lift to a cycle through distinct retained corners in the cube. (A similar vertex link-forest and `A(9, 4)` code-deletion argument appeared independently in `mpelteshki/climbing-to-the-frontier`, P2 C5, 2026-09-26.) A degree `n - 2` neighbor of `z` has at least `l - 2` links, since it misses just one more cube neighbor. For `l >= 4`, four such neighbors would have degree sum at least `4(l - 2) > 2(l - 1)`. Thus at most three such neighbors exist for any `l`, also trivially for `l <= 3`. Two degree `n - 2` vertices at distance two must share at least one deleted neighbor, or there is a 4-cycle. Each has only two deleted neighbors, each shared with at most two others. Their distance-two conflict graph has maximum degree four. Take the more numerous parity class and greedily select an independent set in this conflict graph, removing at most five vertices at each choice. This leaves a code of size at least `t/10`, compatible with every full center. This proves (1).

## 3. Exceptional Components

Suppose two degree `n - 1` vertices `u, v` lie at distance two. They have exactly one common deleted neighbor `z`, as both have only one missing neighbor and a retained square is forbidden. In the link forest at `z` each of `u, v` is adjacent to every other node. A third node would form a triangle with them. Hence `z` has exactly two retained neighbors, `u` and `v`. This also makes the pairing unique.

Their other common neighbor has degree two by the degree sum bound. Every other retained neighbor `w` of `u` is a leaf. Indeed, besides the return edge, any edge from `w` must use the direction of `uz` to avoid a square through `u`. It would then reach a retained neighbor of `z` other than `u, v`. The same holds at `v`. Each pair therefore forms one component with `2(n - 1)` edges. Write `r` for the number of pairs.

The `n - 2` `DD` edges incident to `z` have exactly two opposite `FF` edges each, both in this component. To see this, translate the `DD` edge along the directions to `u, v`. The other ends of the translated edges are leaves by the preceding paragraph. No other direction works. The far end of this `DD` edge cannot itself serve as another pair's `z`, since it has retained leaf neighbors. Thus these `(n - 2)r` `DD` edges are distinct and unavailable for any other component.

Set aside the `h` full stars, `r` pair components, and `i` isolated single edges. Ignore isolated vertices in `m`, keeping `c >= h + r + i`. Root each remaining tree at any nonleaf, and orient its edges away from the root. Each oriented edge has parent degree `a >= 2` and child degree `b >= 1`, both at most `n - 1`.

## 4. A Local Inequality with Rational Coefficients

The file `certificates/weights.txt` gives `n`, `A`, then `P(2)` through `P(n - 1)`, then `B`, `H`, and `C` as exact fractions. Put `P(1) = 0`. All coefficients are nonnegative. Price each oriented edge by

    w(a, b) = 1 + P(a) - (b - 1)P(b)
              - H [max(a, b) = n - 1] - B [max(a, b) = n - 2].

Here brackets denote indicators. At each nonroot the potential terms cancel, since it has `b - 1` children. The root contributes a nonnegative surplus. The subtractions cost at most `(n - 1)Hs + (n - 2)Bt` overall, since all remaining vertices of degree `n - 1` are unpaired. Consequently the remaining edge count is at most the sum of prices plus these two allowances.

For all admissible oriented degree pairs with `q = 0` the verifier checks `w <= 0`. For `q > 0` distribute `max(0, w)/q` to each of the `q` opposite `DD` edges. This pays at least the sum of prices. We claim that each `DD` edge receives at most `C`.

Fix a `DD` edge with `k` parallel `FF` opposites, where `0 <= k <= n - 1`. Label them by their translation coordinates. Contract each of these `k` `FF` edges to a node. Between two nodes put one link for each retained common corner on either endpoint side, giving a two-edge path before suppressing the corner. These corners use two translation coordinates and are distinct for different pairs and sides. Both sides cannot occur for the same pair, since that would give a cycle. Contraction of the disjoint `FF` edges in a forest cannot create a cycle. The resulting link graph is therefore a forest.

For a node of link degree `j`, at most `j` of the other `k - 1` translation directions contribute an off-edge retained neighbor, and at most `n - 1 - k` outside directions can do so. Thus its `q` is at least `k - j`. Define

    R(d) = max( {0} union { w(a, b)/q : q >= d, 2 <= a < n,
                              1 <= b < n, a + b <= n + 1 } ).

Each node contributes at most `R(k - j)`, including nodes whose forest component was set aside. We need only check that the sum of these bounds is `<= C`. For `k = 0` this is immediate. For each `k` from `1` to `n - 1`, the checker enumerates every nondecreasing `k`-tuple of integers `j` in `[0, k - 1]`. If `p` entries are positive, their sum is at most `2p - 2` for `p > 0`, since the nonisolated part is a forest. The all-zero case is included separately. These necessary conditions deliberately include extra tuples, which makes the check conservative. Sorting loses no case since the objective is symmetric. The maximum at each `k` is recorded in `certificates/certificate.txt` after `n`, the deletion bound, the common scale, and scaled `C`. The maxima and `C` are in units of the reciprocal scale.

## 5. Elimination

Adding up the components and using the reserved `DD` edges gives

    nx + e <= nh + 2(n - 1)r + i + (n - 1)Hs + (n - 2)Bt + C(e - (n - 2)r).

Use `e <= N - (n - 1)x - h - r - i` after moving `e` to the right. The resulting coefficients of `r` and `i` are `2n - 1 - (n - 1)C` and `2 - C` respectively. Both are nonpositive for every row. The coefficient on `h` is `n + 1 - C`. Each row also satisfies

    (n - 1)H + 10(n - 2)B <= n + 1 - C.

Inequalities (1) now give

    [n + (n - 1)(C - 1)] x <= (C - 1)N + (n + 1 - C)A.

Floor the quotient to bound integer `x` above, and subtract it from `N`. The margin in the verifier output is the left side minus the right side at the first excluded `x`. It must be strictly positive. Complementing the resulting deletion bound gives the upper bound on the order of an induced forest. Replacing `A = 72` with the Lean-certified fallback `A = 80` on `Q_11` gives `x <= 87` (`phi(Q_11) >= 937`, `f(Q_11) <= 1111`), and replacing `A = 144` with `A = 160` on `Q_12` gives `x <= 165` (`phi(Q_12) >= 1883`, `f(Q_12) <= 2213`).

## 6. Machine Proof Boundary

The C++20 program (`verifier/solve.cpp`) computes prices using a common denominator and signed 128-bit arithmetic. It maximizes local load by dynamic programming over two blocks of positions. Each positive `j` contributes `j - 2` to a block sum and zero contributes zero. For the nonempty link case the two sums must total at most `-2`. A partial sum above `k` cannot be rescued since any remaining entry decreases it by at most one. For each sum the maximum load suffices. All-zero cases are checked directly.

For each `n` the DIMACS instance (`certificates/Q{n}.cnf`) asks whether a left and right block can be chosen with matching `k`, feasible total sum, and cost above `C`. There is a positive clause on each side. Every incompatible pair is forbidden. At-most-one clauses are unnecessary since a satisfying assignment would yield a compatible pair. The computed maxima exclude every pair, so the CNFs reduce to complete bipartite exclusions. CaDiCaL's DRAT traces (`certificates/Q{n}.drat`) certify these small reduced queries only. They are redundant with the independent exhaustive calculation. They do not encode all vertex subsets or establish the structural lemmas.

The Python verifier (`verifier/verify.py`) uses exact fractions and multiset enumeration without the generator's block reduction, checks all scaled maxima, verifies the two selectors and their exclusions, replays the saved unit-only RUP traces by propagation, checks integer rounding for both the peer-reviewed `A(n, 4)` inputs and the Lean-certified `Q_11`/`Q_12` fallbacks, and reconstructs the reproduced witness graphs by coordinate arithmetic and BFS. No solver output is trusted as a Boolean verdict. The graph arguments in Sections 1 to 5 and the published code-size upper bounds remain mathematical inputs to the calculation.
