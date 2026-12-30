#include <algorithm>
#include <bit>
#include <cassert>
#include <iostream>
#include <numeric>
#include <vector>
using namespace std;
using I = long long;
int main(int argc, char **argv) {
 if (argc == 2 && string(argv[1]) == "control") {
  // Linear constraints select even words with zero syndrome.
  for (int v = 0; v < 256; v++) {
   int s = 0;
   for (int i = 0; i < 8; i++) if (v >> i & 1) s ^= i;
   if (popcount((unsigned)v) % 2 || !s) cout << v << "\n";
  }
  return 0;
 }
 for (int n = 9; n <= 13; n++) {
  int A = vector<int>{20, 40, 72, 144, 256}[n - 9];
  I scale = 1;
  for (int i = 1; i <= n; i++) scale = lcm(scale, I(i));
  scale = scale * scale * (n - 3);
  I lambda = scale * 2 * (n - 1) / (n - 3);
  vector<I> price(n - 1);
  for (int a = 1; a < n; a++) for (int b = a; b < n && a + b <= n + 1; b++) {
   I w = scale - lambda + lambda / a + lambda / b;
   int q = n + 1 - a - b;
   if (!q) { assert(w <= 0); continue; }
   assert(w % q == 0);
   price[q - 1] = max(price[q - 1], w / q);
  }
  I C = 0;
  vector<I> caps;
  for (int k = 1; k < n; k++) {
   // A forest on k labelled nodes has degrees t_i between 0 and k-1.
   // Relax to just the degree sum bound. q_i >= k-t_i.
   vector<I> dp(2 * k - 1, -1);
   dp[0] = 0;
   for (int i = 0; i < k; i++) {
    vector<I> next(dp.size(), -1);
    for (int j = 0; j <= 2 * k - 2; j++) if (dp[j] >= 0)
     for (int t = 0; t < k && j + t <= 2 * k - 2; t++)
      next[j + t] = max(next[j + t], dp[j] + *max_element(price.begin() + k - t - 1, price.end()));
    dp.swap(next);
   }
   I val = *max_element(dp.begin(), dp.end());
   caps.push_back(val);
   C = max(C, val);
  }
  I N = 1LL << (n - 1), best = 0;
  // x=N-|D|, e=edges of D, h=full stars, c=components.
  for (I x = 0; x <= N / (n - 1); x++) for (I h = 0; h <= A; h++) {
   I budget = N - (n - 1) * x;
   I e = budget - h;
   if (e < 0) continue;
   if ((n * (x - h) + e) * scale <= C * e) best = max(best, x);
  }
  cout << n << " " << A << " " << N - best << " " << scale << " " << C;
  for (auto v : caps) cout << " " << v;
  cout << "\n";
 }
}
