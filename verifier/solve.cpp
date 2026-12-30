// clang++ -O3 -std=c++20 verifier/solve.cpp -o solve
// Run from repository root. Work in units of 1/scale; signed 128-bit integers.
#include <algorithm>
#include <bit>
#include <cassert>
#include <fstream>
#include <iostream>
#include <map>
#include <numeric>
#include <sstream>
#include <string>
#include <vector>
using namespace std;
using Z = __int128_t;
using ll = long long;
string digits(Z x) {
 assert(x >= 0);
 string s;
 do { s = char('0' + int(x % 10)) + s; x /= 10; } while (x);
 return s;
}
struct Half { int k, slack; Z score; };
int main(int argc, char **argv) {
 if (argc == 2 && string(argv[1]) == "control") {
  for (unsigned v = 0; v < 256; v++) {
   int syndrome = 0;
   for (int j = 0; j < 8; j++) if (v >> j & 1) syndrome ^= j;
   if (popcount(v) % 2 || !syndrome) cout << v << "\n";
  }
  return 0;
 }
 ifstream input("certificates/weights.txt");
 assert(input && "cannot open certificates/weights.txt (run from repository root)");
 int n, A;
 while (input >> n >> A) {
  vector<ll> num(n + 3), den(n + 3);
  ll common = 1;
  char sep;
  for (int j = 2; j <= n + 2; j++) {
   input >> num[j] >> sep >> den[j];
   assert(input && sep == '/' && den[j] > 0);
   common = lcm(common, den[j]);
  }
  ll factor = 1;
  for (int i = 1; i < n; i++) factor = lcm(factor, ll(i));
  Z unit = Z(common) * factor;
  vector<Z> P(n + 3);
  for (int j = 2; j <= n + 2; j++) P[j] = unit / den[j] * num[j];
  Z B = P[n], H = P[n + 1], C = P[n + 2];
  assert(10 * (n - 2) * B + (n - 1) * H + C <= (n + 1) * unit);
  assert((n - 1) * C >= (2 * n - 1) * unit && C > 2 * unit);
  vector<Z> price(n, 0);
  for (int a = 2; a < n; a++) for (int b = 1; b <= n + 1 - a; b++) {
   Z pay = unit + P[a] - (b - 1) * P[b];
   if (max(a, b) == n - 1) pay -= H;
   if (max(a, b) == n - 2) pay -= B;
   int q = n + 1 - a - b;
   if (!q) { assert(pay <= 0); continue; }
   assert(pay % q == 0);
   for (int d = 1; d <= q; d++) price[d] = max(price[d], pay / q);
  }
  vector<Half> L, R;
  vector<Z> caps;
  for (int k = 1; k < n; k++) {
   // Positive auxiliary degree t contributes t-2 to the forest constraint.
   // For a block, keep only the largest load at each total slack.
   auto block = [&](int len, vector<Half> &out) {
    map<int, Z> dp{{0, 0}};
    while (len--) {
     map<int, Z> nxt;
     for (auto [s, z] : dp) for (int t = 0; t < k; t++) {
      int j = s + (t ? t - 2 : 0);
      if (j > k) continue; // even k further entries could not rescue larger values
      nxt[j] = max(nxt[j], z + price[k - t]);
     }
     dp.swap(nxt);
    }
    for (auto [s, z] : dp) out.push_back({k, s, z});
   };
   block(k / 2, L);
   block(k - k / 2, R);
   Z mx = k * price[k]; // edgeless auxiliary forest
   for (auto l : L) if (l.k == k) for (auto r : R)
    if (r.k == k && l.slack + r.slack <= -2) mx = max(mx, l.score + r.score);
   caps.push_back(mx);
  }
  // SAT query: choose compatible halves with load strictly above C.
  // The edgeless cases are checked separately.
  vector<vector<int>> clauses(2);
  for (int i = 0; i < int(L.size()); i++) clauses[0].push_back(i + 1);
  for (int j = 0; j < int(R.size()); j++) clauses[1].push_back(int(L.size()) + j + 1);
  for (int i = 0; i < int(L.size()); i++) for (int j = 0; j < int(R.size()); j++) {
   auto l = L[i], r = R[j];
   if (l.k != r.k || l.slack + r.slack > -2 || l.score + r.score <= C)
    clauses.push_back({-i - 1, -int(L.size()) - j - 1});
  }
  ofstream f("certificates/Q" + to_string(n) + ".cnf");
  f << "p cnf " << L.size() + R.size() << " " << clauses.size() << "\n";
  for (auto &cl : clauses) { for (int lit : cl) f << lit << " "; f << "0\n"; }
  assert(*max_element(caps.begin(), caps.end()) <= C);
  ll N = 1LL << (n - 1);
  Z lhs = n * unit + (C - unit) * (n - 1), rhs = (C - unit) * N + ((n + 1) * unit - C) * A;
  cout << n << " " << N - ll(rhs / lhs) << " " << digits(unit) << " " << digits(C);
  for (auto v : caps) cout << " " << digits(v);
  cout << "\n";
 }
}
