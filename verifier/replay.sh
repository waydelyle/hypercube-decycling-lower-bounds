#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -f "$tmp/solve"; rmdir "$tmp"' EXIT
${CXX:-c++} -std=c++20 -O3 verifier/solve.cpp -o "$tmp/solve"
"$tmp/solve" control > witnesses/Q8.txt
sed '1s/^0$/3/' witnesses/Q8.txt > witnesses/Q8_bad.txt
python3 verifier/verify.py witnesses/Q8.txt
if python3 verifier/verify.py witnesses/Q8_bad.txt; then exit 1; fi
python3 verifier/witnesses.py
"$tmp/solve" > certificates/certificate.txt
for n in 9 10 11 12 13; do
 rc=0
 cadical --plain --no-binary -q "certificates/Q$n.cnf" "certificates/Q$n.drat" || rc=$?
 test "$rc" = 20
done
python3 verifier/verify.py
python3 verifier/stress.py
