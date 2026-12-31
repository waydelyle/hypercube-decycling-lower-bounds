"""Independent tiny-cube exhaustive test and hostile certificate mutations."""
import sys

sys.dont_write_bytecode = True

import os
import shutil
import subprocess
import tempfile
from itertools import combinations
from pathlib import Path

_VERIFIER_DIR = os.path.dirname(os.path.abspath(__file__))
if _VERIFIER_DIR not in sys.path:
    sys.path.insert(0, _VERIFIER_DIR)

from release_guard import (
    EXPECTED_REPO_FILES,
    decode_strict_lf_text,
    python_subprocess_prefix,
    read_regular_file_bytes,
    require,
    require_sequence,
    require_str,
    resolve_safe_posix_path,
    split_lf_lines,
)
import verify

root = resolve_safe_posix_path(os.path.dirname(_VERIFIER_DIR), allow_nonexistent_leaf=False)


def check_q4_exhaustive():
    V = set(range(16))
    adj = [{v for v in V if bin(v ^ u).count("1") == 1} for u in V]
    count = 0
    best = 0
    for mask in range(65536):
        F_set = {u for u in V if (mask >> u) & 1}
        left = F_set
        while left:
            new = {u for u in left if len(left & adj[u]) >= 2}
            if len(new) == len(left):
                break
            left = new
        if left:
            continue
        count += 1
        best = max(best, len(F_set))
        D_set = V - F_set
        m = sum(len(adj[u] & F_set) for u in F_set) // 2
        e = sum(len(adj[u] & D_set) for u in D_set) // 2
        require(m - e == 4 * (len(F_set) - 8), "Q4 edge accounting mismatch")
        for u, v in combinations(V, 2):
            if v not in adj[u]:
                continue
            directions = [w ^ u for w in adj[u] - {v}]
            if u in F_set and v in F_set:
                require(
                    sum((u ^ d) in D_set and (v ^ d) in D_set for d in directions)
                    == 5 - len(adj[u] & F_set) - len(adj[v] & F_set),
                    "Q4 retained-edge square identity mismatch",
                )
            if u in D_set and v in D_set:
                K = {d for d in directions if (u ^ d) in F_set and (v ^ d) in F_set}
                if not K:
                    continue
                deg = {d: 0 for d in K}
                for i, j in combinations(K, 2):
                    links = int((u ^ i ^ j) in F_set) + int((v ^ i ^ j) in F_set)
                    require(links <= 1, "Q4 link forest multiplicity violation")
                    deg[i] += links
                    deg[j] += links
                require(
                    sum(deg.values()) <= max(0, 2 * sum(t > 0 for t in deg.values()) - 2),
                    "Q4 link forest degree bound violation",
                )
                for d in K:
                    require(
                        5 - len(adj[u ^ d] & F_set) - len(adj[v ^ d] & F_set) >= len(K) - deg[d],
                        "Q4 link degree charging inequality violation",
                    )
    require(best == 10 and count == 25015, "Q4 exhaustive optimum mismatch")
    print(f"PASS Q4 masks=65536 forests={count} max={best} phi={16 - best}")


def _copy_tracked_repo(src_root, dst_root):
    src_resolved = resolve_safe_posix_path(src_root, allow_nonexistent_leaf=False)
    dst_resolved = resolve_safe_posix_path(dst_root, allow_nonexistent_leaf=False)
    for rel_path in sorted(EXPECTED_REPO_FILES):
        src_file = src_resolved / rel_path
        dst_file = dst_resolved / rel_path
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dst_file)


def _expect_value_error(fn, reason, *args, **kwargs):
    require_str(reason, "reason", non_empty=True)
    if not callable(fn):
        raise TypeError("fn must be callable")
    try:
        fn(*args, **kwargs)
    except ValueError as exc:
        require(reason in str(exc), f"expected reason {reason!r}, got {str(exc)!r}")
        return
    raise ValueError(f"expected ValueError containing {reason!r}")


def check_hostile_mutations():
    with tempfile.TemporaryDirectory() as td:
        dst = resolve_safe_posix_path(td, allow_nonexistent_leaf=False)
        _copy_tracked_repo(root, dst)

        cert_lines = split_lf_lines(
            decode_strict_lf_text(
                read_regular_file_bytes(dst / "certificates" / "certificate.txt"),
                "certificate.txt",
            ),
            "certificate.txt",
        )
        weight_lines = split_lf_lines(
            decode_strict_lf_text(
                read_regular_file_bytes(dst / "certificates" / "weights.txt"),
                "weights.txt",
            ),
            "weights.txt",
        )
        q9_n, q9_a, q9_ws = verify._parse_weight_line(weight_lines[0])
        q9_row = verify._parse_certificate_line(cert_lines[0])

        bad_cert_row = verify._parse_certificate_line(cert_lines[0].replace("9 232", "9 233", 1))
        _expect_value_error(
            verify.check,
            "incorrect rounding",
            q9_n,
            q9_a,
            q9_ws,
            bad_cert_row,
            certs_dir=dst / "certificates",
        )
        print("PASS rejected certificates/certificate.txt incorrect rounding")

        _, _, bad_ws = verify._parse_weight_line(
            weight_lines[0].replace("19846/8885", "19845/8885", 1)
        )
        _expect_value_error(
            verify.check,
            "certificate header",
            q9_n,
            q9_a,
            bad_ws,
            q9_row,
            certs_dir=dst / "certificates",
        )
        print("PASS rejected certificates/weights.txt certificate header")

        cnf_path = dst / "certificates" / "Q9.cnf"
        old_cnf = read_regular_file_bytes(cnf_path)
        cnf_path.write_bytes(old_cnf.replace(b"-1 -52 0", b"-1 -53 0", 1))
        _expect_value_error(
            verify.rup,
            "incomplete exclusions",
            9,
            certs_dir=dst / "certificates",
        )
        cnf_path.write_bytes(old_cnf)
        print("PASS rejected certificates/Q9.cnf incomplete exclusions")

        drat_path = dst / "certificates" / "Q9.drat"
        old_drat = read_regular_file_bytes(drat_path)
        drat_path.write_bytes(b"0\n")
        _expect_value_error(
            verify.rup,
            "RUP failure",
            9,
            certs_dir=dst / "certificates",
        )
        drat_path.write_bytes(old_drat)
        print("PASS rejected certificates/Q9.drat RUP failure")

        wit_path = dst / "witnesses" / "Q9.txt"
        old_wit = read_regular_file_bytes(wit_path)
        wit_path.write_bytes(b"0\n" + old_wit)
        _expect_value_error(
            verify.forest,
            "invalid vertex list",
            wit_path,
            9,
            276,
        )
        wit_path.write_bytes(old_wit)
        print("PASS rejected witnesses/Q9.txt invalid vertex list")

        cmd = python_subprocess_prefix() + [str(dst / "verifier" / "verify.py")]
        baseline = subprocess.run(cmd, capture_output=True, text=True, check=False)
        require(baseline.returncode == 0, f"baseline verify.py failed: {baseline.stderr}")

        mutations = (
            ("certificates/certificate.txt", lambda b: b.replace(b"9 232", b"9 233", 1)),
            ("certificates/weights.txt", lambda b: b.replace(b"19846/8885", b"19845/8885", 1)),
            ("certificates/Q9.cnf", lambda b: b.replace(b"-1 -52 0", b"-1 -53 0", 1)),
            ("certificates/Q9.drat", lambda b: b"0\n"),
            ("witnesses/Q9.txt", lambda b: b"0\n" + b),
            (".zenodo.json", lambda b: b.replace(b"0009-0002-3379-4540", b"0000-0000-0000-0000", 1)),
            ("figures/diagnostic.png", lambda b: b[:-4] + b"\x00\x00\x00\x00"),
        )
        for rel_path, mutate in mutations:
            target_file = dst / rel_path
            saved = read_regular_file_bytes(target_file)
            target_file.write_bytes(mutate(saved))
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            target_file.write_bytes(saved)
            require(proc.returncode != 0, f"tampered {rel_path} unexpectedly accepted")
            print(f"PASS subprocess rejected tampered {rel_path}")

        stray = dst / "unexpected_extra.txt"
        stray.write_bytes(b"stray\n")
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        stray.unlink()
        require(proc.returncode != 0, "unexpected extra file accepted")
        print("PASS subprocess rejected unexpected file")


def run_selftest():
    cmd = python_subprocess_prefix()
    require(len(cmd) >= 2 and "-B" in cmd, "subprocess prefix must propagate -B")
    _expect_value_error(verify.forest, "invalid vertex list", root / "witnesses" / "Q8.txt", 8, 143)
    print("PASS stress.py selftest")


def main(argv=None):
    if argv is None:
        args = sys.argv[1:]
    else:
        require_sequence(argv, "argv", allowed_types=(list, tuple))
        for idx, item in enumerate(argv):
            require_str(item, f"argv[{idx}]")
        args = list(argv)

    if len(args) == 1 and args[0] == "--selftest":
        run_selftest()
        return 0
    if len(args) > 0:
        sys.exit("REJECT usage: stress.py [--selftest]")

    check_q4_exhaustive()
    check_hostile_mutations()
    return 0


if __name__ == "__main__":
    sys.exit(main())
