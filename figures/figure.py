"""Generate and validate the diagnostic figure from the run ledger and local caps."""
import sys

sys.dont_write_bytecode = True

import errno
import hashlib
import io
import os
import re
import stat
import struct
import tempfile
import zlib
from fractions import Fraction
from pathlib import Path

_REPO_ROOT_RAW = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_VERIFIER_DIR = os.path.join(_REPO_ROOT_RAW, "verifier")
if _VERIFIER_DIR not in sys.path:
    sys.path.insert(0, _VERIFIER_DIR)

from release_guard import (
    CANONICAL_PNG_RELPATH,
    CANONICAL_PNG_SHA256,
    EXPECTED_LEDGER_HEADER,
    MAX_INT_DIGITS,
    PNG_LEAF_RE,
    PNG_SIGNATURE,
    atomic_write_file_dir_fd,
    decode_strict_lf_text,
    is_spelling_alias,
    parse_int_token,
    parse_strict_csv,
    read_regular_file_bytes,
    require,
    require_bool,
    require_bytes,
    require_dict,
    require_inode_pair,
    require_int,
    require_path_like,
    require_sequence,
    require_str,
    resolve_safe_posix_path,
    split_lf_lines,
    validate_png_bytes,
    verify_release_integrity,
)

root = resolve_safe_posix_path(_REPO_ROOT_RAW, allow_nonexistent_leaf=False)
_SPACE_SEPARATED_RE = re.compile(r"\A[^\s]+(?: [^\s]+)*\Z")


def validate_png_full(png_bytes):
    require_bytes(png_bytes, "png_bytes", non_empty=True)
    meta = validate_png_bytes(png_bytes)
    if not sys.flags.no_site:
        try:
            from PIL import Image
        except ImportError:
            Image = None
        if Image is not None:
            try:
                with Image.open(io.BytesIO(png_bytes)) as img_verify:
                    img_verify.verify()
                with Image.open(io.BytesIO(png_bytes)) as img_load:
                    img_load.load()
                    require(
                        img_load.size == (meta["width"], meta["height"]),
                        "Pillow decoded dimensions mismatch IHDR",
                    )
            except Exception as exc:
                raise ValueError(f"Pillow PNG verification failed: {exc}") from exc
    return meta


def _is_inside_dir_by_inode(dir_path, target_dir_id):
    require_path_like(dir_path, "dir_path")
    require_inode_pair(target_dir_id, "target_dir_id")
    cur = resolve_safe_posix_path(dir_path, allow_nonexistent_leaf=False)
    visited = set()
    while True:
        cur_str = str(cur)
        st = os.lstat(cur_str)
        cur_id = (st.st_dev, st.st_ino)
        if cur_id == target_dir_id:
            return True
        if cur_id in visited:
            return False
        visited.add(cur_id)
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent


def _validate_png_leaf(leaf_name):
    require_str(leaf_name, "leaf_name", non_empty=True)
    if PNG_LEAF_RE.fullmatch(leaf_name) is None:
        raise ValueError(f"output filename must be a clean .png leaf name: {leaf_name!r}")
    return leaf_name


def resolve_output_target(repo_root, *, output_path=None, output_dir=None):
    require_path_like(repo_root, "repo_root")
    if output_path is not None and output_dir is not None:
        raise ValueError("cannot specify both --output and --output-dir")
    resolved_repo = resolve_safe_posix_path(repo_root, allow_nonexistent_leaf=False)
    repo_st = os.lstat(str(resolved_repo))
    repo_id = (repo_st.st_dev, repo_st.st_ino)

    figures_dir = resolved_repo / "figures"
    fig_st = os.lstat(str(figures_dir))
    require(
        not stat.S_ISLNK(fig_st.st_mode) and stat.S_ISDIR(fig_st.st_mode),
        "figures directory missing or invalid",
    )
    figures_dir_id = (fig_st.st_dev, fig_st.st_ino)

    canonical_png_path = figures_dir / "diagnostic.png"
    can_st = os.lstat(str(canonical_png_path))
    require(
        not stat.S_ISLNK(can_st.st_mode) and stat.S_ISREG(can_st.st_mode),
        "canonical figures/diagnostic.png missing or invalid",
    )
    canonical_png_id = (can_st.st_dev, can_st.st_ino)

    if output_path is None and output_dir is None:
        return figures_dir, "diagnostic.png", True, canonical_png_id

    if output_dir is not None:
        require_str(output_dir, "output_dir", non_empty=True)
        resolved_dir = resolve_safe_posix_path(output_dir, allow_nonexistent_leaf=False)
        dst_st = os.lstat(str(resolved_dir))
        if stat.S_ISLNK(dst_st.st_mode) or not stat.S_ISDIR(dst_st.st_mode):
            raise ValueError("output directory must be an existing real directory")
        leaf_name = "diagnostic.png"
        raw_parent_name = resolved_dir.name
        raw_dir_input = output_dir
    else:
        require_str(output_path, "output_path", non_empty=True)
        resolved_target = resolve_safe_posix_path(output_path, allow_nonexistent_leaf=True)
        resolved_dir = resolved_target.parent
        dst_st = os.lstat(str(resolved_dir))
        if stat.S_ISLNK(dst_st.st_mode) or not stat.S_ISDIR(dst_st.st_mode):
            raise ValueError("output parent must be an existing real directory")
        raw_parts = output_path.split("/")
        leaf_name = _validate_png_leaf(raw_parts[-1])
        raw_parent_name = raw_parts[-2] if len(raw_parts) >= 2 else resolved_dir.name
        raw_dir_input = "/".join(raw_parts[:-1]) if len(raw_parts) >= 2 else ""

    dst_id = (dst_st.st_dev, dst_st.st_ino)
    inside_repo = _is_inside_dir_by_inode(resolved_dir, repo_id)
    if inside_repo:
        if dst_id != figures_dir_id:
            raise ValueError(
                "in-repository writes are restricted strictly to canonical figures/diagnostic.png"
            )
        if leaf_name != "diagnostic.png":
            raise ValueError(
                "in-repository writes are restricted strictly to canonical figures/diagnostic.png"
            )
        if str(resolved_dir) != str(figures_dir) or raw_parent_name != "figures":
            raise ValueError(
                "in-repository writes reject case or Unicode alias spellings of figures/"
            )
        if raw_dir_input:
            raw_parts_dir = raw_dir_input.split("/")
            if ".." in raw_parts_dir or raw_parts_dir[-1] != "figures":
                raise ValueError(
                    "in-repository writes reject traversal or alias spellings of figures/"
                )
        return figures_dir, "diagnostic.png", True, canonical_png_id

    for entry in os.listdir(str(resolved_dir)):
        if is_spelling_alias(entry, leaf_name):
            entry_path = resolved_dir / entry
            est = os.lstat(str(entry_path))
            if not stat.S_ISREG(est.st_mode):
                raise ValueError(f"output target matches non-regular file: {entry!r}")
            if (est.st_dev, est.st_ino) == canonical_png_id:
                raise ValueError(
                    "refusing to overwrite external hardlink to canonical figures/diagnostic.png"
                )
    return resolved_dir, leaf_name, False, canonical_png_id


def _load_plot_inputs(cache):
    require_dict(cache, "cache")
    _, ledger_rows = parse_strict_csv(
        cache["data/dead_end_ledger.csv"],
        "data/dead_end_ledger.csv",
        expected_header=EXPECTED_LEDGER_HEADER,
        reject_duplicate_rows=True,
    )
    final_rows = []
    for row in ledger_rows:
        if row["run"] == "final":
            graph = require_str(row["graph"], "graph", non_empty=True)
            lo = parse_int_token(row["prior_lb"], "prior_lb", max_digits=10, min_value=0)
            hi = parse_int_token(row["prior_ub"], "prior_ub", max_digits=10, min_value=lo + 1)
            new_lb = parse_int_token(row["lb"], "lb", max_digits=10, min_value=lo, max_value=hi)
            final_rows.append((graph, lo, hi, new_lb))
    require(len(final_rows) == 5, "expected 5 final rows in data/dead_end_ledger.csv")

    cert_text = decode_strict_lf_text(
        cache["certificates/certificate.txt"],
        "certificates/certificate.txt",
        require_trailing_lf=True,
    )
    cert_lines = split_lf_lines(
        cert_text,
        "certificates/certificate.txt",
        drop_trailing_empty=True,
    )
    require(len(cert_lines) == 5, "expected 5 rows in certificates/certificate.txt")
    cert_series = []
    for line in cert_lines:
        require(_SPACE_SEPARATED_RE.fullmatch(line) is not None, "invalid certificate row")
        nums = [parse_int_token(tok, "cert_val", max_digits=MAX_INT_DIGITS) for tok in line.split(" ")]
        require(len(nums) >= 5, "short certificate row")
        n, lb, unit, cap, *costs = nums
        require(n >= 9 and cap > 0 and len(costs) == n - 1, "invalid certificate series")
        ratios = [float(Fraction(v, cap)) for v in costs]
        cert_series.append((n, ratios))
    return final_rows, cert_series


def render_diagnostic_png_bytes(cache):
    require_dict(cache, "cache")
    final_rows, cert_series = _load_plot_inputs(cache)

    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    navy, teal, gray, sand = "#132f46", "#007568", "#476274", "#d7e2e8"
    plt.rcParams.update(
        {
            "font.size": 10,
            "text.color": navy,
            "axes.labelcolor": gray,
            "xtick.color": gray,
            "ytick.color": navy,
            "font.family": "DejaVu Sans",
        }
    )
    fig, (a, b) = plt.subplots(1, 2, figsize=(11.6, 4.9), gridspec_kw={"width_ratios": [1, 1.1]})
    try:
        fig.subplots_adjust(left=0.066, right=0.975, bottom=0.22, top=0.735, wspace=0.33)
        fig.text(0.033, 0.91, "Decycling the binary hypercube", weight="bold", fontsize=18)
        fig.text(
            0.033,
            0.85,
            "Lower bounds on vertex deletions  /  Exact rational local certificates (Q9 to Q13)",
            color=gray,
            fontsize=11,
        )
        a.set_title("A    Published gap closed", loc="left", fontsize=12, weight="bold", pad=13)
        for i, (_graph, lo, hi, new_lb) in enumerate(final_rows):
            p = (new_lb - lo) / (hi - lo)
            a.barh(i, 1, color=sand, height=0.56)
            a.barh(i, p, color=teal, height=0.56)
            a.text(0.025, i, f"{new_lb - lo} of {hi - lo}", color="white", weight="bold", va="center")
            a.text(0.973, i, f"{p:.0%}", ha="right", va="center", weight="bold")
        a.set_yticks(range(5), [row[0] for row in final_rows])
        a.set_xticks([0, 0.25, 0.5, 0.75, 1])
        a.xaxis.set_major_formatter(PercentFormatter(1))
        a.set_xlim(0, 1)
        a.invert_yaxis()
        a.set_xlabel("Fraction of Pike (2003) / Zou (2006) interval eliminated", labelpad=9)
        b.set_title(
            "B    Worst local load as a share of the cap",
            loc="left",
            fontsize=12,
            weight="bold",
            pad=13,
        )
        b.axhline(1, color=gray, ls=":", lw=1.1)
        markers = ("o", "s", "^", "D", "v")
        colors = (navy, "#34699a", "#b05930", "#8561a0", teal)
        for i, (n, ratios) in enumerate(cert_series):
            b.plot(
                range(1, n),
                ratios,
                marker=markers[i],
                ms=4,
                lw=1.4,
                color=colors[i],
                label=f"Q{n}",
            )
        b.set_xticks(range(1, 13))
        b.set_ylim(0.18, 1.04)
        b.set_yticks([0.2, 0.4, 0.6, 0.8, 1])
        b.yaxis.set_major_formatter(PercentFormatter(1))
        b.set_xlabel("Retained edges opposite one deleted edge", labelpad=9)
        b.legend(frameon=False, loc="lower right", ncol=2, fontsize=9)
        for ax in (a, b):
            for sp in ax.spines.values():
                sp.set_visible(False)
            ax.tick_params(length=0, pad=6)
            ax.set_axisbelow(True)
            ax.grid(axis="x" if ax == a else "y", color="#edf0f3")
        fig.text(
            0.033,
            0.037,
            "Sources: Pike (2003) via Zou (2006) Table 2.2  |  A(n,4): Best et al. (1978), Ostergard et al. (1999)  |  Exact local certificates",
            fontsize=9,
            color=gray,
        )
        buf = io.BytesIO()
        fig.savefig(buf, format="png", dpi=300, facecolor="white")
        rendered = buf.getvalue()
    finally:
        plt.close(fig)
    require_bytes(rendered, "rendered_png", non_empty=True)
    return rendered


def _expect_error(exc_types, fn, *args, **kwargs):
    if type(exc_types) is type:
        if not issubclass(exc_types, BaseException):
            raise TypeError("exc_types must be exception class")
        allowed = (exc_types,)
    else:
        require_sequence(exc_types, "exc_types", allowed_types=(tuple,), min_len=1)
        for item in exc_types:
            if type(item) is not type or not issubclass(item, BaseException):
                raise TypeError("exc_types entries must be exception classes")
        allowed = exc_types
    if not callable(fn):
        raise TypeError("fn must be callable")
    try:
        fn(*args, **kwargs)
    except allowed:
        return
    raise ValueError(f"expected {allowed} from {fn}")


def _build_chunk(ctype, payload):
    require_bytes(ctype, "ctype", min_len=4, max_len=4)
    require_bytes(payload, "payload")
    crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)


def _build_test_png(
    width=1,
    height=1,
    bit_depth=8,
    color_type=2,
    *,
    extra_pre_plte=(),
    plte=None,
    extra_post_plte=(),
    raw_scanlines=None,
    extra_post_idat=(),
):
    require_int(width, "width", min_value=1, max_value=64)
    require_int(height, "height", min_value=1, max_value=64)
    require_int(bit_depth, "bit_depth", min_value=1, max_value=16)
    require_int(color_type, "color_type", min_value=0, max_value=6)
    require(color_type in (0, 2, 3, 4, 6), "unsupported PNG color_type")
    require_sequence(extra_pre_plte, "extra_pre_plte", allowed_types=(tuple, list))
    require_sequence(extra_post_plte, "extra_post_plte", allowed_types=(tuple, list))
    require_sequence(extra_post_idat, "extra_post_idat", allowed_types=(tuple, list))
    if plte is not None:
        require_bytes(plte, "plte")
    if raw_scanlines is not None:
        require_bytes(raw_scanlines, "raw_scanlines")

    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    row_bytes = (width * channels * bit_depth + 7) // 8
    scanlines = raw_scanlines if raw_scanlines is not None else (b"\x00" + b"\x00" * row_bytes) * height

    parts = [PNG_SIGNATURE]
    ihdr = struct.pack(">IIBBBBB", width, height, bit_depth, color_type, 0, 0, 0)
    parts.append(_build_chunk(b"IHDR", ihdr))
    for ctype, payload in extra_pre_plte:
        parts.append(_build_chunk(ctype, payload))
    if plte is not None:
        parts.append(_build_chunk(b"PLTE", plte))
    for ctype, payload in extra_post_plte:
        parts.append(_build_chunk(ctype, payload))
    parts.append(_build_chunk(b"IDAT", zlib.compress(scanlines)))
    for ctype, payload in extra_post_idat:
        parts.append(_build_chunk(ctype, payload))
    parts.append(_build_chunk(b"IEND", b""))
    return b"".join(parts)


def run_selftest():
    # Validate test helper type enforcement
    _expect_error(TypeError, _build_chunk, bytearray(b"IEND"), b"")
    _expect_error(TypeError, _build_chunk, b"IEND", bytearray(b""))
    _expect_error(TypeError, _build_test_png, True, 1)
    _expect_error(TypeError, _build_test_png, 1, 1, raw_scanlines=bytearray(b"\x00\x00\x00\x00"))
    _expect_error(TypeError, _expect_error, "bad", lambda: None)

    # PNG positive & negative tests
    valid_rgb = _build_test_png(1, 1, 8, 2)
    meta = validate_png_full(valid_rgb)
    require(meta["width"] == 1 and meta["height"] == 1, "valid RGB PNG check")

    # Bad signature & bad CRC & unknown critical chunk
    _expect_error(ValueError, validate_png_bytes, b"\x00" + valid_rgb[1:])
    bad_crc = valid_rgb[:-1] + bytes([valid_rgb[-1] ^ 0xFF])
    _expect_error(ValueError, validate_png_bytes, bad_crc)
    unknown_crit = _build_test_png(1, 1, 8, 2, extra_pre_plte=((b"ABCD", b""),))
    _expect_error(ValueError, validate_png_bytes, unknown_crit)

    # PLTE before tRNS for ALL color types
    bad_rgb_trns_before_plte = _build_test_png(
        1,
        1,
        8,
        2,
        extra_pre_plte=((b"tRNS", struct.pack(">HHH", 1, 2, 3)),),
        plte=b"\x00\x00\x00",
    )
    _expect_error(ValueError, validate_png_bytes, bad_rgb_trns_before_plte)
    good_rgb_plte_then_trns = _build_test_png(
        1,
        1,
        8,
        2,
        plte=b"\x00\x00\x00",
        extra_post_plte=((b"tRNS", struct.pack(">HHH", 1, 2, 3)),),
    )
    validate_png_bytes(good_rgb_plte_then_trns)

    # Color-specific tRNS rules
    validate_png_bytes(
        _build_test_png(1, 1, 4, 0, extra_post_plte=((b"tRNS", struct.pack(">H", 15)),))
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(1, 1, 4, 0, extra_post_plte=((b"tRNS", struct.pack(">H", 16)),)),
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(1, 1, 8, 0, extra_post_plte=((b"tRNS", b"\x00"),)),
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(1, 1, 8, 2, extra_post_plte=((b"tRNS", struct.pack(">HHH", 0, 0, 256)),)),
    )
    validate_png_bytes(
        _build_test_png(
            1,
            1,
            8,
            3,
            plte=b"\x00\x00\x00\xff\xff\xff",
            extra_post_plte=((b"tRNS", b"\x80\xff"),),
        )
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(
            1,
            1,
            8,
            3,
            plte=b"\x00\x00\x00",
            extra_post_plte=((b"tRNS", b"\x80\xff"),),
        ),
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(1, 1, 8, 3, extra_pre_plte=((b"tRNS", b"\x80"),), plte=b"\x00\x00\x00"),
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(1, 1, 8, 4, extra_post_plte=((b"tRNS", b"\x00\x00"),)),
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(1, 1, 8, 6, extra_post_plte=((b"tRNS", b"\x00\x00\x00\x00\x00\x00"),)),
    )

    # Ancillary chunks: gAMA, sRGB, cHRM, iCCP, sBIT, pHYs, bKGD, tIME
    validate_png_bytes(
        _build_test_png(
            1,
            1,
            8,
            2,
            extra_pre_plte=(
                (b"gAMA", struct.pack(">I", 45455)),
                (b"sRGB", b"\x00"),
                (b"cHRM", struct.pack(">8I", 31270, 32900, 64000, 33000, 30000, 60000, 15000, 6000)),
                (b"sBIT", b"\x08\x08\x08"),
                (b"pHYs", struct.pack(">IIB", 11811, 11811, 1)),
                (b"bKGD", struct.pack(">HHH", 255, 255, 255)),
            ),
            extra_post_idat=((b"tIME", struct.pack(">HBBBBB", 2026, 12, 31, 23, 59, 60)),),
        )
    )
    valid_rgb_icc = bytearray(132)
    valid_rgb_icc[0:4] = struct.pack(">I", 132)
    valid_rgb_icc[16:20] = b"RGB "
    valid_rgb_icc[20:24] = b"XYZ "
    valid_rgb_icc[36:40] = b"acsp"
    validate_png_bytes(
        _build_test_png(
            1,
            1,
            8,
            2,
            extra_pre_plte=((b"iCCP", b"sRGB\x00\x00" + zlib.compress(bytes(valid_rgb_icc))),),
        )
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(1, 1, 8, 2, extra_pre_plte=((b"gAMA", struct.pack(">I", 0)),)),
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(1, 1, 8, 2, extra_pre_plte=((b"sRGB", b"\x04"),)),
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(
            1,
            1,
            8,
            2,
            extra_pre_plte=((b"sRGB", b"\x00"), (b"iCCP", b"p\x00\x00" + zlib.compress(b"x"))),
        ),
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(1, 1, 8, 2, extra_pre_plte=((b"pHYs", struct.pack(">IIB", 1, 1, 2)),)),
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(1, 1, 8, 2, extra_post_idat=((b"tIME", struct.pack(">HBBBBB", 2026, 2, 30, 0, 0, 0)),)),
    )
    _expect_error(
        ValueError,
        validate_png_bytes,
        _build_test_png(1, 1, 8, 2, raw_scanlines=b"\x05\x00\x00\x00"),
    )

    # Canonical PNG validates cleanly
    canonical_bytes = read_regular_file_bytes(root / CANONICAL_PNG_RELPATH)
    validate_png_full(canonical_bytes)

    # APFS inode-based containment checks
    _expect_error(ValueError, resolve_output_target, root, output_path=str(root / "README.md"))
    _expect_error(ValueError, resolve_output_target, root, output_path=str(root / "figures" / "extra.png"))
    _expect_error(ValueError, resolve_output_target, root, output_dir=str(root / "verifier"))
    _expect_error(ValueError, resolve_output_target, root, output_path=str(root / "FIGURES" / "diagnostic.png"))
    _expect_error(ValueError, resolve_output_target, root, output_path=str(root / "figures" / "Diagnostic.png"))

    with tempfile.TemporaryDirectory() as td:
        ext_dir = resolve_safe_posix_path(td, allow_nonexistent_leaf=False)

        # External hardlink to canonical PNG must be rejected
        ext_hl = ext_dir / "linked.png"
        try:
            os.link(str(root / CANONICAL_PNG_RELPATH), str(ext_hl))
        except OSError:
            pass
        else:
            _expect_error(ValueError, resolve_output_target, root, output_path=str(ext_hl))
            ext_hl.unlink()

        # Spelling-only alias matching preserves unrelated hardlink (retain.txt)
        old_file = ext_dir / "OLD.png"
        retain_file = ext_dir / "retain.txt"
        old_bytes = b"OLD_DATA"
        new_bytes = b"NEW_DATA"
        old_file.write_bytes(old_bytes)
        os.link(str(old_file), str(retain_file))
        retain_ino = os.lstat(str(retain_file)).st_ino
        atomic_write_file_dir_fd(ext_dir, "old.png", new_bytes)
        names = set(os.listdir(str(ext_dir)))
        require("old.png" in names and "retain.txt" in names, "alias swap names mismatch")
        require("OLD.png" not in names, "old alias spelling should be removed")
        require(read_regular_file_bytes(ext_dir / "old.png") == new_bytes, "new bytes mismatch")
        require(read_regular_file_bytes(retain_file) == old_bytes, "retain.txt content changed")
        require(os.lstat(str(retain_file)).st_ino == retain_ino, "retain.txt inode changed")

        # Fault test 1: dir_fd fsync EIO propagates and rolls back via link/unlink when replace faults
        target_file = ext_dir / "rollback.png"
        target_file.write_bytes(b"ORIGINAL")
        orig_fsync = os.fsync
        orig_replace = os.replace
        dir_fsync_calls = [0]
        replace_calls = [0]

        def _faulty_fsync(fd):
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                dir_fsync_calls[0] += 1
                if dir_fsync_calls[0] == 1:
                    raise OSError(errno.EIO, "injected dir fsync EIO")
            return orig_fsync(fd)

        def _faulty_replace(src, dst, **kwargs):
            replace_calls[0] += 1
            if replace_calls[0] >= 2:
                raise OSError(errno.EIO, "injected persistent replace fault on rollback")
            return orig_replace(src, dst, **kwargs)

        os.fsync = _faulty_fsync
        os.replace = _faulty_replace
        try:
            _expect_error(OSError, atomic_write_file_dir_fd, ext_dir, "rollback.png", b"MODIFIED")
        finally:
            os.fsync = orig_fsync
            os.replace = orig_replace
        require(read_regular_file_bytes(target_file) == b"ORIGINAL", "rollback did not restore original")
        require(
            not any(name.startswith((".tmp.", ".bak.")) for name in os.listdir(str(ext_dir))),
            "rollback left temporary or backup files behind",
        )

        # Fault test 2: ENOTSUP on dir_fd fsync is tolerated
        def _enotsup_dir_fsync(fd):
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                raise OSError(errno.ENOTSUP, "unsupported dir fsync")
            return orig_fsync(fd)

        os.fsync = _enotsup_dir_fsync
        try:
            atomic_write_file_dir_fd(ext_dir, "rollback.png", b"UPDATED_OK")
        finally:
            os.fsync = orig_fsync
        require(read_regular_file_bytes(target_file) == b"UPDATED_OK", "ENOTSUP dir fsync write failed")

        # Fault test 3: separated post-commit cleanup retries transient unlink twice and succeeds on 3rd
        orig_unlink = os.unlink
        unlink_attempts = [0]

        def _transient_unlink(path, **kwargs):
            if str(path).startswith(".bak."):
                unlink_attempts[0] += 1
                if unlink_attempts[0] < 3:
                    raise OSError(errno.EBUSY, "transient unlink fault")
            return orig_unlink(path, **kwargs)

        os.unlink = _transient_unlink
        try:
            atomic_write_file_dir_fd(ext_dir, "rollback.png", b"RETRY_OK")
        finally:
            os.unlink = orig_unlink
        require(unlink_attempts[0] == 3, "expected 3 unlink retry attempts")
        require(read_regular_file_bytes(target_file) == b"RETRY_OK", "committed target changed")

        # Fault test 4: persistent post-commit backup unlink failure NEVER reverts target and reports backup name
        def _persistent_unlink(path, **kwargs):
            if str(path).startswith(".bak."):
                raise OSError(errno.EACCES, "persistent backup unlink fault")
            return orig_unlink(path, **kwargs)

        os.unlink = _persistent_unlink
        try:
            try:
                atomic_write_file_dir_fd(ext_dir, "rollback.png", b"COMMITTED_FINAL")
            except OSError as exc:
                require(".bak." in str(exc), "leftover backup filename not reported in OSError")
            else:
                raise ValueError("expected OSError for leftover backup")
        finally:
            os.unlink = orig_unlink
        require(
            read_regular_file_bytes(target_file) == b"COMMITTED_FINAL",
            "post-commit cleanup failure must never revert committed target",
        )
        for name in os.listdir(str(ext_dir)):
            if name.startswith(".bak."):
                (ext_dir / name).unlink()

    print("PASS figures/figure.py selftest")


def _parse_cli_args(args):
    require_sequence(args, "args", allowed_types=(list, tuple))
    for idx, item in enumerate(args):
        require_str(item, f"args[{idx}]")
    check_only = False
    selftest = False
    output_path = None
    output_dir = None
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--check-only":
            require(not check_only, "duplicate --check-only flag")
            check_only = True
            idx += 1
        elif tok == "--selftest":
            require(not selftest, "duplicate --selftest flag")
            selftest = True
            idx += 1
        elif tok in ("-o", "--output"):
            require(output_path is None, "duplicate --output flag")
            require(idx + 1 < len(args), f"missing argument for {tok}")
            output_path = args[idx + 1]
            idx += 2
        elif tok == "--output-dir":
            require(output_dir is None, "duplicate --output-dir flag")
            require(idx + 1 < len(args), "missing argument for --output-dir")
            output_dir = args[idx + 1]
            idx += 2
        else:
            raise ValueError(f"unknown argument: {tok!r}")
    mode_count = int(check_only) + int(selftest) + int(output_path is not None) + int(output_dir is not None)
    if mode_count > 1:
        raise ValueError("conflicting CLI options")
    return check_only, selftest, output_path, output_dir


def main(argv=None):
    if argv is None:
        raw_args = sys.argv[1:]
    else:
        require_sequence(argv, "argv", allowed_types=(list, tuple))
        raw_args = list(argv)

    check_only, selftest, output_path, output_dir = _parse_cli_args(raw_args)

    if selftest:
        run_selftest()
        return 0

    # Require canonical PNG pin & full release verification BEFORE rendering/publishing
    cache = verify_release_integrity(root)
    validate_png_full(cache[CANONICAL_PNG_RELPATH])

    if check_only:
        _load_plot_inputs(cache)
        print(
            f"PASS figures/figure.py check-only "
            f"canonical_sha256={CANONICAL_PNG_SHA256}"
        )
        return 0

    target_dir, leaf_name, is_canonical, canonical_png_id = resolve_output_target(
        root,
        output_path=output_path,
        output_dir=output_dir,
    )

    rendered_bytes = render_diagnostic_png_bytes(cache)
    validate_png_full(rendered_bytes)
    rendered_sha256 = hashlib.sha256(rendered_bytes).hexdigest()

    if is_canonical and rendered_sha256 != CANONICAL_PNG_SHA256:
        raise ValueError(
            "rendered PNG bytes differ from pinned canonical figures/diagnostic.png "
            f"({rendered_sha256} != {CANONICAL_PNG_SHA256}); "
            "pass --output-dir or -o outside the repository"
        )

    atomic_write_file_dir_fd(
        target_dir,
        leaf_name,
        rendered_bytes,
        forbidden_inode=None if is_canonical else canonical_png_id,
    )
    print(f"PASS wrote {target_dir / leaf_name} sha256={rendered_sha256}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
