#!/usr/bin/env python3
"""
Standalone Zero-Float Independent Mathematical Verifier
for Explicit Bilinear Tensor Decompositions over F_2 and F_3 (v1.3).

Usage:
  python3 verify_witnesses.py              # Full verification (EXIT=0 on PASS)
  python3 verify_witnesses.py --force-fail # Negative control: 1-bit/1-trit tamper (EXIT=1)

Checks performed (Python 3 standard library only, FloatOps = 0):
  1. Static AST self-check confirming zero floating-point operations.
  2. SHA256SUMS.txt digest and exact file-set verification.
  3. Strict JSON schema, duplicate-key, duplicate-ID, strict integer type,
     value range, non-zero factor, and unique-triple validation.
  4. First-principles algebra multiplication table construction and axiom checks.
  5. Exhaustive n^3 coordinate verification (BAD = 0) across all 30 witnesses.
  6. Exact finite-field column rank (linear independence of rank-1 tensors).
  7. Single-term deletion error (>= 1) and 1-bit / 1-trit mutation detection.
"""
from __future__ import annotations

import ast
import hashlib
import itertools
import json
import pathlib
import re
import sys
import time


PACK_ROOT = pathlib.Path(__file__).resolve().parent

ALLOWED_KEYS = frozenset(
    {
        "id",
        "algebra",
        "field_q",
        "dim",
        "rank",
        "encoding",
        "basis_convention",
        "terms",
    }
)

EXPECTED_WITNESSES: dict[str, tuple[str, int, int, int]] = {
    "f2_A4_R31": ("F_2[A_4]", 2, 12, 31),
    "f2_C2_5_R138": ("F_2[C_2^5]", 2, 32, 138),
    "f2_D16_R58": ("F_2[D_16]", 2, 16, 58),
    "f2_D8xC2_R60": ("F_2[D_8 x C_2]", 2, 16, 60),
    "f2_Dic3_R29": ("F_2[Dic_3]", 2, 12, 29),
    "f2_M2_F4_R21": ("M_2(F_4)", 2, 8, 21),
    "f2_M2_trunc2_R20": ("M_2(F_2[x]/(x^2))", 2, 8, 20),
    "f2_Q16_R59": ("F_2[Q_16]", 2, 16, 59),
    "f2_Q8xC2_R59": ("F_2[Q_8 x C_2]", 2, 16, 59),
    "f2_S4_R77": ("F_2[S_4]", 2, 24, 77),
    "f2_SD16_R61": ("F_2[SD_16]", 2, 16, 61),
    "f2_T10_R30": ("F_2[X]/(X^10)", 2, 10, 30),
    "f2_T12_R38": ("F_2[X]/(X^12)", 2, 12, 38),
    "f2_T13_R43": ("F_2[X]/(X^13)", 2, 13, 43),
    "f2_T14_R50": ("F_2[X]/(X^14)", 2, 14, 50),
    "f2_T15_R51": ("F_2[X]/(X^15)", 2, 15, 51),
    "f2_T16_R56": ("F_2[X]/(X^16)", 2, 16, 56),
    "f2_T17_R61": ("F_2[X]/(X^17)", 2, 17, 61),
    "f2_T18_R65": ("F_2[X]/(X^18)", 2, 18, 65),
    "f2_T19_R69": ("F_2[X]/(X^19)", 2, 19, 69),
    "f2_T20_R74": ("F_2[X]/(X^20)", 2, 20, 74),
    "f2_T21_R79": ("F_2[X]/(X^21)", 2, 21, 79),
    "f2_T22_R84": ("F_2[X]/(X^22)", 2, 22, 84),
    "f2_T23_R89": ("F_2[X]/(X^23)", 2, 23, 89),
    "f2_T24_R94": ("F_2[X]/(X^24)", 2, 24, 94),
    "f3_A4_R28": ("F_3[A_4]", 3, 12, 28),
    "f3_D8_R11": ("F_3[D_8]", 3, 8, 11),
    "f3_Q8_R11": ("F_3[Q_8]", 3, 8, 11),
    "f3_T06_R13": ("F_3[X]/(X^6)", 3, 6, 13),
    "f3_T08_R19": ("F_3[X]/(X^8)", 3, 8, 19),
    "f3_T09_R23": ("F_3[X]/(X^9)", 3, 9, 23),
}

POLY_F2_RE = re.compile(r"^F_2\[X\]/\(X\^(\d+)\)$")
POLY_F3_RE = re.compile(r"^F_3\[X\]/\(X\^(\d+)\)$")
SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^\s].*)$")


# ==============================================================================
# 1. Static AST Zero-Float Self-Check
# ==============================================================================

def check_zero_float_ast(src_path: pathlib.Path) -> int:
    tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
    banned_mods = {"math", "cmath", "numpy", "scipy", "decimal", "fractions", "statistics"}
    float_ops = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)):
            float_ops += 1
        elif isinstance(node, ast.Div):
            float_ops += 1
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in ("float", "complex")
        ):
            float_ops += 1
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            if isinstance(node, ast.ImportFrom) and node.module in banned_mods:
                float_ops += 1
            if any(alias.name in banned_mods for alias in node.names):
                float_ops += 1
    return float_ops


# ==============================================================================
# 2. Strict JSON Loader & SHA-256 Manifest Verification
# ==============================================================================

def load_json_no_duplicate_keys(path: pathlib.Path) -> dict:
    def _reject_dups(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise AssertionError(f"{path.name}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    raw = path.read_text(encoding="utf-8")
    obj = json.loads(raw, object_pairs_hook=_reject_dups)
    if type(obj) is not dict:
        raise AssertionError(f"{path.name}: top-level JSON value must be an object")
    return obj


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_sha256sums(root: pathlib.Path) -> int:
    sums_path = root.joinpath("SHA256SUMS.txt")
    if not sums_path.is_file():
        raise AssertionError("Missing SHA256SUMS.txt")

    recorded: dict[str, str] = {}
    lines = sums_path.read_text(encoding="utf-8").splitlines()
    if not lines:
        raise AssertionError("SHA256SUMS.txt is empty")
    for idx, line in enumerate(lines, start=1):
        m = SHA256_LINE_RE.match(line)
        if not m:
            raise AssertionError(f"SHA256SUMS.txt line {idx}: invalid format")
        digest, rel = m.group(1), m.group(2)
        if rel in recorded:
            raise AssertionError(f"SHA256SUMS.txt line {idx}: duplicate entry {rel}")
        recorded[rel] = digest

    actual_files: set[str] = set()
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_path = p.relative_to(root)
        if "__pycache__" in rel_path.parts:
            continue
        # Git metadata (.git/, .gitattributes) is present in a clone but is not part of the package.
        if rel_path.parts[0] in {".git", ".gitattributes"}:
            continue
        rel = rel_path.as_posix()
        if rel == "SHA256SUMS.txt":
            continue
        actual_files.add(rel)

    expected_files = {".zenodo.json", "LICENSE", "README.md", "verify_witnesses.py"} | {
        f"witnesses/{wid}.json" for wid in EXPECTED_WITNESSES
    }
    if actual_files != expected_files:
        missing = sorted(expected_files - actual_files)
        extra = sorted(actual_files - expected_files)
        raise AssertionError(f"File-set mismatch: missing={missing}, extra={extra}")

    if set(recorded.keys()) != actual_files:
        missing = sorted(actual_files - set(recorded.keys()))
        extra = sorted(set(recorded.keys()) - actual_files)
        raise AssertionError(f"SHA256SUMS.txt coverage mismatch: missing={missing}, extra={extra}")

    for rel in sorted(recorded):
        got = sha256_file(root.joinpath(rel))
        if got != recorded[rel]:
            raise AssertionError(f"SHA-256 mismatch for {rel}: expected {recorded[rel]}, got {got}")

    return len(recorded)


# ==============================================================================
# 3. First-Principles Algebra Multiplication Table Builders
# ==============================================================================

def verify_group_axioms(name: str, mul: list[list[int]]) -> None:
    n = len(mul)
    for a in range(n):
        if mul[0][a] != a or mul[a][0] != a:
            raise AssertionError(f"{name}: identity axiom failed at {a}")
        if len(set(mul[a])) != n:
            raise AssertionError(f"{name}: Latin-square row axiom failed at {a}")
        if not any(mul[a][b] == 0 and mul[b][a] == 0 for b in range(n)):
            raise AssertionError(f"{name}: inverse axiom failed at {a}")
    for a in range(n):
        ma = mul[a]
        for b in range(n):
            mab = mul[ma[b]]
            mb = mul[b]
            for c in range(n):
                if mab[c] != ma[mb[c]]:
                    raise AssertionError(f"{name}: associativity failed at ({a},{b},{c})")


def verify_f2_table_associative(name: str, tbl: list[list[int]]) -> None:
    n = len(tbl)
    for a in range(n):
        ta = tbl[a]
        for b in range(n):
            ab = ta[b]
            tb = tbl[b]
            for c in range(n):
                lhs = 0
                x = ab
                while x:
                    lx = x & -x
                    i = lx.bit_length() - 1
                    x ^= lx
                    lhs ^= tbl[i][c]
                rhs = 0
                y = tb[c]
                while y:
                    ly = y & -y
                    j = ly.bit_length() - 1
                    y ^= ly
                    rhs ^= ta[j]
                if lhs != rhs:
                    raise AssertionError(f"{name}: ring associativity failed at ({a},{b},{c})")


def build_trunc_poly_f2(n: int) -> list[list[int]]:
    return [[(1 << (i + j)) if (i + j < n) else 0 for j in range(n)] for i in range(n)]


def build_trunc_poly_f3(n: int) -> list[list[list[int]]]:
    return [
        [[1 if (i + j == k) else 0 for k in range(n)] for j in range(n)]
        for i in range(n)
    ]


def build_group_f2_table(mul_idx: list[list[int]]) -> list[list[int]]:
    n = len(mul_idx)
    return [[1 << mul_idx[i][j] for j in range(n)] for i in range(n)]


def build_group_f3_table(mul_idx: list[list[int]]) -> list[list[list[int]]]:
    n = len(mul_idx)
    return [
        [[1 if k == mul_idx[i][j] else 0 for k in range(n)] for j in range(n)]
        for i in range(n)
    ]


def build_perm_group(k: int, even_only: bool) -> list[list[int]]:
    def is_even(p: tuple[int, ...]) -> bool:
        inv = 0
        for i in range(k):
            for j in range(i + 1, k):
                if p[i] > p[j]:
                    inv ^= 1
        return inv == 0

    perms = [p for p in sorted(itertools.permutations(range(k))) if (not even_only or is_even(p))]
    idx = {p: i for i, p in enumerate(perms)}
    return [[idx[tuple(p[q[x]] for x in range(k))] for q in perms] for p in perms]


def build_order16_maxclass(r_exp: int, s_exp: int) -> list[list[int]]:
    mul = [[0] * 16 for _ in range(16)]
    for e1 in range(2):
        for i1 in range(8):
            u = e1 * 8 + i1
            for e2 in range(2):
                for i2 in range(8):
                    v = e2 * 8 + i2
                    inew = (
                        (i1 + i2) & 7
                        if e1 == 0
                        else (i1 + r_exp * i2 + (s_exp if e2 else 0)) & 7
                    )
                    mul[u][v] = ((e1 ^ e2) << 3) | inew
    return mul


def build_dic3() -> list[list[int]]:
    elems = [(i, j) for j in range(2) for i in range(6)]
    idx = {e: k for k, e in enumerate(elems)}

    def md(x: tuple[int, int], y: tuple[int, int]) -> tuple[int, int]:
        if x[1] == 0:
            return ((x[0] + y[0]) % 6, y[1])
        return ((x[0] - y[0] + 3) % 6, 0) if y[1] == 1 else ((x[0] - y[0]) % 6, 1)

    return [[idx[md(x, y)] for y in elems] for x in elems]


def build_q8xc2() -> list[list[int]]:
    qt = [
        [(0, 0), (0, 1), (0, 2), (0, 3)],
        [(0, 1), (1, 0), (0, 3), (1, 2)],
        [(0, 2), (1, 3), (1, 0), (0, 1)],
        [(0, 3), (0, 2), (1, 1), (1, 0)],
    ]
    elems = [(c, s, t) for c in range(2) for s in range(2) for t in range(4)]
    idx = {e: k for k, e in enumerate(elems)}
    return [
        [idx[(c1 ^ c2, s1 ^ s2 ^ qt[t1][t2][0], qt[t1][t2][1])] for (c2, s2, t2) in elems]
        for (c1, s1, t1) in elems
    ]


def build_d8xc2() -> list[list[int]]:
    elems = [(c, j, i) for c in range(2) for j in range(2) for i in range(4)]
    idx = {e: k for k, e in enumerate(elems)}
    return [
        [idx[(c1 ^ c2, j1 ^ j2, (i1 + i2) % 4 if j1 == 0 else (i1 - i2) % 4)] for (c2, j2, i2) in elems]
        for (c1, j1, i1) in elems
    ]


def build_d8_pres() -> list[list[int]]:
    def mul(i: int, j: int) -> int:
        a, b = i % 4, i // 4
        c, d = j % 4, j // 4
        na = (a - c) % 4 if b == 1 else (a + c) % 4
        return na + 4 * ((b + d) % 2)

    return [[mul(i, j) for j in range(8)] for i in range(8)]


def build_q8_pres() -> list[list[int]]:
    rep = [(1, 0), (-1, 0), (1, 1), (-1, 1), (1, 2), (-1, 2), (1, 3), (-1, 3)]
    inv = {v: i for i, v in enumerate(rep)}
    cyc = {
        (1, 2): (1, 3),
        (2, 1): (-1, 3),
        (2, 3): (1, 1),
        (3, 2): (-1, 1),
        (3, 1): (1, 2),
        (1, 3): (-1, 2),
    }

    def mul(a: int, b: int) -> int:
        s1, u1 = rep[a]
        s2, u2 = rep[b]
        if u1 == 0:
            res = (s1 * s2, u2)
        elif u2 == 0:
            res = (s1 * s2, u1)
        elif u1 == u2:
            res = (-s1 * s2, 0)
        else:
            cs, cu = cyc[(u1, u2)]
            res = (s1 * s2 * cs, cu)
        return inv[res]

    return [[mul(i, j) for j in range(8)] for i in range(8)]


def build_m2_trunc2_f2() -> list[list[int]]:
    tbl = [[0] * 8 for _ in range(8)]
    for i in range(8):
        deg_a, m1 = i >> 2, i & 3
        r1, c1 = m1 >> 1, m1 & 1
        for j in range(8):
            deg_b, m2 = j >> 2, j & 3
            r2, c2 = m2 >> 1, m2 & 1
            if c1 == r2 and deg_a + deg_b < 2:
                tbl[i][j] = 1 << (((deg_a + deg_b) << 2) | (r1 << 1) | c2)
    return tbl


def build_m2_f4_f2() -> list[list[int]]:
    fm = ((0, 0, 0, 0), (0, 1, 2, 3), (0, 2, 3, 1), (0, 3, 1, 2))

    def mm(x: int, y: int) -> int:
        a0, a1, a2, a3 = x & 3, (x >> 2) & 3, (x >> 4) & 3, (x >> 6) & 3
        b0, b1, b2, b3 = y & 3, (y >> 2) & 3, (y >> 4) & 3, (y >> 6) & 3
        return (
            (fm[a0][b0] ^ fm[a1][b2])
            | ((fm[a0][b1] ^ fm[a1][b3]) << 2)
            | ((fm[a2][b0] ^ fm[a3][b2]) << 4)
            | ((fm[a2][b1] ^ fm[a3][b3]) << 6)
        )

    return [[mm(1 << i, 1 << j) for j in range(8)] for i in range(8)]


def get_target_f2(algebra: str, n: int) -> list[list[int]]:
    m_poly = POLY_F2_RE.match(algebra)
    if m_poly:
        deg = int(m_poly.group(1))
        if deg != n:
            raise AssertionError(f"{algebra}: dim mismatch {n} != {deg}")
        return build_trunc_poly_f2(n)
    if algebra == "F_2[C_2^5]":
        mul = [[a ^ b for b in range(32)] for a in range(32)]
        verify_group_axioms("C_2^5", mul)
        return build_group_f2_table(mul)
    if algebra == "F_2[D_16]":
        mul = build_order16_maxclass(7, 0)
        verify_group_axioms("D_16", mul)
        return build_group_f2_table(mul)
    if algebra == "F_2[Q_16]":
        mul = build_order16_maxclass(7, 4)
        verify_group_axioms("Q_16", mul)
        return build_group_f2_table(mul)
    if algebra == "F_2[SD_16]":
        mul = build_order16_maxclass(3, 0)
        verify_group_axioms("SD_16", mul)
        return build_group_f2_table(mul)
    if algebra == "F_2[A_4]":
        mul = build_perm_group(4, even_only=True)
        verify_group_axioms("A_4", mul)
        return build_group_f2_table(mul)
    if algebra == "F_2[S_4]":
        mul = build_perm_group(4, even_only=False)
        verify_group_axioms("S_4", mul)
        return build_group_f2_table(mul)
    if algebra == "F_2[Dic_3]":
        mul = build_dic3()
        verify_group_axioms("Dic_3", mul)
        return build_group_f2_table(mul)
    if algebra == "F_2[Q_8 x C_2]":
        mul = build_q8xc2()
        verify_group_axioms("Q_8 x C_2", mul)
        return build_group_f2_table(mul)
    if algebra == "F_2[D_8 x C_2]":
        mul = build_d8xc2()
        verify_group_axioms("D_8 x C_2", mul)
        return build_group_f2_table(mul)
    if algebra == "M_2(F_2[x]/(x^2))":
        tbl = build_m2_trunc2_f2()
        verify_f2_table_associative("M_2(F_2[x]/(x^2))", tbl)
        return tbl
    if algebra == "M_2(F_4)":
        tbl = build_m2_f4_f2()
        verify_f2_table_associative("M_2(F_4)", tbl)
        return tbl
    raise ValueError(f"Unknown F_2 algebra: {algebra}")


def get_target_f3(algebra: str, n: int) -> list[list[list[int]]]:
    m_poly = POLY_F3_RE.match(algebra)
    if m_poly:
        deg = int(m_poly.group(1))
        if deg != n:
            raise AssertionError(f"{algebra}: dim mismatch {n} != {deg}")
        return build_trunc_poly_f3(n)
    if algebra == "F_3[A_4]":
        mul = build_perm_group(4, even_only=True)
        verify_group_axioms("A_4", mul)
        return build_group_f3_table(mul)
    if algebra == "F_3[D_8]":
        mul = build_d8_pres()
        verify_group_axioms("D_8", mul)
        return build_group_f3_table(mul)
    if algebra == "F_3[Q_8]":
        mul = build_q8_pres()
        verify_group_axioms("Q_8", mul)
        return build_group_f3_table(mul)
    raise ValueError(f"Unknown F_3 algebra: {algebra}")


# ==============================================================================
# 4. Exact Linear Independence (Column Rank) Over F_2 and F_3
# ==============================================================================

def f2_column_rank(n: int, terms: list[tuple[int, int, int]]) -> int:
    n2 = n * n
    pivots: dict[int, int] = {}
    for u, v, w in terms:
        vw = 0
        tv = v
        while tv:
            lv = tv & -tv
            j = lv.bit_length() - 1
            tv ^= lv
            vw |= w << (j * n)
        vec = 0
        tu = u
        while tu:
            lu = tu & -tu
            i = lu.bit_length() - 1
            tu ^= lu
            vec |= vw << (i * n2)
        while vec:
            msb = vec.bit_length() - 1
            piv = pivots.get(msb)
            if piv is None:
                pivots[msb] = vec
                break
            vec ^= piv
    return len(pivots)


def f3_column_rank(
    n: int, terms: list[tuple[list[int], list[int], list[int]]]
) -> int:
    pivots: dict[int, dict[int, int]] = {}
    for u, v, w in terms:
        nz_i = [(i, u[i]) for i in range(n) if u[i]]
        nz_j = [(j, v[j]) for j in range(n) if v[j]]
        nz_k = [(k, w[k]) for k in range(n) if w[k]]
        vec: dict[int, int] = {}
        for i, ui in nz_i:
            base_i = i * n
            for j, vj in nz_j:
                uv = (ui * vj) % 3
                base_ij = (base_i + j) * n
                for k, wk in nz_k:
                    val = (uv * wk) % 3
                    if val:
                        vec[base_ij + k] = val
        while vec:
            p = min(vec)
            coeff = vec[p]
            if coeff == 2:
                vec = {idx: (val + val) % 3 for idx, val in vec.items()}
            piv = pivots.get(p)
            if piv is None:
                pivots[p] = vec
                break
            for idx, pval in piv.items():
                nv = (vec.get(idx, 0) - pval) % 3
                if nv:
                    vec[idx] = nv
                elif idx in vec:
                    del vec[idx]
    return len(pivots)


# ==============================================================================
# 5. Strict Schema & Exhaustive Bilinear Decomposition Verifiers
# ==============================================================================

def validate_common_schema(wf: pathlib.Path, doc: dict) -> None:
    keys = set(doc.keys())
    if keys != ALLOWED_KEYS:
        raise AssertionError(
            f"{wf.name}: schema key mismatch (extra={sorted(keys - ALLOWED_KEYS)}, "
            f"missing={sorted(ALLOWED_KEYS - keys)})"
        )
    for k in ("id", "algebra", "encoding", "basis_convention"):
        if type(doc[k]) is not str or not doc[k].strip():
            raise AssertionError(f"{wf.name}: field {k!r} must be a non-empty string")
    for k in ("field_q", "dim", "rank"):
        if type(doc[k]) is not int:
            raise AssertionError(f"{wf.name}: field {k!r} must be an integer")
    if type(doc["terms"]) is not list:
        raise AssertionError(f"{wf.name}: field 'terms' must be a list")

    wid = doc["id"]
    if wid != wf.stem:
        raise AssertionError(f"{wf.name}: id {wid!r} does not match filename stem {wf.stem!r}")
    if wid not in EXPECTED_WITNESSES:
        raise AssertionError(f"{wf.name}: unexpected witness id {wid!r}")

    exp_alg, exp_q, exp_n, exp_r = EXPECTED_WITNESSES[wid]
    if (doc["algebra"], doc["field_q"], doc["dim"], doc["rank"]) != (
        exp_alg,
        exp_q,
        exp_n,
        exp_r,
    ):
        raise AssertionError(
            f"{wf.name}: metadata mismatch vs manifest: "
            f"got {(doc['algebra'], doc['field_q'], doc['dim'], doc['rank'])}, "
            f"expected {(exp_alg, exp_q, exp_n, exp_r)}"
        )

    if doc["field_q"] == 2 and doc["encoding"] != "f2_bitmask_triples":
        raise AssertionError(f"{wf.name}: expected encoding 'f2_bitmask_triples'")
    if doc["field_q"] == 3 and doc["encoding"] != "f3_vector_triples":
        raise AssertionError(f"{wf.name}: expected encoding 'f3_vector_triples'")
    if doc["field_q"] not in (2, 3):
        raise AssertionError(f"{wf.name}: unsupported field_q={doc['field_q']}")
    if doc["dim"] < 1 or doc["rank"] < 1 or len(doc["terms"]) != doc["rank"]:
        raise AssertionError(f"{wf.name}: invalid dim/rank/terms count")


def eval_f2_bad(n: int, target: list[list[int]], terms: list[tuple[int, int, int]]) -> int:
    mask = (1 << n) - 1
    acc = [[0] * n for _ in range(n)]
    for u, v, w in terms:
        tu = u
        while tu:
            lu = tu & -tu
            i = lu.bit_length() - 1
            tu ^= lu
            row = acc[i]
            tv = v
            while tv:
                lv = tv & -tv
                j = lv.bit_length() - 1
                tv ^= lv
                row[j] ^= w
    bad = 0
    for i in range(n):
        ti = target[i]
        ai = acc[i]
        for j in range(n):
            bad += ((ai[j] ^ ti[j]) & mask).bit_count()
    return bad


def verify_f2_witness(doc: dict, inject_fault: bool = False) -> dict:
    n = doc["dim"]
    r = doc["rank"]
    mask = (1 << n) - 1
    terms: list[tuple[int, int, int]] = []
    for idx, raw_t in enumerate(doc["terms"]):
        if type(raw_t) is not list or len(raw_t) != 3:
            raise AssertionError(f"{doc['id']}: term {idx} must be a 3-element list")
        u, v, w = raw_t
        if type(u) is not int or type(v) is not int or type(w) is not int:
            raise AssertionError(f"{doc['id']}: non-integer bitmask at term {idx}")
        if u <= 0 or v <= 0 or w <= 0 or ((u | v | w) & ~mask) != 0:
            raise AssertionError(f"{doc['id']}: out-of-range mask at term {idx}")
        terms.append((u, v, w))

    if len(set(terms)) != r:
        raise AssertionError(f"{doc['id']}: duplicate triples detected")

    target = get_target_f2(doc["algebra"], n)
    work_terms = list(terms)
    if inject_fault:
        u0, v0, w0 = work_terms[0]
        work_terms[0] = (u0, v0, w0 ^ 1)

    bad = eval_f2_bad(n, target, work_terms)
    if bad != 0:
        return {"id": doc["id"], "ok": False, "bad": bad, "coords": n * n * n, "rank": r}

    col_rank = f2_column_rank(n, work_terms)
    if col_rank != r:
        raise AssertionError(f"{doc['id']}: column rank {col_rank} != {r}")

    del_errs = [u.bit_count() * v.bit_count() * w.bit_count() for u, v, w in work_terms]
    min_del = min(del_errs)
    max_del = max(del_errs)
    min_idx = del_errs.index(min_del)
    direct_del_min = eval_f2_bad(n, target, work_terms[:min_idx] + work_terms[min_idx + 1 :])
    direct_del_0 = eval_f2_bad(n, target, work_terms[1:])
    if direct_del_min != min_del or direct_del_0 != del_errs[0] or min_del < 1:
        raise AssertionError(f"{doc['id']}: deletion check failed ({direct_del_min} vs {min_del})")

    u0, v0, w0 = work_terms[0]
    mut_err = eval_f2_bad(n, target, [(u0, v0, w0 ^ 1)] + work_terms[1:])
    if mut_err < 1:
        raise AssertionError(f"{doc['id']}: 1-bit mutation not detected")

    return {
        "id": doc["id"],
        "algebra": doc["algebra"],
        "ok": True,
        "q": 2,
        "dim": n,
        "coords": n * n * n,
        "rank": r,
        "col_rank": col_rank,
        "bad": bad,
        "min_del_err": min_del,
        "max_del_err": max_del,
        "mut_err": mut_err,
    }


def eval_f3_bad(
    n: int,
    target: list[list[list[int]]],
    terms: list[tuple[list[int], list[int], list[int]]],
) -> int:
    acc = [[[0] * n for _ in range(n)] for _ in range(n)]
    for u, v, w in terms:
        nz_i = [(i, u[i]) for i in range(n) if u[i]]
        nz_j = [(j, v[j]) for j in range(n) if v[j]]
        nz_k = [(k, w[k]) for k in range(n) if w[k]]
        for i, ui in nz_i:
            ai = acc[i]
            for j, vj in nz_j:
                uv = (ui * vj) % 3
                row = ai[j]
                for k, wk in nz_k:
                    row[k] = (row[k] + uv * wk) % 3
    bad = 0
    for i in range(n):
        for j in range(n):
            ti = target[i][j]
            ai = acc[i][j]
            for k in range(n):
                if ai[k] != ti[k]:
                    bad += 1
    return bad


def verify_f3_witness(doc: dict, inject_fault: bool = False) -> dict:
    n = doc["dim"]
    r = doc["rank"]
    terms: list[tuple[list[int], list[int], list[int]]] = []
    seen: set[tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...]]] = set()
    for idx, raw_t in enumerate(doc["terms"]):
        if type(raw_t) is not list or len(raw_t) != 3:
            raise AssertionError(f"{doc['id']}: term {idx} must be a 3-element list")
        vecs: list[list[int]] = []
        for f_idx, vec in enumerate(raw_t):
            if type(vec) is not list or len(vec) != n:
                raise AssertionError(f"{doc['id']}: term {idx} factor {f_idx} length != {n}")
            for c_idx, val in enumerate(vec):
                if type(val) is not int or val < 0 or val > 2:
                    raise AssertionError(
                        f"{doc['id']}: term {idx} factor {f_idx} entry {c_idx} not in {{0,1,2}}"
                    )
            if not any(vec):
                raise AssertionError(f"{doc['id']}: term {idx} factor {f_idx} is all-zero")
            vecs.append(list(vec))
        triple_key = (tuple(vecs[0]), tuple(vecs[1]), tuple(vecs[2]))
        if triple_key in seen:
            raise AssertionError(f"{doc['id']}: duplicate triple at term {idx}")
        seen.add(triple_key)
        terms.append((vecs[0], vecs[1], vecs[2]))

    target = get_target_f3(doc["algebra"], n)
    work_terms = [(u[:], v[:], w[:]) for u, v, w in terms]
    if inject_fault:
        work_terms[0][2][0] = (work_terms[0][2][0] + 1) % 3

    bad = eval_f3_bad(n, target, work_terms)
    if bad != 0:
        return {"id": doc["id"], "ok": False, "bad": bad, "coords": n * n * n, "rank": r}

    col_rank = f3_column_rank(n, work_terms)
    if col_rank != r:
        raise AssertionError(f"{doc['id']}: column rank {col_rank} != {r}")

    del_errs = [
        sum(1 for x in u if x) * sum(1 for x in v if x) * sum(1 for x in w if x)
        for u, v, w in work_terms
    ]
    min_del = min(del_errs)
    max_del = max(del_errs)
    min_idx = del_errs.index(min_del)
    direct_del_min = eval_f3_bad(n, target, work_terms[:min_idx] + work_terms[min_idx + 1 :])
    direct_del_0 = eval_f3_bad(n, target, work_terms[1:])
    if direct_del_min != min_del or direct_del_0 != del_errs[0] or min_del < 1:
        raise AssertionError(f"{doc['id']}: F_3 deletion check failed ({direct_del_min} vs {min_del})")

    mut_terms = [(u[:], v[:], w[:]) for u, v, w in work_terms]
    mut_terms[0][2][0] = (mut_terms[0][2][0] + 1) % 3
    mut_err = eval_f3_bad(n, target, mut_terms)
    if mut_err < 1:
        raise AssertionError(f"{doc['id']}: 1-trit mutation not detected")

    return {
        "id": doc["id"],
        "algebra": doc["algebra"],
        "ok": True,
        "q": 3,
        "dim": n,
        "coords": n * n * n,
        "rank": r,
        "col_rank": col_rank,
        "bad": bad,
        "min_del_err": min_del,
        "max_del_err": max_del,
        "mut_err": mut_err,
    }


# ==============================================================================
# 6. Main Entrypoint
# ==============================================================================

def main() -> int:
    t0_ns = time.monotonic_ns()
    force_fail = "--force-fail" in sys.argv[1:]

    float_ops = check_zero_float_ast(pathlib.Path(__file__).resolve())
    if float_ops != 0:
        print(f"[FAIL] Static AST FloatOps={float_ops} != 0")
        return 1

    witness_dir = PACK_ROOT.joinpath("witnesses")
    witness_files = sorted(witness_dir.glob("*.json"))
    if not witness_files:
        print("[FAIL] No witness JSON files found under witnesses/")
        return 1

    if force_fail:
        print("[FORCE-FAIL MODE] Running intentional 1-bit / 1-trit / rank-dependence traps...")
        f2_doc = load_json_no_duplicate_keys(witness_dir.joinpath("f2_T10_R30.json"))
        f3_doc = load_json_no_duplicate_keys(witness_dir.joinpath("f3_T06_R13.json"))
        res_f2 = verify_f2_witness(f2_doc, inject_fault=True)
        res_f3 = verify_f3_witness(f3_doc, inject_fault=True)
        f2_caught = (not res_f2["ok"]) and (res_f2["bad"] > 0)
        f3_caught = (not res_f3["ok"]) and (res_f3["bad"] > 0)

        dup_terms = [(int(u), int(v), int(w)) for u, v, w in f2_doc["terms"]]
        dup_terms.append(dup_terms[0])
        dep_rank = f2_column_rank(f2_doc["dim"], dup_terms)
        dep_caught = dep_rank < len(dup_terms)

        print(f"  [TRAP 1 - F_2 1-bit tamper] target={res_f2['id']}, BAD={res_f2['bad']} -> caught={f2_caught}")
        print(f"  [TRAP 2 - F_3 1-trit tamper] target={res_f3['id']}, BAD={res_f3['bad']} -> caught={f3_caught}")
        print(
            f"  [TRAP 3 - Linear dependence] terms={len(dup_terms)}, col_rank={dep_rank} -> caught={dep_caught}"
        )
        if f2_caught and f3_caught and dep_caught:
            print("[FORCE-FAIL PASS] All mathematical negative controls caught cleanly -> EXIT=1")
            return 1
        print("[FORCE-FAIL ERROR] A mathematical negative control failed to trigger!")
        return 2

    hashed_count = verify_sha256sums(PACK_ROOT)

    seen_ids: set[str] = set()
    total_coords = 0
    total_terms = 0
    f2_count = 0
    f3_count = 0

    for wf in witness_files:
        doc = load_json_no_duplicate_keys(wf)
        validate_common_schema(wf, doc)
        wid = doc["id"]
        if wid in seen_ids:
            raise AssertionError(f"Duplicate witness id: {wid}")
        seen_ids.add(wid)

        if doc["field_q"] == 2:
            res = verify_f2_witness(doc)
            f2_count += 1
        else:
            res = verify_f3_witness(doc)
            f3_count += 1

        if not res["ok"]:
            print(f"[FAIL] {res['id']}: BAD={res['bad']}/{res['coords']}")
            return 1

        total_coords += res["coords"]
        total_terms += res["rank"]
        print(
            f"  [PASS] {res['id']:18s} | {res['algebra']:18s} | q={res['q']} n={res['dim']:2d} "
            f"| R={res['rank']:3d} | col_rank={res['col_rank']:3d} "
            f"| BAD=0/{res['coords']:<6d} | del=[{res['min_del_err']}..{res['max_del_err']}] | mut={res['mut_err']}"
        )

    if seen_ids != set(EXPECTED_WITNESSES.keys()):
        raise AssertionError("Verified witness set does not match expected 31 witnesses")

    elapsed_ms = (time.monotonic_ns() - t0_ns) // 1_000_000
    print("-" * 102)
    print(
        f"[WITNESSES] PASS | count={len(seen_ids)} (F_2={f2_count}, F_3={f3_count}) | "
        f"total_terms={total_terms} | total_coords={total_coords} | ALL_COL_RANK_FULL=True | TOTAL_BAD=0"
    )
    print(f"[SHA256SUMS] PASS | verified_files={hashed_count}")
    print(f"[FINAL] PASS | FloatOps={float_ops} | elapsed_ms={elapsed_ms} | EXIT=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
