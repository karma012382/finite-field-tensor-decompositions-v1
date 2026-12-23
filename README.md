# Explicit Bilinear Tensor Decompositions over $\mathbb{F}_2$ and $\mathbb{F}_3$ (v1.3)

Self-contained collection of **30 explicit `(U, V, W)` bilinear decompositions** (159,661 total tensor coordinates, 1,551 total rank-1 terms) for truncated polynomial rings, modular finite group algebras, and matrix rings over $\mathbb{F}_2$ and $\mathbb{F}_3$.

Every witness is verified directly across all $n^3$ coordinates using pure Python 3 standard-library integer arithmetic (`FloatOps = 0`), along with exact finite-field column-rank verification (linear independence of all listed rank-1 tensors), single-term deletion checks, single-coordinate fault detection, and `SHA256SUMS.txt` digest verification.

---

## Independent Verification

```bash
# Exhaustive mathematical, schema, column-rank, and SHA-256 verification -> EXIT=0
python3 -I -B -X utf8 -W error verify_witnesses.py

# Negative control (intentional 1-bit F_2 tamper, 1-trit F_3 tamper, and linear dependence) -> EXIT=1
python3 -I -B -X utf8 -W error verify_witnesses.py --force-fail
```

No third-party packages are required. Verification runtime depends on local hardware and Python version.

---

## Scope and Exactness Separation

- **Explicit upper bounds:** Every bundled JSON file certifies an **explicit bilinear decomposition upper bound** $R_{\mathbb{F}_q}(\mathcal{A}) \le R$ verified across all $n^3$ basis product coordinates.
- **Column rank vs. global optimality:** `verify_witnesses.py` verifies that the $R$ simple tensors $u_t \otimes v_t \otimes w_t \in \mathbb{F}_q^{n^3}$ are linearly independent over $\mathbb{F}_q$ (`col_rank == R`) and that deleting any single term introduces at least one coordinate error. Linear independence certifies that no proper subset of the listed terms can be recombined to recover the tensor; it does **not** prove global optimality over arbitrary decompositions.
- **Exact rank entries:** Among the 30 algebras in this collection, exact tensor rank is noted separately only for:
  - $\mathbb{F}_3[X]/(X^6)$: exact rank $R = 13$.
  - $\mathbb{F}_3[D_8]$: exact rank $R = 11$.
  - $\mathbb{F}_3[Q_8]$: exact rank $R = 11$.
- All other 27 entries are presented strictly as explicit bilinear decomposition upper bounds.

---

## Witness Summary (30 JSON Files, `BAD = 0`)

### 1. Binary Truncated Polynomial Rings $\mathbb{F}_2[X]/(X^n)$ (13 Witnesses)

Comparison values are taken from Pokhriyal ([arXiv:2612.34217](https://arxiv.org/pdf/2612.34217#page=2), Table I) as of December 2026. Exactly **four** entries ($n = 16, 19, 20, 21$) achieve a strict $-1$ term improvement; $n = 22, 23, 24$ (along with $n = 10, 12, 13, 15, 17, 18$) match existing published values as independent explicit witnesses.

| Witness ID | Algebra | Dim $n$ | Terms $R$ | Published Ref. | Comparison | Coords ($n^3$) |
| :--- | :--- | :---: | :---: | :---: | :--- | ---: |
| `f2_T10_R30` | $\mathbb{F}_2[X]/(X^{10})$ | 10 | **30** | 30 | Tie (independent explicit witness) | 1,000 |
| `f2_T12_R38` | $\mathbb{F}_2[X]/(X^{12})$ | 12 | **38** | 38 | Tie (independent explicit witness) | 1,728 |
| `f2_T13_R43` | $\mathbb{F}_2[X]/(X^{13})$ | 13 | **43** | 43 | Tie (independent explicit witness) | 2,197 |
| `f2_T15_R51` | $\mathbb{F}_2[X]/(X^{15})$ | 15 | **51** | 51 | Tie (independent explicit witness) | 3,375 |
| `f2_T16_R56` | $\mathbb{F}_2[X]/(X^{16})$ | 16 | **56** | 57 | **Strict improvement ($-1$)** | 4,096 |
| `f2_T17_R61` | $\mathbb{F}_2[X]/(X^{17})$ | 17 | **61** | 61 | Tie (independent explicit witness) | 4,913 |
| `f2_T18_R65` | $\mathbb{F}_2[X]/(X^{18})$ | 18 | **65** | 65 | Tie (independent explicit witness) | 5,832 |
| `f2_T19_R69` | $\mathbb{F}_2[X]/(X^{19})$ | 19 | **69** | 70 | **Strict improvement ($-1$)** | 6,859 |
| `f2_T20_R74` | $\mathbb{F}_2[X]/(X^{20})$ | 20 | **74** | 75 | **Strict improvement ($-1$)** | 8,000 |
| `f2_T21_R79` | $\mathbb{F}_2[X]/(X^{21})$ | 21 | **79** | 80 | **Strict improvement ($-1$)** | 9,261 |
| `f2_T22_R84` | $\mathbb{F}_2[X]/(X^{22})$ | 22 | **84** | 84 | Tie (independent explicit witness) | 10,648 |
| `f2_T23_R89` | $\mathbb{F}_2[X]/(X^{23})$ | 23 | **89** | 89 | Tie (independent explicit witness) | 12,167 |
| `f2_T24_R94` | $\mathbb{F}_2[X]/(X^{24})$ | 24 | **94** | 94 | Tie (independent explicit witness) | 13,824 |

### 2. Ternary Truncated Polynomial Rings $\mathbb{F}_3[X]/(X^n)$ (3 Witnesses)

Comparison values are taken from the public ternary witness and correction record ([wcgbg/tensor-rank-lower-bound#2](https://github.com/wcgbg/tensor-rank-lower-bound/issues/2)) as of December 2026.

| Witness ID | Algebra | Dim $n$ | Terms $R$ | Published Ref. | Comparison / Exactness | Coords ($n^3$) |
| :--- | :--- | :---: | :---: | :---: | :--- | ---: |
| `f3_T06_R13` | $\mathbb{F}_3[X]/(X^6)$ | 6 | **13** | 13 | Exact rank ($R = 13$) | 216 |
| `f3_T08_R19` | $\mathbb{F}_3[X]/(X^8)$ | 8 | **19** | 19 | Tie (independent explicit witness) | 512 |
| `f3_T09_R23` | $\mathbb{F}_3[X]/(X^9)$ | 9 | **23** | 23 | Tie (independent explicit witness) | 729 |

### 3. Modular Finite Group Algebras & Matrix Rings (14 Witnesses)

All entries below provide explicit bilinear decomposition upper bounds verified across all $n^3$ coordinates in the stated algebra basis.

| Witness ID | Algebra | Field | Dim $n$ | Terms $R$ | Coords ($n^3$) | Classification |
| :--- | :--- | :---: | :---: | :---: | ---: | :--- |
| `f2_A4_R31` | $\mathbb{F}_2[A_4]$ | $\mathbb{F}_2$ | 12 | **31** | 1,728 | Explicit upper bound |
| `f2_C2_5_R138` | $\mathbb{F}_2[C_2^5]$ | $\mathbb{F}_2$ | 32 | **138** | 32,768 | Explicit upper bound |
| `f2_D16_R58` | $\mathbb{F}_2[D_{16}]$ | $\mathbb{F}_2$ | 16 | **58** | 4,096 | Explicit upper bound |
| `f2_D8xC2_R60` | $\mathbb{F}_2[D_8 \times C_2]$ | $\mathbb{F}_2$ | 16 | **60** | 4,096 | Explicit upper bound |
| `f2_Dic3_R29` | $\mathbb{F}_2[\mathrm{Dic}_3]$ | $\mathbb{F}_2$ | 12 | **29** | 1,728 | Explicit upper bound |
| `f2_M2_F4_R21` | $M_2(\mathbb{F}_4)$ | $\mathbb{F}_2$ | 8 | **21** | 512 | Explicit upper bound |
| `f2_M2_trunc2_R20` | $M_2(\mathbb{F}_2[x]/(x^2))$ | $\mathbb{F}_2$ | 8 | **20** | 512 | Explicit upper bound |
| `f2_Q16_R59` | $\mathbb{F}_2[Q_{16}]$ | $\mathbb{F}_2$ | 16 | **59** | 4,096 | Explicit upper bound |
| `f2_Q8xC2_R59` | $\mathbb{F}_2[Q_8 \times C_2]$ | $\mathbb{F}_2$ | 16 | **59** | 4,096 | Explicit upper bound |
| `f2_S4_R77` | $\mathbb{F}_2[S_4]$ | $\mathbb{F}_2$ | 24 | **77** | 13,824 | Explicit upper bound |
| `f2_SD16_R61` | $\mathbb{F}_2[SD_{16}]$ | $\mathbb{F}_2$ | 16 | **61** | 4,096 | Explicit upper bound |
| `f3_A4_R28` | $\mathbb{F}_3[A_4]$ | $\mathbb{F}_3$ | 12 | **28** | 1,728 | Explicit upper bound |
| `f3_D8_R11` | $\mathbb{F}_3[D_8]$ | $\mathbb{F}_3$ | 8 | **11** | 512 | Exact rank ($R = 11$) |
| `f3_Q8_R11` | $\mathbb{F}_3[Q_8]$ | $\mathbb{F}_3$ | 8 | **11** | 512 | Exact rank ($R = 11$) |

---

## Witness JSON Schema

Every file under `witnesses/*.json` contains exactly eight fields:

- `id`: witness identifier matching the filename stem.
- `algebra`: algebraic structure name.
- `field_q`: base field order (`2` or `3`).
- `dim`: algebra dimension $n$ over $\mathbb{F}_q$.
- `rank`: number of rank-1 terms $R$ in `terms`.
- `encoding`: `"f2_bitmask_triples"` for $q = 2$ or `"f3_vector_triples"` for $q = 3$.
- `basis_convention`: exact basis indexing and multiplication convention used to reconstruct the $n \times n \times n$ structure tensor.
- `terms`: list of $R$ triples `[u, v, w]`:
  - **Over $\mathbb{F}_2$ (`f2_bitmask_triples`):** each `u`, `v`, `w` is an integer in $[1, 2^n - 1]$ where bit $i$ is the coefficient of basis element $e_i$, satisfying
    $$\bigoplus_{t=1}^{R} \bigl(\langle u_t, a \rangle \cdot \langle v_t, b \rangle\bigr)\, w_t = a \cdot b \pmod{2}.$$
  - **Over $\mathbb{F}_3$ (`f3_vector_triples`):** each `u`, `v`, `w` is a length-$n$ list of integers in $\{0, 1, 2\}$, satisfying
    $$\sum_{t=1}^{R} \bigl(\langle u_t, a \rangle \cdot \langle v_t, b \rangle\bigr)\, w_t \equiv a \cdot b \pmod{3}.$$

---

## Package Contents

- `README.md` — summary tables, scope separation, and schema documentation.
- `verify_witnesses.py` — standalone zero-float mathematical, schema, column-rank, and SHA-256 verifier.
- `LICENSE` — Creative Commons Attribution 4.0 International (CC BY 4.0).
- `.zenodo.json` — archive metadata for the Zenodo record.
- `SHA256SUMS.txt` — SHA-256 digests for `README.md`, `LICENSE`, `.zenodo.json`, `verify_witnesses.py`, and all 30 files in `witnesses/*.json`.
- `witnesses/*.json` — 30 explicit bilinear decomposition witnesses.

---

## License

Copyright (c) 2026 KΛRMA. Released under [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/); see [`LICENSE`](LICENSE). You may share and adapt the material for any purpose with appropriate credit. To cite this collection, use [doi:10.5281/zenodo.25573159](https://doi.org/10.5281/zenodo.25573159), which always resolves to the latest version.
