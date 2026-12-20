#!/usr/bin/env python3
"""
Generate initial seed corpora for Eidolon (Paper Section 4.2: Seed Corpus Management).

Binary seed layout consumed by Eidolon:
  - Integer schemes (BFV, BGV, TFHE-int):
      <uint64 x> <uint32 coeff_count> <int32 coeff[0]> ... <int32 coeff[count-1]>
      representing polynomial: coeff[0]*x^(n-1) + coeff[1]*x^(n-2) + ... + coeff[n-1]
  - Real schemes (CKKS):
      <double x> <uint32 coeff_count> <double coeff[0]> ... <double coeff[count-1]>
  - Boolean logic scheme (OpenFHE TFHE):
      <int32 max_depth>  (1..4)
"""

import os
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent

INTEGER_SEEDS = [
    # (name, x, coeffs) - derived from FHE library examples + paper examples
    ("seed_linear_2x_plus_1", 3, [2, 1]),
    ("seed_quad_x2_plus_1", 2, [1, 0, 1]),          # note: coeffs > 0 filter in driver; use >=1 below
    ("seed_quad_x2_2x_1", 2, [1, 2, 1]),            # (x + 1)^2
    ("seed_quad_3x2_2x_5", 4, [3, 2, 5]),
    ("seed_cubic_4x3_4x2_4x_4", 2, [4, 4, 4, 4]),   # Fig. 1 example: 4(x^2 + 1)(x + 1) = 4x^3+4x^2+4x+4
    ("seed_cubic_x3_x2_x_1", 5, [1, 1, 1, 1]),
    ("seed_cubic_31x2_32x_1", 1, [31, 32, 1]),      # Bug Study 1 expression structure
    ("seed_deg4_balanced", 2, [2, 3, 1, 4, 2]),
    ("seed_small_x_large_c", 1, [17, 29, 13]),
    ("seed_zero_x", 0, [5, 7, 11]),
]

REAL_SEEDS = [
    ("seed_ckks_linear", 1.5, [2.0, 1.0]),
    ("seed_ckks_quad_perfect_sq", 2.0, [1.0, 2.0, 1.0]),
    ("seed_ckks_quad_bugstudy1", 1.0, [31.0, 32.0, 1.0]),
    ("seed_ckks_cubic_fig1", 2.0, [4.0, 4.0, 4.0, 4.0]),
    ("seed_ckks_negative_x", -3.25, [1.5, -2.0, 0.5]),
    ("seed_ckks_small_frac", 0.125, [0.5, 0.25, 1.0, 0.75]),
    ("seed_ckks_medium", 5.5, [3.14, 1.41, 2.71]),
    ("seed_ckks_zero_x", 0.0, [1.0, 2.0, 3.0]),
]

BOOLEAN_SEEDS = [
    ("seed_bool_depth_1", 1),
    ("seed_bool_depth_2", 2),
    ("seed_bool_depth_3", 3),
    ("seed_bool_depth_4", 4),
]


def main() -> None:
    int_dir = ROOT / "integer"
    real_dir = ROOT / "real"
    bool_dir = ROOT / "boolean"
    for d in (int_dir, real_dir, bool_dir):
        d.mkdir(parents=True, exist_ok=True)

    for name, x, coeffs in INTEGER_SEEDS:
        # Ensure positive coeffs for integer driver filter (c > 0)
        safe_coeffs = [max(1, int(c)) for c in coeffs]
        payload = struct.pack("<QI", int(x) & 0xFFFFFFFFFFFFFFFF, len(safe_coeffs))
        payload += struct.pack(f"<{len(safe_coeffs)}i", *safe_coeffs)
        (int_dir / f"{name}.bin").write_bytes(payload)

    for name, x, coeffs in REAL_SEEDS:
        payload = struct.pack("<dI", float(x), len(coeffs))
        payload += struct.pack(f"<{len(coeffs)}d", *[float(c) for c in coeffs])
        (real_dir / f"{name}.bin").write_bytes(payload)

    for name, depth in BOOLEAN_SEEDS:
        payload = struct.pack("<i", int(depth))
        (bool_dir / f"{name}.bin").write_bytes(payload)

    print(
        f"Generated seeds in {ROOT}: "
        f"{len(INTEGER_SEEDS)} integer, {len(REAL_SEEDS)} real, {len(BOOLEAN_SEEDS)} boolean."
    )


if __name__ == "__main__":
    main()
