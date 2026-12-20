#!/usr/bin/env python3
"""
RQ2 Valid Input Generation Benchmark (Paper Section 6.2, Table 4 & Table 5).

Executes the real Eidolon binary across OpenFHE, SEAL, and HElib comparing:
  - random      (VIC-Random)
  - coverage    (VIC-Coverage)
  - noise_aware (VIC-NoiseAware, full Eidolon)

Records live SIC and VIC counts written by FeedbackContext via EIDOLON_STATS_FILE.
"""

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "build" / "Eidolon"
SEEDS_INT = ROOT / "seeds" / "integer"

DEFAULT_TARGETS = [
    ("OpenFHE", "BFV"),
    ("SEAL", "BFV"),
    ("HELib", "BGV"),
]
STRATEGIES = ["random", "coverage", "noise_aware"]


def run_one(lib: str, mode: str, mutator: str, sic_limit: int, max_seconds: int) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"eidolon_rq2_{lib}_{mutator}_") as tmp:
        corpus_dir = Path(tmp) / "corpus"
        corpus_dir.mkdir()
        if SEEDS_INT.is_dir():
            for f in SEEDS_INT.glob("*.bin"):
                shutil.copy2(f, corpus_dir / f.name)
        stats_file = Path(tmp) / "stats.json"

        env = os.environ.copy()
        env["FUZZ_LIB"] = lib
        env["FUZZ_MODE"] = mode
        env["EIDOLON_MUTATOR"] = mutator
        env["SIC_LIMIT"] = str(sic_limit)
        env["EIDOLON_STATS_FILE"] = str(stats_file)
        env["ASAN_OPTIONS"] = "detect_leaks=0"

        cmd = [
            str(BINARY),
            str(corpus_dir),
            f"-max_total_time={max_seconds}",
            "-print_final_stats=0",
        ]
        proc = subprocess.run(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=max(60, max_seconds + 60),
        )
        if stats_file.is_file():
            stats = json.loads(stats_file.read_text())
        else:
            stats = {
                "library": lib,
                "mode": mode,
                "mutator": mutator,
                "sic": 0,
                "vic": 0,
                "valid_ratio_pct": 0.0,
                "error": f"Stats file not produced (rc={proc.returncode})",
            }
        stats["returncode"] = proc.returncode
        return stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Eidolon RQ2 valid input generation experiment")
    parser.add_argument("--sic-limit", type=int, default=40, help="SIC target per strategy (paper full: 10000)")
    parser.add_argument("--max-seconds", type=int, default=20, help="Safety time cap per run")
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "runs" / "rq2_valid_inputs.json")
    args = parser.parse_args()

    if not BINARY.is_file():
        raise SystemExit(f"Eidolon binary not found at {BINARY}. Run scripts/build_eidolon.sh first.")

    results = {}
    for lib, mode in DEFAULT_TARGETS:
        lib_key = "HElib" if lib == "HELib" else lib
        results[lib_key] = {}
        for mut in STRATEGIES:
            print(f"[RQ2] Running {lib}/{mode} mutator={mut} (SIC_LIMIT={args.sic_limit}, cap={args.max_seconds}s)...")
            stats = run_one(lib, mode, mut, args.sic_limit, args.max_seconds)
            results[lib_key][mut] = stats
            print(
                f"      -> SIC={stats.get('sic')}, VIC={stats.get('vic')} "
                f"({stats.get('valid_ratio_pct', 0.0):.2f}%)"
            )

    payload = {
        "rq": "RQ2",
        "sic_limit": args.sic_limit,
        "max_seconds": args.max_seconds,
        "results": results,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2))
    print(f"Saved RQ2 results to {args.out}")


if __name__ == "__main__":
    main()
