#!/usr/bin/env python3
"""
Section 7 Ablation Studies (Tables 7, 8, and 9):
  - Table 7: tau_low threshold sensitivity (3%, 5%, 10%) on SEAL BFV
  - Table 8: Mutator ablation (default, only_high_noise, only_low_noise, noise_aware) on OpenFHE BFV
  - Table 9: Seed corpus ablation (Eidolon with seeds vs Eidolon-NoSeed without initial seeds)
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "build" / "Eidolon"
SEEDS_INT = ROOT / "seeds" / "integer"
COV_RE = re.compile(r"#(\d+)\s+\S+\s+cov:\s+(\d+)\s+ft:\s+(\d+)")


def run_case(lib: str, mode: str, mutator: str, tau_low: float, use_seeds: bool, seconds: int) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"eidolon_ablation_{lib}_{mutator}_") as tmp:
        corpus_dir = Path(tmp) / "corpus"
        corpus_dir.mkdir()
        if use_seeds and SEEDS_INT.is_dir():
            for f in SEEDS_INT.glob("*.bin"):
                shutil.copy2(f, corpus_dir / f.name)
        stats_file = Path(tmp) / "stats.json"

        env = os.environ.copy()
        env["FUZZ_LIB"] = lib
        env["FUZZ_MODE"] = mode
        env["EIDOLON_MUTATOR"] = mutator
        env["TAU_LOW_RATIO"] = str(tau_low)
        env["EIDOLON_STATS_FILE"] = str(stats_file)
        env["ASAN_OPTIONS"] = "detect_leaks=0"

        proc = subprocess.run(
            [str(BINARY), str(corpus_dir), f"-max_total_time={seconds}", "-print_final_stats=0"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=max(60, seconds + 60),
        )
        max_cov = 0
        max_ft = 0
        for line in proc.stderr.splitlines():
            m = COV_RE.search(line)
            if m:
                max_cov = max(max_cov, int(m.group(2)))
                max_ft = max(max_ft, int(m.group(3)))

        stats = json.loads(stats_file.read_text()) if stats_file.is_file() else {}
        return {
            "library": lib,
            "mode": mode,
            "mutator": mutator,
            "tau_low_ratio": tau_low,
            "use_seeds": use_seeds,
            "duration_sec": seconds,
            "sic": stats.get("sic", 0),
            "vic": stats.get("vic", 0),
            "valid_ratio_pct": stats.get("valid_ratio_pct", 0.0),
            "final_cov": max_cov,
            "final_ft": max_ft,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Eidolon Section 7 ablation studies")
    parser.add_argument("--seconds", type=int, default=8, help="Duration per ablation trial (paper full: 43200 / 86400)")
    parser.add_argument("--workers", type=int, default=4, help="Parallel worker count")
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "runs" / "ablations.json")
    args = parser.parse_args()

    if not BINARY.is_file():
        raise SystemExit(f"Eidolon binary not found at {BINARY}. Run scripts/build_eidolon.sh first.")

    jobs = [
        ("table7", "3%", "SEAL", "BFV", "noise_aware", 0.03, True),
        ("table7", "5%", "SEAL", "BFV", "noise_aware", 0.05, True),
        ("table7", "10%", "SEAL", "BFV", "noise_aware", 0.10, True),
        ("table8", "Default", "OpenFHE", "BFV", "default", 0.10, True),
        ("table8", "Only High-Noise", "OpenFHE", "BFV", "only_high_noise", 0.10, True),
        ("table8", "Only Low-Noise", "OpenFHE", "BFV", "only_low_noise", 0.10, True),
        ("table8", "Eidolon", "OpenFHE", "BFV", "noise_aware", 0.10, True),
        ("table9", "Eidolon-NoSeed", "OpenFHE", "BFV", "noise_aware", 0.10, False),
        ("table9", "Eidolon", "OpenFHE", "BFV", "noise_aware", 0.10, True),
    ]
    buckets = {"table7": {}, "table8": {}, "table9": {}}

    def _run(j):
        grp, label, lib, mode, mut, tau, seeds = j
        res = run_case(lib, mode, mut, tau, seeds, args.seconds)
        return grp, label, res

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        for fut in as_completed([pool.submit(_run, j) for j in jobs]):
            grp, label, res = fut.result()
            buckets[grp][label] = res
            print(
                f"[{grp}] {label:16s} -> VIC/SIC={res['vic']}/{res['sic']} "
                f"({res['valid_ratio_pct']:.1f}%), ft={res['final_ft']:,}",
                flush=True,
            )

    table7, table8, table9 = buckets["table7"], buckets["table8"], buckets["table9"]

    payload = {
        "section": "Section 7 Ablations",
        "seconds_per_trial": args.seconds,
        "table7_tau_low_seal_bfv": table7,
        "table8_mutator_ablation_openfhe_bfv": table8,
        "table9_seed_corpus_ablation": table9,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2))
    print(f"Saved ablation results to {args.out}")


if __name__ == "__main__":
    main()
