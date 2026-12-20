#!/usr/bin/env python3
"""
RQ3 Code Coverage Evaluation (Paper Section 6.3, Table 6 & Figure 9).

Runs real Eidolon across all 9 library-scheme combinations from Figure 9:
  - OpenFHE: BFV, BGV, CKKS, TFHE
  - SEAL:    BFV, BGV, CKKS
  - HElib:   BGV, CKKS

Captures LibFuzzer's real `cov:` and `ft:` coverage metrics over elapsed time
and exports per-target CSV timelines + summary JSON.
"""

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "build" / "Eidolon"

FIG9_TARGETS = [
    ("OpenFHE", "BFV", "integer"),
    ("OpenFHE", "BGV", "integer"),
    ("OpenFHE", "CKKS", "real"),
    ("OpenFHE", "TFHE", "boolean"),
    ("SEAL", "BFV", "integer"),
    ("SEAL", "BGV", "integer"),
    ("SEAL", "CKKS", "real"),
    ("HELib", "BGV", "integer"),
    ("HELib", "CKKS", "real"),
]

COV_RE = re.compile(r"#(\d+)\s+\S+\s+cov:\s+(\d+)\s+ft:\s+(\d+)\s+corp:\s+(\d+)")


def run_coverage_target(lib: str, mode: str, seed_kind: str, seconds: int, csv_path: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"eidolon_rq3_{lib}_{mode}_") as tmp:
        corpus_dir = Path(tmp) / "corpus"
        corpus_dir.mkdir()
        seed_src = ROOT / "seeds" / seed_kind
        if seed_src.is_dir():
            for f in seed_src.glob("*.bin"):
                shutil.copy2(f, corpus_dir / f.name)
        stats_file = Path(tmp) / "stats.json"

        env = os.environ.copy()
        env["FUZZ_LIB"] = lib
        env["FUZZ_MODE"] = mode
        env["EIDOLON_MUTATOR"] = "noise_aware"
        env["EIDOLON_STATS_FILE"] = str(stats_file)
        env["ASAN_OPTIONS"] = "detect_leaks=0"

        cmd = [
            str(BINARY),
            str(corpus_dir),
            f"-max_total_time={seconds}",
            "-print_final_stats=0",
        ]

        t0 = time.monotonic()
        proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

        samples = []
        max_cov = 0
        max_ft = 0
        assert proc.stderr is not None
        for line in proc.stderr:
            m = COV_RE.search(line)
            if m:
                elapsed = round(time.monotonic() - t0, 2)
                runs = int(m.group(1))
                cov = int(m.group(2))
                ft = int(m.group(3))
                corp = int(m.group(4))
                max_cov = max(max_cov, cov)
                max_ft = max(max_ft, ft)
                samples.append((elapsed, runs, cov, ft, corp))

        proc.wait(timeout=max(60, seconds + 60))

        csv_path.parent.mkdir(parents=True, exist_ok=True)
        with csv_path.open("w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["elapsed_sec", "runs", "cov", "ft", "corpus_size"])
            w.writerows(samples)

        stats = json.loads(stats_file.read_text()) if stats_file.is_file() else {}
        return {
            "library": "HElib" if lib == "HELib" else lib,
            "mode": mode,
            "duration_sec": seconds,
            "final_cov": max_cov,
            "final_ft": max_ft,
            "samples_recorded": len(samples),
            "timeline_csv": str(csv_path.relative_to(ROOT)),
            "sic": stats.get("sic", 0),
            "vic": stats.get("vic", 0),
            "valid_ratio_pct": stats.get("valid_ratio_pct", 0.0),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Eidolon RQ3 code coverage evaluation")
    parser.add_argument("--seconds", type=int, default=10, help="Duration per target in seconds (paper full: 86400)")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "results" / "runs" / "rq3_coverage")
    args = parser.parse_args()

    if not BINARY.is_file():
        raise SystemExit(f"Eidolon binary not found at {BINARY}. Run scripts/build_eidolon.sh first.")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    per_target = []
    per_library_ft = {"OpenFHE": 0, "SEAL": 0, "HElib": 0}

    for lib, mode, seed_kind in FIG9_TARGETS:
        display_lib = "HElib" if lib == "HELib" else lib
        print(f"[RQ3] Fuzzing {display_lib}/{mode} for {args.seconds}s...")
        csv_path = args.out_dir / f"{display_lib}_{mode}.csv"
        res = run_coverage_target(lib, mode, seed_kind, args.seconds, csv_path)
        per_target.append(res)
        per_library_ft[display_lib] += res["final_ft"]
        print(
            f"      -> cov={res['final_cov']}, ft={res['final_ft']}, "
            f"SIC={res['sic']}, VIC={res['vic']} ({res['valid_ratio_pct']:.1f}%)"
        )

    summary = {
        "rq": "RQ3",
        "seconds_per_target": args.seconds,
        "per_target": per_target,
        "per_library_total_ft": per_library_ft,
    }
    out_json = args.out_dir.parent / "rq3_coverage.json"
    out_json.write_text(json.dumps(summary, indent=2))
    print(f"Saved RQ3 results to {out_json}")


if __name__ == "__main__":
    main()
