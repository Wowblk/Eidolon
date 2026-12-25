#!/usr/bin/env python3
"""
RQ3 & Table 5 Five-Tool Comparison (Paper Section 6.2 Table 5 & Section 6.3 Table 6 / Fig. 9).

Runs ALL 5 fuzzing tools against the exact same instrumented FHE libraries:
  - Eidolon     (build/Eidolon)
  - CLFuzz      (build/BaselineCLFuzz)
  - Cryptofuzz  (build/BaselineCryptofuzz)
  - CDF         (build/BaselineCDF)
  - Peach       (build/BaselinePeach + baselines/peach/fhe_grammar.xml)

Across all 9 library-scheme combinations from Figure 9:
  - OpenFHE: BFV, BGV, CKKS, TFHE
  - SEAL:    BFV, BGV, CKKS
  - HElib:   BGV, CKKS

Captures real LibFuzzer `cov:` and `ft:` coverage timelines + real `SIC`/`VIC`
valid input ratios for every tool and target.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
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

TOOL_BINARIES = {
    "Eidolon": ROOT / "build" / "Eidolon",
    "CLFuzz": ROOT / "build" / "BaselineCLFuzz",
    "Cryptofuzz": ROOT / "build" / "BaselineCryptofuzz",
    "CDF": ROOT / "build" / "BaselineCDF",
    "Peach": ROOT / "build" / "BaselinePeach",
}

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


def run_tool_target(tool: str, binary: Path, lib: str, mode: str,
                    seed_kind: str, seconds: int, csv_path: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"eidolon_cmp_{tool}_{lib}_{mode}_") as tmp:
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
        env["BASELINE_STATS_FILE"] = str(stats_file)
        env["PEACH_PIT_XML"] = str(ROOT / "baselines" / "peach" / "fhe_grammar.xml")
        env["ASAN_OPTIONS"] = "detect_leaks=0"

        cmd = [
            str(binary),
            str(corpus_dir),
            f"-max_total_time={seconds}",
            "-timeout=120",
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
            "tool": tool,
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
    parser = argparse.ArgumentParser(description="Run 5-tool RQ3 coverage & Table 5 valid-input comparison")
    parser.add_argument("--seconds", type=int, default=6, help="Duration per (tool, target) in seconds (paper full: 86400)")
    parser.add_argument("--reps", type=int, default=1, help="Number of independent repetitions (paper full: 30)")
    parser.add_argument("--workers", type=int, default=4, help="Parallel worker count for independent fuzz runs")
    parser.add_argument(
        "--tools",
        type=str,
        default="Eidolon,CLFuzz,Cryptofuzz,CDF,Peach",
        help="Comma-separated tools to run",
    )
    parser.add_argument("--out-dir", type=Path, default=ROOT / "results" / "runs" / "rq3_coverage")
    args = parser.parse_args()

    tools = [t.strip() for t in args.tools.split(",") if t.strip()]
    for t in tools:
        if t not in TOOL_BINARIES:
            raise SystemExit(f"Unknown tool: {t}. Available: {list(TOOL_BINARIES)}")
        if not TOOL_BINARIES[t].is_file():
            raise SystemExit(f"Binary not found for {t}: {TOOL_BINARIES[t]}. Run scripts/build_eidolon.sh first.")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    per_target = []
    per_library_ft = {t: {"OpenFHE": 0, "SEAL": 0, "HElib": 0} for t in tools}
    per_library_valid = {
        t: {lib: {"vic": 0, "sic": 0} for lib in ("OpenFHE", "SEAL", "HElib")}
        for t in tools
    }
    rep_library_ft = {
        t: {lib: [] for lib in ("OpenFHE", "SEAL", "HElib")}
        for t in tools
    }

    tasks = []
    for rep in range(1, args.reps + 1):
        for lib, mode, seed_kind in FIG9_TARGETS:
            display_lib = "HElib" if lib == "HELib" else lib
            for tool in tools:
                csv_name = f"{tool}_{display_lib}_{mode}.csv" if args.reps == 1 else f"{tool}_{display_lib}_{mode}_rep{rep}.csv"
                tasks.append((rep, tool, lib, display_lib, mode, seed_kind, args.out_dir / csv_name))

    rep_totals = {
        rep: {t: {"OpenFHE": 0, "SEAL": 0, "HElib": 0} for t in tools}
        for rep in range(1, args.reps + 1)
    }

    def _run_task(task):
        rep, tool, lib, display_lib, mode, seed_kind, csv_path = task
        res = run_tool_target(tool, TOOL_BINARIES[tool], lib, mode, seed_kind, args.seconds, csv_path)
        res["rep"] = rep
        return res

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = [pool.submit(_run_task, t) for t in tasks]
        for fut in as_completed(futures):
            res = fut.result()
            rep = res["rep"]
            tool = res["tool"]
            display_lib = res["library"]
            per_target.append(res)
            rep_totals[rep][tool][display_lib] += res["final_ft"]
            per_library_valid[tool][display_lib]["vic"] += res["vic"]
            per_library_valid[tool][display_lib]["sic"] += res["sic"]
            print(
                f"[RQ3 rep={rep}/{args.reps}] {tool:10s} | {display_lib:7s}/{res['mode']:4s} -> "
                f"cov={res['final_cov']:,}, ft={res['final_ft']:,}, "
                f"VIC/SIC={res['vic']}/{res['sic']} ({res['valid_ratio_pct']:.1f}%)",
                flush=True,
            )

    for rep in range(1, args.reps + 1):
        for t in tools:
            for lib_k in ("OpenFHE", "SEAL", "HElib"):
                rep_library_ft[t][lib_k].append(rep_totals[rep][t][lib_k])

    for t in tools:
        for lib_k in ("OpenFHE", "SEAL", "HElib"):
            vals = rep_library_ft[t][lib_k]
            per_library_ft[t][lib_k] = int(round(sum(vals) / len(vals))) if vals else 0
            v = per_library_valid[t][lib_k]["vic"]
            s = per_library_valid[t][lib_k]["sic"]
            per_library_valid[t][lib_k]["ratio_pct"] = round(100.0 * v / s, 2) if s > 0 else 0.0

    summary = {
        "rq": "RQ3",
        "tools": tools,
        "reps": args.reps,
        "seconds_per_target": args.seconds,
        "per_target": per_target,
        "per_library_total_ft": per_library_ft,
        "per_library_rep_ft": rep_library_ft,
        "per_library_valid_inputs": per_library_valid,
    }
    out_json = args.out_dir.parent / "rq3_coverage.json"
    out_json.write_text(json.dumps(summary, indent=2))
    print(f"Saved 5-tool RQ3 & Table 5 results to {out_json}")


if __name__ == "__main__":
    main()
