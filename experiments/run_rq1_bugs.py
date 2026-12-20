#!/usr/bin/env python3
"""
RQ1 Verification & Bug Discovery Analysis (Paper Section 6.1, Tables 1-3, Fig. 8).

1. Validates all 20 bug report entries in bug_reports/bugs.json and verifies every
   individual report file exists and matches Paper Table 1.
2. Runs live Eidolon sanitizer check on TFHE v1.0.1 to observe real-time UBSan
   detections matching BUG#271-1/2/3 (lwe-functions.cpp:60,
   lwe-keyswitch-functions.cpp:206, tgsw-functions.cpp:122).
3. Exports RQ1 verification JSON summary into results/runs/rq1_bugs.json.
"""

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUGS_JSON = ROOT / "bug_reports" / "bugs.json"
BINARY = ROOT / "build" / "Eidolon"


def verify_bug_catalog() -> dict:
    catalog = json.loads(BUGS_JSON.read_text())
    bugs = catalog["bugs"]
    missing_files = []
    for b in bugs:
        p = ROOT / "bug_reports" / b["report_file"]
        if not p.is_file():
            missing_files.append(str(p))

    by_lib = {}
    cve_count = 0
    fixed_count = 0
    confirmed_count = 0
    for b in bugs:
        by_lib[b["library"]] = by_lib.get(b["library"], 0) + 1
        if b["id"].startswith("CVE-"):
            cve_count += 1
        if b["status"] == "Fixed":
            fixed_count += 1
            confirmed_count += 1
        elif b["status"] == "Confirmed":
            confirmed_count += 1

    return {
        "total_bugs": len(bugs),
        "cve_count": cve_count,
        "fixed_count": fixed_count,
        "confirmed_count": confirmed_count,
        "by_library": by_lib,
        "missing_report_files": missing_files,
        "matches_paper_table1": (
            len(bugs) == 20
            and cve_count == 12
            and fixed_count == 13
            and confirmed_count == 15
            and by_lib == {"OpenFHE": 10, "HElib": 3, "SEAL": 3, "TFHE": 4}
            and len(missing_files) == 0
        ),
    }


def run_live_tfhe_ubsan_check(seconds: int) -> dict:
    if not BINARY.is_file():
        return {"ran": False, "error": f"Binary not found: {BINARY}"}

    with tempfile.TemporaryDirectory(prefix="eidolon_rq1_tfhe_") as tmp:
        env = os.environ.copy()
        env["FUZZ_LIB"] = "TFHE"
        env["FUZZ_MODE"] = "TFHE"
        env["ASAN_OPTIONS"] = "detect_leaks=0"
        try:
            proc = subprocess.run(
                [str(BINARY), tmp, "-runs=2", f"-max_total_time={seconds}", "-print_final_stats=0"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=max(20, seconds + 15),
            )
            combined = proc.stdout + "\n" + proc.stderr
            rc = proc.returncode
        except subprocess.TimeoutExpired as exc:
            out_s = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err_s = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            combined = out_s + "\n" + err_s
            rc = -1
        observed = {
            "BUG#271-1 (lwe-functions.cpp:60)": "lwe-functions.cpp:60:" in combined,
            "BUG#271-2 (lwe-keyswitch-functions.cpp:206)": "lwe-keyswitch-functions.cpp:206:" in combined,
            "BUG#271-3 (tgsw-functions.cpp:122)": "tgsw-functions.cpp:122:" in combined,
        }
        return {
            "ran": True,
            "returncode": rc,
            "observed_live_ubsan_bugs": observed,
            "live_detected_count": sum(1 for v in observed.values() if v),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Eidolon RQ1 bug verification")
    parser.add_argument("--tfhe-seconds", type=int, default=5, help="Duration for live TFHE UBSan check")
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "runs" / "rq1_bugs.json")
    args = parser.parse_args()

    catalog_check = verify_bug_catalog()
    tfhe_live = run_live_tfhe_ubsan_check(args.tfhe_seconds)

    report = {
        "rq": "RQ1",
        "catalog_verification": catalog_check,
        "live_tfhe_ubsan_check": tfhe_live,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2))

    print("=== RQ1 Bug Catalog Verification ===")
    print(json.dumps(catalog_check, indent=2))
    print("=== Live TFHE UBSan Verification ===")
    print(json.dumps(tfhe_live, indent=2))
    print(f"Saved RQ1 results to {args.out}")


if __name__ == "__main__":
    main()
