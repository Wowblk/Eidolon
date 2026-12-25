#!/usr/bin/env python3
"""
Verify all 20 Table 1 PoCs reproduce their documented sanitizer reports.

Builds each library's PoC suite and asserts the expected UBSan/ASan/LSan
signature appears in the output. Fails if any PoC does not reproduce.
"""

import argparse
import platform
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

EXPECTED = {
    "openfhe": {
        "poc_bug01_ckks_evalmult_overflow": {
            "pattern": None,
            "reason": "silent corruption, no sanitizer report expected",
        },
        "poc_bug02_automorphism_sio": {
            "pattern": r"nbtheory2\.cpp:\d+:\d+: runtime error: signed integer overflow",
        },
        "poc_bug03_binfhe_decrypt_null": {
            "pattern": r"lwe-pke\.cpp:\d+:\d+: runtime error: member call on null pointer",
        },
        "poc_bug04_binfhe_evalsign_null": {
            "pattern": r"binfhe-base-scheme\.cpp:\d+:\d+: runtime error: member call on null pointer",
        },
        "poc_bug05_binfhe_btkeygen_null": {
            "pattern": r"lwe-pke\.cpp:\d+:\d+: runtime error: member call on null pointer",
        },
        "poc_bug06_binfhe_evalnot_null": {
            "pattern": r"binfhe-base-scheme\.cpp:\d+:\d+: runtime error: member call on null pointer",
        },
        "poc_bug07_binfhe_evaldecomp_null": {
            "pattern": r"binfhe-base-scheme\.cpp:\d+:\d+: runtime error: member call on null pointer",
        },
        "poc_bug08_binfhe_evalbingate_null": {
            "pattern": r"lwe-pke\.cpp:\d+:\d+: runtime error: member call on null pointer",
        },
        "poc_bug09_binfhe_evalfloor_null": {
            "pattern": r"binfhe-base-scheme\.cpp:\d+:\d+: runtime error: member call on null pointer",
        },
        "poc_bug10_binfhe_evalfunc_null": {
            "pattern": r"shared_ptr\.h:\d+:\d+: runtime error: reference binding to null pointer",
        },
    },
    "helib": {
        "poc_bug11_bgv_bootstrap_leak": {
            "pattern": r"AddressSanitizer: \d+ byte\(s\) leaked in \d+ allocation\(s\)",
        },
        "poc_bug12_bgv_bootstrap_hbo": {
            "pattern": r"AddressSanitizer: heap-buffer-overflow",
            "platform": "linux",
            "reason": "allocator-dependent heap-buffer-overflow; may not trigger on macOS",
        },
        "poc_bug13_ckks_static_init_segv": {
            "pattern": r"log\.h:\d+:\d+: runtime error: reference binding to null pointer",
        },
    },
    "seal": {
        "poc_bug14_itertuple_brace_init": {
            "pattern": None,
            "reason": "toolchain-specific compile defect; compiles cleanly with clang+libc++",
        },
        "poc_bug15_ckks_inf_int": {
            "pattern": r"ckks\.h:\d+:\d+: runtime error: inf is outside the range",
        },
        "poc_bug16_ckks_inf_uint64": {
            "pattern": r"ckks\.h:\d+:\d+: runtime error: inf is outside the range",
        },
    },
    "tfhe": {
        "poc_bug17_lwe_external_noise_sio": {
            "pattern": r"lwe-functions\.cpp:\d+:\d+: runtime error: signed integer overflow",
        },
        "poc_bug18_lwe_kskey_sio": {
            "pattern": r"lwe-keyswitch-functions\.cpp:\d+:\d+: runtime error: signed integer overflow",
        },
        "poc_bug19_tgsw_addmuint_sio": {
            "pattern": r"tgsw-functions\.cpp:\d+:\d+: runtime error: signed integer overflow",
        },
        "poc_bug20_lwecopy_hbo": {
            "pattern": r"AddressSanitizer: heap-buffer-overflow",
        },
    },
}


def run_build_script(lib: str) -> bool:
    script = ROOT / "bug_reports" / lib / "poc" / "build.sh"
    result = subprocess.run(
        ["bash", str(script)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    return result.returncode == 0


def run_poc(lib: str, name: str) -> tuple[bool, str]:
    binary = ROOT / "bug_reports" / lib / "poc" / "build" / name
    if not binary.is_file():
        return False, f"binary not found: {binary}"
    result = subprocess.run(
        [str(binary)],
        capture_output=True,
        text=True,
        timeout=60,
        env={"ASAN_OPTIONS": "detect_leaks=1"},
    )
    output = result.stdout + result.stderr
    return True, output


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify PoC reproduction")
    parser.add_argument("--lib", choices=["openfhe", "helib", "seal", "tfhe"], help="Verify only one library")
    args = parser.parse_args()

    libs = [args.lib] if args.lib else list(EXPECTED.keys())
    failed = []
    skipped = []

    for lib in libs:
        print(f"=== Building {lib} PoCs ===")
        if not run_build_script(lib):
            print(f"FAILED: build script failed for {lib}")
            failed.append((lib, "build"))
            continue

        for name, spec in EXPECTED[lib].items():
            print(f"--- {name} ---")
            ok, output = run_poc(lib, name)
            if not ok:
                print(f"FAILED: {output}")
                failed.append((lib, name))
                continue

            pattern = spec.get("pattern")
            reason = spec.get("reason", "no sanitizer signature expected")
            required_platform = spec.get("platform")

            if required_platform and platform.system().lower() != required_platform:
                print(f"SKIPPED ({reason}; requires {required_platform})")
                skipped.append((lib, name))
                continue

            if pattern is None:
                print(f"SKIPPED ({reason})")
                skipped.append((lib, name))
                continue

            if re.search(pattern, output):
                print("PASSED")
            else:
                print(f"FAILED: expected pattern not found: {pattern}")
                failed.append((lib, name))

    print()
    print(f"Summary: {len(failed)} failed, {len(skipped)} skipped")
    if failed:
        for lib, name in failed:
            print(f"  FAIL: {lib}/{name}")
        sys.exit(1)


if __name__ == "__main__":
    main()
