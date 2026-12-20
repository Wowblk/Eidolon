#!/usr/bin/env bash
# Master Experiment Reproduction Script for Eidolon & 4 Baseline Fuzzers (FSE 2026)
# Usage:
#   ./experiments/run_all.sh --quick   # Fast 5-tool end-to-end verification
#   ./experiments/run_all.sh --full    # Full paper configuration (24h x 30 reps, SIC=10000)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:---quick}"

if [[ ! -x "${ROOT_DIR}/build/Eidolon" || ! -x "${ROOT_DIR}/build/BaselineCLFuzz" ]]; then
    echo "[Eidolon] Binaries not found. Building dependencies, Eidolon & baselines first..."
    bash "${ROOT_DIR}/scripts/build_deps.sh"
    bash "${ROOT_DIR}/scripts/build_eidolon.sh"
fi

if [[ ! -d "${ROOT_DIR}/seeds/integer" ]]; then
    python3 "${ROOT_DIR}/seeds/generate_seeds.py"
fi

case "${MODE}" in
    --quick)
        RQ1_TFHE_SEC=5
        RQ2_SIC_LIMIT=30
        RQ2_MAX_SEC=10
        RQ3_SEC=5
        RQ3_REPS=1
        ABL_SEC=5
        echo "=== Running Eidolon + 4 Baselines Reproduction Suite (--quick mode) ==="
        ;;
    --full)
        RQ1_TFHE_SEC=60
        RQ2_SIC_LIMIT=10000
        RQ2_MAX_SEC=86400
        RQ3_SEC=86400
        RQ3_REPS=30
        ABL_SEC=43200
        echo "=== Running Eidolon + 4 Baselines Reproduction Suite (--full 24h x 30 mode) ==="
        ;;
    *)
        echo "Usage: $0 [--quick|--full]"
        exit 1
        ;;
esac

python3 "${ROOT_DIR}/experiments/run_rq1_bugs.py" --tfhe-seconds "${RQ1_TFHE_SEC}"
python3 "${ROOT_DIR}/experiments/run_rq2_valid_inputs.py" --sic-limit "${RQ2_SIC_LIMIT}" --max-seconds "${RQ2_MAX_SEC}"
python3 "${ROOT_DIR}/experiments/run_rq3_coverage.py" --seconds "${RQ3_SEC}" --reps "${RQ3_REPS}"
python3 "${ROOT_DIR}/experiments/run_ablations.py" --seconds "${ABL_SEC}"
python3 "${ROOT_DIR}/experiments/analyze_results.py"

echo ""
echo "=== Reproduction complete! ==="
echo "Report : ${ROOT_DIR}/results/runs/reproduction_report.md"
echo "Plots  : ${ROOT_DIR}/results/runs/fig8_bug_timeline.svg"
echo "         ${ROOT_DIR}/results/runs/fig9_coverage_trends.svg"
