#!/usr/bin/env bash
# Master Experiment Reproduction Script for Eidolon (FSE 2026)
# Usage:
#   ./experiments/run_all.sh --quick   # Fast end-to-end smoke verification (~2 minutes)
#   ./experiments/run_all.sh --full    # Full paper configuration (24h per target, SIC=10000)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:---quick}"

if [[ ! -x "${ROOT_DIR}/build/Eidolon" ]]; then
    echo "[Eidolon] Binary not found. Building dependencies & Eidolon first..."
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
        RQ2_MAX_SEC=12
        RQ3_SEC=8
        ABL_SEC=8
        echo "=== Running Eidolon Reproduction Suite (--quick mode) ==="
        ;;
    --full)
        RQ1_TFHE_SEC=60
        RQ2_SIC_LIMIT=10000
        RQ2_MAX_SEC=86400
        RQ3_SEC=86400
        ABL_SEC=43200
        echo "=== Running Eidolon Reproduction Suite (--full 24h paper mode) ==="
        ;;
    *)
        echo "Usage: $0 [--quick|--full]"
        exit 1
        ;;
esac

python3 "${ROOT_DIR}/experiments/run_rq1_bugs.py" --tfhe-seconds "${RQ1_TFHE_SEC}"
python3 "${ROOT_DIR}/experiments/run_rq2_valid_inputs.py" --sic-limit "${RQ2_SIC_LIMIT}" --max-seconds "${RQ2_MAX_SEC}"
python3 "${ROOT_DIR}/experiments/run_rq3_coverage.py" --seconds "${RQ3_SEC}"
python3 "${ROOT_DIR}/experiments/run_ablations.py" --seconds "${ABL_SEC}"
python3 "${ROOT_DIR}/experiments/analyze_results.py"

echo ""
echo "=== Reproduction complete! ==="
echo "Report : ${ROOT_DIR}/results/runs/reproduction_report.md"
echo "Plots  : ${ROOT_DIR}/results/runs/fig8_bug_timeline.svg"
echo "         ${ROOT_DIR}/results/runs/fig9_coverage_trends.svg"
