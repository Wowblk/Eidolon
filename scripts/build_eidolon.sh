#!/usr/bin/env bash
# Build Eidolon fuzzing binary using LLVM clang++ (macOS Homebrew LLVM or Linux Clang)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build"
INSTALL_DIR="${ROOT_DIR}/third_party/install"

if [[ -n "${CXX:-}" ]]; then
    :
elif [[ -x "/opt/homebrew/opt/llvm/bin/clang++" ]]; then
    CXX="/opt/homebrew/opt/llvm/bin/clang++"
elif [[ -x "/usr/local/opt/llvm/bin/clang++" ]]; then
    CXX="/usr/local/opt/llvm/bin/clang++"
else
    CXX="$(command -v clang++)"
fi

PREFIX_PATH="${INSTALL_DIR}"
if command -v brew >/dev/null 2>&1; then
    PREFIX_PATH="${PREFIX_PATH};$(brew --prefix)"
fi

JOBS="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"

cmake -S "${ROOT_DIR}" \
      -B "${BUILD_DIR}" \
      -DCMAKE_CXX_COMPILER="${CXX}" \
      -DCMAKE_PREFIX_PATH="${PREFIX_PATH}" \
      "$@"

cmake --build "${BUILD_DIR}" -j"${JOBS}"
echo "[Eidolon] Built: ${BUILD_DIR}/Eidolon"
