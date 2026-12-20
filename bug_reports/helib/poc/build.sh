#!/usr/bin/env bash
# Build & run the HElib v2.3.0 PoCs (BUG#11-13, HElib issues #517/#518/#521).
# Uses the exact HElib v2.3.0 build installed by scripts/build_deps.sh into
# third_party/install, plus its NTL/GMP dependencies from Homebrew, compiled
# with the same sanitizer stack as Eidolon.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
INSTALL_DIR="${ROOT_DIR}/third_party/install"
OUT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/build"
mkdir -p "${OUT_DIR}"

if [[ -x "/opt/homebrew/opt/llvm/bin/clang++" ]]; then
    CXX="/opt/homebrew/opt/llvm/bin/clang++"
elif [[ -x "/usr/local/opt/llvm/bin/clang++" ]]; then
    CXX="/usr/local/opt/llvm/bin/clang++"
else
    CXX="$(command -v clang++)"
fi

BREW_PREFIX="$(brew --prefix 2>/dev/null || echo /opt/homebrew)"
SAN_FLAGS="-g -O1 -fsanitize=address,undefined,signed-integer-overflow -fno-omit-frame-pointer"

echo "[poc] CXX=${CXX}"
for src in "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"/poc_bug*.cpp; do
    name="$(basename "${src}" .cpp)"
    echo "[poc] building ${name}"
    "${CXX}" -std=c++17 ${SAN_FLAGS} \
        -I "${INSTALL_DIR}/include" -I "${BREW_PREFIX}/include" \
        "${src}" \
        -L "${INSTALL_DIR}/lib" -lhelib \
        -L "${BREW_PREFIX}/lib" -lntl -lgmp \
        -Wl,-rpath,"${INSTALL_DIR}/lib" -Wl,-rpath,"${BREW_PREFIX}/lib" \
        -o "${OUT_DIR}/${name}"
done

if [[ "${1:-}" == "--run" ]]; then
    # BUG#11/#12 are leak-safety defects: LSan must be enabled to observe them.
    export ASAN_OPTIONS="detect_leaks=1:halt_on_error=0"
    for bin in "${OUT_DIR}"/poc_bug*; do
        echo "[poc] === running $(basename "${bin}") (expect LSan/ASan report or SIGSEGV) ==="
        "${bin}" 2>&1 | head -8 || true
    done
fi
