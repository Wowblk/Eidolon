#!/usr/bin/env bash
# Build & run the TFHE v1.0.1 PoCs (BUG#17-20, TFHE issue #271).
# Uses the exact TFHE v1.0.1 build installed by scripts/build_deps.sh into
# third_party/install, compiled with the same sanitizer stack as Eidolon.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
INSTALL_DIR="${ROOT_DIR}/third_party/install"
OUT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/build"
mkdir -p "${OUT_DIR}"

# Prefer LLVM clang (matches scripts/build_eidolon.sh; Apple clang needs a
# manual DYLD_INSERT_LIBRARIES for ASan on macOS).
if [[ -x "/opt/homebrew/opt/llvm/bin/clang++" ]]; then
    CXX="/opt/homebrew/opt/llvm/bin/clang++"
elif [[ -x "/usr/local/opt/llvm/bin/clang++" ]]; then
    CXX="/usr/local/opt/llvm/bin/clang++"
else
    CXX="$(command -v clang++)"
fi

SAN_FLAGS="-g -O1 -fsanitize=address,undefined,signed-integer-overflow -fno-omit-frame-pointer"

echo "[poc] CXX=${CXX}"
for src in "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"/poc_bug*.cpp; do
    name="$(basename "${src}" .cpp)"
    echo "[poc] building ${name}"
    "${CXX}" -std=c++17 ${SAN_FLAGS} \
        -I "${INSTALL_DIR}/include" \
        "${src}" \
        -L "${INSTALL_DIR}/lib" -ltfhe-nayuki-portable \
        -Wl,-rpath,"${INSTALL_DIR}/lib" \
        -o "${OUT_DIR}/${name}"
done

if [[ "${1:-}" == "--run" ]]; then
    for bin in "${OUT_DIR}"/poc_bug*; do
        echo "[poc] === running $(basename "${bin}") (expect UBSan/ASan report) ==="
        "${bin}" 2>&1 | head -8 || true
    done
fi
