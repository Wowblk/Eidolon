#!/usr/bin/env bash
# Build & run the OpenFHE v1.2.1 PoCs (BUG#01-10).
# Uses the exact OpenFHE v1.2.1 build installed by scripts/build_deps.sh into
# third_party/install, compiled with the same sanitizer stack as Eidolon.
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

SAN_FLAGS="-g -O1 -fsanitize=address,undefined,signed-integer-overflow -fno-omit-frame-pointer"
OFHE_INC="${INSTALL_DIR}/include/openfhe"
# cereal is a header-only OpenFHE dependency; resolve via Homebrew like CMake does.
CEREAL_INC="$(brew --prefix 2>/dev/null || echo /opt/homebrew)/include"

echo "[poc] CXX=${CXX}"
for src in "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"/poc_bug*.cpp; do
    name="$(basename "${src}" .cpp)"
    echo "[poc] building ${name}"
    "${CXX}" -std=c++17 ${SAN_FLAGS} \
        -I "${OFHE_INC}" -I "${OFHE_INC}/core" -I "${OFHE_INC}/pke" -I "${OFHE_INC}/binfhe" \
        -I "${CEREAL_INC}" \
        "${src}" \
        -L "${INSTALL_DIR}/lib" \
        -lOPENFHEbinfhe_static -lOPENFHEpke_static -lOPENFHEcore_static \
        -o "${OUT_DIR}/${name}"
done

if [[ "${1:-}" == "--run" ]]; then
    for bin in "${OUT_DIR}"/poc_bug*; do
        echo "[poc] === running $(basename "${bin}") (expect UBSan/ASan report or SIGSEGV) ==="
        "${bin}" 2>&1 | head -6 || true
    done
fi
