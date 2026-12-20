#!/usr/bin/env bash
# Build & run the SEAL v4.1.2 PoCs (BUG#14-16, SEAL issues #719 / #732).
# Uses the exact SEAL v4.1.2 build installed by scripts/build_deps.sh into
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

echo "[poc] CXX=${CXX}"
for src in "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"/poc_bug*.cpp; do
    name="$(basename "${src}" .cpp)"
    echo "[poc] building ${name}"
    # BUG#14 is a compilation-conformance probe (see its header note): it must
    # compile on clang+libc++; the original defect only appears under
    # clang 10 + libstdc++ (-D_GLIBCXX_DEBUG).
    "${CXX}" -std=c++17 ${SAN_FLAGS} \
        -I "${INSTALL_DIR}/include/SEAL-4.1" -I "${INSTALL_DIR}/include" \
        "${src}" \
        -L "${INSTALL_DIR}/lib" -lseal-4.1 \
        -o "${OUT_DIR}/${name}"
done

if [[ "${1:-}" == "--run" ]]; then
    for bin in "${OUT_DIR}"/poc_bug1[56]*; do
        echo "[poc] === running $(basename "${bin}") (expect UBSan report at ckks.h:512/534) ==="
        "${bin}" 2>&1 | head -6 || true
    done
    echo "[poc] poc_bug14_itertuple_brace_init compiled OK (conformance probe; see header note)"
fi
