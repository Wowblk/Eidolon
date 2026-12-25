#!/usr/bin/env bash
# Automated native dependency builder for Eidolon (macOS arm64/x86_64 & Linux)
# Builds exact FHE library versions evaluated in the FSE 2026 paper:
#   - OpenFHE v1.2.1
#   - Microsoft SEAL v4.1.2
#   - HElib v2.3.0
#   - TFHE v1.0.1

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="${ROOT_DIR}/third_party/src"
BUILD_DIR="${ROOT_DIR}/third_party/build"
INSTALL_DIR="${ROOT_DIR}/third_party/install"

mkdir -p "${SRC_DIR}" "${BUILD_DIR}" "${INSTALL_DIR}"

# Detect LLVM clang/clang++ with libFuzzer support
if [[ -n "${CC:-}" && -n "${CXX:-}" ]]; then
    :
elif [[ -x "/opt/homebrew/opt/llvm/bin/clang++" ]]; then
    CC="/opt/homebrew/opt/llvm/bin/clang"
    CXX="/opt/homebrew/opt/llvm/bin/clang++"
elif [[ -x "/usr/local/opt/llvm/bin/clang++" ]]; then
    CC="/usr/local/opt/llvm/bin/clang"
    CXX="/usr/local/opt/llvm/bin/clang++"
else
    CC="$(command -v clang)"
    CXX="$(command -v clang++)"
fi

JOBS="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"
SAN_FLAGS="-g -O1 -fsanitize=address,undefined,signed-integer-overflow,fuzzer-no-link -fno-omit-frame-pointer"

EXTRA_INC=""
EXTRA_LIB=""
BREW_PREFIX=""
if command -v brew >/dev/null 2>&1; then
    BREW_PREFIX="$(brew --prefix)"
    EXTRA_INC="-I${BREW_PREFIX}/include"
    EXTRA_LIB="-L${BREW_PREFIX}/lib"
fi

echo "[Eidolon] Using CC=${CC}"
echo "[Eidolon] Using CXX=${CXX}"
echo "[Eidolon] Installing dependencies into ${INSTALL_DIR} (jobs=${JOBS})"

download_tar() {
    local name="$1" url="$2"
    if [[ -d "${SRC_DIR}/${name}" && -n "$(ls -A "${SRC_DIR}/${name}" 2>/dev/null)" ]]; then
        echo "[Eidolon] Source already exists: ${SRC_DIR}/${name}"
        return
    fi
    echo "[Eidolon] Downloading ${name} from ${url}..."
    rm -rf "${SRC_DIR}/${name}" "${SRC_DIR}/${name}.tar.gz"
    curl --http1.1 -fLsS --retry 3 --connect-timeout 30 "${url}" -o "${SRC_DIR}/${name}.tar.gz"
    mkdir -p "${SRC_DIR}/${name}"
    tar -xzf "${SRC_DIR}/${name}.tar.gz" -C "${SRC_DIR}/${name}" --strip-components=1
    rm -f "${SRC_DIR}/${name}.tar.gz"
}

download_tar SEAL    "https://github.com/microsoft/SEAL/archive/refs/tags/v4.1.2.tar.gz"
download_tar tfhe    "https://github.com/tfhe/tfhe/archive/refs/tags/v1.0.1.tar.gz"
download_tar HElib   "https://github.com/homenc/HElib/archive/refs/tags/v2.3.0.tar.gz"
download_tar openfhe "https://github.com/openfheorg/openfhe-development/archive/refs/tags/v1.2.1.tar.gz"

# 1. Microsoft SEAL v4.1.2
echo "=== [1/4] Building Microsoft SEAL v4.1.2 ==="
cmake -S "${SRC_DIR}/SEAL" \
      -B "${BUILD_DIR}/SEAL" \
      -DCMAKE_C_COMPILER="${CC}" \
      -DCMAKE_CXX_COMPILER="${CXX}" \
      -DCMAKE_INSTALL_PREFIX="${INSTALL_DIR}" \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_FLAGS="${SAN_FLAGS}" \
      -DCMAKE_C_FLAGS="${SAN_FLAGS}" \
      -DSEAL_USE_ZLIB=OFF \
      -DSEAL_USE_ZSTD=OFF \
      -DSEAL_USE_MSGSL=OFF \
      -DSEAL_USE_INTEL_HEXL=OFF \
      -DSEAL_BUILD_EXAMPLES=OFF \
      -DSEAL_BUILD_TESTS=OFF \
      -DSEAL_BUILD_BENCH=OFF
cmake --build "${BUILD_DIR}/SEAL" -j"${JOBS}"
cmake --install "${BUILD_DIR}/SEAL"

# 2. TFHE v1.0.1 (nayuki-portable for cross-platform arm64/x86_64)
echo "=== [2/4] Building TFHE v1.0.1 ==="
python3 - <<PY
p = "${SRC_DIR}/tfhe/src/libtfhe/fft_processors/nayuki/fft_processor_nayuki.cpp"
s = open(p).read()
s = s.replace("cos(x*M_PI/N)-1. + sin(x*M_PI/N) * 1i", "std::complex<double>(cos(x*M_PI/N)-1., sin(x*M_PI/N))")
s = s.replace("cos(x*M_PI/N) + sin(x*M_PI/N) * 1i", "std::complex<double>(cos(x*M_PI/N), sin(x*M_PI/N))")
open(p, "w").write(s)
PY
cmake -S "${SRC_DIR}/tfhe/src" \
      -B "${BUILD_DIR}/tfhe" \
      -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
      -DCMAKE_C_COMPILER="${CC}" \
      -DCMAKE_CXX_COMPILER="${CXX}" \
      -DCMAKE_INSTALL_PREFIX="${INSTALL_DIR}" \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_FLAGS="${SAN_FLAGS}" \
      -DCMAKE_C_FLAGS="${SAN_FLAGS}" \
      -DENABLE_TESTS=OFF \
      -DENABLE_FFTW=OFF \
      -DENABLE_NAYUKI_PORTABLE=ON \
      -DENABLE_NAYUKI_AVX=OFF \
      -DENABLE_SPQLIOS_AVX=OFF \
      -DENABLE_SPQLIOS_FMA=OFF
cmake --build "${BUILD_DIR}/tfhe" -j"${JOBS}"
cmake --install "${BUILD_DIR}/tfhe"

# 3. HElib v2.3.0
echo "=== [3/4] Building HElib v2.3.0 ==="
python3 - <<PY
for rel in ("CMakeLists.txt", "src/CMakeLists.txt"):
    p = "${SRC_DIR}/HElib/" + rel
    open(p, "w").write(open(p).read().replace("-Werror", ""))
PY
HELIB_EXTRA_ARGS=()
if [[ -n "${BREW_PREFIX}" ]]; then
    # HElib's NTL find logic treats NTL_DIR as a prefix and produces
    # "${BREW_PREFIX}/include/NTL/.." as an -isystem path, which on Apple Clang
    # demotes all other -isystem dirs (including the local SEAL 4.1 headers)
    # below /opt/homebrew/include. Pass the exact NTL include dir instead.
    HELIB_EXTRA_ARGS+=("-DGMP_DIR=${BREW_PREFIX}/include" "-DNTL_DIR=${BREW_PREFIX}/include")
fi
cmake -S "${SRC_DIR}/HElib" \
      -B "${BUILD_DIR}/HElib" \
      -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
      -DCMAKE_C_COMPILER="${CC}" \
      -DCMAKE_CXX_COMPILER="${CXX}" \
      -DCMAKE_INSTALL_PREFIX="${INSTALL_DIR}" \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_FLAGS="${SAN_FLAGS} ${EXTRA_INC} -Wno-deprecated-declarations -Wno-deprecated-literal-operator" \
      -DCMAKE_C_FLAGS="${SAN_FLAGS} ${EXTRA_INC}" \
      -DCMAKE_EXE_LINKER_FLAGS="${EXTRA_LIB}" \
      -DCMAKE_SHARED_LINKER_FLAGS="${EXTRA_LIB}" \
      -DPACKAGE_BUILD=OFF \
      -DENABLE_TEST=OFF \
      -DBUILD_SHARED=OFF \
      "${HELIB_EXTRA_ARGS[@]}"
cmake --build "${BUILD_DIR}/HElib" -j"${JOBS}"
cmake --install "${BUILD_DIR}/HElib"

# 4. OpenFHE v1.2.1
echo "=== [4/4] Building OpenFHE v1.2.1 ==="
for cereal_src in "${BREW_PREFIX}/include/cereal" "/usr/include/cereal" "/usr/local/include/cereal"; do
    if [[ -n "${cereal_src}" && -d "${cereal_src}" ]]; then
        mkdir -p "${SRC_DIR}/openfhe/third-party/cereal/include"
        cp -R "${cereal_src}" "${SRC_DIR}/openfhe/third-party/cereal/include/"
        break
    fi
done
python3 - <<PY
for rel, inc in (
    ("src/core/lib/math/discretegaussiangeneratorgeneric.cpp", "#include <algorithm>"),
    ("src/core/lib/utils/demangle.cpp", "#include <cstdlib>"),
):
    p = "${SRC_DIR}/openfhe/" + rel
    s = open(p).read()
    if inc not in s:
        open(p, "w").write(inc + "\n" + s)
PY
cmake -S "${SRC_DIR}/openfhe" \
      -B "${BUILD_DIR}/openfhe" \
      -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
      -DCMAKE_C_COMPILER="${CC}" \
      -DCMAKE_CXX_COMPILER="${CXX}" \
      -DCMAKE_INSTALL_PREFIX="${INSTALL_DIR}" \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_FLAGS="${SAN_FLAGS} ${EXTRA_INC} -Wno-error" \
      -DCMAKE_C_FLAGS="${SAN_FLAGS} ${EXTRA_INC} -Wno-error" \
      -DWITH_OPENMP=OFF \
      -DWITH_NATIVEOPT=OFF \
      -DBUILD_UNITTESTS=OFF \
      -DBUILD_EXAMPLES=OFF \
      -DBUILD_BENCHMARKS=OFF \
      -DBUILD_EXTRAS=OFF \
      -DBUILD_STATIC=ON \
      -DBUILD_SHARED=OFF
cmake --build "${BUILD_DIR}/openfhe" -j"${JOBS}"
cmake --install "${BUILD_DIR}/openfhe"

echo "=== All 4 FHE libraries successfully installed into ${INSTALL_DIR} ==="
