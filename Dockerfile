# Official Linux reproduction container for Eidolon (FSE 2026)
# Builds exact paper FHE library versions:
#   OpenFHE v1.2.1, Microsoft SEAL v4.1.2, HElib v2.3.0, TFHE v1.0.1
# plus Eidolon and all four baseline harnesses (CLFuzz, Cryptofuzz, CDF, Peach).

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV CC=clang
ENV CXX=clang++
ENV ASAN_OPTIONS=detect_leaks=0

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    clang \
    cmake \
    curl \
    git \
    libcereal-dev \
    libgmp-dev \
    libntl-dev \
    libomp-dev \
    llvm \
    python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace/Eidolon

# Copy build scripts first so dependency layer is cached across source edits
COPY scripts/build_deps.sh scripts/build_deps.sh
RUN bash scripts/build_deps.sh

# Copy full repository and build Eidolon + 4 baseline binaries
COPY . .
RUN python3 seeds/generate_seeds.py && bash scripts/build_eidolon.sh

ENV LD_LIBRARY_PATH=/workspace/Eidolon/third_party/install/lib

CMD ["bash", "experiments/run_all.sh", "--quick"]
