// CDF (Crypto Differential Fuzzer) FHE Adaptation Harness (Paper Sections 3 & 6)
// Stateless random differential API fuzzing over primitive FHE calls with
// unbounded scalars and noise-blind depths.

#include "../common/fhe_ops.h"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <random>
#include <string>

static BaselineFheEngine g_engine;
static std::string g_lib;
static std::string g_mode;

static void flush_stats() { BaselineStats::getInstance().flush(); }

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc;
    (void)argv;
    const char* lib_env = std::getenv("FUZZ_LIB");
    const char* mode_env = std::getenv("FUZZ_MODE");
    if (!lib_env || !mode_env) {
        std::cerr << "Error: FUZZ_LIB and FUZZ_MODE must be set.\n";
        return -1;
    }
    g_lib = canonicalize_baseline_lib(lib_env);
    g_mode = mode_env;
    g_engine.initialize(g_lib, g_mode);

    auto& st = BaselineStats::getInstance();
    const char* sf = std::getenv("BASELINE_STATS_FILE");
    if (!sf) sf = std::getenv("EIDOLON_STATS_FILE");
    st.configure("CDF", g_lib, g_mode, sf ? sf : "");
    if (const char* lim = std::getenv("SIC_LIMIT")) {
        try { st.setSICLimit(std::stoull(lim)); } catch (...) {}
    }
    std::atexit(flush_stats);
    std::cout << "[Baseline:CDF] Initialized " << g_lib << "/" << g_mode << "\n";
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    auto& st = BaselineStats::getInstance();
    uint64_t seed_val = 0x9e3779b97f4a7c15ULL;
    for (size_t i = 0; i < size && i < 16; ++i) {
        seed_val = (seed_val * 1315423911ULL) ^ data[i];
    }
    std::mt19937_64 rng(seed_val);

    if ((g_lib == "OpenFHE" && g_mode == "TFHE") || g_lib == "TFHE") {
        auto res = g_engine.eval_bool_gate(
            static_cast<uint8_t>(rng() & 1),
            static_cast<uint8_t>(rng() & 1),
            static_cast<uint8_t>(rng() % 7));
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    auto op = static_cast<FheApiOp>(rng() % static_cast<uint64_t>(FheApiOp::NUM_OPS));
    uint32_t rep = static_cast<uint32_t>((rng() % 8) + 1);

    if (g_mode == "CKKS") {
        std::uniform_real_distribution<double> dist(-1e6, 1e6);
        auto res = g_engine.eval_real_api(dist(rng), dist(rng), op, rep);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    int64_t a = static_cast<int64_t>(rng() % 200000) - 100000;
    int64_t b = static_cast<int64_t>(rng() % 200000) - 100000;
    auto res = g_engine.eval_int_api(a, b, op, rep);
    if (res.supported) st.recordSIC();
    if (res.valid) st.recordVIC();
    baseline_check_sic_limit();
    return 0;
}

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t maxSize, unsigned int seed) {
    (void)size;
    std::mt19937 rng(seed);
    size_t n = std::min<size_t>(maxSize, 16);
    for (size_t i = 0; i < n; ++i) data[i] = static_cast<uint8_t>(rng() & 0xFF);
    return n;
}
