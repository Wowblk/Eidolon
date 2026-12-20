// CDF (Crypto Differential Fuzzer) FHE Adaptation Harness (Paper Sections 3 & 6)
// Stateless differential cryptographic API fuzzing: generates unconstrained random
// operands and arbitrary-length operation chains without noise awareness or
// FHE-specific arithmetic expression modeling.

#include "../common/fhe_ops.h"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <random>
#include <string>
#include <vector>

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
        size_t ng = (rng() % 5) + 1;
        std::vector<uint8_t> bits(ng + 1), gates(ng);
        for (auto& b : bits) b = static_cast<uint8_t>(rng() & 1);
        for (auto& g : gates) g = static_cast<uint8_t>(rng() % 7);
        auto res = g_engine.eval_bool_sequence(bits, gates);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    // Unconstrained random chain length (frequently triggers multiplicative-depth / noise overflow)
    size_t chain_len = static_cast<size_t>((rng() % 12) + 2);

    if (g_mode == "CKKS") {
        std::uniform_real_distribution<double> dist(-1e5, 1e5);
        double x = dist(rng);
        std::vector<ApiStep> steps;
        steps.reserve(chain_len);
        for (size_t i = 0; i < chain_len; ++i) {
            auto op = static_cast<FheOpKind>(rng() % static_cast<uint64_t>(FheOpKind::NUM_OPS));
            steps.push_back({op, 0, dist(rng)});
        }
        auto res = g_engine.eval_real_sequence(x, steps);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    int64_t x = static_cast<int64_t>(rng() % 200000) - 100000;
    std::vector<ApiStep> steps;
    steps.reserve(chain_len);
    for (size_t i = 0; i < chain_len; ++i) {
        auto op = static_cast<FheOpKind>(rng() % static_cast<uint64_t>(FheOpKind::NUM_OPS));
        int64_t arg = static_cast<int64_t>(rng() % 200000) - 100000;
        steps.push_back({op, arg, 0.0});
    }
    auto res = g_engine.eval_int_sequence(x, steps);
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
