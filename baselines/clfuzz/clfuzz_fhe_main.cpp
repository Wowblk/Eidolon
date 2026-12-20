// CLFuzz FHE Adaptation Harness (Paper Section 3 Fig. 3a & Section 6)
// Semantic-aware FHE API fuzzing: extracts parameter/modulus bounds from API
// signatures and tests single/repeated FHE API calls WITHOUT arithmetic expression
// construction, WITHOUT Equivalence Expression oracle, and WITHOUT noise feedback.

#include "../common/fhe_ops.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <random>
#include <string>

extern "C" size_t LLVMFuzzerMutate(uint8_t* data, size_t size, size_t maxSize);

static BaselineFheEngine g_engine;
static std::string g_lib;
static std::string g_mode;
static int64_t g_p_mod = 65537;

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
    if (g_engine.plaintext_modulus() > 0) g_p_mod = g_engine.plaintext_modulus();

    auto& st = BaselineStats::getInstance();
    const char* sf = std::getenv("BASELINE_STATS_FILE");
    if (!sf) sf = std::getenv("EIDOLON_STATS_FILE");
    st.configure("CLFuzz", g_lib, g_mode, sf ? sf : "");
    if (const char* lim = std::getenv("SIC_LIMIT")) {
        try { st.setSICLimit(std::stoull(lim)); } catch (...) {}
    }
    std::atexit(flush_stats);
    std::cout << "[Baseline:CLFuzz] Initialized " << g_lib << "/" << g_mode << "\n";
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    auto& st = BaselineStats::getInstance();
    if (size < 3) return 0;

    if ((g_lib == "OpenFHE" && g_mode == "TFHE") || g_lib == "TFHE") {
        auto res = g_engine.eval_bool_gate(data[0], data[1], data[2]);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    if (size < 18) return 0;
    auto op = static_cast<FheApiOp>(data[0] % static_cast<uint8_t>(FheApiOp::NUM_OPS));
    // Without noise awareness, repeated multiplications often exceed multiplicative depth (~50% valid)
    uint32_t repeat = (data[1] % 6) + 1;

    if (g_mode == "CKKS") {
        double a = 0.0, b = 0.0;
        memcpy(&a, data + 2, sizeof(double));
        memcpy(&b, data + 10, sizeof(double));
        if (!std::isfinite(a) || !std::isfinite(b)) return 0;
        a = std::clamp(a, -100.0, 100.0);
        b = std::clamp(b, -100.0, 100.0);
        auto res = g_engine.eval_real_api(a, b, op, repeat);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    int64_t a = 0, b = 0;
    memcpy(&a, data + 2, sizeof(int64_t));
    memcpy(&b, data + 10, sizeof(int64_t));
    int64_t bound = std::max<int64_t>(2, g_p_mod / 2 - 1);
    a = a % bound;
    b = (std::llabs(b) % bound) + 1;
    auto res = g_engine.eval_int_api(a, b, op, repeat);
    if (res.supported) st.recordSIC();
    if (res.valid) st.recordVIC();
    baseline_check_sic_limit();
    return 0;
}

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t maxSize, unsigned int seed) {
    std::mt19937 rng(seed);
    if ((g_lib == "OpenFHE" && g_mode == "TFHE") || g_lib == "TFHE") {
        if (maxSize < 3) return LLVMFuzzerMutate(data, size, maxSize);
        data[0] = static_cast<uint8_t>(rng() & 1);
        data[1] = static_cast<uint8_t>(rng() & 1);
        data[2] = static_cast<uint8_t>(rng() % 7);
        return 3;
    }
    if (maxSize < 18) return LLVMFuzzerMutate(data, size, maxSize);

    data[0] = static_cast<uint8_t>(rng() % static_cast<uint32_t>(FheApiOp::NUM_OPS));
    data[1] = static_cast<uint8_t>(rng() % 6);

    if (g_mode == "CKKS") {
        std::uniform_real_distribution<double> dist(-50.0, 50.0);
        double a = dist(rng), b = dist(rng);
        memcpy(data + 2, &a, sizeof(double));
        memcpy(data + 10, &b, sizeof(double));
        return 18;
    } else {
        int64_t bound = std::max<int64_t>(2, g_p_mod / 2 - 1);
        int64_t a = static_cast<int64_t>(rng() % (2 * bound)) - bound;
        int64_t b = static_cast<int64_t>(rng() % bound) + 1;
        memcpy(data + 2, &a, sizeof(int64_t));
        memcpy(data + 10, &b, sizeof(int64_t));
        return 18;
    }
}
