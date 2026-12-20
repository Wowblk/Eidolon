// CLFuzz FHE Adaptation Harness (Paper Sections 3 & 6)
// Semantic-aware API fuzzing: extracts parameter/modulus constraints from FHE API
// signatures and mutates typed API call sequences without noise-budget feedback
// or Equivalence Expression Transformation oracle.

#include "../common/fhe_ops.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <random>
#include <string>
#include <vector>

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
    if (size < 4) return 0;

    if ((g_lib == "OpenFHE" && g_mode == "TFHE") || g_lib == "TFHE") {
        uint8_t n_gates = std::clamp<uint8_t>(data[0] % 6 + 1, 1, 6);
        std::vector<uint8_t> bits(n_gates + 1), gates(n_gates);
        for (size_t i = 0; i < bits.size(); ++i) bits[i] = data[(1 + i) % size] & 1;
        for (size_t i = 0; i < gates.size(); ++i) gates[i] = data[(2 + i) % size] % 7;
        auto res = g_engine.eval_bool_sequence(bits, gates);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    if (g_mode == "CKKS") {
        if (size < 12) return 0;
        double x = 0.0;
        uint32_t count = 0;
        memcpy(&x, data, sizeof(double));
        memcpy(&count, data + sizeof(double), sizeof(uint32_t));
        if (!std::isfinite(x)) x = 1.0;
        x = std::clamp(x, -100.0, 100.0);
        count = std::clamp<uint32_t>(count % 8 + 1, 1, 8);

        std::vector<ApiStep> steps;
        size_t pos = 12;
        for (uint32_t i = 0; i < count; ++i) {
            uint8_t op_raw = (pos < size) ? data[pos++] : static_cast<uint8_t>(i);
            double arg = 1.5;
            if (pos + sizeof(double) <= size) {
                memcpy(&arg, data + pos, sizeof(double));
                pos += sizeof(double);
            }
            if (!std::isfinite(arg)) arg = 1.5;
            arg = std::clamp(arg, -100.0, 100.0);
            steps.push_back({static_cast<FheOpKind>(op_raw % static_cast<uint8_t>(FheOpKind::NUM_OPS)), 1, arg});
        }
        auto res = g_engine.eval_real_sequence(x, steps);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    // Integer schemes (BFV / BGV): semantic-aware API call sequence without noise feedback
    if (size < 12) return 0;
    int64_t x = 0;
    uint32_t count = 0;
    memcpy(&x, data, sizeof(int64_t));
    memcpy(&count, data + sizeof(int64_t), sizeof(uint32_t));
    int64_t bound = std::max<int64_t>(2, g_p_mod / 2 - 1);
    x = x % bound;
    count = std::clamp<uint32_t>(count % 9 + 1, 1, 9);

    std::vector<ApiStep> steps;
    size_t pos = 12;
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t op_raw = (pos < size) ? data[pos++] : static_cast<uint8_t>(i);
        int32_t arg = 2;
        if (pos + sizeof(int32_t) <= size) {
            memcpy(&arg, data + pos, sizeof(int32_t));
            pos += sizeof(int32_t);
        }
        arg = static_cast<int32_t>((std::llabs(arg) % bound) + 1);
        steps.push_back({static_cast<FheOpKind>(op_raw % static_cast<uint8_t>(FheOpKind::NUM_OPS)), arg, 0.0});
    }
    auto res = g_engine.eval_int_sequence(x, steps);
    if (res.supported) st.recordSIC();
    if (res.valid) st.recordVIC();
    baseline_check_sic_limit();
    return 0;
}

// Semantic-aware custom mutator (CLFuzz): keeps type signatures and plaintext modulus bounds
// valid, but mutates API call count and opcodes blindly with respect to ciphertext noise budget.
extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t maxSize, unsigned int seed) {
    std::mt19937 rng(seed);
    if ((g_lib == "OpenFHE" && g_mode == "TFHE") || g_lib == "TFHE") {
        if (maxSize < 16) return LLVMFuzzerMutate(data, size, maxSize);
        for (size_t i = 0; i < 16; ++i) data[i] = static_cast<uint8_t>(rng() & 0xFF);
        return 16;
    }

    if (rng() % 4 == 0) {
        return LLVMFuzzerMutate(data, size, maxSize);
    }

    uint32_t steps = static_cast<uint32_t>(rng() % 8 + 1);
    if (g_mode == "CKKS") {
        size_t req = 12 + steps * (1 + sizeof(double));
        if (req > maxSize) return LLVMFuzzerMutate(data, size, maxSize);
        std::uniform_real_distribution<double> dist(-50.0, 50.0);
        double x = dist(rng);
        memcpy(data, &x, sizeof(double));
        memcpy(data + sizeof(double), &steps, sizeof(uint32_t));
        size_t pos = 12;
        for (uint32_t i = 0; i < steps; ++i) {
            data[pos++] = static_cast<uint8_t>(rng() % static_cast<uint32_t>(FheOpKind::NUM_OPS));
            double a = dist(rng);
            memcpy(data + pos, &a, sizeof(double));
            pos += sizeof(double);
        }
        return req;
    } else {
        size_t req = 12 + steps * (1 + sizeof(int32_t));
        if (req > maxSize) return LLVMFuzzerMutate(data, size, maxSize);
        int32_t bound = static_cast<int32_t>(std::max<int64_t>(2, std::min<int64_t>(g_p_mod / 2 - 1, 32767)));
        int64_t x = static_cast<int64_t>(rng() % (2 * bound)) - bound;
        memcpy(data, &x, sizeof(int64_t));
        memcpy(data + sizeof(int64_t), &steps, sizeof(uint32_t));
        size_t pos = 12;
        for (uint32_t i = 0; i < steps; ++i) {
            data[pos++] = static_cast<uint8_t>(rng() % static_cast<uint32_t>(FheOpKind::NUM_OPS));
            int32_t a = static_cast<int32_t>(rng() % bound) + 1;
            memcpy(data + pos, &a, sizeof(int32_t));
            pos += sizeof(int32_t);
        }
        return req;
    }
}
