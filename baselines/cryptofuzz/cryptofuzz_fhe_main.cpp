// Cryptofuzz FHE Adaptation Harness (Paper Section 3 Fig. 3a & Section 6)
// Coverage-guided byte-stream Datasource deserialization + primitive FHE API
// differential checks WITHOUT FHE semantic bounds, arithmetic expressions, or
// noise-budget awareness.

#include "../common/fhe_ops.h"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

namespace {
class CryptoDatasource {
public:
    CryptoDatasource(const uint8_t* data, size_t size) : data_(data), size_(size), pos_(0) {}
    template <typename T>
    bool get(T& out) {
        if (pos_ + sizeof(T) > size_) return false;
        memcpy(&out, data_ + pos_, sizeof(T));
        pos_ += sizeof(T);
        return true;
    }
private:
    const uint8_t* data_;
    size_t size_;
    size_t pos_;
};
}  // namespace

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
    st.configure("Cryptofuzz", g_lib, g_mode, sf ? sf : "");
    if (const char* lim = std::getenv("SIC_LIMIT")) {
        try { st.setSICLimit(std::stoull(lim)); } catch (...) {}
    }
    std::atexit(flush_stats);
    std::cout << "[Baseline:Cryptofuzz] Initialized " << g_lib << "/" << g_mode << "\n";
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    auto& st = BaselineStats::getInstance();
    CryptoDatasource ds(data, size);

    if ((g_lib == "OpenFHE" && g_mode == "TFHE") || g_lib == "TFHE") {
        uint8_t a = 0, b = 0, g = 0;
        if (!ds.get(a) || !ds.get(b) || !ds.get(g)) return 0;
        auto res = g_engine.eval_bool_gate(a, b, g);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    uint8_t op_b = 0, rep_b = 0;
    if (!ds.get(op_b) || !ds.get(rep_b)) return 0;
    auto op = static_cast<FheApiOp>(op_b % static_cast<uint8_t>(FheApiOp::NUM_OPS));
    uint32_t rep = (rep_b % 5) + 1;

    if (g_mode == "CKKS") {
        double a = 0.0, b = 0.0;
        if (!ds.get(a) || !ds.get(b)) return 0;
        auto r1 = g_engine.eval_real_api(a, b, op, rep);
        if (r1.supported) st.recordSIC();
        if (r1.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    int64_t a = 0, b = 0;
    if (!ds.get(a) || !ds.get(b)) return 0;
    auto r1 = g_engine.eval_int_api(a, b, op, rep);
    if (r1.supported) st.recordSIC();
    if (r1.valid) st.recordVIC();
    baseline_check_sic_limit();
    return 0;
}
