// Cryptofuzz FHE Adaptation Harness (Paper Sections 3 & 6)
// Coverage-guided byte-stream Datasource deserialization + single/chained FHE
// differential checks without FHE semantic awareness or noise-budget feedback.

#include "../common/fhe_ops.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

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

    size_t remaining() const { return size_ - pos_; }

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
        uint8_t n = 0;
        if (!ds.get(n)) return 0;
        size_t ng = (n % 5) + 1;
        std::vector<uint8_t> bits(ng + 1, 0), gates(ng, 0);
        for (auto& b : bits) ds.get(b);
        for (auto& g : gates) ds.get(g);
        auto res = g_engine.eval_bool_sequence(bits, gates);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    uint8_t mode_flag = 0;
    if (!ds.get(mode_flag)) return 0;

    if (g_mode == "CKKS") {
        double a = 0.0, b = 0.0;
        if (!ds.get(a)) return 0;
        if (!std::isfinite(a)) return 0;
        if ((mode_flag & 1) == 0 && ds.get(b)) {
            if (!std::isfinite(b)) return 0;
            auto op = static_cast<FheOpKind>((mode_flag >> 1) % static_cast<uint8_t>(FheOpKind::NUM_OPS));
            auto res = g_engine.eval_real_differential(a, b, op);
            if (res.supported) st.recordSIC();
            if (res.valid) st.recordVIC();
            if (res.discrepancy) st.recordDiscrepancy();
        } else {
            std::vector<ApiStep> steps;
            while (ds.remaining() >= 9 && steps.size() < 10) {
                uint8_t op_b = 0;
                double arg = 0.0;
                ds.get(op_b);
                ds.get(arg);
                steps.push_back({static_cast<FheOpKind>(op_b % static_cast<uint8_t>(FheOpKind::NUM_OPS)), 0, arg});
            }
            if (steps.empty()) steps.push_back({FheOpKind::SQUARE, 0, a});
            auto res = g_engine.eval_real_sequence(a, steps);
            if (res.supported) st.recordSIC();
            if (res.valid) st.recordVIC();
        }
        baseline_check_sic_limit();
        return 0;
    }

    int64_t a = 0, b = 0;
    if (!ds.get(a)) return 0;
    if ((mode_flag & 1) == 0 && ds.get(b)) {
        auto op = static_cast<FheOpKind>((mode_flag >> 1) % static_cast<uint8_t>(FheOpKind::NUM_OPS));
        auto res = g_engine.eval_int_differential(a, b, op);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        if (res.discrepancy) st.recordDiscrepancy();
    } else {
        std::vector<ApiStep> steps;
        while (ds.remaining() >= 5 && steps.size() < 12) {
            uint8_t op_b = 0;
            int32_t arg = 0;
            ds.get(op_b);
            ds.get(arg);
            steps.push_back({static_cast<FheOpKind>(op_b % static_cast<uint8_t>(FheOpKind::NUM_OPS)), arg, 0.0});
        }
        if (steps.empty()) steps.push_back({FheOpKind::SQUARE, a, 0.0});
        auto res = g_engine.eval_int_sequence(a, steps);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
    }
    baseline_check_sic_limit();
    return 0;
}
