#pragma once

#include <atomic>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

// Exact API subset shared with Eidolon's adapters (no unshared APIs like EvalSquare/EvalSub)
enum class FheApiOp : uint8_t {
    ENC_DEC = 0,
    ADD_CT_CT = 1,
    ADD_CT_PT = 2,
    MULT_CT_CT = 3,
    MULT_CT_PT = 4,
    NUM_OPS = 5
};

struct BaselineStats {
    static BaselineStats& getInstance() {
        static BaselineStats inst;
        return inst;
    }

    void configure(const std::string& tool, const std::string& lib,
                   const std::string& mode, const std::string& stats_path) {
        std::lock_guard<std::mutex> lk(mtx);
        tool_name = tool;
        library_name = lib;
        test_mode = mode;
        stats_file = stats_path;
    }

    void setSICLimit(uint64_t lim) { sic_limit.store(lim); }
    uint64_t recordSIC() { return sic.fetch_add(1) + 1; }
    uint64_t recordVIC() { return vic.fetch_add(1) + 1; }
    void recordDiscrepancy() { discrepancies.fetch_add(1); }

    bool limitReached() const {
        uint64_t lim = sic_limit.load();
        return lim > 0 && sic.load() >= lim;
    }

    void flush() {
        std::lock_guard<std::mutex> lk(mtx);
        if (stats_file.empty()) return;
        std::ofstream out(stats_file);
        if (!out.is_open()) return;
        uint64_t s = sic.load();
        uint64_t v = vic.load();
        double ratio = (s > 0) ? (100.0 * static_cast<double>(v) / static_cast<double>(s)) : 0.0;
        out << "{\n"
            << "  \"tool\": \"" << tool_name << "\",\n"
            << "  \"library\": \"" << library_name << "\",\n"
            << "  \"mode\": \"" << test_mode << "\",\n"
            << "  \"sic\": " << s << ",\n"
            << "  \"vic\": " << v << ",\n"
            << "  \"valid_ratio_pct\": " << std::fixed << std::setprecision(2) << ratio << ",\n"
            << "  \"discrepancies\": " << discrepancies.load() << "\n"
            << "}\n";
    }

private:
    BaselineStats() = default;
    std::mutex mtx;
    std::string tool_name;
    std::string library_name;
    std::string test_mode;
    std::string stats_file;
    std::atomic<uint64_t> sic{0};
    std::atomic<uint64_t> vic{0};
    std::atomic<uint64_t> sic_limit{0};
    std::atomic<uint64_t> discrepancies{0};
};

struct OpEvalOutcome {
    bool supported = false;
    bool valid = false;
    bool discrepancy = false;
    std::string fhe_result;
    std::string expected_result;
};

class BaselineFheEngine {
public:
    BaselineFheEngine();
    ~BaselineFheEngine();

    void initialize(const std::string& library_name, const std::string& test_mode);
    int64_t plaintext_modulus() const;
    const std::string& library() const { return lib_; }
    const std::string& mode() const { return mode_; }

    // Single / repeated primitive FHE API call (no arithmetic expression tree; Paper Fig. 3a)
    OpEvalOutcome eval_int_api(int64_t a, int64_t b, FheApiOp op, uint32_t repeat_depth = 1);
    OpEvalOutcome eval_real_api(double a, double b, FheApiOp op, uint32_t repeat_depth = 1);
    OpEvalOutcome eval_bool_gate(uint8_t bit_a, uint8_t bit_b, uint8_t gate_id);

    // Standard-only polynomial evaluation (for grammar-based Peach without equivalence oracle or noise feedback)
    OpEvalOutcome eval_int_poly_standard(int64_t x, const std::vector<int64_t>& coeffs);
    OpEvalOutcome eval_real_poly_standard(double x, const std::vector<double>& coeffs);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    std::string lib_;
    std::string mode_;
};

std::string canonicalize_baseline_lib(const std::string& lib);
void baseline_check_sic_limit();
