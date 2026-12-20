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

enum class FheOpKind : uint8_t {
    ADD_CT_CT = 0,
    ADD_CT_PT = 1,
    SUB_CT_CT = 2,
    MULT_CT_CT = 3,
    MULT_CT_PT = 4,
    SQUARE = 5,
    NEGATE = 6,
    NUM_OPS = 7
};

struct ApiStep {
    FheOpKind op;
    int64_t int_arg = 1;
    double real_arg = 1.0;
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
    bool supported = false;     // Successfully encoded/encrypted (counts toward SIC)
    bool valid = false;         // Completed & decrypted matching expected result (counts toward VIC)
    bool discrepancy = false;   // Non-overflow mismatch observed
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

    // Execute a sequence of FHE API calls on an integer input x
    OpEvalOutcome eval_int_sequence(int64_t x, const std::vector<ApiStep>& steps);

    // Execute a sequence of FHE API calls on a real input x (CKKS)
    OpEvalOutcome eval_real_sequence(double x, const std::vector<ApiStep>& steps);

    // Execute a sequence of boolean gates on BinFHE / TFHE
    OpEvalOutcome eval_bool_sequence(const std::vector<uint8_t>& bits, const std::vector<uint8_t>& gates);

    // Cross-order differential check (used by Cryptofuzz / CDF harnesses)
    OpEvalOutcome eval_int_differential(int64_t a, int64_t b, FheOpKind op);
    OpEvalOutcome eval_real_differential(double a, double b, FheOpKind op);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    std::string lib_;
    std::string mode_;
};

std::string canonicalize_baseline_lib(const std::string& lib);
void baseline_check_sic_limit();
