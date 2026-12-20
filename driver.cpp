#include "driver.h"
#include "native_executor.h"
#include "fhe_executor.h"
#include "utils.h"
#include "feedback.h"

#include <iostream>
#include <stdexcept>
#include <cassert>
#include <cmath>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <cstring>
#include <limits>
#include <fstream>
#include <ctime>
#include <iomanip>
#include <sstream>

static bool starts_with(const std::string& str, const std::string& prefix) {
    return str.rfind(prefix, 0) == 0;
}

static bool is_reexec_dedup_enabled() {
    const char* env = std::getenv("EIDOLON_REEXEC_DEDUP");
    if (!env) return true;
    return std::string(env) != "0";
}

static void check_sic_limit_and_exit_if_needed() {
    auto& fb = FeedbackContext::getInstance();
    if (fb.isSICLimitReached()) {
        fb.writeStatsIfConfigured();
        std::cout << "[Eidolon] Reached SIC_LIMIT=" << fb.getSICLimit()
                  << " (SIC=" << fb.getSIC() << ", VIC=" << fb.getVIC() << "). Exiting.\n";
        std::exit(0);
    }
}

void LogCrashCase(
    const std::string& library,
    const std::string& mode,
    const std::string& test_type,
    int64_t input_x,
    const std::vector<int64_t>& coeffs,
    const std::map<std::string, std::string>& results)
{
    std::ostringstream filename_oss;
    filename_oss << "crashes_" << library << "_" << mode << ".log";
    std::string log_filename = filename_oss.str();

    std::ofstream log_file(log_filename, std::ios_base::app);
    if (!log_file.is_open()) {
        std::cerr << "!!! CRITICAL: Failed to open crash log file: " << log_filename << std::endl;
        return;
    }

    std::time_t t = std::time(nullptr);
    std::tm tm = *std::localtime(&t);
    log_file << "==========================================================\n";
    log_file << "CRASH DETECTED at " << std::put_time(&tm, "%Y-%m-%d %H:%M:%S") << "\n";
    log_file << "----------------------------------------------------------\n";
    log_file << "Test Info:\n";
    log_file << "  Library: " << library << "\n";
    log_file << "  Mode:    " << mode << "\n";
    log_file << "  Type:    " << test_type << "\n";
    log_file << "----------------------------------------------------------\n";

    log_file << "Parsed Input:\n";
    log_file << "  x = " << input_x << "\n";
    log_file << "  coeffs = { ";
    for (size_t i = 0; i < coeffs.size(); ++i) {
        log_file << coeffs[i] << (i == coeffs.size() - 1 ? "" : ", ");
    }
    log_file << " }\n";

    log_file << "----------------------------------------------------------\n";
    log_file << "Results:\n";
    for (const auto& pair : results) {
        log_file << "  - " << std::setw(10) << std::left << (pair.first + ":") << pair.second << "\n";
    }
    log_file << "==========================================================\n\n";

    log_file.close();
    std::cerr << "!!! Inconsistency detected! Details logged to " << log_filename << std::endl;
}

void LogCrashCase(
    const std::string& library,
    const std::string& mode,
    const std::string& test_type,
    double input_x,
    const std::vector<double>& coeffs,
    const std::map<std::string, std::string>& results)
{
    std::ostringstream filename_oss;
    filename_oss << "crashes_" << library << "_" << mode << ".log";
    std::string log_filename = filename_oss.str();

    std::ofstream log_file(log_filename, std::ios_base::app);
    if (!log_file.is_open()) {
        std::cerr << "!!! CRITICAL: Failed to open crash log file: " << log_filename << std::endl;
        return;
    }

    std::time_t t = std::time(nullptr);
    std::tm tm = *std::localtime(&t);
    log_file << "==========================================================\n";
    log_file << "CRASH DETECTED at " << std::put_time(&tm, "%Y-%m-%d %H:%M:%S") << "\n";
    log_file << "----------------------------------------------------------\n";
    log_file << "Test Info:\n";
    log_file << "  Library: " << library << "\n";
    log_file << "  Mode:    " << mode << "\n";
    log_file << "  Type:    " << test_type << "\n";
    log_file << "----------------------------------------------------------\n";

    log_file << "Parsed Input:\n";
    log_file << std::fixed << std::setprecision(10);
    log_file << "  x = " << input_x << "\n";
    log_file << "  coeffs = { ";
    for (size_t i = 0; i < coeffs.size(); ++i) {
        log_file << coeffs[i] << (i == coeffs.size() - 1 ? "" : ", ");
    }
    log_file << " }\n";
    log_file << std::defaultfloat;

    log_file << "----------------------------------------------------------\n";
    log_file << "Results:\n";
    for (const auto& pair : results) {
        log_file << "  - " << std::setw(10) << std::left << (pair.first + ":") << pair.second << "\n";
    }
    log_file << "==========================================================\n\n";

    log_file.close();
    std::cerr << "!!! Inconsistency detected! Details logged to " << log_filename << std::endl;
}

void LogCrashCase(
    const std::string& library,
    const std::string& mode,
    const std::string& test_type,
    const std::string& expression,
    const std::map<std::string, std::string>& results)
{
    std::ostringstream filename_oss;
    filename_oss << "crashes_" << library << "_" << mode << ".log";
    std::string log_filename = filename_oss.str();

    std::ofstream log_file(log_filename, std::ios_base::app);
    if (!log_file.is_open()) {
        std::cerr << "!!! CRITICAL: Failed to open crash log file: " << log_filename << std::endl;
        return;
    }

    std::time_t t = std::time(nullptr);
    std::tm tm = *std::localtime(&t);
    log_file << "==========================================================\n";
    log_file << "CRASH DETECTED at " << std::put_time(&tm, "%Y-%m-%d %H:%M:%S") << "\n";
    log_file << "----------------------------------------------------------\n";
    log_file << "Test Info:\n";
    log_file << "  Library: " << library << "\n";
    log_file << "  Mode:    " << mode << "\n";
    log_file << "  Type:    " << test_type << "\n";
    log_file << "----------------------------------------------------------\n";

    log_file << "Parsed Input:\n";
    log_file << "  expression = " << expression << "\n";

    log_file << "----------------------------------------------------------\n";
    log_file << "Results:\n";
    for (const auto& pair : results) {
        log_file << "  - " << std::setw(10) << std::left << (pair.first + ":") << pair.second << "\n";
    }
    log_file << "==========================================================\n\n";

    log_file.close();
    std::cerr << "!!! Inconsistency detected! Details logged to " << log_filename << std::endl;
}

Driver::Driver() = default;
Driver::~Driver() = default;

std::optional<int64_t> Driver::get_plaintext_modulus_from_executor() const {
    if (fhe_executor) {
        return fhe_executor->get_plaintext_modulus();
    }
    return std::nullopt;
}

void Driver::initialize(const std::string& library_name, const std::string& test_mode) {
    std::string canonical_lib = (library_name == "HElib") ? "HELib" : library_name;
    std::cout << "[Driver] Initializing..." << std::endl;
    native_executor = std::make_unique<NativeExecutor>();
    try {
        fhe_executor = std::make_unique<FheExecutor>(canonical_lib, test_mode);
    } catch (const std::exception& e) {
        std::cerr << "[Driver] Failed to create FheExecutor: " << e.what() << std::endl;
        throw;
    }
    is_initialized = true;
    current_mode = test_mode;
    current_library = canonical_lib;
    std::cout << "[Driver] Initialization complete." << std::endl;
}

void Driver::run(const uint8_t* data, size_t size) {
    if (!is_initialized) return;

    if (current_library == "OpenFHE" && current_mode == "TFHE") {
        run_boolean_logic_test(data, size);
    } else if (current_library == "TFHE" && current_mode == "TFHE") {
        run_integer_test(data, size);
    } else if (current_mode == "BFV" || current_mode == "BGV") {
        run_integer_test(data, size);
    } else if (current_mode == "CKKS") {
        run_real_test(data, size);
    } else {
        std::cerr << "[Driver] Warning: Unsupported library/mode combination: "
                  << current_library << "/" << current_mode << std::endl;
    }
}

std::string Driver::generateLogicalExpression(int depth) {
    if (depth <= 0) return (rand() % 2 == 0 ? "1" : "0");

    std::ostringstream expression;
    if (depth > 1 && rand() % 5 == 0) {
        std::string operand = generateLogicalExpression(depth - 1);
        expression << "(NOT " << operand << ")";
        return expression.str();
    }

    std::string left = generateLogicalExpression(depth - 1);
    std::string right = generateLogicalExpression(depth - 1);

    int op = rand() % 6;
    switch (op) {
        case 0: expression << "(" << left << " AND " << right << ")"; break;
        case 1: expression << "(" << left << " OR " << right << ")"; break;
        case 2: expression << "(" << left << " NAND " << right << ")"; break;
        case 3: expression << "(" << left << " NOR " << right << ")"; break;
        case 4: expression << "(" << left << " XOR " << right << ")"; break;
        case 5: expression << "(" << left << " XNOR " << right << ")"; break;
    }
    return expression.str();
}

void Driver::run_boolean_logic_test(const uint8_t* data, size_t size) {
    if (size < sizeof(int)) return;

    int max_depth;
    memcpy(&max_depth, data, sizeof(int));
    max_depth = std::max(1, std::min(max_depth, 4));

    std::string expression = generateLogicalExpression(max_depth);

    auto& fb = FeedbackContext::getInstance();
    fb.recordSupportedInput();

    std::map<std::string, std::string> results;
    results["Native"] = native_executor->execute_logical_expression(expression);
    results["FHE (Standard)"] = fhe_executor->execute_logical_expression(expression, EvaluationStrategy::STANDARD);
    results["FHE (Factor)"] = fhe_executor->execute_logical_expression(expression, EvaluationStrategy::FACTOR);
    results["FHE (Horner)"] = fhe_executor->execute_logical_expression(expression, EvaluationStrategy::HORNER);

    std::string ground_truth = results["Native"];
    if (starts_with(ground_truth, "ERROR_")) {
        check_sic_limit_and_exit_if_needed();
        return;
    }

    bool all_ok = (!starts_with(results["FHE (Standard)"], "ERROR_") &&
                   !starts_with(results["FHE (Factor)"], "ERROR_") &&
                   !starts_with(results["FHE (Horner)"], "ERROR_"));
    bool is_inconsistent = (results["FHE (Standard)"] != ground_truth ||
                            results["FHE (Factor)"] != ground_truth ||
                            results["FHE (Horner)"] != ground_truth);

    if (all_ok && !is_inconsistent) {
        fb.recordValidInput();
        fb.setLastRunSuccess(true);
    } else {
        fb.setLastRunSuccess(false);
    }

    if (is_inconsistent) {
        fb.recordRawMismatch();
        bool confirmed = true;
        if (is_reexec_dedup_enabled()) {
            std::string re_std = fhe_executor->execute_logical_expression(expression, EvaluationStrategy::STANDARD);
            std::string re_fac = fhe_executor->execute_logical_expression(expression, EvaluationStrategy::FACTOR);
            std::string re_hor = fhe_executor->execute_logical_expression(expression, EvaluationStrategy::HORNER);
            confirmed = (re_std != ground_truth || re_fac != ground_truth || re_hor != ground_truth);
        }
        if (confirmed) {
            fb.recordConfirmedBug();
            LogCrashCase(current_library, current_mode, "Boolean Logic", expression, results);
        }
    }

    check_sic_limit_and_exit_if_needed();
}

void Driver::run_real_test(const uint8_t* data, size_t size) {
    if (size < 12) return;

    double input_x;
    uint32_t coeff_count;
    memcpy(&input_x, data, sizeof(double));
    memcpy(&coeff_count, data + sizeof(double), sizeof(uint32_t));
    if (coeff_count == 0 || coeff_count > 64) return;
    if (size != sizeof(double) + sizeof(uint32_t) + coeff_count * sizeof(double)) return;

    std::vector<double> coeffs(coeff_count);
    memcpy(coeffs.data(), data + sizeof(double) + sizeof(uint32_t), coeff_count * sizeof(double));
    if (coeffs.empty()) coeffs.push_back(0.0);

    auto& fb = FeedbackContext::getInstance();
    fb.recordSupportedInput();

    auto eval_once = [&]() {
        std::map<std::string, std::string> res;
        res["Native"] = native_executor->execute(input_x, coeffs);
        res["Horner"] = fhe_executor->execute(input_x, coeffs, EvaluationStrategy::HORNER);
        res["Standard"] = fhe_executor->execute(input_x, coeffs, EvaluationStrategy::STANDARD);
        if (current_library == "SEAL" || current_library == "HELib") {
            res["Factor"] = fhe_executor->execute(input_x, coeffs, EvaluationStrategy::FACTOR);
        }
        return res;
    };

    std::map<std::string, std::string> results = eval_once();
    const double tolerance = 0.5;

    auto check_real_results = [&](const std::map<std::string, std::string>& res,
                                  bool& out_valid, bool& out_inconsistent) {
        out_valid = false;
        out_inconsistent = false;

        if (res.at("Native").find("nan") != std::string::npos ||
            res.at("Native").find("inf") != std::string::npos) {
            return;
        }

        std::vector<std::pair<std::string, double>> successful_fhe_results;
        for (const auto& pair : res) {
            if (pair.first != "Native" && !starts_with(pair.second, "ERROR_")) {
                try {
                    double v = std::stod(pair.second);
                    if (std::isfinite(v)) {
                        successful_fhe_results.push_back({pair.first, v});
                    }
                } catch (const std::exception&) {}
            }
        }

        if (successful_fhe_results.empty()) {
            return;
        }

        try {
            double native_val = std::stod(res.at("Native"));
            size_t matching_native = 0;
            for (const auto& p : successful_fhe_results) {
                if (std::abs(p.second - native_val) <= tolerance) {
                    ++matching_native;
                }
            }
            if (matching_native == successful_fhe_results.size()) {
                out_valid = true;
                return;
            }
            if (successful_fhe_results.size() >= 2) {
                const double ref = successful_fhe_results[0].second;
                bool fhe_agree = true;
                for (size_t i = 1; i < successful_fhe_results.size(); ++i) {
                    if (std::abs(successful_fhe_results[i].second - ref) > tolerance) {
                        fhe_agree = false;
                        break;
                    }
                }
                if (fhe_agree && std::abs(ref - native_val) > tolerance) {
                    // Consistent FHE deviation from native baseline (e.g., Bug #1)
                    out_inconsistent = true;
                } else if (!fhe_agree) {
                    out_inconsistent = true;
                }
            }
        } catch (const std::exception&) {}
    };

    bool is_valid = false;
    bool is_inconsistent = false;
    check_real_results(results, is_valid, is_inconsistent);

    if (is_valid) {
        fb.recordValidInput();
    }
    fb.setLastRunSuccess(is_valid);

    if (is_inconsistent) {
        fb.recordRawMismatch();
        bool confirmed = true;
        if (is_reexec_dedup_enabled()) {
            auto re_results = eval_once();
            bool re_valid = false, re_inconsistent = false;
            check_real_results(re_results, re_valid, re_inconsistent);
            confirmed = re_inconsistent;
        }
        if (confirmed) {
            fb.recordConfirmedBug();
            LogCrashCase(current_library, current_mode, "Real (CKKS)", input_x, coeffs, results);
        }
    }

    check_sic_limit_and_exit_if_needed();
}

void Driver::run_integer_test(const uint8_t* data, size_t size) {
    if (size < 12) return;

    auto p_opt = fhe_executor->get_plaintext_modulus();
    if (!p_opt) {
        assert(false && "Integer scheme must provide a plaintext modulus.");
        return;
    }
    const int64_t P = *p_opt;

    uint64_t x_u64;
    uint32_t coeff_count;
    memcpy(&x_u64, data, sizeof(uint64_t));
    memcpy(&coeff_count, data + sizeof(uint64_t), sizeof(uint32_t));
    if (coeff_count == 0 || coeff_count > 64) return;
    if (size != sizeof(uint64_t) + sizeof(uint32_t) + coeff_count * sizeof(int32_t)) return;

    int64_t input_x = static_cast<int64_t>(x_u64);
    std::vector<int32_t> coeffs_i32(coeff_count);
    memcpy(coeffs_i32.data(), data + sizeof(uint64_t) + sizeof(uint32_t), coeff_count * sizeof(int32_t));
    std::vector<int64_t> coeffs(coeffs_i32.begin(), coeffs_i32.end());

    for (int64_t c : coeffs) { if (c <= 0) return; }
    if (coeffs.empty()) return;

    auto& fb = FeedbackContext::getInstance();
    fb.recordSupportedInput();

    NativeOutputFormat native_format = (current_library == "SEAL" && current_mode == "BFV")
                                     ? NativeOutputFormat::HEX_MODULAR
                                     : NativeOutputFormat::DECIMAL_SYMMETRIC;

    auto eval_once = [&]() {
        std::map<std::string, std::string> res;
        res["Native"] = native_executor->execute(input_x, coeffs, P, native_format);
        res["Horner"] = fhe_executor->execute(input_x, coeffs, EvaluationStrategy::HORNER);
        res["Standard"] = fhe_executor->execute(input_x, coeffs, EvaluationStrategy::STANDARD);
        if (current_library == "SEAL" || current_library == "OpenFHE" || current_library == "HELib") {
            res["Factor"] = fhe_executor->execute(input_x, coeffs, EvaluationStrategy::FACTOR);
        }
        return res;
    };

    auto check_int_results = [&](const std::map<std::string, std::string>& res,
                                 bool& out_valid, bool& out_inconsistent) {
        out_valid = false;
        out_inconsistent = false;

        const size_t MAX_REASONABLE_RESULT_LENGTH = 30;
        std::vector<std::pair<std::string, std::string>> successful_fhe_results;
        for (const auto& pair : res) {
            if (pair.first != "Native") {
                bool is_error = starts_with(pair.second, "ERROR_") ||
                                pair.second.length() > MAX_REASONABLE_RESULT_LENGTH;
                if (!is_error) successful_fhe_results.push_back(pair);
            }
        }

        if (successful_fhe_results.empty()) {
            return;
        }

        const std::string& native_result = res.at("Native");
        size_t num_equal_to_native = 0;
        for (const auto& pair : successful_fhe_results) {
            if (pair.second == native_result) {
                ++num_equal_to_native;
            }
        }

        if (successful_fhe_results.size() == 1) {
            out_valid = (num_equal_to_native == 1);
            return;
        }

        if (num_equal_to_native >= 2) {
            out_valid = true;
            return;
        }

        const std::string& ground_truth_fhe = successful_fhe_results[0].second;
        bool all_fhe_agree = true;
        for (size_t i = 1; i < successful_fhe_results.size(); ++i) {
            if (successful_fhe_results[i].second != ground_truth_fhe) {
                all_fhe_agree = false;
                break;
            }
        }

        if (all_fhe_agree && ground_truth_fhe != native_result) {
            out_inconsistent = true;
        } else if (!all_fhe_agree) {
            out_inconsistent = true;
        }
    };

    std::map<std::string, std::string> results = eval_once();
    bool is_valid = false;
    bool is_inconsistent = false;
    check_int_results(results, is_valid, is_inconsistent);

    if (is_valid) {
        fb.recordValidInput();
    }
    fb.setLastRunSuccess(is_valid);

    if (is_inconsistent) {
        fb.recordRawMismatch();
        bool confirmed = true;
        if (is_reexec_dedup_enabled()) {
            auto re_results = eval_once();
            bool re_valid = false, re_inconsistent = false;
            check_int_results(re_results, re_valid, re_inconsistent);
            confirmed = re_inconsistent;
        }
        if (confirmed) {
            fb.recordConfirmedBug();
            LogCrashCase(current_library, current_mode, "Integer", input_x, coeffs, results);
        }
    }

    check_sic_limit_and_exit_if_needed();
}
