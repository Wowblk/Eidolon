#include "driver.h"
#include "native_executor.h"
#include "fhe_executor.h"
#include "utils.h"
#include "feedback.h"

#include <iostream>
#include <stdexcept>
#include <cassert>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <cstring>
#include <limits>
#include <fuzzer/FuzzedDataProvider.h>

#include <fstream>
#include <ctime>
#include <iomanip>
#include <sstream>

bool starts_with(const std::string& str, const std::string& prefix) {
    return str.rfind(prefix, 0) == 0;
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
    std::cout << "[Driver] Initializing..." << std::endl;
    native_executor = std::make_unique<NativeExecutor>();
    try {
        fhe_executor = std::make_unique<FheExecutor>(library_name, test_mode);
    } catch (const std::exception& e) {
        std::cerr << "[Driver] Failed to create FheExecutor: " << e.what() << std::endl;
        throw; 
    }
    is_initialized = true;
    current_mode = test_mode;
    current_library = library_name;
    std::cout << "[Driver] Initialization complete." << std::endl;
}

void Driver::run(const uint8_t* data, size_t size) {
    if (!is_initialized) return;

    if (current_library == "OpenFHE" && current_mode == "TFHE") {
        run_boolean_logic_test(data, size);
    } 
    else if (current_library == "TFHE" && current_mode == "TFHE") {
        run_integer_test(data, size); 
    }
    else if (current_mode == "BFV" || current_mode == "BGV") {
        run_integer_test(data, size);
    } 
    else if (current_mode == "CKKS") {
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

    std::map<std::string, std::string> results;
    results["Native"] = native_executor->execute_logical_expression(expression);
    results["FHE (Standard)"] = fhe_executor->execute_logical_expression(expression, EvaluationStrategy::STANDARD);
    results["FHE (Factor)"] = fhe_executor->execute_logical_expression(expression, EvaluationStrategy::FACTOR);
    results["FHE (Horner)"] = fhe_executor->execute_logical_expression(expression, EvaluationStrategy::HORNER);

    std::string ground_truth = results["Native"];
    if (starts_with(ground_truth, "ERROR_")) {
        return; 
    }

    bool is_inconsistent = false;
    if (results["FHE (Standard)"] != ground_truth) is_inconsistent = true;
    if (results["FHE (Factor)"] != ground_truth) is_inconsistent = true;
    if (results["FHE (Horner)"] != ground_truth) is_inconsistent = true;
    
    
    if (is_inconsistent) {
        LogCrashCase(current_library, current_mode, "Boolean Logic", expression, results);
    }
}

void Driver::run_real_test(const uint8_t* data, size_t size) {
    if (size < 12) return;

    double input_x;
    uint32_t coeff_count;
    memcpy(&input_x, data, sizeof(double));
    memcpy(&coeff_count, data + sizeof(double), sizeof(uint32_t));
    if (size != sizeof(double) + sizeof(uint32_t) + coeff_count * sizeof(double)) return;

    std::vector<double> coeffs(coeff_count);
    if (coeff_count > 0) {
        memcpy(coeffs.data(), data + sizeof(double) + sizeof(uint32_t), coeff_count * sizeof(double));
    }
    if (coeffs.empty()) coeffs.push_back(0.0);


    std::map<std::string, std::string> results;
    results["Native"] = native_executor->execute(input_x, coeffs);
    results["Horner"] = fhe_executor->execute(input_x, coeffs, EvaluationStrategy::HORNER);
    results["Standard"] = fhe_executor->execute(input_x, coeffs, EvaluationStrategy::STANDARD);

    if (current_library == "SEAL" || current_library == "HELib") { 
        results["Factor"] = fhe_executor->execute(input_x, coeffs, EvaluationStrategy::FACTOR);
    }

    const double tolerance = 0.5;
    
    if (current_library == "HElib") {
        try {
            if (results["Native"].find("nan") != std::string::npos || results["Native"].find("inf") != std::string::npos) {
                 return; 
            }
            double native_val = std::stod(results["Native"]);
            bool is_inconsistent = false;
            for (const auto& pair : results) {
                if (pair.first != "Native" && !starts_with(pair.second, "ERROR_")) {
                    try {
                        if (std::abs(std::stod(pair.second) - native_val) > tolerance) {
                            is_inconsistent = true;
                            break;
                        }
                    } catch (const std::invalid_argument&) {
                        is_inconsistent = true; break;
                    }
                }
            }
            if (is_inconsistent) {
                LogCrashCase(current_library, current_mode, "Real (CKKS)", input_x, coeffs, results);
            }
        } catch (const std::invalid_argument&) {
            LogCrashCase(current_library, current_mode, "Real (CKKS) - NATIVE FAILURE", input_x, coeffs, results);
        }
    } 
    else {
        std::vector<std::pair<std::string, double>> successful_fhe_results;
        for (const auto& pair : results) {
            if (pair.first != "Native" && !starts_with(pair.second, "ERROR_")) {
                try {
                    successful_fhe_results.push_back({pair.first, std::stod(pair.second)});
                } catch (const std::invalid_argument&) {}
            }
        }
        
        bool last_run_successful = false;
        if (successful_fhe_results.size() < 2) {
            last_run_successful = (successful_fhe_results.size() == 1);
        } else {
            const double ground_truth_fhe = successful_fhe_results[0].second;
            bool all_consistent = true;
            for (size_t i = 1; i < successful_fhe_results.size(); ++i) {
                if (std::abs(successful_fhe_results[i].second - ground_truth_fhe) > tolerance) {
                    all_consistent = false;
                    break;
                }
            }
            last_run_successful = all_consistent;
        }
        
        FeedbackContext::getInstance().setLastRunSuccess(last_run_successful);

        if (!last_run_successful && successful_fhe_results.size() >= 2) {
            LogCrashCase(current_library, current_mode, "Real (CKKS)", input_x, coeffs, results);
        }
    }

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
    if (size != sizeof(uint64_t) + sizeof(uint32_t) + coeff_count * sizeof(int32_t)) return;
    
    int64_t input_x = static_cast<int64_t>(x_u64);
    std::vector<int32_t> coeffs_i32(coeff_count);
    if(coeff_count > 0) memcpy(coeffs_i32.data(), data + sizeof(uint64_t) + sizeof(uint32_t), coeff_count * sizeof(int32_t));
    std::vector<int64_t> coeffs(coeffs_i32.begin(), coeffs_i32.end());

    for (int64_t c : coeffs) { if (c <= 0) return; }
    if (coeffs.empty()) return;

    std::map<std::string, std::string> results;
    NativeOutputFormat native_format = (current_library == "SEAL" && current_mode == "BFV") 
                                     ? NativeOutputFormat::HEX_MODULAR 
                                     : NativeOutputFormat::DECIMAL_SYMMETRIC;
    
    results["Native"] = native_executor->execute(input_x, coeffs, P, native_format);
    results["Horner"] = fhe_executor->execute(input_x, coeffs, EvaluationStrategy::HORNER);
    results["Standard"] = fhe_executor->execute(input_x, coeffs, EvaluationStrategy::STANDARD);


    if (current_library == "SEAL" || current_library == "OpenFHE" || current_library == "HELib") {
        results["Factor"] = fhe_executor->execute(input_x, coeffs, EvaluationStrategy::FACTOR);
        
    }


    const size_t MAX_REASONABLE_RESULT_LENGTH = 30;
    std::vector<std::pair<std::string, std::string>> successful_fhe_results;
    for (const auto& pair : results) {
        if (pair.first != "Native") {
            bool is_error = starts_with(pair.second, "ERROR_") || pair.second.length() > MAX_REASONABLE_RESULT_LENGTH;
            if (!is_error) successful_fhe_results.push_back(pair);
        }
    }



    bool last_run_successful = false;
    if (successful_fhe_results.size() < 2) {
        last_run_successful = (successful_fhe_results.size() == 1);
    } else {

        const std::string native_result = results["Native"];

        size_t num_equal_to_native = 0;
        for (const auto& pair : successful_fhe_results) {
            if (pair.second == native_result) {
                ++num_equal_to_native;
            }
        }
        if (num_equal_to_native >= 2) {
            last_run_successful = true;
        } else {
            const std::string& ground_truth_fhe = successful_fhe_results[0].second;
            bool all_consistent = true;
            for (size_t i = 1; i < successful_fhe_results.size(); ++i) {
                if (successful_fhe_results[i].second != ground_truth_fhe) {
                    all_consistent = false;
                    break;
                }
            }
            last_run_successful = all_consistent;
        }
    }

    if (current_library == "OpenFHE") {
        FeedbackContext::getInstance().setLastRunSuccess(last_run_successful);
    }

    if (!last_run_successful && successful_fhe_results.size() >= 2) {
        LogCrashCase(current_library, current_mode, "Integer", input_x, coeffs, results);
    }



}