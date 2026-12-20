#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <iostream>
#include <cstdlib>
#include <set>
#include <algorithm>
#include <cstring>
#include <cmath>
#include <limits>
#include <random>
#include "driver.h"
#include "feedback.h"

extern "C" size_t LLVMFuzzerMutate(uint8_t* data, size_t size, size_t maxSize);

static Driver fuzz_driver;
static int64_t global_plaintext_modulus = 0;
static std::string global_test_mode;
static std::string global_library_name;
static std::string global_mutator_mode = "noise_aware";
static double global_tau_low_ratio = 0.10;
static double global_tau_high_ratio = 0.80;

static void write_stats_on_exit() {
    FeedbackContext::getInstance().writeStatsIfConfigured();
}

static std::string canonicalize_library(const std::string& lib) {
    if (lib == "HElib" || lib == "helib" || lib == "HELib") return "HELib";
    return lib;
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    const char* lib_env = std::getenv("FUZZ_LIB");
    const char* mode_env = std::getenv("FUZZ_MODE");

    if (!lib_env || !mode_env) {
        std::cerr << "Error: FUZZ_LIB and FUZZ_MODE environment variables must be set.\n";
        return -1;
    }
    global_library_name = canonicalize_library(lib_env);
    global_test_mode = mode_env;

    if (const char* mut_env = std::getenv("EIDOLON_MUTATOR")) {
        global_mutator_mode = mut_env;
    }
    if (const char* tau_low_env = std::getenv("TAU_LOW_RATIO")) {
        try {
            double v = std::stod(tau_low_env);
            if (v > 0.0 && v < 1.0) global_tau_low_ratio = v;
        } catch (...) {}
    }
    if (const char* tau_high_env = std::getenv("TAU_HIGH_RATIO")) {
        try {
            double v = std::stod(tau_high_env);
            if (v > 0.0 && v <= 1.0) global_tau_high_ratio = v;
        } catch (...) {}
    }

    auto& fb = FeedbackContext::getInstance();
    if (const char* sic_limit_env = std::getenv("SIC_LIMIT")) {
        try {
            fb.setSICLimit(std::stoull(sic_limit_env));
        } catch (...) {}
    }
    if (const char* stats_file_env = std::getenv("EIDOLON_STATS_FILE")) {
        fb.setStatsFile(stats_file_env);
    }
    fb.setRunMetadata(global_library_name, global_test_mode, global_mutator_mode,
                      global_tau_low_ratio, global_tau_high_ratio);
    std::atexit(write_stats_on_exit);

    std::cout << "---  Eidolon ---" << std::endl;
    std::cout << "[+] Target Library: " << global_library_name << std::endl;
    std::cout << "[+] Test Mode     : " << global_test_mode << std::endl;
    std::cout << "[+] Mutator       : " << global_mutator_mode
              << " (tau_low=" << global_tau_low_ratio
              << ", tau_high=" << global_tau_high_ratio << ")" << std::endl;
    std::cout << "---------------------------------------" << std::endl;

    try {
        fuzz_driver.initialize(global_library_name, global_test_mode);
    } catch (const std::exception& e) {
        std::cerr << "Fatal Error during initialization: " << e.what() << std::endl;
        return -1;
    }

    if (global_test_mode == "BFV" || global_test_mode == "BGV" ||
        (global_library_name == "TFHE" && global_test_mode == "TFHE")) {
        auto p_opt = fuzz_driver.get_plaintext_modulus_from_executor();
        if (p_opt && *p_opt > 0) {
            global_plaintext_modulus = *p_opt;
            std::cout << "[FuzzerInitialize] Plaintext modulus set to: " << global_plaintext_modulus << std::endl;
        } else {
            std::cerr << "[FuzzerInitialize] Warning: Could not get valid plaintext modulus. Using fallback 2048." << std::endl;
            global_plaintext_modulus = 2048;
        }
    }

    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    fuzz_driver.run(Data, Size);
    return 0;
}

static size_t encode_int_poly(uint8_t* data, size_t maxSize, uint64_t x, const std::vector<int32_t>& coeffs) {
    uint32_t count = static_cast<uint32_t>(coeffs.size());
    size_t req_size = sizeof(uint64_t) + sizeof(uint32_t) + count * sizeof(int32_t);
    if (req_size > maxSize || count == 0) return 0;
    memcpy(data, &x, sizeof(uint64_t));
    memcpy(data + sizeof(uint64_t), &count, sizeof(uint32_t));
    memcpy(data + sizeof(uint64_t) + sizeof(uint32_t), coeffs.data(), count * sizeof(int32_t));
    return req_size;
}

static size_t encode_double_poly(uint8_t* data, size_t maxSize, double x, const std::vector<double>& coeffs) {
    uint32_t count = static_cast<uint32_t>(coeffs.size());
    size_t req_size = sizeof(double) + sizeof(uint32_t) + count * sizeof(double);
    if (req_size > maxSize || count == 0) return 0;
    memcpy(data, &x, sizeof(double));
    memcpy(data + sizeof(double), &count, sizeof(uint32_t));
    memcpy(data + sizeof(double) + sizeof(uint32_t), coeffs.data(), count * sizeof(double));
    return req_size;
}

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                                          size_t maxSize, unsigned int seed) {
    std::mt19937 rng(seed);
    auto rand_int = [&](int lo, int hi) -> int {
        if (hi <= lo) return lo;
        std::uniform_int_distribution<int> dist(lo, hi);
        return dist(rng);
    };
    auto rand_double = [&](double lo, double hi) -> double {
        std::uniform_real_distribution<double> dist(lo, hi);
        return dist(rng);
    };

    // Baseline: default coverage-guided LibFuzzer mutation (Table 4 / Table 8)
    if (global_mutator_mode == "coverage" || global_mutator_mode == "default") {
        return LLVMFuzzerMutate(data, size, maxSize);
    }

    bool is_ckks = (global_test_mode == "CKKS");
    bool is_bool = (global_library_name == "OpenFHE" && global_test_mode == "TFHE");

    if (is_bool) {
        if (maxSize < sizeof(int)) return LLVMFuzzerMutate(data, size, maxSize);
        int depth = rand_int(1, 4);
        memcpy(data, &depth, sizeof(int));
        return sizeof(int);
    }

    int32_t coeff_range = (global_plaintext_modulus > 4)
                        ? static_cast<int32_t>(std::min<int64_t>(global_plaintext_modulus / 2 - 1, 32767))
                        : 1023;
    if (coeff_range < 2) coeff_range = 2;

    // Baseline: pure random generation (unaware of noise budget, Table 4)
    if (global_mutator_mode == "random") {
        uint32_t count = static_cast<uint32_t>(rand_int(1, 16));
        if (is_ckks) {
            size_t max_c = (maxSize > 12) ? (maxSize - 12) / sizeof(double) : 0;
            count = std::min<uint32_t>(count, static_cast<uint32_t>(max_c));
            if (count == 0) return 0;
            double x = rand_double(-500.0, 500.0);
            std::vector<double> coeffs(count);
            for (auto& c : coeffs) c = rand_double(-500.0, 500.0);
            return encode_double_poly(data, maxSize, x, coeffs);
        } else {
            size_t max_c = (maxSize > 12) ? (maxSize - 12) / sizeof(int32_t) : 0;
            count = std::min<uint32_t>(count, static_cast<uint32_t>(max_c));
            if (count == 0) return 0;
            uint64_t x = static_cast<uint64_t>(rand_int(0, coeff_range * 2));
            std::vector<int32_t> coeffs(count);
            for (auto& c : coeffs) c = rand_int(1, coeff_range * 2);
            return encode_int_poly(data, maxSize, x, coeffs);
        }
    }

    // Decide between Low-Noise Mutator and High-Noise Mutator (Paper Section 4.2, Eq. 1)
    bool use_low_noise_mutator = false;
    auto& fb = FeedbackContext::getInstance();

    if (global_mutator_mode == "only_low_noise") {
        use_low_noise_mutator = true;
    } else if (global_mutator_mode == "only_high_noise") {
        use_low_noise_mutator = false;
    } else {
        // Full noise-aware selection using residual noise eta and initial noise eta_0
        auto noise_opt = fb.getNoiseBudget();
        auto init_noise_opt = fb.getInitialNoiseBudget();
        auto last_ok_opt = fb.getLastRunSuccess();

        if (noise_opt.has_value()) {
            double eta0 = init_noise_opt.value_or(100.0);
            if (eta0 <= 0.0) eta0 = 100.0;
            double tau_low = global_tau_low_ratio * eta0;
            if (*noise_opt < tau_low) {
                use_low_noise_mutator = true;
            }
        } else if (last_ok_opt.has_value() && !(*last_ok_opt)) {
            // For schemes without direct noise API (e.g., OpenFHE static/correctness inference),
            // a decryption/evaluation failure signals low residual noise budget.
            use_low_noise_mutator = true;
        }
    }

    const uint32_t max_len = is_ckks ? 5u : ((global_test_mode == "BGV") ? 10u : 6u);

    // 5% fresh seed exploration
    if (rand_int(0, 99) < 5 || size < 12) {
        if (is_ckks) {
            uint32_t count = static_cast<uint32_t>(rand_int(2, 3));
            double x = rand_double(-5.0, 5.0);
            std::vector<double> coeffs(count);
            for (auto& c : coeffs) c = rand_double(-10.0, 10.0);
            size_t out = encode_double_poly(data, maxSize, x, coeffs);
            return out ? out : LLVMFuzzerMutate(data, size, maxSize);
        } else {
            uint32_t count = static_cast<uint32_t>(rand_int(2, 3));
            uint64_t x = static_cast<uint64_t>(rand_int(0, std::min(coeff_range, 64)));
            std::vector<int32_t> coeffs(count);
            for (auto& c : coeffs) c = rand_int(1, std::min(coeff_range, 64));
            size_t out = encode_int_poly(data, maxSize, x, coeffs);
            return out ? out : LLVMFuzzerMutate(data, size, maxSize);
        }
    }

    if (is_ckks) {
        double x = 0.0;
        uint32_t count = 0;
        memcpy(&x, data, sizeof(double));
        memcpy(&count, data + sizeof(double), sizeof(uint32_t));
        if (count == 0 || count > 64 || size != 12 + count * sizeof(double)) {
            uint32_t nc = static_cast<uint32_t>(rand_int(2, 3));
            std::vector<double> coeffs(nc);
            for (auto& c : coeffs) c = rand_double(-5.0, 5.0);
            return encode_double_poly(data, maxSize, rand_double(-5.0, 5.0), coeffs);
        }
        std::vector<double> coeffs(count);
        memcpy(coeffs.data(), data + 12, count * sizeof(double));

        if (!std::isfinite(x)) x = rand_double(-5.0, 5.0);
        for (auto& c : coeffs) {
            if (!std::isfinite(c)) c = rand_double(-5.0, 5.0);
        }

        if (use_low_noise_mutator) {
            // Low-Noise Mutator: reduce depth, shrink coefficients, or fine-tune values
            int action = rand_int(0, 2);
            if (action == 0 && coeffs.size() > 2) {
                coeffs.pop_back();
            } else if (action == 1) {
                int idx = rand_int(0, static_cast<int>(coeffs.size()) - 1);
                coeffs[idx] *= 0.5;
            } else {
                x = std::clamp(x * 0.5 + rand_double(-1.0, 1.0), -20.0, 20.0);
            }
        } else {
            // High-Noise Mutator: increase degree or magnify coefficients
            int action = rand_int(0, 2);
            if (action == 0 && coeffs.size() < max_len) {
                coeffs.push_back(rand_double(-50.0, 50.0));
            } else if (action == 1) {
                int idx = rand_int(0, static_cast<int>(coeffs.size()) - 1);
                coeffs[idx] = std::clamp(coeffs[idx] * 2.0 + rand_double(-10.0, 10.0), -1000.0, 1000.0);
            } else {
                x = std::clamp(x + rand_double(-10.0, 10.0), -100.0, 100.0);
            }
        }

        size_t out = encode_double_poly(data, maxSize, x, coeffs);
        return out ? out : size;
    } else {
        uint64_t x = 0;
        uint32_t count = 0;
        memcpy(&x, data, sizeof(uint64_t));
        memcpy(&count, data + sizeof(uint64_t), sizeof(uint32_t));
        if (count == 0 || count > 64 || size != 12 + count * sizeof(int32_t)) {
            uint32_t nc = static_cast<uint32_t>(rand_int(2, 3));
            std::vector<int32_t> coeffs(nc);
            for (auto& c : coeffs) c = rand_int(1, std::min(coeff_range, 64));
            return encode_int_poly(data, maxSize, static_cast<uint64_t>(rand_int(0, 32)), coeffs);
        }
        std::vector<int32_t> coeffs(count);
        memcpy(coeffs.data(), data + 12, count * sizeof(int32_t));
        for (auto& c : coeffs) {
            if (c <= 0) c = 1;
            if (c > coeff_range) c = (c % coeff_range) + 1;
        }

        if (use_low_noise_mutator) {
            // Low-Noise Mutator: remove operations, shrink coefficients, or fine-tune x
            int action = rand_int(0, 2);
            if (action == 0 && coeffs.size() > 2) {
                coeffs.pop_back();
            } else if (action == 1) {
                int idx = rand_int(0, static_cast<int>(coeffs.size()) - 1);
                coeffs[idx] = std::max(1, coeffs[idx] / 2);
            } else {
                int idx = rand_int(0, static_cast<int>(coeffs.size()) - 1);
                coeffs[idx] = std::clamp(coeffs[idx] + rand_int(-3, 3), 1, coeff_range);
            }
        } else {
            // High-Noise Mutator: insert higher-degree terms or magnify coefficients
            int action = rand_int(0, 2);
            if (action == 0 && coeffs.size() < max_len) {
                coeffs.push_back(rand_int(1, coeff_range));
            } else if (action == 1) {
                int idx = rand_int(0, static_cast<int>(coeffs.size()) - 1);
                coeffs[idx] = std::clamp(coeffs[idx] * 2 + rand_int(1, 10), 1, coeff_range);
            } else {
                x = static_cast<uint64_t>(rand_int(0, coeff_range));
            }
        }

        size_t out = encode_int_poly(data, maxSize, x, coeffs);
        return out ? out : size;
    }
}
