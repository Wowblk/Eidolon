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

constexpr double LOW_NOISE_THRESHOLD = 10.0; 
constexpr double HIGH_NOISE_THRESHOLD = 80.0;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
    const char* lib_env = std::getenv("FUZZ_LIB");
    const char* mode_env = std::getenv("FUZZ_MODE");
    
    if (!lib_env || !mode_env) {
        std::cerr << "Error: FUZZ_LIB and FUZZ_MODE environment variables must be set.\n";
        return -1;
    }
    global_library_name = lib_env;
    global_test_mode = mode_env;

    {
        const char* sic_limit_env = std::getenv("SIC_LIMIT");
        if (sic_limit_env) {
            try {
                uint64_t lim = std::stoull(std::string(sic_limit_env));
                FeedbackContext::getInstance().setSICLimit(lim);
            } catch (...) {
                FeedbackContext::getInstance().setSICLimit(100000);
            }
        } else {
            FeedbackContext::getInstance().setSICLimit(100000);
        }
    }
    
    srand(time(NULL));

    std::cout << "---  Eidolon ---" << std::endl;
    std::cout << "[+] Target Library: " << global_library_name << std::endl;
    std::cout << "[+] Test Mode     : " << global_test_mode << std::endl;
    std::cout << "---------------------------------------" << std::endl;

    try {
        fuzz_driver.initialize(global_library_name, global_test_mode);
    } catch (const std::exception& e) {
        std::cerr << "Fatal Error during initialization: " << e.what() << std::endl;
        return -1;
    }

    if (global_test_mode == "BFV" || global_test_mode == "BGV" || (global_library_name == "TFHE" && global_test_mode == "TFHE")) {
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





extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                                          size_t maxSize, unsigned int seed) {
    
    srand(seed);
    
    {
        if (false && global_plaintext_modulus > 0) {
            uint64_t new_x = rand() % (global_plaintext_modulus*2 + 1); 
            uint32_t count = rand() % 8 + 1;
            size_t req_size = 12 + count * 4;
            if (req_size > maxSize) count = (maxSize > 12) ? (maxSize - 12) / 4 : 0;
            if (count == 0) return 0;
            std::vector<int32_t> coeffs;
            for (uint32_t i = 0; i < count; ++i) {
                coeffs.push_back(rand() % (global_plaintext_modulus + 1)); 
            }
            req_size = 12 + count * 4;
            memcpy(data, &new_x, 8);
            memcpy(data + 8, &count, 4);
            if(count > 0) memcpy(data + 12, coeffs.data(), count * 4);
            return req_size;
        }
        return LLVMFuzzerMutate(data, size, maxSize);
    }

    
    auto random_double_safe = []() { return (double(rand()) / RAND_MAX) * 20.0 - 10.0; };
    auto random_double_normal = []() { return (double(rand()) / RAND_MAX) * 200.0 - 100.0; };

    
    if ((global_library_name == "SEAL" && (global_test_mode == "BFV" || global_test_mode == "BGV")) ||
        (global_library_name == "HELib")) {

        bool is_ckks = (global_library_name == "HELib" && global_test_mode == "CKKS");
        
        uint32_t max_len = is_ckks ? 5 : ((global_test_mode == "BGV") ? 15 : 8);
        double high_thresh = (global_library_name == "HElib") ? 15.0 : HIGH_NOISE_THRESHOLD;
        double low_thresh = (global_library_name == "HElib") ? 15.0 : LOW_NOISE_THRESHOLD;

        if (rand() % 100 < 5) { 
            if (is_ckks) {
                double new_x = random_double_normal();
                uint32_t count = rand() % max_len + 1;
                size_t req_size = sizeof(double) + sizeof(uint32_t) + count * sizeof(double);
                if (req_size > maxSize) count = (maxSize > 12) ? (maxSize - 12) / sizeof(double) : 0;
                if (count == 0) return 0;
                std::vector<double> coeffs;
                for (uint32_t i = 0; i < count; ++i) coeffs.push_back(random_double_normal());
                req_size = 12 + count * sizeof(double);
                memcpy(data, &new_x, sizeof(double));
                memcpy(data + sizeof(double), &count, 4);
                if(count > 0) memcpy(data + 12, coeffs.data(), count * sizeof(double));
                return req_size;
            } else { 
                if (global_plaintext_modulus <= 2) return LLVMFuzzerMutate(data, size, maxSize);
                const int32_t coeff_range = global_plaintext_modulus / 2 - 1;
                uint64_t new_x = rand() % coeff_range;
                uint32_t count = rand() % max_len + 1;
                size_t req_size = 12 + count * 4;
                if (req_size > maxSize) count = (maxSize > 12) ? (maxSize - 12) / 4 : 0;
                if (count == 0) return 0;
                std::vector<int32_t> coeffs;
                for (uint32_t i = 0; i < count; ++i) coeffs.push_back(rand() % coeff_range + 1);
                req_size = 12 + count * 4;
                memcpy(data, &new_x, 8);
                memcpy(data + 8, &count, 4);
                if(count > 0) memcpy(data + 12, coeffs.data(), count * 4);
                return req_size;
            }
        } 
        else { 
            auto noise_opt = FeedbackContext::getInstance().getNoiseBudget();

           
            if (!noise_opt.has_value() || size < 12) {
                if (is_ckks) { 
                    double new_x = random_double_safe();
                    uint32_t count = rand() % 2 + 2;
                    if (12 + count * sizeof(double) > maxSize) count = 1;
                    if (count == 0) return 0;
                    std::vector<double> coeffs;
                    for (uint32_t i = 0; i < count; ++i) coeffs.push_back(random_double_safe());
                    size_t new_size = 12 + count * sizeof(double);
                    memcpy(data, &new_x, 8);
                    memcpy(data + 8, &count, 4);
                    if (count > 0) memcpy(data + 12, coeffs.data(), count * sizeof(double));
                    return new_size;
                } else { 
                    return LLVMFuzzerMutate(data, size, maxSize);
                }
            }
            
            double noise = *noise_opt;

            if (is_ckks) {
                double x; uint32_t count;
                memcpy(&x, data, 8); memcpy(&count, data + 8, 4);
                if (size != 12 + count * sizeof(double)) return LLVMFuzzerMutate(data, size, maxSize);
                std::vector<double> coeffs(count);
                if(count > 0) memcpy(coeffs.data(), data + 12, count * sizeof(double));
                
                if (noise > high_thresh && coeffs.size() < max_len) coeffs.push_back(random_double_normal());
                else if (noise < low_thresh && coeffs.size() > 1) coeffs.pop_back();
                else if (!coeffs.empty()) coeffs[rand() % coeffs.size()] += random_double_normal() * 0.1;
                
                count = coeffs.size();
                size_t new_size = 12 + count * sizeof(double);
                if (new_size > maxSize) return size;
                memcpy(data, &x, 8); memcpy(data + 8, &count, 4);
                if(count > 0) memcpy(data + 12, coeffs.data(), count * sizeof(double));
                return new_size;
            } else { 
                uint64_t x; uint32_t count;
                memcpy(&x, data, 8); memcpy(&count, data + 8, 4);
                if (size != 12 + count * 4) return LLVMFuzzerMutate(data, size, maxSize);
                std::vector<int32_t> coeffs(count);
                if(count > 0) memcpy(coeffs.data(), data + 12, count * 4);
                for (auto& c : coeffs) { if (c <= 0) c = 1; }

                const int32_t coeff_range = global_plaintext_modulus / 2 - 1;
                if (noise > high_thresh && coeffs.size() < max_len) coeffs.push_back(rand() % coeff_range + 1);
                else if (noise < low_thresh && coeffs.size() > 1) coeffs.pop_back();
                else if (!coeffs.empty()) {
                    int idx = rand() % coeffs.size();
                    coeffs[idx] += (rand() % 21 - 10);
                    coeffs[idx] = std::max(1, std::min(coeffs[idx], coeff_range));
                }

                count = coeffs.size();
                size_t new_size = 12 + count * 4;
                if (new_size > maxSize) return size;
                memcpy(data, &x, 8); memcpy(data + 8, &count, 4);
                if(count > 0) memcpy(data + 12, coeffs.data(), count * 4);
                return new_size;
            }
        }
    }


    if (global_library_name == "OpenFHE" || (global_library_name == "SEAL" && global_test_mode == "CKKS")) {
        auto last_success_opt = FeedbackContext::getInstance().getLastRunSuccess();
        bool is_ckks = (global_test_mode == "CKKS");

        if (!last_success_opt.has_value() || !(*last_success_opt)) { 
            if (is_ckks) {
                double new_x = random_double_safe();
                uint32_t count = rand() % 2 + 2;
                size_t req_size = sizeof(double) + sizeof(uint32_t) + count * sizeof(double);
                if (req_size > maxSize) count = (maxSize > 12) ? (maxSize - 12) / sizeof(double) : 0;
                if (count == 0) return 0;
                std::vector<double> coeffs;
                for (uint32_t i = 0; i < count; ++i) coeffs.push_back(random_double_safe());
                req_size = 12 + count * sizeof(double);
                memcpy(data, &new_x, 8);
                memcpy(data + 8, &count, 4);
                if(count > 0) memcpy(data + 12, coeffs.data(), count * sizeof(double));
                return req_size;
            } else { 
                const int32_t coeff_range = 65537 / 4;
                uint64_t new_x = rand() % coeff_range;
                uint32_t count = rand() % 2 + 2;
                size_t req_size = 12 + count * 4;
                if (req_size > maxSize) count = (maxSize > 12) ? (maxSize - 12) / 4 : 0;
                if (count == 0) return 0;
                std::vector<int32_t> coeffs;
                for (uint32_t i = 0; i < count; ++i) coeffs.push_back(rand() % coeff_range + 1);
                req_size = 12 + count * 4;
                memcpy(data, &new_x, 8);
                memcpy(data + 8, &count, 4);
                if(count > 0) memcpy(data + 12, coeffs.data(), count * 4);
                return req_size;
            }
        } else {
            if (is_ckks) {
                double x; uint32_t count;
                memcpy(&x, data, 8); memcpy(&count, data + 8, 4);
                if (size != 12 + count * sizeof(double)) return LLVMFuzzerMutate(data, size, maxSize);
                std::vector<double> coeffs(count);
                if(count > 0) memcpy(coeffs.data(), data + 12, count * sizeof(double));
                
                const uint32_t max_len = 8;
                if (rand() % 10 == 0 && coeffs.size() < max_len) {
                    coeffs.push_back(random_double_normal());
                } else if (!coeffs.empty()) {
                    int idx = rand() % coeffs.size();
                    coeffs[idx] += random_double_normal() * 0.05;
                    coeffs[idx] = std::max(-1000.0, std::min(coeffs[idx], 1000.0));
                }
                
                count = coeffs.size();
                size_t new_size = 12 + count * sizeof(double);
                if (new_size > maxSize) return size;
                memcpy(data, &x, 8); memcpy(data + 8, &count, 4);
                if(count > 0) memcpy(data + 12, coeffs.data(), count * sizeof(double));
                return new_size;
            } else { 
                uint64_t x; uint32_t count;
                memcpy(&x, data, 8); memcpy(&count, data + 8, 4);
                if (size != 12 + count * 4) return LLVMFuzzerMutate(data, size, maxSize);
                std::vector<int32_t> coeffs(count);
                if(count > 0) memcpy(coeffs.data(), data + 12, count * 4);

                const int32_t coeff_range = 65537 / 2 - 1;
                uint32_t max_len = (global_test_mode == "BFV") ? 8 : 15;
                for(auto& c : coeffs) { if (c <= 0) c = 1;}

                if (rand() % 10 == 0 && coeffs.size() < max_len) {
                    coeffs.push_back(rand() % coeff_range + 1);
                } else if (!coeffs.empty()) {
                    int idx = rand() % coeffs.size();
                    coeffs[idx] += (rand() % 21 - 10);
                    coeffs[idx] = std::max(1, std::min(coeffs[idx], coeff_range));
                }
                
                count = coeffs.size();
                size_t new_size = 12 + count * 4;
                if (new_size > maxSize) return size;
                memcpy(data, &x, 8);
                memcpy(data + 8, &count, 4);
                if(count > 0) memcpy(data + 12, coeffs.data(), count * 4);
                return new_size;
            }
        }
    }
    

    return LLVMFuzzerMutate(data, size, maxSize);
}