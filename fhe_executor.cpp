#include "openfhe_adapter.h"
#include "seal_adapter.h"
#include "helib_adapter.h" 
#include "tfhe_adapter.h" 
#include "fhe_executor.h" 

#include <stdexcept>
#include <iostream>

FheExecutor::FheExecutor(const std::string& library_name, const std::string& test_mode) {

    std::cout << "[FheExecutor] Creating implementation for " 
              << library_name << "/" << test_mode << "..." << std::endl;
    if (library_name == "OpenFHE") {
        implementation = std::make_unique<OpenfheAdapter>(test_mode);
    } else if (library_name == "SEAL") {
        implementation = std::make_unique<SealAdapter>(test_mode);
    } else if (library_name == "HELib" || library_name == "HElib") {
        implementation = std::make_unique<HelibAdapter>(test_mode);
    } else if (library_name == "TFHE") {
        implementation = std::make_unique<TfheAdapter>(test_mode);
    } else {
        throw std::runtime_error("Unsupported FHE library specified: " + library_name);
    }
    
    implementation->setup();
}

FheExecutor::~FheExecutor() = default;
std::string FheExecutor::execute(int64_t input_x, const std::vector<int64_t>& coeffs, EvaluationStrategy strategy) {
    return implementation->evaluate_polynomial(input_x, coeffs, strategy);

}

std::string FheExecutor::execute(double input_x, const std::vector<double>& coeffs, EvaluationStrategy strategy) {
    return implementation->evaluate_polynomial(input_x, coeffs, strategy);
}

std::string FheExecutor::execute_logical_expression(const std::string& expr, EvaluationStrategy strategy) {
    return implementation->evaluate_logical_expression(expr, strategy);
}

std::optional<int64_t> FheExecutor::get_plaintext_modulus() const {
    return implementation->get_plaintext_modulus();
}