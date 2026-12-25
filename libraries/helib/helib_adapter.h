#pragma once

#include "fhe_executor.h"
#include <helib/helib.h> 
#include <memory>       

class HelibAdapter : public FheImplementation {
public:
    HelibAdapter(const std::string& mode);
    ~HelibAdapter() override;

    void setup() override;
    
    std::string evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs, EvaluationStrategy strategy) override;
    
    std::string evaluate_polynomial(double, const std::vector<double>&, EvaluationStrategy) override;

    std::string evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) override;

    
    std::optional<int64_t> get_plaintext_modulus() const override;

private:
    std::string mode;
    bool is_setup_done = false; 


    std::unique_ptr<helib::Context> context;
    std::unique_ptr<helib::SecKey> secret_key;
    const helib::PubKey* public_key = nullptr; 

    long p_modulus = -1; 
    double ckks_precision_scale = 0.0;
};