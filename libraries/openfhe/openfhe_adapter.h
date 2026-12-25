#pragma once

#include "fhe_executor.h" 
#include <memory>        
#include <string>
#include "openfhe.h"



class OpenfheAdapter : public FheImplementation {
public:

    OpenfheAdapter(const std::string& mode);

    ~OpenfheAdapter() override;

    void setup() override;
     
    std::string evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs, EvaluationStrategy strategy) override;
   
    std::string evaluate_polynomial(double input_x, const std::vector<double>& coeffs, EvaluationStrategy strategy) override;

    std::string evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) override;

    std::optional<int64_t> get_plaintext_modulus() const override;

private:

    lbcrypto::LWECiphertext eval_logic_recursive(std::istringstream& iss);

    std::string mode;
    lbcrypto::CryptoContext<lbcrypto::DCRTPoly> crypto_context;
    lbcrypto::KeyPair<lbcrypto::DCRTPoly>       key_pair;
    
    lbcrypto::BinFHEContext                     bin_fhe_context;
    lbcrypto::LWEPrivateKey                     bin_fhe_sk;


    bool is_setup_done = false;

    std::string apply_demorgan(const std::string& expr);

    
};