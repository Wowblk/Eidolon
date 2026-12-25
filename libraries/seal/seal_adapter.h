#pragma once

#include "fhe_executor.h"
#include "seal/seal.h"
#include <memory> 

class SealAdapter : public FheImplementation {
public:
    SealAdapter(const std::string& mode);
    ~SealAdapter() override;

    void setup() override;
    std::string evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs, EvaluationStrategy strategy) override;
    
    std::string evaluate_polynomial(double, const std::vector<double>&, EvaluationStrategy) override;
    
    std::string evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) override;

    std::optional<int64_t> get_plaintext_modulus() const override;

private:
    std::string mode;
    bool is_setup_done = false;

    std::shared_ptr<seal::SEALContext> context;
    seal::SecretKey secret_key;
    seal::PublicKey public_key;
    seal::RelinKeys relin_keys;
    seal::GaloisKeys galois_keys;

    std::unique_ptr<seal::Encryptor> encryptor;
    std::unique_ptr<seal::Evaluator> evaluator;
    std::unique_ptr<seal::Decryptor> decryptor;
    std::unique_ptr<seal::BatchEncoder> batch_encoder;
    std::unique_ptr<seal::CKKSEncoder> ckks_encoder;

    double scale;
    uint64_t plain_modulus_val;
    
    seal::Ciphertext bfv_evaluate_power(int64_t input_x, const std::vector<int64_t>& coeffs) const;
    seal::Ciphertext bgv_evaluate_power(int64_t input_x, const std::vector<int64_t>& coeffs) const; 
};