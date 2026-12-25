#pragma once

#include "fhe_executor.h"
#include "tfhe.h"
#include <memory>        
#include <vector>        

class TfheAdapter : public FheImplementation {
public:
    TfheAdapter(const std::string& mode);
    ~TfheAdapter() override;

    void setup() override;
    
    std::string evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs, EvaluationStrategy strategy) override;
    
    std::string evaluate_polynomial(double, const std::vector<double>&, EvaluationStrategy) override;

    std::string evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) override;
    
    std::optional<int64_t> get_plaintext_modulus() const override;

private:
    std::string mode;
    bool is_setup_done = false;

    TFheGateBootstrappingParameterSet* params = nullptr;
    TFheGateBootstrappingSecretKeySet* key = nullptr;
    const TFheGateBootstrappingCloudKeySet* cloud_key = nullptr;

    const int nb_bits = 2;

    void encrypt_int_to_bits(LweSample* cipher_array, int plaintext_val, 
                             int num_bits, const TFheGateBootstrappingSecretKeySet* sk);
    int decrypt_bits_to_int(const LweSample* cipher_array, 
                            int num_bits, const TFheGateBootstrappingSecretKeySet* sk);
    
    void adder_bits(LweSample* sum, const LweSample* a, const LweSample* b, 
                    int num_bits, const TFheGateBootstrappingCloudKeySet* ck,
                    const TFheGateBootstrappingSecretKeySet* sk);


    void multiplier_bits(LweSample* result, const LweSample* a, const LweSample* b,
                         int num_bits, const TFheGateBootstrappingCloudKeySet* ck,
                         const TFheGateBootstrappingSecretKeySet* sk);
};