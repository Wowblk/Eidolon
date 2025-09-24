#include "tfhe_adapter.h"
#include <iostream>
#include <stdexcept>
#include <vector>
#include <cmath> 
#include <algorithm> 

#include "tfhe.h"



void my_boots_copy_array(LweSample* dest, const LweSample* src, int size, 
                           const TFheGateBootstrappingCloudKeySet* cloud_key) {
    for (int i = 0; i < size; ++i) {
        bootsCOPY(dest + i, src + i, cloud_key);
    }
}


TfheAdapter::TfheAdapter(const std::string& mode) 
    : mode(mode), is_setup_done(false) {
    if (mode != "TFHE") {
        throw std::runtime_error("TfheAdapter only supports TFHE mode.");
    }
}

TfheAdapter::~TfheAdapter() {
    if (key) delete_gate_bootstrapping_secret_keyset(key);
    if (params) delete_gate_bootstrapping_parameters(params);
}

void TfheAdapter::setup() {
    std::cout << "  -> [TfheAdapter] Performing one-time setup for mode: " << this->mode << std::endl;
    if (this->mode != "TFHE") { return; }

    try {
        const int minimum_lambda = 110; 
        params = new_default_gate_bootstrapping_parameters(minimum_lambda);
        
        
        key = new_random_gate_bootstrapping_secret_keyset(params);
        cloud_key = &key->cloud;

        is_setup_done = true;
        std::cout << "  -> [TfheAdapter] Setup complete for TFHE with " << nb_bits << " bits." << std::endl;

    } catch (const std::exception& e) {
        throw std::runtime_error("TFHE setup failed: " + std::string(e.what()));
    }
}



void TfheAdapter::encrypt_int_to_bits(LweSample* cipher_array, int plaintext_val, 
                                     int num_bits, const TFheGateBootstrappingSecretKeySet* sk) {
    for (int i = 0; i < num_bits; i++) {
        bootsSymEncrypt(cipher_array + i, (plaintext_val >> i) & 1, sk);
    }
}

int TfheAdapter::decrypt_bits_to_int(const LweSample* cipher_array, 
                                    int num_bits, const TFheGateBootstrappingSecretKeySet* sk) {
    int decrypted_val = 0;
    for (int i = 0; i < num_bits; i++) {
        if (bootsSymDecrypt(cipher_array + i, sk)) {
            decrypted_val += (1 << i);
        }
    }

    return decrypted_val;
}

void TfheAdapter::adder_bits(LweSample* sum, const LweSample* a, const LweSample* b, 
                            int num_bits, const TFheGateBootstrappingCloudKeySet* ck,
                            const TFheGateBootstrappingSecretKeySet* sk) {
    
    const LweParams* params = sk->params->in_out_params;
    LweSample* carry_in = new_LweSample(params);
    LweSample* carry_out = new_LweSample(params);
    
    bootsSymEncrypt(carry_in, 0, sk);
    
    LweSample* temp_xor = new_LweSample(params);
    LweSample* temp_and1 = new_LweSample(params);
    LweSample* temp_and2 = new_LweSample(params);
    
    for (int i = 0; i < num_bits; i++) {
        bootsXOR(temp_xor, a + i, b + i, ck);
        bootsXOR(sum + i, temp_xor, carry_in, ck);
        
        bootsAND(temp_and1, a + i, b + i, ck);
        bootsAND(temp_and2, carry_in, temp_xor, ck); 
        bootsOR(carry_out, temp_and1, temp_and2, ck);
        
        bootsCOPY(carry_in, carry_out, ck);
    }
    
    bootsCOPY(sum + num_bits, carry_out, ck);
    
    delete_LweSample(carry_in);
    delete_LweSample(carry_out);
    delete_LweSample(temp_xor);
    delete_LweSample(temp_and1);
    delete_LweSample(temp_and2);
}

void TfheAdapter::multiplier_bits(LweSample* result, const LweSample* a, const LweSample* b,
                                 int num_bits, const TFheGateBootstrappingCloudKeySet* ck,
                                 const TFheGateBootstrappingSecretKeySet* sk) {
    
    const LweParams* params = sk->params->in_out_params;
    
    LweSample** partial_products = new LweSample*[num_bits];
    for (int i = 0; i < num_bits; i++) {
        partial_products[i] = new_LweSample_array(num_bits, params); 
        for (int j = 0; j < num_bits; j++) {
            bootsSymEncrypt(partial_products[i] + j, 0, sk);
        }
    }
    
    LweSample* temp_bit_product = new_LweSample(params);
    
    for (int i = 0; i < num_bits; i++) { 
        for (int j = 0; j < num_bits; j++) { 
            bootsAND(temp_bit_product, a + j, b + i, ck);
            bootsCOPY(partial_products[i] + j, temp_bit_product, ck);
        }
    }
    delete_LweSample(temp_bit_product);

    for (int j = 0; j < 2 * num_bits; j++) {
        bootsSymEncrypt(result + j, 0, sk);
    }
    
    LweSample* current_sum_bits = new_LweSample_array(2 * num_bits + 1, params); 
    LweSample* shifted_partial_product_bits = new_LweSample_array(2 * num_bits, params); 
    
    for (int i = 0; i < num_bits; i++) { 
        for (int j = 0; j < 2 * num_bits; j++) {
            bootsSymEncrypt(shifted_partial_product_bits + j, 0, sk);
        }

        for (int j = 0; j < num_bits; j++) {
            if (i + j < 2 * num_bits) { 
                bootsCOPY(shifted_partial_product_bits + (i + j), partial_products[i] + j, ck);
            }
        }
        
        adder_bits(current_sum_bits, result, shifted_partial_product_bits, 2 * num_bits, ck, sk);
        
        for (int j = 0; j < 2 * num_bits; j++) {
            bootsCOPY(result + j, current_sum_bits + j, ck);
        }
    }
    
    delete_LweSample_array(2 * num_bits + 1, current_sum_bits);
    delete_LweSample_array(2 * num_bits, shifted_partial_product_bits);
    for (int i = 0; i < num_bits; i++) {
        delete_LweSample_array(num_bits, partial_products[i]);
    }
    delete[] partial_products;
}

std::string TfheAdapter::evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs, EvaluationStrategy strategy) {
    if (!is_setup_done) return "ERROR_NOT_INITIALIZED";
    if (this->mode != "TFHE") return "ERROR_INVALID_MODE_FOR_INT"; 
    if (coeffs.empty()) return "0";


    const int MAX_DEGREE = coeffs.size() - 1;
    const int MAX_RESULT_BITS = (MAX_DEGREE + 1) * nb_bits;
    const LweParams* lwe_params = params->in_out_params;


    try {
        int actual_input_x = input_x % (1 << nb_bits);
        if (actual_input_x < 0) actual_input_x += (1 << nb_bits); 

        std::vector<int> actual_coeffs(coeffs.size());
        for (size_t i = 0; i < coeffs.size(); ++i) {
            actual_coeffs[i] = coeffs[i] % (1 << nb_bits);
            if (actual_coeffs[i] < 0) actual_coeffs[i] += (1 << nb_bits);
        }

        LweSample* cipher_x = new_LweSample_array(nb_bits, lwe_params);
        LweSample* final_cipher_result = new_LweSample_array(MAX_RESULT_BITS, lwe_params); 
        
        encrypt_int_to_bits(cipher_x, actual_input_x, nb_bits, key);
        
        if (strategy == EvaluationStrategy::HORNER) {
            LweSample* current_term_cipher = new_LweSample_array(2 * nb_bits, lwe_params);
            
            encrypt_int_to_bits(final_cipher_result, actual_coeffs[0], nb_bits, key);
            for(int i = nb_bits; i < 2 * nb_bits; ++i) {
                bootsSymEncrypt(final_cipher_result + i, 0, key); 
            }

            for (size_t i = 1; i < actual_coeffs.size(); ++i) {
                multiplier_bits(current_term_cipher, final_cipher_result, cipher_x, nb_bits, cloud_key, key);
                my_boots_copy_array(final_cipher_result, current_term_cipher, 2 * nb_bits, cloud_key);
                
                LweSample* cipher_ci = new_LweSample_array(2 * nb_bits, lwe_params);
                encrypt_int_to_bits(cipher_ci, actual_coeffs[i], nb_bits, key);
                for(int j = nb_bits; j < 2 * nb_bits; ++j) { bootsSymEncrypt(cipher_ci + j, 0, key); } 

                LweSample* sum_temp = new_LweSample_array(2 * nb_bits + 1, lwe_params);
                adder_bits(sum_temp, final_cipher_result, cipher_ci, 2 * nb_bits, cloud_key, key);
                my_boots_copy_array(final_cipher_result, sum_temp, 2 * nb_bits, cloud_key);

                delete_LweSample_array(2 * nb_bits, cipher_ci);
                delete_LweSample_array(2 * nb_bits + 1, sum_temp);
            }
            delete_LweSample_array(2 * nb_bits, current_term_cipher);

        } else if (strategy == EvaluationStrategy::STANDARD) {

            encrypt_int_to_bits(final_cipher_result, actual_coeffs[0], nb_bits, key);
            for(int i = nb_bits; i < MAX_RESULT_BITS; ++i) {
                bootsSymEncrypt(final_cipher_result + i, 0, key);
            }

            LweSample* current_x_power = new_LweSample_array(nb_bits, lwe_params);
            my_boots_copy_array(current_x_power, cipher_x, nb_bits, cloud_key);
            
            LweSample* next_x_power_temp = new_LweSample_array(2 * nb_bits, lwe_params); 
            LweSample* term_cipher = new_LweSample_array(MAX_RESULT_BITS, lwe_params);
            LweSample* sum_temp = new_LweSample_array(MAX_RESULT_BITS + 1, lwe_params);
            LweSample* coeff_cipher = new_LweSample_array(nb_bits, lwe_params);

            for (int i = 1; i <= MAX_DEGREE; ++i) {
 
                encrypt_int_to_bits(coeff_cipher, actual_coeffs[i], nb_bits, key);

      
                LweSample* current_x_power_ext = new_LweSample_array(MAX_RESULT_BITS, lwe_params);
                my_boots_copy_array(current_x_power_ext, current_x_power, std::min(i * nb_bits, MAX_RESULT_BITS), cloud_key);
                for(int j = i*nb_bits; j < MAX_RESULT_BITS; ++j) bootsSymEncrypt(current_x_power_ext + j, 0, key);

                multiplier_bits(term_cipher, coeff_cipher, current_x_power_ext, MAX_RESULT_BITS, cloud_key, key); 

                delete_LweSample_array(MAX_RESULT_BITS, current_x_power_ext);


                return "ERROR_TFHE_STANDARD_TOO_COMPLEX_FOR_CURRENT_BITS";

   
            }
            
            delete_LweSample_array(nb_bits, current_x_power);
            delete_LweSample_array(2 * nb_bits, next_x_power_temp);
            delete_LweSample_array(MAX_RESULT_BITS, term_cipher);
            delete_LweSample_array(MAX_RESULT_BITS + 1, sum_temp);
            delete_LweSample_array(nb_bits, coeff_cipher);

        } else {
            return "ERROR_TFHE_UNSUPPORTED_STRATEGY";
        }
        
        int decrypted_val = decrypt_bits_to_int(final_cipher_result, MAX_RESULT_BITS, key);

        delete_LweSample_array(nb_bits, cipher_x);
        delete_LweSample_array(MAX_RESULT_BITS, final_cipher_result); 

        long current_modulus = (1L << MAX_RESULT_BITS);
        long p_half = current_modulus / 2;
        if (decrypted_val >= p_half) {
            decrypted_val -= current_modulus;
        }

        return std::to_string(decrypted_val);

    } catch (const std::exception& e) {
        return "ERROR_TFHE_EXCEPTION: " + std::string(e.what());
    }
    return "ERROR_UNKNOWN";
}

std::string TfheAdapter::evaluate_polynomial(double, const std::vector<double>&, EvaluationStrategy) {
    return "TFHE_STUB_DOUBLE_UNSUPPORTED";
}

std::string TfheAdapter::evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) {
    return "TFHE_STUB_LOGIC_UNSUPPORTED";
}

std::optional<int64_t> TfheAdapter::get_plaintext_modulus() const {
    if (is_setup_done) {

        return (1 << nb_bits); 
    }
    return std::nullopt;
}