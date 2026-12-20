#include "seal_adapter.h"
#include <iostream>
#include <stdexcept>
#include <vector>
#include <string>
#include <cmath>
#include "feedback.h"

using namespace seal;

inline std::string uint64_to_hex_string(std::uint64_t value)
{
    return seal::util::uint_to_hex_string(&value, std::size_t(1));
}

static bool starts_with(const std::string& str, const std::string& prefix) {
    return str.rfind(prefix, 0) == 0;
}

SealAdapter::SealAdapter(const std::string& mode) 
    : mode(mode), is_setup_done(false), plain_modulus_val(0) {}

SealAdapter::~SealAdapter() = default;

void SealAdapter::setup() {
    std::cout << "  -> [SealAdapter] Performing one-time setup for mode: " << this->mode << std::endl;
    try {
        EncryptionParameters parms;
        size_t poly_modulus_degree = 8192; 

        if (this->mode == "BFV") {
            parms = EncryptionParameters(scheme_type::bfv);
            parms.set_poly_modulus_degree(poly_modulus_degree);
            parms.set_coeff_modulus(CoeffModulus::BFVDefault(poly_modulus_degree, sec_level_type::tc128));
            parms.set_plain_modulus(1024);  
            plain_modulus_val = parms.plain_modulus().value();
        } else if (this->mode == "BGV") {
            parms = EncryptionParameters(scheme_type::bgv);
            parms.set_poly_modulus_degree(poly_modulus_degree);
            parms.set_coeff_modulus(CoeffModulus::BFVDefault(poly_modulus_degree, sec_level_type::tc128));
            parms.set_plain_modulus(65537);
            plain_modulus_val = parms.plain_modulus().value();
        } else if (this->mode == "CKKS") {
            parms = EncryptionParameters(scheme_type::ckks);
            parms.set_poly_modulus_degree(poly_modulus_degree);
            parms.set_coeff_modulus(CoeffModulus::Create(poly_modulus_degree, { 60, 40, 40, 60 }));
            scale = pow(2.0, 40);
        } else {
            throw std::runtime_error("SEAL adapter does not support mode: " + this->mode);
        }
        
        context = std::make_shared<SEALContext>(parms);
        if (!context->parameters_set()) {
            throw std::runtime_error(std::string("SEAL parameters are not valid: ") + context->parameter_error_message());
        }
        KeyGenerator keygen(*context);
        secret_key = keygen.secret_key();
        keygen.create_public_key(public_key);
        keygen.create_relin_keys(relin_keys);
        encryptor = std::make_unique<Encryptor>(*context, public_key);
        evaluator = std::make_unique<Evaluator>(*context);
        decryptor = std::make_unique<Decryptor>(*context, secret_key);
        if (this->mode == "BGV") {
            batch_encoder = std::make_unique<BatchEncoder>(*context);
        } else if (this->mode == "CKKS") {
            ckks_encoder = std::make_unique<CKKSEncoder>(*context);
            keygen.create_galois_keys(galois_keys);
        }
        is_setup_done = true;
        if (this->mode == "BFV" || this->mode == "BGV") {
            Plaintext fresh_pt("1");
            Ciphertext fresh_ct;
            encryptor->encrypt(fresh_pt, fresh_ct);
            int init_budget = decryptor->invariant_noise_budget(fresh_ct);
            FeedbackContext::getInstance().setInitialNoiseBudget(static_cast<double>(init_budget));
        }
        std::cout << "  -> [SealAdapter] Setup complete for mode: " << this->mode << std::endl;
    } catch (const std::exception& e) {
        throw std::runtime_error("SEAL setup failed for mode " + this->mode + ": " + std::string(e.what()));
    }
}

Ciphertext SealAdapter::bfv_evaluate_power(int64_t input_x, const std::vector<int64_t>& coeffs) const {
    Plaintext x_plain(uint64_to_hex_string(std::abs(input_x)));
    Ciphertext x_encrypted;
    encryptor->encrypt(x_plain, x_encrypted);
    if (input_x < 0) {
        evaluator->negate_inplace(x_encrypted);
    }
    
    Ciphertext result_encrypted;
    size_t degree = coeffs.size() - 1;
    
    int64_t c_back = coeffs.back();
    Plaintext c_back_plain(uint64_to_hex_string(std::abs(c_back)));
    encryptor->encrypt(c_back_plain, result_encrypted);
    if (c_back < 0) {
        evaluator->negate_inplace(result_encrypted);
    }

    for (int i = degree - 1; i >= 0; --i) {
        int64_t ci = coeffs[i];
        if (ci == 0) continue;

        Ciphertext x_power;
        evaluator->exponentiate(x_encrypted, degree - i, relin_keys, x_power);

        Plaintext ci_plain(uint64_to_hex_string(std::abs(ci)));
        Ciphertext term;
        evaluator->multiply_plain(x_power, ci_plain, term);
        
        if (result_encrypted.is_transparent()) {
            result_encrypted = term;
            if (ci < 0) evaluator->negate_inplace(result_encrypted);
        } else {
            if (ci >= 0) evaluator->add_inplace(result_encrypted, term);
            else evaluator->sub_inplace(result_encrypted, term);
        }
    }
    return result_encrypted;
}


seal::Ciphertext SealAdapter::bgv_evaluate_power(int64_t input_x, const std::vector<int64_t>& coeffs) const {
    Plaintext ptxt_x_abs;

    batch_encoder->encode(std::vector<uint64_t>{(uint64_t)std::abs(input_x)}, ptxt_x_abs);
    Ciphertext ct_x;
    encryptor->encrypt(ptxt_x_abs, ct_x);
    if (input_x < 0) {
        evaluator->negate_inplace(ct_x);
    }
    
    Ciphertext result_encrypted;
    size_t degree = coeffs.size() - 1;
    
    int64_t c_back = coeffs.back();
    Plaintext ptxt_c_back_abs(uint64_to_hex_string(std::abs(c_back)));
    encryptor->encrypt(ptxt_c_back_abs, result_encrypted);
    if (c_back < 0) {
        evaluator->negate_inplace(result_encrypted);
    }

    for (int i = degree - 1; i >= 0; --i) {
        int64_t ci = coeffs[i];
        if (ci == 0) continue;

        Ciphertext x_power;
        evaluator->exponentiate(ct_x, degree - i, relin_keys, x_power);

        Plaintext ptxt_ci_abs(uint64_to_hex_string(std::abs(ci)));

        Ciphertext term;
        evaluator->multiply_plain(x_power, ptxt_ci_abs, term);
        

        if (ci >= 0) {
            evaluator->add_inplace(result_encrypted, term);
        } else {
            evaluator->sub_inplace(result_encrypted, term);
        }
    }
    return result_encrypted;
}

std::string SealAdapter::evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs, EvaluationStrategy strategy) {
    if (!is_setup_done) return "ERROR_NOT_INITIALIZED";
    if (coeffs.empty()) return "0";
    

    if (this->mode == "BGV") {
        try {
            Plaintext ptxt_x_abs(uint64_to_hex_string(std::abs(input_x)));
            Ciphertext ct_x;
            encryptor->encrypt(ptxt_x_abs, ct_x);
            if (input_x < 0) {
                evaluator->negate_inplace(ct_x);
            }
            Ciphertext ct_res;
            switch (strategy) {
                case EvaluationStrategy::HORNER: {
                    int64_t c0 = coeffs[0];
                    Plaintext ptxt_c0_abs(uint64_to_hex_string(std::abs(c0)));
                    encryptor->encrypt(ptxt_c0_abs, ct_res);
                    if (c0 < 0) evaluator->negate_inplace(ct_res);

                    for (size_t i = 1; i < coeffs.size(); ++i) {
                        evaluator->multiply_inplace(ct_res, ct_x);
                        evaluator->relinearize_inplace(ct_res, relin_keys);
                        
                        int64_t ci = coeffs[i];
                        Plaintext ptxt_ci_abs(uint64_to_hex_string(std::abs(ci)));
                        
                        if (ci >= 0) evaluator->add_plain_inplace(ct_res, ptxt_ci_abs);
                        else evaluator->sub_plain_inplace(ct_res, ptxt_ci_abs);
                    }
                    break;
                }
                case EvaluationStrategy::STANDARD: {
                    size_t degree = coeffs.size() - 1;
                    int64_t c_back = coeffs.back();
                    Plaintext ptxt_c_back_abs(uint64_to_hex_string(std::abs(c_back)));
                    encryptor->encrypt(ptxt_c_back_abs, ct_res);
                    if (c_back < 0) evaluator->negate_inplace(ct_res);

                    Ciphertext ct_x_power = ct_x;
                    for (int i = degree - 1; i >= 0; --i) {
                        int64_t ci = coeffs[i];
                        if(ci == 0) { 
                            if (i > 0) {
                                evaluator->multiply_inplace(ct_x_power, ct_x);
                                evaluator->relinearize_inplace(ct_x_power, relin_keys);
                            }
                            continue;
                        }
                        Plaintext ptxt_ci_abs(uint64_to_hex_string(std::abs(ci)));
                        
                        Ciphertext term;
                        evaluator->multiply_plain(ct_x_power, ptxt_ci_abs, term);
                        
                        if (ci >= 0) evaluator->add_inplace(ct_res, term);
                        else evaluator->sub_inplace(ct_res, term);

                        if (i > 0) {
                            evaluator->multiply_inplace(ct_x_power, ct_x);
                            evaluator->relinearize_inplace(ct_x_power, relin_keys);
                        }
                    }
                    break;
                }
                case EvaluationStrategy::POWER: {
                    ct_res = bgv_evaluate_power(input_x, coeffs);
                    break;
                }
                case EvaluationStrategy::FACTOR: {
                    std::vector<int64_t> even_poly_coeffs, odd_poly_coeffs;
                    size_t degree = coeffs.size() - 1;

                    for(size_t i = 0; i <= degree; ++i) {
                        if ((degree - i) % 2 == 0) even_poly_coeffs.push_back(coeffs[i]);
                    }
                    for(size_t i = 0; i <= degree; ++i) {
                        if ((degree - i) % 2 != 0) odd_poly_coeffs.push_back(coeffs[i]);
                    }
                    
                    Ciphertext ct_even;
                    if (!even_poly_coeffs.empty()) {
                        ct_even = bgv_evaluate_power(input_x, even_poly_coeffs);
                    } else {
                        Plaintext ptxt_zero("0");
                        encryptor->encrypt(ptxt_zero, ct_even);
                    }
                    
                    Ciphertext ct_odd;
                    if (!odd_poly_coeffs.empty()) {
                        ct_odd = bgv_evaluate_power(input_x, odd_poly_coeffs);
                    } else {
                        Plaintext ptxt_zero("0");
                        encryptor->encrypt(ptxt_zero, ct_odd);
                    }

                    evaluator->add(ct_even, ct_odd, ct_res);
                    break;
                }
                default:
                    return "ERROR_SEAL_BGV_UNSUPPORTED_STRATEGY";
            }
            
            try {
                int noise_budget = decryptor->invariant_noise_budget(ct_res);
                FeedbackContext::getInstance().updateNoiseBudget(static_cast<double>(noise_budget));
            } catch (const std::logic_error&) {}

            Plaintext ptxt_res;
            decryptor->decrypt(ct_res, ptxt_res);
            
            std::string hex_val = ptxt_res.to_string();
            
            int64_t final_result = std::stoull(hex_val, nullptr, 16);
            const int64_t p_half = plain_modulus_val / 2;
            if (final_result > p_half) final_result -= plain_modulus_val;
            
            return std::to_string(final_result);

        } catch (const std::exception& e) {
            return "ERROR_SEAL_BGV_EXCEPTION: " + std::string(e.what());
        }
    } else if (this->mode == "BFV") {
        try {
            Ciphertext result_encrypted;

            switch (strategy) {
                case EvaluationStrategy::HORNER: {
                    Plaintext x_plain(uint64_to_hex_string(std::abs(input_x)));
                    Ciphertext x_encrypted;
                    encryptor->encrypt(x_plain, x_encrypted);
                    if (input_x < 0) evaluator->negate_inplace(x_encrypted);

                    int64_t c0 = coeffs[0];
                    Plaintext c0_plain(uint64_to_hex_string(std::abs(c0)));
                    encryptor->encrypt(c0_plain, result_encrypted);
                    if (c0 < 0) evaluator->negate_inplace(result_encrypted);

                    for (size_t i = 1; i < coeffs.size(); ++i) {
                        evaluator->multiply_inplace(result_encrypted, x_encrypted);
                        evaluator->relinearize_inplace(result_encrypted, relin_keys);
                        
                        int64_t ci = coeffs[i];
                        Plaintext c_i_plain(uint64_to_hex_string(std::abs(ci)));
                        
                        if (ci >= 0) evaluator->add_plain_inplace(result_encrypted, c_i_plain);
                        else evaluator->sub_plain_inplace(result_encrypted, c_i_plain);
                    }
                    break;
                }
                case EvaluationStrategy::STANDARD: {
                    Plaintext x_plain(uint64_to_hex_string(std::abs(input_x)));
                    Ciphertext x_encrypted;
                    encryptor->encrypt(x_plain, x_encrypted);
                    if (input_x < 0) evaluator->negate_inplace(x_encrypted);

                    size_t degree = coeffs.size() - 1;
                    int64_t c_back = coeffs.back();
                    Plaintext c_back_plain(uint64_to_hex_string(std::abs(c_back)));
                    encryptor->encrypt(c_back_plain, result_encrypted);
                    if (c_back < 0) evaluator->negate_inplace(result_encrypted);

                    Ciphertext x_power = x_encrypted;
                    for (int i = degree - 1; i >= 0; --i) {
                        int64_t ci = coeffs[i];
                        if (ci == 0) {
                           if (i > 0) {
                                evaluator->multiply_inplace(x_power, x_encrypted);
                                evaluator->relinearize_inplace(x_power, relin_keys);
                           }
                           continue;
                        }

                        Plaintext ci_plain(uint64_to_hex_string(std::abs(ci)));
                        Ciphertext term;
                        evaluator->multiply_plain(x_power, ci_plain, term);
                        
                        if (result_encrypted.is_transparent()) {
                            result_encrypted = term;
                            if (ci < 0) evaluator->negate_inplace(result_encrypted);
                        } else {
                            if (ci >= 0) evaluator->add_inplace(result_encrypted, term);
                            else evaluator->sub_inplace(result_encrypted, term);
                        }

                        if (i > 0) {
                            evaluator->multiply_inplace(x_power, x_encrypted);
                            evaluator->relinearize_inplace(x_power, relin_keys);
                        }
                    }
                    break;
                }
                case EvaluationStrategy::POWER: {
                    result_encrypted = bfv_evaluate_power(input_x, coeffs);
                    break;
                }
                case EvaluationStrategy::FACTOR: { 

                    Plaintext x_plain(uint64_to_hex_string(std::abs(input_x)));
                    Ciphertext x_encrypted;
                    encryptor->encrypt(x_plain, x_encrypted);
                    if (input_x < 0) {
                        evaluator->negate_inplace(x_encrypted);
                    }
                    
                    std::vector<int64_t> even_poly_coeffs, odd_poly_coeffs;
                    size_t degree = coeffs.size() - 1;

                    for(size_t i = 0; i <= degree; ++i) {
                        if ((degree - i) % 2 == 0) {
                            even_poly_coeffs.push_back(coeffs[i]);
                        } else {
                            even_poly_coeffs.push_back(0); 
                        }

                        if ((degree - i) % 2 != 0) {
                            odd_poly_coeffs.push_back(coeffs[i]);
                        } else {
                            odd_poly_coeffs.push_back(0); 
                        }
                    }
                    
                    Ciphertext ct_even;
                    if (!std::all_of(even_poly_coeffs.begin(), even_poly_coeffs.end(), [](int64_t i){ return i==0; })) {
                         ct_even = bfv_evaluate_power(input_x, even_poly_coeffs);
                    } else {
                        encryptor->encrypt(Plaintext("0"), ct_even);
                    }
                    
                    Ciphertext ct_odd;
                    if (!std::all_of(odd_poly_coeffs.begin(), odd_poly_coeffs.end(), [](int64_t i){ return i==0; })) {
                        ct_odd = bfv_evaluate_power(input_x, odd_poly_coeffs);
                    } else {
                        encryptor->encrypt(Plaintext("0"), ct_odd);
                    }

                    evaluator->add(ct_even, ct_odd, result_encrypted);
                    break;
                }
            }

            try {
                int noise_budget = decryptor->invariant_noise_budget(result_encrypted);
                FeedbackContext::getInstance().updateNoiseBudget(static_cast<double>(noise_budget));
            } catch (const std::logic_error&) { }

            Plaintext result_plain;
            decryptor->decrypt(result_encrypted, result_plain);

            
            std::string hex_val = result_plain.to_string();


            if (hex_val == "0") return "0";
            else return "0x" + hex_val;

        } catch (const std::exception& e) {
            return "ERROR_SEAL_BFV_EXCEPTION: " + std::string(e.what());
        }
    }

    return "ERROR_INVALID_MODE_FOR_INT";
}


std::string SealAdapter::evaluate_polynomial(double input_x, const std::vector<double>& coeffs, EvaluationStrategy strategy) {
    if (!is_setup_done) return "ERROR_NOT_INITIALIZED";
    if (this->mode != "CKKS") return "ERROR_INVALID_MODE_FOR_DOUBLE";

    if (coeffs.empty() || std::all_of(coeffs.begin(), coeffs.end(), [](double c){ return c == 0.0; })) {
        return "0.0";
    }

    try {

        Ciphertext encrypted_result;


        if (strategy == EvaluationStrategy::HORNER) {
            Plaintext ptxt_x;
            ckks_encoder->encode(input_x, scale, ptxt_x);

            Ciphertext ct_x;
            encryptor->encrypt(ptxt_x, ct_x);
            
            Plaintext ptxt_c0;
            ckks_encoder->encode(coeffs[0], scale, ptxt_c0);
            encryptor->encrypt(ptxt_c0, encrypted_result);

            for (size_t i = 1; i < coeffs.size(); ++i) {
                Ciphertext temp_x = ct_x;
                evaluator->mod_switch_to_inplace(temp_x, encrypted_result.parms_id());

                evaluator->multiply_inplace(encrypted_result, temp_x);
                evaluator->relinearize_inplace(encrypted_result, relin_keys);
                evaluator->rescale_to_next_inplace(encrypted_result);
                
                Plaintext ptxt_ci;
                ckks_encoder->encode(coeffs[i], encrypted_result.scale(), ptxt_ci);
                evaluator->mod_switch_to_inplace(ptxt_ci, encrypted_result.parms_id());
                
                evaluator->add_plain_inplace(encrypted_result, ptxt_ci);
            }
            
        }

        else if (strategy == EvaluationStrategy::FACTOR) {
            std::vector<double> even_coeffs = coeffs;
            std::vector<double> odd_coeffs = coeffs;
            size_t degree = coeffs.size() - 1;

            for (size_t i = 0; i <= degree; ++i) {
                if ((degree - i) % 2 != 0) even_coeffs[i] = 0.0;
                if ((degree - i) % 2 == 0) odd_coeffs[i] = 0.0;
            }
            
            std::string even_res_str = evaluate_polynomial(input_x, even_coeffs, EvaluationStrategy::STANDARD);
            std::string odd_res_str = evaluate_polynomial(input_x, odd_coeffs, EvaluationStrategy::STANDARD);




            if (starts_with(even_res_str, "ERROR_") || starts_with(odd_res_str, "ERROR_")) {
                 return "ERROR_SEAL_CKKS_FACTOR_SUB_EVAL_FAILED";
            }
            try {
                double even_val = std::stod(even_res_str);
                double odd_val = std::stod(odd_res_str);
                
                
                return std::to_string(even_val + odd_val);
            } catch (const std::exception&) {
                return "ERROR_SEAL_CKKS_FACTOR_RESULT_PARSE_ERROR";
            }
        }
  
        else { 
            Plaintext ptxt_x;
            ckks_encoder->encode(input_x, scale, ptxt_x);
            Ciphertext x_encrypted;
            encryptor->encrypt(ptxt_x, x_encrypted);

            size_t degree = coeffs.size() - 1;
            std::map<size_t, Ciphertext> terms;

            Ciphertext x_power = x_encrypted;
            for (size_t k = 1; k <= degree; ++k) {
                size_t coeff_idx = degree - k;
                if (coeffs[coeff_idx] != 0.0) {
                    Ciphertext term;
                    Plaintext plain_coeff;
                    ckks_encoder->encode(coeffs[coeff_idx], x_power.scale(), plain_coeff);
                    evaluator->mod_switch_to_inplace(plain_coeff, x_power.parms_id()); 

                    evaluator->multiply_plain(x_power, plain_coeff, term);
                    evaluator->relinearize_inplace(term, relin_keys);
                    evaluator->rescale_to_next_inplace(term);
                    terms[k] = term;
                }
                if (k < degree) {
                    Ciphertext temp_x = x_encrypted;
                    evaluator->mod_switch_to_inplace(temp_x, x_power.parms_id());
                    evaluator->multiply_inplace(x_power, temp_x);
                    evaluator->relinearize_inplace(x_power, relin_keys);
                    evaluator->rescale_to_next_inplace(x_power);
                }
            }
            
            Plaintext const_term_plain;
            ckks_encoder->encode(coeffs.back(), scale, const_term_plain);
            Ciphertext const_term_encrypted;
            encryptor->encrypt(const_term_plain, const_term_encrypted);
            terms[0] = const_term_encrypted;
            
            if (terms.empty()) {
                encrypted_result = const_term_encrypted;
            } else {
                parms_id_type lowest_parms_id = terms.rbegin()->second.parms_id(); 
                for (auto& pair : terms) {
                    evaluator->mod_switch_to_inplace(pair.second, lowest_parms_id);
                    pair.second.scale() = scale; 
                }
                
                auto it = terms.begin();
                encrypted_result = it->second;
                for (++it; it != terms.end(); ++it) {
                    evaluator->add_inplace(encrypted_result, it->second);
                }
            }
        }

        try {
            int noise_budget = decryptor->invariant_noise_budget(encrypted_result);
            FeedbackContext::getInstance().updateNoiseBudget(static_cast<double>(noise_budget));
        } catch (const std::logic_error&) {}
        
        Plaintext plain_result;
        decryptor->decrypt(encrypted_result, plain_result);
        std::vector<double> result;
        ckks_encoder->decode(plain_result, result);
        
        
        return std::to_string(result[0]);

    } catch (const std::exception& e) {
        return "ERROR_SEAL_CKKS_EXCEPTION: " + std::string(e.what());
    }
}


std::string SealAdapter::evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) {
    return "SEAL_LOGIC_NOT_SUPPORTED";
}

std::optional<int64_t> SealAdapter::get_plaintext_modulus() const {
    if (is_setup_done) {
        return plain_modulus_val;
    }
    return std::nullopt;
}