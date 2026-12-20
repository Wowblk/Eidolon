#include "helib_adapter.h"
#include <iostream>
#include <stdexcept>
#include <vector>
#include "feedback.h"
#include <helib/helib.h>
#include <helib/EncryptedArray.h>

HelibAdapter::HelibAdapter(const std::string& mode) 
    : mode(mode), is_setup_done(false), p_modulus(-1), ckks_precision_scale(0.0) {
    if (mode == "BGV") {
        p_modulus = 4999;
    } else if (mode == "CKKS") {
        ckks_precision_scale = std::pow(2.0, 20);  
    }
}

HelibAdapter::~HelibAdapter() = default;

void HelibAdapter::setup() {
    std::cout << "  -> [HELibAdapter] Performing one-time setup for mode: " << this->mode << std::endl;
    
    try {
        if (this->mode == "BGV") {
            unsigned long p = p_modulus;
            unsigned long m = 8191; 
            unsigned long r = 1;
            unsigned long bits = 500;
            unsigned long c = 2;

            std::cout << "    -> [HELibAdapter] Initializing BGV context: m=" << m << ", p=" << p << "..." << std::endl;


            context.reset(helib::ContextBuilder<helib::BGV>()
                              .m(m)
                              .p(p)
                              .r(r)
                              .bits(bits)
                              .c(c)
                              .buildPtr());
            
            secret_key = std::make_unique<helib::SecKey>(*context);
            secret_key->GenSecKey();
            helib::addSome1DMatrices(*secret_key);
            public_key = secret_key.get();

            helib::Ptxt<helib::BGV> fresh_pt(*context);
            fresh_pt[0] = 1;
            helib::Ctxt fresh_ct(*public_key);
            public_key->Encrypt(fresh_ct, fresh_pt);
            FeedbackContext::getInstance().setInitialNoiseBudget(static_cast<double>(fresh_ct.capacity()));

            std::cout << "  -> [HELibAdapter] BGV context setup complete." << std::endl;

        } else if (this->mode == "CKKS") {
            unsigned long m = 16 * 1024;
            unsigned long bits = 119;
            unsigned long precision = 20; 
            unsigned long c = 2;

            std::cout << "    -> [HELibAdapter] Initializing CKKS context: m=" << m << ", bits=" << bits << ", precision=" << precision << ", c=" << c << std::endl;

            context.reset(helib::ContextBuilder<helib::CKKS>()
                              .m(m)
                              .bits(bits)
                              .precision(precision)
                              .c(c)
                              .buildPtr());
            
            secret_key = std::make_unique<helib::SecKey>(*context);
            secret_key->GenSecKey();
            helib::addSome1DMatrices(*secret_key);
            public_key = secret_key.get();

            long nslots = context->getNSlots();
            std::vector<double> v_init(nslots, 0.0);
            v_init[0] = 1.0;
            helib::PtxtArray fresh_pt(*context, v_init);
            helib::Ctxt fresh_ct(*public_key);
            fresh_pt.encrypt(fresh_ct);
            FeedbackContext::getInstance().setInitialNoiseBudget(static_cast<double>(fresh_ct.capacity()));

            std::cout << "  -> [HELibAdapter] CKKS context setup complete." << std::endl;

        } else {
            throw std::runtime_error("HELib adapter currently only supports BGV and CKKS mode. Received: " + this->mode);
        }
        is_setup_done = true;
    } catch (const std::exception& e) {
        throw std::runtime_error("HELib setup failed for mode " + this->mode + ": " + std::string(e.what()));
    }
}

std::string HelibAdapter::evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs, EvaluationStrategy strategy) {
    if (this->mode != "BGV") return "ERROR_INVALID_MODE_FOR_INT";
    if (coeffs.empty()) return "0";

    if (!is_setup_done || !context || !secret_key || !public_key) {
        return "ERROR_HELIB_BGV_NOT_INITIALIZED_PROPERLY";
    }

    try {
        const helib::EncryptedArray& ea = context->getEA();
        long nslots = ea.size();

        helib::Ptxt<helib::BGV> ptxt_x(*context);
        ptxt_x[0] = input_x;
        for (long i = 1; i < nslots; ++i) ptxt_x[i] = 0;

        helib::Ctxt ctxt_x(*public_key);
        public_key->Encrypt(ctxt_x, ptxt_x);

        helib::Ctxt ctxt_res(*public_key);

        switch (strategy) {
            case EvaluationStrategy::HORNER: {
                helib::Ptxt<helib::BGV> ptxt_cn(*context);
                ptxt_cn[0] = coeffs[0];
                public_key->Encrypt(ctxt_res, ptxt_cn);

                for (size_t i = 1; i < coeffs.size(); ++i) {
                    ctxt_res.multiplyBy(ctxt_x);
                    ctxt_res.addConstant(NTL::ZZX(coeffs[i]));
                }
                break;
            }
            case EvaluationStrategy::STANDARD: {
                size_t degree = coeffs.size() - 1;
                helib::Ptxt<helib::BGV> ptxt_c_back(*context);
                ptxt_c_back[0] = coeffs.back();
                public_key->Encrypt(ctxt_res, ptxt_c_back);
                
                if (degree > 0) {
                    helib::Ctxt ctxt_x_power = ctxt_x;
                    for (int i = degree - 1; i >= 0; --i) {
                        if (coeffs[i] != 0) {
                            helib::Ctxt term = ctxt_x_power;
                            term.multByConstant(NTL::ZZX(coeffs[i]));
                            ctxt_res += term;
                        }
                        if (i > 0) {
                            ctxt_x_power.multiplyBy(ctxt_x);
                        }
                    }
                }
                break;
            }
            case EvaluationStrategy::FACTOR: {
                size_t degree = coeffs.size() - 1;
                std::vector<int64_t> even_coeffs = coeffs;
                std::vector<int64_t> odd_coeffs = coeffs;

                for (size_t i = 0; i <= degree; ++i) {
                    if ((degree - i) % 2 != 0) even_coeffs[i] = 0; 
                    if ((degree - i) % 2 == 0) odd_coeffs[i] = 0;  
                }

                auto evaluate_poly = [&](const std::vector<int64_t>& current_coeffs) {
                    helib::Ctxt result_ctxt(*public_key);
                    if (std::all_of(current_coeffs.begin(), current_coeffs.end(), [](int64_t c){ return c == 0; })) {
                        helib::Ptxt<helib::BGV> ptxt_zero(*context);
                        ptxt_zero[0] = 0;
                        public_key->Encrypt(result_ctxt, ptxt_zero);
                        return result_ctxt;
                    }

                    size_t current_degree = current_coeffs.size() - 1;
                    helib::Ptxt<helib::BGV> ptxt_c_back(*context);
                    ptxt_c_back[0] = current_coeffs.back();
                    public_key->Encrypt(result_ctxt, ptxt_c_back);
                    
                    if (current_degree > 0) {
                        helib::Ctxt ctxt_x_power = ctxt_x;
                        for (int i = current_degree - 1; i >= 0; --i) {
                            if (current_coeffs[i] != 0) {
                                helib::Ctxt term = ctxt_x_power;
                                term.multByConstant(NTL::ZZX(current_coeffs[i]));
                                result_ctxt += term;
                            }
                            if (i > 0) {
                                ctxt_x_power.multiplyBy(ctxt_x);
                            }
                        }
                    }
                    return result_ctxt;
                };

                helib::Ctxt ct_even = evaluate_poly(even_coeffs);
                helib::Ctxt ct_odd = evaluate_poly(odd_coeffs);

                ct_even += ct_odd;
                ctxt_res = ct_even;
                break;
            }
            default:
                return "ERROR_HELIB_UNSUPPORTED_STRATEGY";
        }
        
        long capacity = ctxt_res.capacity();
        FeedbackContext::getInstance().updateNoiseBudget(static_cast<double>(capacity));

        helib::Ptxt<helib::BGV> ptxt_res(*context);
        secret_key->Decrypt(ptxt_res, ctxt_res);

        int64_t final_result = static_cast<long>(ptxt_res[0]);
        
        long p = this->p_modulus;
        final_result = (final_result % p + p) % p;
        const int64_t p_half = p / 2;
        if (final_result > p_half) {
            final_result -= p;
        }
        return std::to_string(final_result);

    } catch (const helib::RuntimeError& e) {
        return "ERROR_HELIB_RUNTIME_EXCEPTION: " + std::string(e.what());
    } catch (const std::exception& e) {
        return "ERROR_HELIB_EXCEPTION: " + std::string(e.what());
    }
}

std::string HelibAdapter::evaluate_polynomial(double input_x, const std::vector<double>& coeffs, EvaluationStrategy strategy) { 
    if (this->mode != "CKKS") return "ERROR_INVALID_MODE_FOR_DOUBLE";
    if (coeffs.empty()) return "0.0";

    try {
        if (!is_setup_done || !context || !secret_key || !public_key) {
            return "ERROR_HELIB_CKKS_NOT_INITIALIZED_PROPERLY";
        }

        if (strategy == EvaluationStrategy::FACTOR) {
            size_t degree = coeffs.size() - 1;
            std::vector<double> even_coeffs = coeffs;
            std::vector<double> odd_coeffs = coeffs;
            for (size_t i = 0; i <= degree; ++i) {
                if ((degree - i) % 2 != 0) even_coeffs[i] = 0.0;
                if ((degree - i) % 2 == 0) odd_coeffs[i] = 0.0;
            }
            
            std::string even_res_str = evaluate_polynomial(input_x, even_coeffs, EvaluationStrategy::STANDARD);
            std::string odd_res_str = evaluate_polynomial(input_x, odd_coeffs, EvaluationStrategy::STANDARD);

            if (even_res_str.rfind("ERROR_", 0) == 0 || odd_res_str.rfind("ERROR_", 0) == 0) {
                 return "ERROR_HELIB_CKKS_FACTOR_SUB_EVAL_FAILED";
            }

            try {
                double even_val = std::stod(even_res_str);
                double odd_val = std::stod(odd_res_str);
                return std::to_string(even_val + odd_val);
            } catch (const std::exception&) {
                return "ERROR_HELIB_CKKS_FACTOR_RESULT_PARSE_ERROR";
            }
        }

        
        long nslots = context->getNSlots(); 
        std::vector<double> v_x(nslots, 0.0);
        v_x[0] = input_x;
        helib::PtxtArray ptxt_x(*context, v_x); 
        helib::Ctxt ctxt_x(*public_key);
        ptxt_x.encrypt(ctxt_x);

        helib::Ctxt ctxt_res(*public_key);

        switch (strategy) {
            case EvaluationStrategy::HORNER: {
                std::vector<double> v_c0(nslots, 0.0);
                v_c0[0] = coeffs[0];
                helib::PtxtArray ptxt_c0(*context, v_c0);
                ptxt_c0.encrypt(ctxt_res); 

                for (size_t i = 1; i < coeffs.size(); ++i) {
                    ctxt_res *= ctxt_x; 
                    std::vector<double> v_ci(nslots, 0.0);
                    v_ci[0] = coeffs[i];
                    helib::PtxtArray ptxt_ci(*context, v_ci);
                    ctxt_res += ptxt_ci; 
                }
                break;
            }
            case EvaluationStrategy::STANDARD: {
                size_t degree = coeffs.size() - 1;
                std::vector<double> v_c_back(nslots, 0.0);
                v_c_back[0] = coeffs.back();
                helib::PtxtArray ptxt_c_back(*context, v_c_back);
                ptxt_c_back.encrypt(ctxt_res);
                
                if (degree > 0) {
                    helib::Ctxt ctxt_x_power = ctxt_x;
                    for (int i = degree - 1; i >= 0; --i) {
                        if (coeffs[i] != 0.0) {
                            helib::Ctxt term = ctxt_x_power; 
                            term *= coeffs[i]; 
                            ctxt_res += term; 
                        }
                        if (i > 0) {
                            ctxt_x_power *= ctxt_x; 
                        }
                    }
                }
                break;
            }
            default:
                
                return "ERROR_HELIB_CKKS_UNSUPPORTED_STRATEGY";
        }

        long capacity = ctxt_res.capacity();
        FeedbackContext::getInstance().updateNoiseBudget(static_cast<double>(capacity));
        
        helib::PtxtArray ptxt_res(*context);
        ptxt_res.decrypt(ctxt_res, *secret_key); 
        std::vector<double> v_res;
        ptxt_res.store(v_res);

        if (v_res.empty() || !std::isfinite(v_res[0])) {
            return "ERROR_HELIB_CKKS_DECRYPTION_INVALID";
        }
        return std::to_string(v_res[0]);

    } catch (const helib::RuntimeError& e) {
        return "ERROR_HELIB_CKKS_RUNTIME_EXCEPTION: " + std::string(e.what());
    } catch (const std::exception& e) {
        return "ERROR_HELIB_CKKS_EXCEPTION: " + std::string(e.what());
    }
}

std::string HelibAdapter::evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) {
    return "HELIB_STUB_LOGIC";
}

std::optional<int64_t> HelibAdapter::get_plaintext_modulus() const {
    if (this->mode == "BGV") {
        return 4999; 
    }
    return std::nullopt;
}