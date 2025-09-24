#include "openfhe_adapter.h"
#include "feedback.h"
#include <iostream>
#include <stdexcept>
#include <vector>
#include <cstring>
#include "openfhe.h"
#include <sstream>
#include <stack> 
#include <algorithm>

OpenfheAdapter::OpenfheAdapter(const std::string& mode) 
    : mode(mode), crypto_context(nullptr), is_setup_done(false) {}

OpenfheAdapter::~OpenfheAdapter() = default;


void OpenfheAdapter::setup() {
    std::cout << "  -> [OpenFheAdapter] Performing one-time setup for mode: " << this->mode << std::endl;

    if (this->mode == "TFHE") {
        bin_fhe_context = lbcrypto::BinFHEContext();
        
        std::cout << "    -> Generating BinFHE context (STD128, GINX)..." << std::endl;
        bin_fhe_context.GenerateBinFHEContext(lbcrypto::STD128, lbcrypto::GINX);
        
        std::cout << "    -> Generating secret key for BinFHE..." << std::endl;
        bin_fhe_sk = bin_fhe_context.KeyGen();
        
        std::cout << "    -> Generating bootstrapping keys for BinFHE..." << std::endl;
        bin_fhe_context.BTKeyGen(bin_fhe_sk);
        std::cout << "    -> BinFHE bootstrapping key generation complete." << std::endl;
        
    } else if (this->mode == "BFV" || this->mode == "BGV" || this->mode == "CKKS") {
        if (this->mode == "BFV") {
            lbcrypto::CCParams<lbcrypto::CryptoContextBFVRNS> parameters;
            parameters.SetPlaintextModulus(65537);
            parameters.SetMultiplicativeDepth(2); 
            crypto_context = lbcrypto::GenCryptoContext(parameters);
        } else if (this->mode == "BGV") {
            lbcrypto::CCParams<lbcrypto::CryptoContextBGVRNS> parameters;
            parameters.SetPlaintextModulus(65537);
            parameters.SetMultiplicativeDepth(2);
            crypto_context = lbcrypto::GenCryptoContext(parameters);
        } else if (this->mode == "CKKS") {
            lbcrypto::CCParams<lbcrypto::CryptoContextCKKSRNS> parameters;
            parameters.SetMultiplicativeDepth(2);
            parameters.SetScalingModSize(50);
            parameters.SetBatchSize(8);
            crypto_context = lbcrypto::GenCryptoContext(parameters);
        }

        std::cout << "    -> Enabling features..." << std::endl;
        crypto_context->Enable(lbcrypto::PKE);
        crypto_context->Enable(lbcrypto::KEYSWITCH);
        crypto_context->Enable(lbcrypto::LEVELEDSHE);

        std::cout << "    -> Generating key pair..." << std::endl;
        key_pair = crypto_context->KeyGen();

        std::cout << "    -> Generating relinearization keys..." << std::endl;
        crypto_context->EvalMultKeyGen(key_pair.secretKey);

    } else {
        throw std::runtime_error("Unsupported OpenFHE mode in adapter: " + this->mode);
    }

    is_setup_done = true;
    std::cout << "  -> [OpenFheAdapter] Setup complete." << std::endl;
}

std::string OpenfheAdapter::evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs, EvaluationStrategy strategy) {
    if (!is_setup_done) return "ERROR_NOT_INITIALIZED";
    if (mode != "BFV" && mode != "BGV") return "ERROR_INVALID_MODE_FOR_INT";
    if (coeffs.empty()) return "0";

    try {
        lbcrypto::Plaintext ptxt_x = crypto_context->MakePackedPlaintext({input_x});
        auto ciphertext_x = crypto_context->Encrypt(key_pair.publicKey, ptxt_x);
        

        lbcrypto::Ciphertext<lbcrypto::DCRTPoly> ct_result;

        switch (strategy) {
            case EvaluationStrategy::HORNER: {
                lbcrypto::Plaintext ptxt_cn = crypto_context->MakePackedPlaintext({coeffs[0]});
                ct_result = crypto_context->Encrypt(key_pair.publicKey, ptxt_cn);
                for (size_t i = 1; i < coeffs.size(); ++i) {
                    ct_result = crypto_context->EvalMult(ct_result, ciphertext_x);
                    lbcrypto::Plaintext ptxt_ci = crypto_context->MakePackedPlaintext({coeffs[i]});
                    ct_result = crypto_context->EvalAdd(ct_result, ptxt_ci);
                }
                break;
            }
            case EvaluationStrategy::STANDARD: {
                size_t degree = coeffs.size() - 1;
                lbcrypto::Plaintext ptxt_c_back = crypto_context->MakePackedPlaintext({coeffs.back()});
                ct_result = crypto_context->Encrypt(key_pair.publicKey, ptxt_c_back);
                if (degree > 0) {
                    auto ct_x_power = ciphertext_x;
                    for (int i = degree - 1; i >= 0; --i) {
                        if (coeffs[i] != 0) {
                            lbcrypto::Plaintext ptxt_ci = crypto_context->MakePackedPlaintext({coeffs[i]});
                            auto term = crypto_context->EvalMult(ptxt_ci, ct_x_power);
                            ct_result = crypto_context->EvalAdd(ct_result, term);
                        }
                        if (i > 0) {
                            ct_x_power = crypto_context->EvalMult(ct_x_power, ciphertext_x);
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

                lbcrypto::Ciphertext<lbcrypto::DCRTPoly> ct_even;
                if (!std::all_of(even_coeffs.begin(), even_coeffs.end(), [](int64_t c){ return c == 0; })) {
                    lbcrypto::Plaintext ptxt_cn_even = crypto_context->MakePackedPlaintext({even_coeffs[0]});
                    ct_even = crypto_context->Encrypt(key_pair.publicKey, ptxt_cn_even);
                    for (size_t i = 1; i < even_coeffs.size(); ++i) {
                        ct_even = crypto_context->EvalMult(ct_even, ciphertext_x);
                        lbcrypto::Plaintext ptxt_ci_even = crypto_context->MakePackedPlaintext({even_coeffs[i]});
                        ct_even = crypto_context->EvalAdd(ct_even, ptxt_ci_even);
                    }
                } else {
                    lbcrypto::Plaintext ptxt_zero = crypto_context->MakePackedPlaintext({0});
                    ct_even = crypto_context->Encrypt(key_pair.publicKey, ptxt_zero);
                }

                lbcrypto::Ciphertext<lbcrypto::DCRTPoly> ct_odd;
                if (!std::all_of(odd_coeffs.begin(), odd_coeffs.end(), [](int64_t c){ return c == 0; })) {
                    lbcrypto::Plaintext ptxt_cn_odd = crypto_context->MakePackedPlaintext({odd_coeffs[0]});
                    ct_odd = crypto_context->Encrypt(key_pair.publicKey, ptxt_cn_odd);
                    for (size_t i = 1; i < odd_coeffs.size(); ++i) {
                        ct_odd = crypto_context->EvalMult(ct_odd, ciphertext_x);
                        lbcrypto::Plaintext ptxt_ci_odd = crypto_context->MakePackedPlaintext({odd_coeffs[i]});
                        ct_odd = crypto_context->EvalAdd(ct_odd, ptxt_ci_odd);
                    }
                } else {
                    lbcrypto::Plaintext ptxt_zero = crypto_context->MakePackedPlaintext({0});
                    ct_odd = crypto_context->Encrypt(key_pair.publicKey, ptxt_zero);
                }
                ct_result = crypto_context->EvalAdd(ct_even, ct_odd);
                break;
            }
            default:
                return "ERROR_OPENFHE_UNSUPPORTED_STRATEGY";
        }

        lbcrypto::Plaintext plaintext_result;
        crypto_context->Decrypt(key_pair.secretKey, ct_result, &plaintext_result);
        plaintext_result->SetLength(1);

        
        return std::to_string(plaintext_result->GetPackedValue()[0]);

    } catch (const std::exception& e) {
        return "ERROR_" + mode + "_EXCEPTION: " + std::string(e.what());
    }
    return "ERROR_UNKNOWN";
}

std::string OpenfheAdapter::evaluate_polynomial(double input_x, const std::vector<double>& coeffs, EvaluationStrategy strategy) {
    if (!is_setup_done) return "ERROR_NOT_INITIALIZED";
    if (mode != "CKKS") return "ERROR_INVALID_MODE_FOR_DOUBLE";
    if (coeffs.empty()) return "0.0";

    try {
        std::vector<double> x_vec = {input_x};
        lbcrypto::Plaintext ptxt_x = crypto_context->MakeCKKSPackedPlaintext(x_vec);

        auto ciphertext_x = crypto_context->Encrypt(key_pair.publicKey, ptxt_x);


        lbcrypto::Ciphertext<lbcrypto::DCRTPoly> ct_result;

        switch (strategy) {
            case EvaluationStrategy::HORNER: {
                std::vector<double> cn_vec = {coeffs[0]};
                lbcrypto::Plaintext ptxt_cn = crypto_context->MakeCKKSPackedPlaintext(cn_vec);
                ct_result = crypto_context->Encrypt(key_pair.publicKey, ptxt_cn);
                
                for (size_t i = 1; i < coeffs.size(); ++i) {
                    ct_result = crypto_context->EvalMult(ct_result, ciphertext_x);
                    ct_result = crypto_context->Rescale(ct_result);
                    
                    if (coeffs[i] != 0.0) {
                        ct_result = crypto_context->EvalAdd(ct_result, coeffs[i]); 
                    }
                }
                break;
            }
            case EvaluationStrategy::STANDARD: {
                size_t degree = coeffs.size() - 1;
                std::vector<double> c_back_vec = {coeffs.back()};
                lbcrypto::Plaintext ptxt_c_back = crypto_context->MakeCKKSPackedPlaintext(c_back_vec);
                ct_result = crypto_context->Encrypt(key_pair.publicKey, ptxt_c_back);
                auto ct_x_power = ciphertext_x;

                for (int i = degree - 1; i >= 0; --i) {
                    auto term = crypto_context->EvalMult(ct_x_power, coeffs[i]);
                    term = crypto_context->Rescale(term);

                    ct_result->SetLevel(term->GetLevel());
                    ct_result = crypto_context->EvalAdd(ct_result, term);

                    if (i > 0) {
                        ct_x_power = crypto_context->EvalMult(ct_x_power, ciphertext_x);
                        ct_x_power = crypto_context->Rescale(ct_x_power);
                    }
                }
                break;
            }
            default:
                return "ERROR_OPENFHE_CKKS_UNSUPPORTED_STRATEGY";
        }   
        
        lbcrypto::Plaintext plaintext_result;
        crypto_context->Decrypt(key_pair.secretKey, ct_result, &plaintext_result);
        plaintext_result->SetLength(1);
        
        
        return std::to_string(plaintext_result->GetRealPackedValue()[0]);

    } catch (const std::exception& e) {
        return "ERROR_CKKS_EXCEPTION: " + std::string(e.what());
    }
}

std::string OpenfheAdapter::evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) {
    if (!is_setup_done) return "ERROR_NOT_INITIALIZED";
    if (mode != "TFHE") return "ERROR_INVALID_MODE_FOR_LOGIC_EVAL";
    if (expr.empty()) return "0";

    try {

        std::stack<std::string> sym; 
        std::stack<lbcrypto::LWECiphertext> op;
        
        for(std::string::size_type i = 0; i < expr.size(); i++) {
            char currentChar = expr[i];
            if (isspace(currentChar) || currentChar == '(') continue;
            else if (currentChar == '0' || currentChar == '1') op.push(bin_fhe_context.Encrypt(bin_fhe_sk, currentChar - '0'));
            else if (expr.substr(i, 3) == "AND") { sym.push("AND"); i += 2; }
            else if (expr.substr(i, 2) == "OR") { sym.push("OR"); i += 1; }
            else if (expr.substr(i, 4) == "NAND") { sym.push("NAND"); i += 3; }
            else if (expr.substr(i, 3) == "NOR") { sym.push("NOR"); i += 2; }
            else if (expr.substr(i, 4) == "XNOR") { sym.push("XNOR"); i += 3; }
            else if (expr.substr(i, 3) == "XOR") { sym.push("XOR"); i += 2; }
            else if (expr.substr(i, 3) == "NOT") { sym.push("NOT"); i += 2; }
            
            else if (currentChar == ')') {
                if (sym.empty()) return "ERROR_PARSER_NO_OPERATOR";
                std::string ope = sym.top(); sym.pop();
                
                if (ope == "NOT") {
                    if (op.empty()) return "ERROR_PARSER_NO_OPERAND_UNARY";
                    auto ct = op.top(); op.pop();
                    op.push(bin_fhe_context.EvalNOT(ct));
                    continue;
                }

                if (op.size() < 2) return "ERROR_PARSER_NO_OPERAND_BINARY";
                auto ct2 = op.top(); op.pop();
                auto ct1 = op.top(); op.pop();

                if (strategy == EvaluationStrategy::HORNER) {
                    if (ope == "AND") { 
                        auto nand_res = bin_fhe_context.EvalBinGate(lbcrypto::NAND, ct1, ct2);
                        op.push(bin_fhe_context.EvalNOT(nand_res));
                    }
                    else if (ope == "OR") { 
                        auto nor_res = bin_fhe_context.EvalBinGate(lbcrypto::NOR, ct1, ct2);
                        op.push(bin_fhe_context.EvalNOT(nor_res));
                    }
                    else if (ope == "XOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::XOR, ct1, ct2));
                    else if (ope == "NAND") op.push(bin_fhe_context.EvalBinGate(lbcrypto::NAND, ct1, ct2));
                    else if (ope == "NOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::NOR, ct1, ct2));
                    else if (ope == "XNOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::XNOR, ct1, ct2));
                    else return "ERROR_PARSER_UNKNOWN_OPERATOR";
                }
                else if (strategy == EvaluationStrategy::FACTOR) {
                    if (ope == "NAND") op.push(bin_fhe_context.EvalNOT(bin_fhe_context.EvalBinGate(lbcrypto::AND, ct1, ct2)));
                    else if (ope == "NOR") op.push(bin_fhe_context.EvalNOT(bin_fhe_context.EvalBinGate(lbcrypto::OR, ct1, ct2)));
                    else if (ope == "XNOR") {
                        auto term1 = bin_fhe_context.EvalBinGate(lbcrypto::AND, ct1, ct2);
                        auto not_a = bin_fhe_context.EvalNOT(ct1);
                        auto not_b = bin_fhe_context.EvalNOT(ct2);
                        auto term2 = bin_fhe_context.EvalBinGate(lbcrypto::AND, not_a, not_b);
                        op.push(bin_fhe_context.EvalBinGate(lbcrypto::OR, term1, term2));
                    }
                    else if (ope == "AND") op.push(bin_fhe_context.EvalBinGate(lbcrypto::AND, ct1, ct2));
                    else if (ope == "OR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::OR, ct1, ct2));
                    else if (ope == "XOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::XOR, ct1, ct2));
                    else return "ERROR_PARSER_UNKNOWN_OPERATOR";
                }
                else { 
                    if (ope == "AND") op.push(bin_fhe_context.EvalBinGate(lbcrypto::AND, ct1, ct2));
                    else if (ope == "OR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::OR, ct1, ct2));
                    else if (ope == "XOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::XOR, ct1, ct2));
                    else if (ope == "NAND") op.push(bin_fhe_context.EvalBinGate(lbcrypto::NAND, ct1, ct2));
                    else if (ope == "NOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::NOR, ct1, ct2));
                    else if (ope == "XNOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::XNOR, ct1, ct2));
                    else return "ERROR_PARSER_UNKNOWN_OPERATOR";
                }
            }
        }
        
        if (op.size() != 1) return "ERROR_PARSER_FINAL_STACK_SIZE_NOT_ONE";
        
        lbcrypto::LWEPlaintext result_pt;
        bin_fhe_context.Decrypt(bin_fhe_sk, op.top(), &result_pt);

       
        
        return std::to_string(result_pt);

    } catch (const std::exception& e) {
        return "ERROR_TFHE_LOGIC_EXCEPTION: " + std::string(e.what());
    }
}

std::optional<int64_t> OpenfheAdapter::get_plaintext_modulus() const {
    if (this->mode == "BFV" || this->mode == "BGV") return 65537;
    if (this->mode == "CKKS") return std::nullopt; // CKKS doesn't have an integer plaintext modulus
    if (this->mode == "TFHE") return 2;
    return std::nullopt;
}