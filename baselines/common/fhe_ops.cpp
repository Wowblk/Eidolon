#include "fhe_ops.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <map>
#include <stdexcept>

#include "openfhe.h"
#include "seal/seal.h"
#include <helib/helib.h>
#include <helib/EncryptedArray.h>
#include "tfhe.h"

static int64_t sym_mod(int64_t v, int64_t p) {
    if (p <= 0) return v;
    int64_t r = v % p;
    if (r < 0) r += p;
    if (r > p / 2) r -= p;
    return r;
}

static int64_t pos_mod(int64_t v, int64_t p) {
    if (p <= 0) return v;
    int64_t r = v % p;
    return r < 0 ? r + p : r;
}

static inline std::string u64_hex(uint64_t v) {
    return seal::util::uint_to_hex_string(&v, std::size_t(1));
}

std::string canonicalize_baseline_lib(const std::string& lib) {
    if (lib == "HElib" || lib == "helib" || lib == "HELib") return "HELib";
    return lib;
}

void baseline_check_sic_limit() {
    auto& st = BaselineStats::getInstance();
    if (st.limitReached()) {
        st.flush();
        std::exit(0);
    }
}

struct BaselineFheEngine::Impl {
    int64_t p_mod = 0;

    // OpenFHE
    lbcrypto::CryptoContext<lbcrypto::DCRTPoly> ofhe_cc;
    lbcrypto::KeyPair<lbcrypto::DCRTPoly> ofhe_kp;
    lbcrypto::BinFHEContext ofhe_bin;
    lbcrypto::LWEPrivateKey ofhe_bin_sk;

    // SEAL
    std::shared_ptr<seal::SEALContext> seal_ctx;
    seal::SecretKey seal_sk;
    seal::PublicKey seal_pk;
    seal::RelinKeys seal_relin;
    std::unique_ptr<seal::Encryptor> seal_enc;
    std::unique_ptr<seal::Evaluator> seal_eval;
    std::unique_ptr<seal::Decryptor> seal_dec;
    std::unique_ptr<seal::CKKSEncoder> seal_ckks;
    double seal_scale = std::pow(2.0, 40);

    // HElib
    std::unique_ptr<helib::Context> helib_ctx;
    std::unique_ptr<helib::SecKey> helib_sk;
    const helib::PubKey* helib_pk = nullptr;

    // TFHE
    TFheGateBootstrappingParameterSet* tfhe_params = nullptr;
    TFheGateBootstrappingSecretKeySet* tfhe_sk = nullptr;
    const TFheGateBootstrappingCloudKeySet* tfhe_ck = nullptr;

    ~Impl() {
        if (tfhe_sk) delete_gate_bootstrapping_secret_keyset(tfhe_sk);
        if (tfhe_params) delete_gate_bootstrapping_parameters(tfhe_params);
    }
};

BaselineFheEngine::BaselineFheEngine() = default;
BaselineFheEngine::~BaselineFheEngine() = default;

int64_t BaselineFheEngine::plaintext_modulus() const {
    return impl_ ? impl_->p_mod : 0;
}

void BaselineFheEngine::initialize(const std::string& library_name, const std::string& test_mode) {
    impl_ = std::make_unique<Impl>();
    lib_ = canonicalize_baseline_lib(library_name);
    mode_ = test_mode;

    if (lib_ == "OpenFHE") {
        if (mode_ == "TFHE") {
            impl_->ofhe_bin = lbcrypto::BinFHEContext();
            impl_->ofhe_bin.GenerateBinFHEContext(lbcrypto::STD128, lbcrypto::GINX);
            impl_->ofhe_bin_sk = impl_->ofhe_bin.KeyGen();
            impl_->ofhe_bin.BTKeyGen(impl_->ofhe_bin_sk);
            impl_->p_mod = 2;
        } else if (mode_ == "BFV") {
            lbcrypto::CCParams<lbcrypto::CryptoContextBFVRNS> p;
            p.SetPlaintextModulus(65537);
            p.SetMultiplicativeDepth(2);
            impl_->ofhe_cc = lbcrypto::GenCryptoContext(p);
            impl_->ofhe_cc->Enable(lbcrypto::PKE);
            impl_->ofhe_cc->Enable(lbcrypto::KEYSWITCH);
            impl_->ofhe_cc->Enable(lbcrypto::LEVELEDSHE);
            impl_->ofhe_kp = impl_->ofhe_cc->KeyGen();
            impl_->ofhe_cc->EvalMultKeyGen(impl_->ofhe_kp.secretKey);
            impl_->p_mod = 65537;
        } else if (mode_ == "BGV") {
            lbcrypto::CCParams<lbcrypto::CryptoContextBGVRNS> p;
            p.SetPlaintextModulus(65537);
            p.SetMultiplicativeDepth(2);
            impl_->ofhe_cc = lbcrypto::GenCryptoContext(p);
            impl_->ofhe_cc->Enable(lbcrypto::PKE);
            impl_->ofhe_cc->Enable(lbcrypto::KEYSWITCH);
            impl_->ofhe_cc->Enable(lbcrypto::LEVELEDSHE);
            impl_->ofhe_kp = impl_->ofhe_cc->KeyGen();
            impl_->ofhe_cc->EvalMultKeyGen(impl_->ofhe_kp.secretKey);
            impl_->p_mod = 65537;
        } else if (mode_ == "CKKS") {
            lbcrypto::CCParams<lbcrypto::CryptoContextCKKSRNS> p;
            p.SetMultiplicativeDepth(2);
            p.SetScalingModSize(50);
            p.SetBatchSize(8);
            impl_->ofhe_cc = lbcrypto::GenCryptoContext(p);
            impl_->ofhe_cc->Enable(lbcrypto::PKE);
            impl_->ofhe_cc->Enable(lbcrypto::KEYSWITCH);
            impl_->ofhe_cc->Enable(lbcrypto::LEVELEDSHE);
            impl_->ofhe_kp = impl_->ofhe_cc->KeyGen();
            impl_->ofhe_cc->EvalMultKeyGen(impl_->ofhe_kp.secretKey);
        } else {
            throw std::runtime_error("Unsupported OpenFHE mode: " + mode_);
        }
    } else if (lib_ == "SEAL") {
        seal::EncryptionParameters parms;
        size_t n = 8192;
        if (mode_ == "BFV") {
            parms = seal::EncryptionParameters(seal::scheme_type::bfv);
            parms.set_poly_modulus_degree(n);
            parms.set_coeff_modulus(seal::CoeffModulus::BFVDefault(n, seal::sec_level_type::tc128));
            parms.set_plain_modulus(1024);
            impl_->p_mod = 1024;
        } else if (mode_ == "BGV") {
            parms = seal::EncryptionParameters(seal::scheme_type::bgv);
            parms.set_poly_modulus_degree(n);
            parms.set_coeff_modulus(seal::CoeffModulus::BFVDefault(n, seal::sec_level_type::tc128));
            parms.set_plain_modulus(65537);
            impl_->p_mod = 65537;
        } else if (mode_ == "CKKS") {
            parms = seal::EncryptionParameters(seal::scheme_type::ckks);
            parms.set_poly_modulus_degree(n);
            parms.set_coeff_modulus(seal::CoeffModulus::Create(n, {60, 40, 40, 60}));
            impl_->seal_scale = std::pow(2.0, 40);
        } else {
            throw std::runtime_error("Unsupported SEAL mode: " + mode_);
        }
        impl_->seal_ctx = std::make_shared<seal::SEALContext>(parms);
        seal::KeyGenerator kg(*impl_->seal_ctx);
        impl_->seal_sk = kg.secret_key();
        kg.create_public_key(impl_->seal_pk);
        kg.create_relin_keys(impl_->seal_relin);
        impl_->seal_enc = std::make_unique<seal::Encryptor>(*impl_->seal_ctx, impl_->seal_pk);
        impl_->seal_eval = std::make_unique<seal::Evaluator>(*impl_->seal_ctx);
        impl_->seal_dec = std::make_unique<seal::Decryptor>(*impl_->seal_ctx, impl_->seal_sk);
        if (mode_ == "CKKS") {
            impl_->seal_ckks = std::make_unique<seal::CKKSEncoder>(*impl_->seal_ctx);
        }
    } else if (lib_ == "HELib") {
        if (mode_ == "BGV") {
            impl_->p_mod = 4999;
            impl_->helib_ctx.reset(
                helib::ContextBuilder<helib::BGV>().m(8191).p(4999).r(1).bits(500).c(2).buildPtr());
        } else if (mode_ == "CKKS") {
            impl_->helib_ctx.reset(
                helib::ContextBuilder<helib::CKKS>().m(16 * 1024).bits(119).precision(20).c(2).buildPtr());
        } else {
            throw std::runtime_error("Unsupported HElib mode: " + mode_);
        }
        impl_->helib_sk = std::make_unique<helib::SecKey>(*impl_->helib_ctx);
        impl_->helib_sk->GenSecKey();
        helib::addSome1DMatrices(*impl_->helib_sk);
        impl_->helib_pk = impl_->helib_sk.get();
    } else if (lib_ == "TFHE") {
        impl_->tfhe_params = new_default_gate_bootstrapping_parameters(110);
        impl_->tfhe_sk = new_random_gate_bootstrapping_secret_keyset(impl_->tfhe_params);
        impl_->tfhe_ck = &impl_->tfhe_sk->cloud;
        impl_->p_mod = 2;
    } else {
        throw std::runtime_error("Unsupported library: " + lib_);
    }
}

OpEvalOutcome BaselineFheEngine::eval_int_api(int64_t a, int64_t b, FheApiOp op, uint32_t repeat_depth) {
    OpEvalOutcome out;
    const int64_t P = impl_->p_mod > 0 ? impl_->p_mod : 65537;
    if (repeat_depth == 0) repeat_depth = 1;
    int64_t expected = sym_mod(a, P);

    try {
        if (lib_ == "OpenFHE") {
            auto pt_a = impl_->ofhe_cc->MakePackedPlaintext({a});
            auto ct = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt_a);
            out.supported = true;

            // Out-of-range plaintext values violate encoding domain (valid=false without crashing)
            if (std::llabs(a) >= P / 2 || std::llabs(b) >= P / 2) {
                return out;
            }

            for (uint32_t r = 0; r < repeat_depth; ++r) {
                switch (op) {
                    case FheApiOp::ENC_DEC:
                        break;
                    case FheApiOp::ADD_CT_CT: {
                        auto pt_b = impl_->ofhe_cc->MakePackedPlaintext({b});
                        auto ct_b = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt_b);
                        ct = impl_->ofhe_cc->EvalAdd(ct, ct_b);
                        expected = sym_mod(expected + b, P);
                        break;
                    }
                    case FheApiOp::ADD_CT_PT: {
                        auto pt_b = impl_->ofhe_cc->MakePackedPlaintext({b});
                        ct = impl_->ofhe_cc->EvalAdd(ct, pt_b);
                        expected = sym_mod(expected + b, P);
                        break;
                    }
                    case FheApiOp::MULT_CT_CT: {
                        auto pt_b = impl_->ofhe_cc->MakePackedPlaintext({b});
                        auto ct_b = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt_b);
                        ct = impl_->ofhe_cc->EvalMult(ct, ct_b);
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * b % P), P);
                        break;
                    }
                    case FheApiOp::MULT_CT_PT:
                    default: {
                        auto pt_b = impl_->ofhe_cc->MakePackedPlaintext({b});
                        ct = impl_->ofhe_cc->EvalMult(ct, pt_b);
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * b % P), P);
                        break;
                    }
                }
            }
            lbcrypto::Plaintext pt_res;
            impl_->ofhe_cc->Decrypt(impl_->ofhe_kp.secretKey, ct, &pt_res);
            pt_res->SetLength(1);
            int64_t got = sym_mod(pt_res->GetPackedValue()[0], P);
            out.fhe_result = std::to_string(got);
            out.expected_result = std::to_string(expected);
            out.valid = (got == expected);
            return out;
        } else if (lib_ == "SEAL") {
            uint64_t a_abs = static_cast<uint64_t>(std::llabs(a));
            uint64_t b_abs = static_cast<uint64_t>(std::llabs(b));
            seal::Plaintext pt_a(u64_hex(a_abs % static_cast<uint64_t>(P)));
            seal::Ciphertext ct;
            impl_->seal_enc->encrypt(pt_a, ct);
            if (a < 0) impl_->seal_eval->negate_inplace(ct);
            out.supported = true;

            if (a_abs >= static_cast<uint64_t>(P) || b_abs >= static_cast<uint64_t>(P)) {
                return out;
            }

            for (uint32_t r = 0; r < repeat_depth; ++r) {
                switch (op) {
                    case FheApiOp::ENC_DEC:
                        break;
                    case FheApiOp::ADD_CT_CT: {
                        seal::Plaintext pt_b(u64_hex(b_abs));
                        seal::Ciphertext ct_b;
                        impl_->seal_enc->encrypt(pt_b, ct_b);
                        if (b < 0) impl_->seal_eval->negate_inplace(ct_b);
                        impl_->seal_eval->add_inplace(ct, ct_b);
                        expected = sym_mod(expected + b, P);
                        break;
                    }
                    case FheApiOp::ADD_CT_PT: {
                        seal::Plaintext pt_b(u64_hex(b_abs));
                        impl_->seal_eval->add_plain_inplace(ct, pt_b);
                        expected = sym_mod(expected + static_cast<int64_t>(b_abs), P);
                        break;
                    }
                    case FheApiOp::MULT_CT_CT: {
                        seal::Plaintext pt_b(u64_hex(b_abs));
                        seal::Ciphertext ct_b;
                        impl_->seal_enc->encrypt(pt_b, ct_b);
                        if (b < 0) impl_->seal_eval->negate_inplace(ct_b);
                        impl_->seal_eval->multiply_inplace(ct, ct_b);
                        impl_->seal_eval->relinearize_inplace(ct, impl_->seal_relin);
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * b % P), P);
                        break;
                    }
                    case FheApiOp::MULT_CT_PT:
                    default: {
                        if (b_abs == 0) return out;
                        seal::Plaintext pt_b(u64_hex(b_abs));
                        seal::Ciphertext dst;
                        impl_->seal_eval->multiply_plain(ct, pt_b, dst);
                        ct = dst;
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * static_cast<int64_t>(b_abs) % P), P);
                        break;
                    }
                }
            }
            int budget = impl_->seal_dec->invariant_noise_budget(ct);
            seal::Plaintext pt_res;
            impl_->seal_dec->decrypt(ct, pt_res);
            std::string hex_val = pt_res.to_string();
            int64_t got = (hex_val == "0" || hex_val.size() > 16)
                        ? 0 : static_cast<int64_t>(std::stoull(hex_val, nullptr, 16));
            int64_t got_cmp = (mode_ == "BFV") ? pos_mod(got, P) : sym_mod(got, P);
            int64_t exp_cmp = (mode_ == "BFV") ? pos_mod(expected, P) : sym_mod(expected, P);
            out.fhe_result = std::to_string(got_cmp);
            out.expected_result = std::to_string(exp_cmp);
            out.valid = (budget > 0 && got_cmp == exp_cmp);
            return out;
        } else if (lib_ == "HELib") {
            helib::Ptxt<helib::BGV> pt_a(*impl_->helib_ctx);
            pt_a[0] = pos_mod(a, P);
            helib::Ctxt ct(*impl_->helib_pk);
            impl_->helib_pk->Encrypt(ct, pt_a);
            out.supported = true;

            if (std::llabs(a) >= P || std::llabs(b) >= P) {
                return out;
            }

            for (uint32_t r = 0; r < repeat_depth; ++r) {
                switch (op) {
                    case FheApiOp::ENC_DEC:
                        break;
                    case FheApiOp::ADD_CT_CT: {
                        helib::Ptxt<helib::BGV> pt_b(*impl_->helib_ctx);
                        pt_b[0] = pos_mod(b, P);
                        helib::Ctxt ct_b(*impl_->helib_pk);
                        impl_->helib_pk->Encrypt(ct_b, pt_b);
                        ct += ct_b;
                        expected = sym_mod(expected + b, P);
                        break;
                    }
                    case FheApiOp::ADD_CT_PT:
                        ct.addConstant(NTL::ZZX(pos_mod(b, P)));
                        expected = sym_mod(expected + b, P);
                        break;
                    case FheApiOp::MULT_CT_CT: {
                        helib::Ptxt<helib::BGV> pt_b(*impl_->helib_ctx);
                        pt_b[0] = pos_mod(b, P);
                        helib::Ctxt ct_b(*impl_->helib_pk);
                        impl_->helib_pk->Encrypt(ct_b, pt_b);
                        ct.multiplyBy(ct_b);
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * b % P), P);
                        break;
                    }
                    case FheApiOp::MULT_CT_PT:
                    default:
                        ct.multByConstant(NTL::ZZX(pos_mod(b, P)));
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * b % P), P);
                        break;
                }
            }
            long cap = ct.capacity();
            helib::Ptxt<helib::BGV> pt_res(*impl_->helib_ctx);
            impl_->helib_sk->Decrypt(pt_res, ct);
            int64_t got = sym_mod(static_cast<long>(pt_res[0]), P);
            out.fhe_result = std::to_string(got);
            out.expected_result = std::to_string(expected);
            out.valid = (cap > 0 && got == expected);
            return out;
        }
    } catch (const std::exception&) {
        out.valid = false;
    }
    return out;
}

OpEvalOutcome BaselineFheEngine::eval_real_api(double a, double b, FheApiOp op, uint32_t repeat_depth) {
    OpEvalOutcome out;
    if (!std::isfinite(a) || !std::isfinite(b)) return out;
    if (repeat_depth == 0) repeat_depth = 1;
    double expected = a;
    const double tol = 0.5;

    try {
        if (lib_ == "OpenFHE") {
            auto pt_a = impl_->ofhe_cc->MakeCKKSPackedPlaintext(std::vector<double>{a});
            auto ct = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt_a);
            out.supported = true;

            for (uint32_t r = 0; r < repeat_depth; ++r) {
                switch (op) {
                    case FheApiOp::ENC_DEC:
                        break;
                    case FheApiOp::ADD_CT_CT: {
                        auto pt_b = impl_->ofhe_cc->MakeCKKSPackedPlaintext(std::vector<double>{b});
                        auto ct_b = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt_b);
                        ct = impl_->ofhe_cc->EvalAdd(ct, ct_b);
                        expected += b;
                        break;
                    }
                    case FheApiOp::ADD_CT_PT:
                        ct = impl_->ofhe_cc->EvalAdd(ct, b);
                        expected += b;
                        break;
                    case FheApiOp::MULT_CT_CT: {
                        auto pt_b = impl_->ofhe_cc->MakeCKKSPackedPlaintext(std::vector<double>{b});
                        auto ct_b = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt_b);
                        ct = impl_->ofhe_cc->EvalMult(ct, ct_b);
                        ct = impl_->ofhe_cc->Rescale(ct);
                        expected *= b;
                        break;
                    }
                    case FheApiOp::MULT_CT_PT:
                    default:
                        ct = impl_->ofhe_cc->EvalMult(ct, b);
                        ct = impl_->ofhe_cc->Rescale(ct);
                        expected *= b;
                        break;
                }
            }
            lbcrypto::Plaintext pt_res;
            impl_->ofhe_cc->Decrypt(impl_->ofhe_kp.secretKey, ct, &pt_res);
            pt_res->SetLength(1);
            double got = pt_res->GetRealPackedValue()[0];
            out.fhe_result = std::to_string(got);
            out.expected_result = std::to_string(expected);
            out.valid = (std::isfinite(got) && std::isfinite(expected) &&
                         std::abs(got - expected) <= tol * std::max(1.0, std::abs(expected) * 0.01));
            return out;
        } else if (lib_ == "SEAL") {
            seal::Plaintext pt_a;
            impl_->seal_ckks->encode(a, impl_->seal_scale, pt_a);
            seal::Ciphertext ct;
            impl_->seal_enc->encrypt(pt_a, ct);
            out.supported = true;

            for (uint32_t r = 0; r < repeat_depth; ++r) {
                switch (op) {
                    case FheApiOp::ENC_DEC:
                        break;
                    case FheApiOp::ADD_CT_CT: {
                        seal::Plaintext pt_b;
                        impl_->seal_ckks->encode(b, ct.scale(), pt_b);
                        seal::Ciphertext ct_b;
                        impl_->seal_enc->encrypt(pt_b, ct_b);
                        impl_->seal_eval->mod_switch_to_inplace(ct_b, ct.parms_id());
                        impl_->seal_eval->add_inplace(ct, ct_b);
                        expected += b;
                        break;
                    }
                    case FheApiOp::ADD_CT_PT: {
                        seal::Plaintext pt_b;
                        impl_->seal_ckks->encode(b, ct.scale(), pt_b);
                        impl_->seal_eval->mod_switch_to_inplace(pt_b, ct.parms_id());
                        impl_->seal_eval->add_plain_inplace(ct, pt_b);
                        expected += b;
                        break;
                    }
                    case FheApiOp::MULT_CT_CT: {
                        seal::Plaintext pt_b;
                        impl_->seal_ckks->encode(b, impl_->seal_scale, pt_b);
                        seal::Ciphertext ct_b;
                        impl_->seal_enc->encrypt(pt_b, ct_b);
                        impl_->seal_eval->mod_switch_to_inplace(ct_b, ct.parms_id());
                        impl_->seal_eval->multiply_inplace(ct, ct_b);
                        impl_->seal_eval->relinearize_inplace(ct, impl_->seal_relin);
                        impl_->seal_eval->rescale_to_next_inplace(ct);
                        expected *= b;
                        break;
                    }
                    case FheApiOp::MULT_CT_PT:
                    default: {
                        seal::Plaintext pt_b;
                        impl_->seal_ckks->encode(b, impl_->seal_scale, pt_b);
                        impl_->seal_eval->mod_switch_to_inplace(pt_b, ct.parms_id());
                        seal::Ciphertext dst;
                        impl_->seal_eval->multiply_plain(ct, pt_b, dst);
                        impl_->seal_eval->rescale_to_next_inplace(dst);
                        ct = dst;
                        expected *= b;
                        break;
                    }
                }
            }
            seal::Plaintext pt_res;
            impl_->seal_dec->decrypt(ct, pt_res);
            std::vector<double> vals;
            impl_->seal_ckks->decode(pt_res, vals);
            double got = vals.empty() ? NAN : vals[0];
            out.fhe_result = std::to_string(got);
            out.expected_result = std::to_string(expected);
            out.valid = (std::isfinite(got) && std::isfinite(expected) &&
                         std::abs(got - expected) <= tol * std::max(1.0, std::abs(expected) * 0.01));
            return out;
        } else if (lib_ == "HELib") {
            long nslots = impl_->helib_ctx->getNSlots();
            std::vector<double> va(nslots, 0.0);
            va[0] = a;
            helib::PtxtArray pt_a(*impl_->helib_ctx, va);
            helib::Ctxt ct(*impl_->helib_pk);
            pt_a.encrypt(ct);
            out.supported = true;

            for (uint32_t r = 0; r < repeat_depth; ++r) {
                switch (op) {
                    case FheApiOp::ENC_DEC:
                        break;
                    case FheApiOp::ADD_CT_CT: {
                        std::vector<double> vb(nslots, 0.0);
                        vb[0] = b;
                        helib::PtxtArray pt_b(*impl_->helib_ctx, vb);
                        helib::Ctxt ct_b(*impl_->helib_pk);
                        pt_b.encrypt(ct_b);
                        ct += ct_b;
                        expected += b;
                        break;
                    }
                    case FheApiOp::ADD_CT_PT: {
                        std::vector<double> vb(nslots, 0.0);
                        vb[0] = b;
                        helib::PtxtArray pt_b(*impl_->helib_ctx, vb);
                        ct += pt_b;
                        expected += b;
                        break;
                    }
                    case FheApiOp::MULT_CT_CT: {
                        std::vector<double> vb(nslots, 0.0);
                        vb[0] = b;
                        helib::PtxtArray pt_b(*impl_->helib_ctx, vb);
                        helib::Ctxt ct_b(*impl_->helib_pk);
                        pt_b.encrypt(ct_b);
                        ct *= ct_b;
                        expected *= b;
                        break;
                    }
                    case FheApiOp::MULT_CT_PT:
                    default:
                        ct *= b;
                        expected *= b;
                        break;
                }
            }
            long cap = ct.capacity();
            helib::PtxtArray pt_res(*impl_->helib_ctx);
            pt_res.decrypt(ct, *impl_->helib_sk);
            std::vector<double> vres;
            pt_res.store(vres);
            double got = vres.empty() ? NAN : vres[0];
            out.fhe_result = std::to_string(got);
            out.expected_result = std::to_string(expected);
            out.valid = (cap > 0 && std::isfinite(got) && std::isfinite(expected) &&
                         std::abs(got - expected) <= tol * std::max(1.0, std::abs(expected) * 0.01));
            return out;
        }
    } catch (const std::exception&) {
        out.valid = false;
    }
    return out;
}

OpEvalOutcome BaselineFheEngine::eval_bool_gate(uint8_t bit_a, uint8_t bit_b, uint8_t gate_id) {
    OpEvalOutcome out;
    int a = bit_a & 1, b = bit_b & 1;
    try {
        if (lib_ == "OpenFHE" && mode_ == "TFHE") {
            auto ct1 = impl_->ofhe_bin.Encrypt(impl_->ofhe_bin_sk, a);
            auto ct2 = impl_->ofhe_bin.Encrypt(impl_->ofhe_bin_sk, b);
            out.supported = true;
            lbcrypto::LWECiphertext res;
            int exp = 0;
            switch (gate_id % 7) {
                case 0: res = impl_->ofhe_bin.EvalBinGate(lbcrypto::AND, ct1, ct2); exp = (a && b); break;
                case 1: res = impl_->ofhe_bin.EvalBinGate(lbcrypto::OR, ct1, ct2);  exp = (a || b); break;
                case 2: res = impl_->ofhe_bin.EvalBinGate(lbcrypto::NAND, ct1, ct2); exp = !(a && b); break;
                case 3: res = impl_->ofhe_bin.EvalBinGate(lbcrypto::NOR, ct1, ct2);  exp = !(a || b); break;
                case 4: res = impl_->ofhe_bin.EvalBinGate(lbcrypto::XOR, ct1, ct2);  exp = (a != b); break;
                case 5: res = impl_->ofhe_bin.EvalBinGate(lbcrypto::XNOR, ct1, ct2); exp = (a == b); break;
                default: res = impl_->ofhe_bin.EvalNOT(ct1); exp = !a; break;
            }
            lbcrypto::LWEPlaintext dec = 0;
            impl_->ofhe_bin.Decrypt(impl_->ofhe_bin_sk, res, &dec);
            out.valid = (static_cast<int>(dec) == exp);
            return out;
        } else if (lib_ == "TFHE") {
            LweSample* ct1 = new_LweSample(impl_->tfhe_params->in_out_params);
            LweSample* ct2 = new_LweSample(impl_->tfhe_params->in_out_params);
            LweSample* res = new_LweSample(impl_->tfhe_params->in_out_params);
            bootsSymEncrypt(ct1, a, impl_->tfhe_sk);
            bootsSymEncrypt(ct2, b, impl_->tfhe_sk);
            out.supported = true;
            int exp = 0;
            switch (gate_id % 3) {
                case 0: bootsAND(res, ct1, ct2, impl_->tfhe_ck); exp = (a && b); break;
                case 1: bootsOR(res, ct1, ct2, impl_->tfhe_ck);  exp = (a || b); break;
                default: bootsXOR(res, ct1, ct2, impl_->tfhe_ck); exp = (a != b); break;
            }
            int dec = bootsSymDecrypt(res, impl_->tfhe_sk);
            delete_LweSample(ct1);
            delete_LweSample(ct2);
            delete_LweSample(res);
            out.valid = (dec == exp);
            return out;
        }
    } catch (const std::exception&) {
        out.valid = false;
    }
    return out;
}

OpEvalOutcome BaselineFheEngine::eval_int_poly_standard(int64_t x, const std::vector<int64_t>& coeffs) {
    OpEvalOutcome out;
    if (coeffs.empty()) return out;
    const int64_t P = impl_->p_mod > 0 ? impl_->p_mod : 65537;

    int64_t expected = coeffs[0];
    for (size_t i = 1; i < coeffs.size(); ++i) {
        expected = static_cast<int64_t>(((__int128)expected * x + coeffs[i]) % P);
    }
    expected = sym_mod(expected, P);

    try {
        if (lib_ == "OpenFHE") {
            auto pt_x = impl_->ofhe_cc->MakePackedPlaintext({x});
            auto ct_x = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt_x);
            out.supported = true;
            size_t deg = coeffs.size() - 1;
            auto pt_back = impl_->ofhe_cc->MakePackedPlaintext({coeffs.back()});
            auto ct_res = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt_back);
            if (deg > 0) {
                auto ct_pow = ct_x;
                for (int i = static_cast<int>(deg) - 1; i >= 0; --i) {
                    if (coeffs[i] != 0) {
                        auto pt_c = impl_->ofhe_cc->MakePackedPlaintext({coeffs[i]});
                        auto term = impl_->ofhe_cc->EvalMult(pt_c, ct_pow);
                        ct_res = impl_->ofhe_cc->EvalAdd(ct_res, term);
                    }
                    if (i > 0) ct_pow = impl_->ofhe_cc->EvalMult(ct_pow, ct_x);
                }
            }
            lbcrypto::Plaintext pt_res;
            impl_->ofhe_cc->Decrypt(impl_->ofhe_kp.secretKey, ct_res, &pt_res);
            pt_res->SetLength(1);
            int64_t got = sym_mod(pt_res->GetPackedValue()[0], P);
            out.valid = (got == expected);
            return out;
        } else if (lib_ == "SEAL") {
            seal::Plaintext pt_x(u64_hex(static_cast<uint64_t>(std::llabs(x)) % static_cast<uint64_t>(P)));
            seal::Ciphertext ct_x;
            impl_->seal_enc->encrypt(pt_x, ct_x);
            if (x < 0) impl_->seal_eval->negate_inplace(ct_x);
            out.supported = true;

            size_t deg = coeffs.size() - 1;
            seal::Plaintext pt_back(u64_hex(static_cast<uint64_t>(std::llabs(coeffs.back())) % static_cast<uint64_t>(P)));
            seal::Ciphertext ct_res;
            impl_->seal_enc->encrypt(pt_back, ct_res);
            if (coeffs.back() < 0) impl_->seal_eval->negate_inplace(ct_res);
            if (deg > 0) {
                seal::Ciphertext ct_pow = ct_x;
                for (int i = static_cast<int>(deg) - 1; i >= 0; --i) {
                    if (coeffs[i] != 0) {
                        seal::Plaintext pt_c(u64_hex(static_cast<uint64_t>(std::llabs(coeffs[i])) % static_cast<uint64_t>(P)));
                        seal::Ciphertext term;
                        impl_->seal_eval->multiply_plain(ct_pow, pt_c, term);
                        impl_->seal_eval->add_inplace(ct_res, term);
                    }
                    if (i > 0) {
                        impl_->seal_eval->multiply_inplace(ct_pow, ct_x);
                        impl_->seal_eval->relinearize_inplace(ct_pow, impl_->seal_relin);
                    }
                }
            }
            int budget = impl_->seal_dec->invariant_noise_budget(ct_res);
            seal::Plaintext pt_res;
            impl_->seal_dec->decrypt(ct_res, pt_res);
            std::string hex_val = pt_res.to_string();
            int64_t got = (hex_val == "0" || hex_val.size() > 16)
                        ? 0 : static_cast<int64_t>(std::stoull(hex_val, nullptr, 16));
            int64_t got_cmp = (mode_ == "BFV") ? pos_mod(got, P) : sym_mod(got, P);
            int64_t exp_cmp = (mode_ == "BFV") ? pos_mod(expected, P) : sym_mod(expected, P);
            out.valid = (budget > 0 && got_cmp == exp_cmp);
            return out;
        } else if (lib_ == "HELib") {
            helib::Ptxt<helib::BGV> pt_x(*impl_->helib_ctx);
            pt_x[0] = pos_mod(x, P);
            helib::Ctxt ct_x(*impl_->helib_pk);
            impl_->helib_pk->Encrypt(ct_x, pt_x);
            out.supported = true;

            size_t deg = coeffs.size() - 1;
            helib::Ptxt<helib::BGV> pt_back(*impl_->helib_ctx);
            pt_back[0] = pos_mod(coeffs.back(), P);
            helib::Ctxt ct_res(*impl_->helib_pk);
            impl_->helib_pk->Encrypt(ct_res, pt_back);
            if (deg > 0) {
                helib::Ctxt ct_pow = ct_x;
                for (int i = static_cast<int>(deg) - 1; i >= 0; --i) {
                    if (coeffs[i] != 0) {
                        helib::Ctxt term = ct_pow;
                        term.multByConstant(NTL::ZZX(pos_mod(coeffs[i], P)));
                        ct_res += term;
                    }
                    if (i > 0) ct_pow.multiplyBy(ct_x);
                }
            }
            long cap = ct_res.capacity();
            helib::Ptxt<helib::BGV> pt_res(*impl_->helib_ctx);
            impl_->helib_sk->Decrypt(pt_res, ct_res);
            int64_t got = sym_mod(static_cast<long>(pt_res[0]), P);
            out.valid = (cap > 0 && got == expected);
            return out;
        }
    } catch (const std::exception&) {
        out.valid = false;
    }
    return out;
}

OpEvalOutcome BaselineFheEngine::eval_real_poly_standard(double x, const std::vector<double>& coeffs) {
    OpEvalOutcome out;
    if (coeffs.empty() || !std::isfinite(x)) return out;
    double expected = coeffs[0];
    for (size_t i = 1; i < coeffs.size(); ++i) expected = expected * x + coeffs[i];
    const double tol = 0.5;

    try {
        if (lib_ == "OpenFHE") {
            auto pt_x = impl_->ofhe_cc->MakeCKKSPackedPlaintext(std::vector<double>{x});
            auto ct_x = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt_x);
            out.supported = true;
            size_t deg = coeffs.size() - 1;
            auto pt_back = impl_->ofhe_cc->MakeCKKSPackedPlaintext(std::vector<double>{coeffs.back()});
            auto ct_res = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt_back);
            auto ct_pow = ct_x;
            for (int i = static_cast<int>(deg) - 1; i >= 0; --i) {
                auto term = impl_->ofhe_cc->EvalMult(ct_pow, coeffs[i]);
                term = impl_->ofhe_cc->Rescale(term);
                ct_res->SetLevel(term->GetLevel());
                ct_res = impl_->ofhe_cc->EvalAdd(ct_res, term);
                if (i > 0) {
                    ct_pow = impl_->ofhe_cc->EvalMult(ct_pow, ct_x);
                    ct_pow = impl_->ofhe_cc->Rescale(ct_pow);
                }
            }
            lbcrypto::Plaintext pt_res;
            impl_->ofhe_cc->Decrypt(impl_->ofhe_kp.secretKey, ct_res, &pt_res);
            pt_res->SetLength(1);
            double got = pt_res->GetRealPackedValue()[0];
            out.valid = (std::isfinite(got) && std::isfinite(expected) && std::abs(got - expected) <= tol);
            return out;
        } else if (lib_ == "SEAL") {
            seal::Plaintext pt_x;
            impl_->seal_ckks->encode(x, impl_->seal_scale, pt_x);
            seal::Ciphertext ct_x;
            impl_->seal_enc->encrypt(pt_x, ct_x);
            out.supported = true;

            size_t deg = coeffs.size() - 1;
            std::map<size_t, seal::Ciphertext> terms;
            seal::Ciphertext ct_pow = ct_x;
            for (size_t k = 1; k <= deg; ++k) {
                size_t idx = deg - k;
                if (coeffs[idx] != 0.0) {
                    seal::Plaintext pt_c;
                    impl_->seal_ckks->encode(coeffs[idx], ct_pow.scale(), pt_c);
                    impl_->seal_eval->mod_switch_to_inplace(pt_c, ct_pow.parms_id());
                    seal::Ciphertext term;
                    impl_->seal_eval->multiply_plain(ct_pow, pt_c, term);
                    impl_->seal_eval->relinearize_inplace(term, impl_->seal_relin);
                    impl_->seal_eval->rescale_to_next_inplace(term);
                    terms[k] = term;
                }
                if (k < deg) {
                    seal::Ciphertext tx = ct_x;
                    impl_->seal_eval->mod_switch_to_inplace(tx, ct_pow.parms_id());
                    impl_->seal_eval->multiply_inplace(ct_pow, tx);
                    impl_->seal_eval->relinearize_inplace(ct_pow, impl_->seal_relin);
                    impl_->seal_eval->rescale_to_next_inplace(ct_pow);
                }
            }
            seal::Plaintext pt_c0;
            impl_->seal_ckks->encode(coeffs.back(), impl_->seal_scale, pt_c0);
            seal::Ciphertext ct_c0;
            impl_->seal_enc->encrypt(pt_c0, ct_c0);
            terms[0] = ct_c0;

            auto lowest = terms.rbegin()->second.parms_id();
            for (auto& kv : terms) {
                impl_->seal_eval->mod_switch_to_inplace(kv.second, lowest);
                kv.second.scale() = impl_->seal_scale;
            }
            auto it = terms.begin();
            seal::Ciphertext ct_res = it->second;
            for (++it; it != terms.end(); ++it) impl_->seal_eval->add_inplace(ct_res, it->second);

            seal::Plaintext pt_res;
            impl_->seal_dec->decrypt(ct_res, pt_res);
            std::vector<double> vals;
            impl_->seal_ckks->decode(pt_res, vals);
            double got = vals.empty() ? NAN : vals[0];
            out.valid = (std::isfinite(got) && std::isfinite(expected) && std::abs(got - expected) <= tol);
            return out;
        } else if (lib_ == "HELib") {
            long nslots = impl_->helib_ctx->getNSlots();
            std::vector<double> vx(nslots, 0.0);
            vx[0] = x;
            helib::PtxtArray pt_x(*impl_->helib_ctx, vx);
            helib::Ctxt ct_x(*impl_->helib_pk);
            pt_x.encrypt(ct_x);
            out.supported = true;

            size_t deg = coeffs.size() - 1;
            std::vector<double> vb(nslots, 0.0);
            vb[0] = coeffs.back();
            helib::PtxtArray pt_back(*impl_->helib_ctx, vb);
            helib::Ctxt ct_res(*impl_->helib_pk);
            pt_back.encrypt(ct_res);
            if (deg > 0) {
                helib::Ctxt ct_pow = ct_x;
                for (int i = static_cast<int>(deg) - 1; i >= 0; --i) {
                    if (coeffs[i] != 0.0) {
                        helib::Ctxt term = ct_pow;
                        term *= coeffs[i];
                        ct_res += term;
                    }
                    if (i > 0) ct_pow *= ct_x;
                }
            }
            long cap = ct_res.capacity();
            helib::PtxtArray pt_res(*impl_->helib_ctx);
            pt_res.decrypt(ct_res, *impl_->helib_sk);
            std::vector<double> vres;
            pt_res.store(vres);
            double got = vres.empty() ? NAN : vres[0];
            out.valid = (cap > 0 && std::isfinite(got) && std::isfinite(expected) && std::abs(got - expected) <= tol);
            return out;
        }
    } catch (const std::exception&) {
        out.valid = false;
    }
    return out;
}
