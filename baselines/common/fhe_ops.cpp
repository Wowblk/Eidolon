#include "fhe_ops.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <sstream>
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

OpEvalOutcome BaselineFheEngine::eval_int_sequence(int64_t x, const std::vector<ApiStep>& steps) {
    OpEvalOutcome out;
    const int64_t P = impl_->p_mod > 0 ? impl_->p_mod : 65537;
    int64_t expected = sym_mod(x, P);

    try {
        if (lib_ == "OpenFHE") {
            auto ptxt_x = impl_->ofhe_cc->MakePackedPlaintext({x});
            auto ct = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, ptxt_x);
            out.supported = true;

            for (const auto& s : steps) {
                int64_t arg = s.int_arg;
                switch (s.op) {
                    case FheOpKind::ADD_CT_CT:
                        ct = impl_->ofhe_cc->EvalAdd(ct, ct);
                        expected = sym_mod(expected + expected, P);
                        break;
                    case FheOpKind::ADD_CT_PT: {
                        auto pt = impl_->ofhe_cc->MakePackedPlaintext({arg});
                        ct = impl_->ofhe_cc->EvalAdd(ct, pt);
                        expected = sym_mod(expected + arg, P);
                        break;
                    }
                    case FheOpKind::SUB_CT_CT: {
                        auto pt = impl_->ofhe_cc->MakePackedPlaintext({arg});
                        auto ct_arg = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt);
                        ct = impl_->ofhe_cc->EvalSub(ct, ct_arg);
                        expected = sym_mod(expected - arg, P);
                        break;
                    }
                    case FheOpKind::MULT_CT_CT: {
                        auto pt = impl_->ofhe_cc->MakePackedPlaintext({arg});
                        auto ct_arg = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt);
                        ct = impl_->ofhe_cc->EvalMult(ct, ct_arg);
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * arg % P), P);
                        break;
                    }
                    case FheOpKind::MULT_CT_PT: {
                        auto pt = impl_->ofhe_cc->MakePackedPlaintext({arg});
                        ct = impl_->ofhe_cc->EvalMult(ct, pt);
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * arg % P), P);
                        break;
                    }
                    case FheOpKind::SQUARE:
                        ct = impl_->ofhe_cc->EvalSquare(ct);
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * expected % P), P);
                        break;
                    case FheOpKind::NEGATE:
                    default:
                        ct = impl_->ofhe_cc->EvalNegate(ct);
                        expected = sym_mod(-expected, P);
                        break;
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
            uint64_t x_abs = static_cast<uint64_t>(std::llabs(x)) % static_cast<uint64_t>(P);
            seal::Plaintext pt_x(u64_hex(x_abs));
            seal::Ciphertext ct;
            impl_->seal_enc->encrypt(pt_x, ct);
            if (x < 0 && x_abs != 0) impl_->seal_eval->negate_inplace(ct);
            out.supported = true;

            for (const auto& s : steps) {
                int64_t arg_mod = sym_mod(s.int_arg, P);
                uint64_t arg_abs = static_cast<uint64_t>(std::llabs(arg_mod));
                switch (s.op) {
                    case FheOpKind::ADD_CT_CT:
                        impl_->seal_eval->add_inplace(ct, ct);
                        expected = sym_mod(expected + expected, P);
                        break;
                    case FheOpKind::ADD_CT_PT: {
                        seal::Plaintext pt(u64_hex(arg_abs));
                        if (arg_mod >= 0) impl_->seal_eval->add_plain_inplace(ct, pt);
                        else impl_->seal_eval->sub_plain_inplace(ct, pt);
                        expected = sym_mod(expected + arg_mod, P);
                        break;
                    }
                    case FheOpKind::SUB_CT_CT: {
                        seal::Plaintext pt(u64_hex(arg_abs));
                        seal::Ciphertext ct_arg;
                        impl_->seal_enc->encrypt(pt, ct_arg);
                        if (arg_mod < 0) impl_->seal_eval->negate_inplace(ct_arg);
                        impl_->seal_eval->sub_inplace(ct, ct_arg);
                        expected = sym_mod(expected - arg_mod, P);
                        break;
                    }
                    case FheOpKind::MULT_CT_CT: {
                        seal::Plaintext pt(u64_hex(arg_abs));
                        seal::Ciphertext ct_arg;
                        impl_->seal_enc->encrypt(pt, ct_arg);
                        if (arg_mod < 0) impl_->seal_eval->negate_inplace(ct_arg);
                        impl_->seal_eval->multiply_inplace(ct, ct_arg);
                        impl_->seal_eval->relinearize_inplace(ct, impl_->seal_relin);
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * arg_mod % P), P);
                        break;
                    }
                    case FheOpKind::MULT_CT_PT: {
                        if (arg_abs == 0) arg_abs = 1, arg_mod = 1;
                        seal::Plaintext pt(u64_hex(arg_abs));
                        impl_->seal_eval->multiply_plain_inplace(ct, pt);
                        if (arg_mod < 0) impl_->seal_eval->negate_inplace(ct);
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * arg_mod % P), P);
                        break;
                    }
                    case FheOpKind::SQUARE:
                        impl_->seal_eval->square_inplace(ct);
                        impl_->seal_eval->relinearize_inplace(ct, impl_->seal_relin);
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * expected % P), P);
                        break;
                    case FheOpKind::NEGATE:
                    default:
                        impl_->seal_eval->negate_inplace(ct);
                        expected = sym_mod(-expected, P);
                        break;
                }
            }
            int budget = impl_->seal_dec->invariant_noise_budget(ct);
            seal::Plaintext pt_res;
            impl_->seal_dec->decrypt(ct, pt_res);
            std::string hex_val = pt_res.to_string();
            int64_t got = 0;
            if (hex_val != "0" && hex_val.size() <= 16) {
                got = static_cast<int64_t>(std::stoull(hex_val, nullptr, 16));
            }
            if (mode_ == "BFV") {
                int64_t exp_pos = pos_mod(expected, P);
                int64_t got_pos = pos_mod(got, P);
                out.fhe_result = std::to_string(got_pos);
                out.expected_result = std::to_string(exp_pos);
                out.valid = (budget > 0 && got_pos == exp_pos);
            } else {
                int64_t got_sym = sym_mod(got, P);
                out.fhe_result = std::to_string(got_sym);
                out.expected_result = std::to_string(expected);
                out.valid = (budget > 0 && got_sym == expected);
            }
            return out;
        } else if (lib_ == "HELib") {
            helib::Ptxt<helib::BGV> pt_x(*impl_->helib_ctx);
            pt_x[0] = pos_mod(x, P);
            helib::Ctxt ct(*impl_->helib_pk);
            impl_->helib_pk->Encrypt(ct, pt_x);
            out.supported = true;

            for (const auto& s : steps) {
                int64_t arg = sym_mod(s.int_arg, P);
                switch (s.op) {
                    case FheOpKind::ADD_CT_CT:
                        ct += ct;
                        expected = sym_mod(expected + expected, P);
                        break;
                    case FheOpKind::ADD_CT_PT:
                        ct.addConstant(NTL::ZZX(pos_mod(arg, P)));
                        expected = sym_mod(expected + arg, P);
                        break;
                    case FheOpKind::SUB_CT_CT: {
                        helib::Ptxt<helib::BGV> pt_a(*impl_->helib_ctx);
                        pt_a[0] = pos_mod(arg, P);
                        helib::Ctxt ct_a(*impl_->helib_pk);
                        impl_->helib_pk->Encrypt(ct_a, pt_a);
                        ct -= ct_a;
                        expected = sym_mod(expected - arg, P);
                        break;
                    }
                    case FheOpKind::MULT_CT_CT: {
                        helib::Ptxt<helib::BGV> pt_a(*impl_->helib_ctx);
                        pt_a[0] = pos_mod(arg, P);
                        helib::Ctxt ct_a(*impl_->helib_pk);
                        impl_->helib_pk->Encrypt(ct_a, pt_a);
                        ct.multiplyBy(ct_a);
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * arg % P), P);
                        break;
                    }
                    case FheOpKind::MULT_CT_PT:
                        ct.multByConstant(NTL::ZZX(pos_mod(arg, P)));
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * arg % P), P);
                        break;
                    case FheOpKind::SQUARE:
                        ct.square();
                        expected = sym_mod(static_cast<int64_t>((__int128)expected * expected % P), P);
                        break;
                    case FheOpKind::NEGATE:
                    default:
                        ct.negate();
                        expected = sym_mod(-expected, P);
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

OpEvalOutcome BaselineFheEngine::eval_real_sequence(double x, const std::vector<ApiStep>& steps) {
    OpEvalOutcome out;
    if (!std::isfinite(x)) return out;
    double expected = x;
    const double tol = 0.5;

    try {
        if (lib_ == "OpenFHE") {
            auto pt_x = impl_->ofhe_cc->MakeCKKSPackedPlaintext(std::vector<double>{x});
            auto ct = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt_x);
            out.supported = true;

            for (const auto& s : steps) {
                double arg = s.real_arg;
                if (!std::isfinite(arg)) { out.valid = false; return out; }
                switch (s.op) {
                    case FheOpKind::ADD_CT_CT:
                        ct = impl_->ofhe_cc->EvalAdd(ct, ct);
                        expected += expected;
                        break;
                    case FheOpKind::ADD_CT_PT:
                        ct = impl_->ofhe_cc->EvalAdd(ct, arg);
                        expected += arg;
                        break;
                    case FheOpKind::SUB_CT_CT:
                        ct = impl_->ofhe_cc->EvalSub(ct, arg);
                        expected -= arg;
                        break;
                    case FheOpKind::MULT_CT_CT: {
                        auto pt_a = impl_->ofhe_cc->MakeCKKSPackedPlaintext(std::vector<double>{arg});
                        auto ct_a = impl_->ofhe_cc->Encrypt(impl_->ofhe_kp.publicKey, pt_a);
                        ct = impl_->ofhe_cc->EvalMult(ct, ct_a);
                        ct = impl_->ofhe_cc->Rescale(ct);
                        expected *= arg;
                        break;
                    }
                    case FheOpKind::MULT_CT_PT:
                        ct = impl_->ofhe_cc->EvalMult(ct, arg);
                        ct = impl_->ofhe_cc->Rescale(ct);
                        expected *= arg;
                        break;
                    case FheOpKind::SQUARE:
                        ct = impl_->ofhe_cc->EvalSquare(ct);
                        ct = impl_->ofhe_cc->Rescale(ct);
                        expected *= expected;
                        break;
                    case FheOpKind::NEGATE:
                    default:
                        ct = impl_->ofhe_cc->EvalNegate(ct);
                        expected = -expected;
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
            seal::Plaintext pt_x;
            impl_->seal_ckks->encode(x, impl_->seal_scale, pt_x);
            seal::Ciphertext ct;
            impl_->seal_enc->encrypt(pt_x, ct);
            out.supported = true;

            for (const auto& s : steps) {
                double arg = s.real_arg;
                if (!std::isfinite(arg)) { out.valid = false; return out; }
                switch (s.op) {
                    case FheOpKind::ADD_CT_CT:
                        impl_->seal_eval->add_inplace(ct, ct);
                        expected += expected;
                        break;
                    case FheOpKind::ADD_CT_PT: {
                        seal::Plaintext pt;
                        impl_->seal_ckks->encode(arg, ct.scale(), pt);
                        impl_->seal_eval->mod_switch_to_inplace(pt, ct.parms_id());
                        impl_->seal_eval->add_plain_inplace(ct, pt);
                        expected += arg;
                        break;
                    }
                    case FheOpKind::SUB_CT_CT: {
                        seal::Plaintext pt;
                        impl_->seal_ckks->encode(arg, ct.scale(), pt);
                        impl_->seal_eval->mod_switch_to_inplace(pt, ct.parms_id());
                        impl_->seal_eval->sub_plain_inplace(ct, pt);
                        expected -= arg;
                        break;
                    }
                    case FheOpKind::MULT_CT_CT: {
                        seal::Plaintext pt;
                        impl_->seal_ckks->encode(arg, impl_->seal_scale, pt);
                        seal::Ciphertext ct_a;
                        impl_->seal_enc->encrypt(pt, ct_a);
                        impl_->seal_eval->mod_switch_to_inplace(ct_a, ct.parms_id());
                        impl_->seal_eval->multiply_inplace(ct, ct_a);
                        impl_->seal_eval->relinearize_inplace(ct, impl_->seal_relin);
                        impl_->seal_eval->rescale_to_next_inplace(ct);
                        expected *= arg;
                        break;
                    }
                    case FheOpKind::MULT_CT_PT: {
                        seal::Plaintext pt;
                        impl_->seal_ckks->encode(arg, impl_->seal_scale, pt);
                        impl_->seal_eval->mod_switch_to_inplace(pt, ct.parms_id());
                        impl_->seal_eval->multiply_plain_inplace(ct, pt);
                        impl_->seal_eval->rescale_to_next_inplace(ct);
                        expected *= arg;
                        break;
                    }
                    case FheOpKind::SQUARE:
                        impl_->seal_eval->square_inplace(ct);
                        impl_->seal_eval->relinearize_inplace(ct, impl_->seal_relin);
                        impl_->seal_eval->rescale_to_next_inplace(ct);
                        expected *= expected;
                        break;
                    case FheOpKind::NEGATE:
                    default:
                        impl_->seal_eval->negate_inplace(ct);
                        expected = -expected;
                        break;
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
            std::vector<double> vx(nslots, 0.0);
            vx[0] = x;
            helib::PtxtArray pt_x(*impl_->helib_ctx, vx);
            helib::Ctxt ct(*impl_->helib_pk);
            pt_x.encrypt(ct);
            out.supported = true;

            for (const auto& s : steps) {
                double arg = s.real_arg;
                if (!std::isfinite(arg)) { out.valid = false; return out; }
                switch (s.op) {
                    case FheOpKind::ADD_CT_CT:
                        ct += ct;
                        expected += expected;
                        break;
                    case FheOpKind::ADD_CT_PT: {
                        std::vector<double> va(nslots, 0.0);
                        va[0] = arg;
                        helib::PtxtArray pt_a(*impl_->helib_ctx, va);
                        ct += pt_a;
                        expected += arg;
                        break;
                    }
                    case FheOpKind::SUB_CT_CT: {
                        std::vector<double> va(nslots, 0.0);
                        va[0] = arg;
                        helib::PtxtArray pt_a(*impl_->helib_ctx, va);
                        ct -= pt_a;
                        expected -= arg;
                        break;
                    }
                    case FheOpKind::MULT_CT_CT: {
                        std::vector<double> va(nslots, 0.0);
                        va[0] = arg;
                        helib::PtxtArray pt_a(*impl_->helib_ctx, va);
                        helib::Ctxt ct_a(*impl_->helib_pk);
                        pt_a.encrypt(ct_a);
                        ct *= ct_a;
                        expected *= arg;
                        break;
                    }
                    case FheOpKind::MULT_CT_PT:
                        ct *= arg;
                        expected *= arg;
                        break;
                    case FheOpKind::SQUARE:
                        ct.square();
                        expected *= expected;
                        break;
                    case FheOpKind::NEGATE:
                    default:
                        ct.negate();
                        expected = -expected;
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

OpEvalOutcome BaselineFheEngine::eval_bool_sequence(const std::vector<uint8_t>& bits,
                                                    const std::vector<uint8_t>& gates) {
    OpEvalOutcome out;
    if (bits.size() < 2) return out;
    try {
        if (lib_ == "OpenFHE" && mode_ == "TFHE") {
            int b_acc = bits[0] & 1;
            auto ct_acc = impl_->ofhe_bin.Encrypt(impl_->ofhe_bin_sk, b_acc);
            out.supported = true;

            size_t n = std::min(gates.size(), bits.size() - 1);
            for (size_t i = 0; i < n; ++i) {
                int b2 = bits[i + 1] & 1;
                auto ct2 = impl_->ofhe_bin.Encrypt(impl_->ofhe_bin_sk, b2);
                switch (gates[i] % 7) {
                    case 0: ct_acc = impl_->ofhe_bin.EvalBinGate(lbcrypto::AND, ct_acc, ct2); b_acc = (b_acc && b2); break;
                    case 1: ct_acc = impl_->ofhe_bin.EvalBinGate(lbcrypto::OR, ct_acc, ct2);  b_acc = (b_acc || b2); break;
                    case 2: ct_acc = impl_->ofhe_bin.EvalBinGate(lbcrypto::NAND, ct_acc, ct2); b_acc = !(b_acc && b2); break;
                    case 3: ct_acc = impl_->ofhe_bin.EvalBinGate(lbcrypto::NOR, ct_acc, ct2);  b_acc = !(b_acc || b2); break;
                    case 4: ct_acc = impl_->ofhe_bin.EvalBinGate(lbcrypto::XOR, ct_acc, ct2);  b_acc = (b_acc != b2); break;
                    case 5: ct_acc = impl_->ofhe_bin.EvalBinGate(lbcrypto::XNOR, ct_acc, ct2); b_acc = (b_acc == b2); break;
                    default: ct_acc = impl_->ofhe_bin.EvalNOT(ct_acc); b_acc = !b_acc; break;
                }
            }
            lbcrypto::LWEPlaintext dec = 0;
            impl_->ofhe_bin.Decrypt(impl_->ofhe_bin_sk, ct_acc, &dec);
            out.fhe_result = std::to_string(dec);
            out.expected_result = std::to_string(b_acc);
            out.valid = (static_cast<int>(dec) == b_acc);
            return out;
        } else if (lib_ == "TFHE") {
            int b_acc = bits[0] & 1;
            LweSample* ct_acc = new_LweSample(impl_->tfhe_params->in_out_params);
            LweSample* ct2 = new_LweSample(impl_->tfhe_params->in_out_params);
            LweSample* tmp = new_LweSample(impl_->tfhe_params->in_out_params);
            bootsSymEncrypt(ct_acc, b_acc, impl_->tfhe_sk);
            out.supported = true;

            size_t n = std::min<size_t>(std::min(gates.size(), bits.size() - 1), 3);
            for (size_t i = 0; i < n; ++i) {
                int b2 = bits[i + 1] & 1;
                bootsSymEncrypt(ct2, b2, impl_->tfhe_sk);
                switch (gates[i] % 5) {
                    case 0: bootsAND(tmp, ct_acc, ct2, impl_->tfhe_ck); b_acc = (b_acc && b2); break;
                    case 1: bootsOR(tmp, ct_acc, ct2, impl_->tfhe_ck);  b_acc = (b_acc || b2); break;
                    case 2: bootsXOR(tmp, ct_acc, ct2, impl_->tfhe_ck); b_acc = (b_acc != b2); break;
                    case 3: bootsNAND(tmp, ct_acc, ct2, impl_->tfhe_ck); b_acc = !(b_acc && b2); break;
                    default: bootsNOT(tmp, ct_acc, impl_->tfhe_ck); b_acc = !b_acc; break;
                }
                bootsCOPY(ct_acc, tmp, impl_->tfhe_ck);
            }
            int dec = bootsSymDecrypt(ct_acc, impl_->tfhe_sk);
            delete_LweSample(ct_acc);
            delete_LweSample(ct2);
            delete_LweSample(tmp);
            out.fhe_result = std::to_string(dec);
            out.expected_result = std::to_string(b_acc);
            out.valid = (dec == b_acc);
            return out;
        }
    } catch (const std::exception&) {
        out.valid = false;
    }
    return out;
}

OpEvalOutcome BaselineFheEngine::eval_int_differential(int64_t a, int64_t b, FheOpKind op) {
    // Differential commutativity / algebraic check across two API paths
    std::vector<ApiStep> s1{{op, b, 0.0}};
    std::vector<ApiStep> s2{{op, a, 0.0}};
    auto r1 = eval_int_sequence(a, s1);
    if (op == FheOpKind::ADD_CT_PT || op == FheOpKind::MULT_CT_CT || op == FheOpKind::MULT_CT_PT) {
        auto r2 = eval_int_sequence(b, s2);
        if (r1.valid && r2.valid && r1.fhe_result != r2.fhe_result) {
            r1.discrepancy = true;
        }
    }
    return r1;
}

OpEvalOutcome BaselineFheEngine::eval_real_differential(double a, double b, FheOpKind op) {
    std::vector<ApiStep> s1{{op, 0, b}};
    auto r1 = eval_real_sequence(a, s1);
    if (op == FheOpKind::ADD_CT_PT || op == FheOpKind::MULT_CT_CT || op == FheOpKind::MULT_CT_PT) {
        std::vector<ApiStep> s2{{op, 0, a}};
        auto r2 = eval_real_sequence(b, s2);
        if (r1.valid && r2.valid) {
            try {
                if (std::abs(std::stod(r1.fhe_result) - std::stod(r2.fhe_result)) > 0.5) {
                    r1.discrepancy = true;
                }
            } catch (...) {}
        }
    }
    return r1;
}
