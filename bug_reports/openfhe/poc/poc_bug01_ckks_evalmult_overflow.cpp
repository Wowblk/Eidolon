// PoC for BUG#01 (CVE-2024-50669, OpenFHE v1.2.1)
// Silent correctness / integer overflow in
// LeveledSHECKKSRNS::GetElementForEvalMult
// (src/pke/lib/scheme/ckksrns/ckksrns-leveledshe.cpp:390).
//
// Trigger (Table 1 / PR #875): multiplying a CKKS ciphertext by the scalar 1.0
// with scalingModSize = 59 and ring dimension 64 makes
//     large = 2^scaleModSize * i = 2^59 * 2^4 = 2^63
// exactly. The buggy check `if (large_abs > bound)` (bound = 2^63) is false at
// equality, so the else branch casts 2^63 to signed int64_t -> -2^63 and the
// homomorphic multiplication silently corrupts the plaintext.
//
// Observed (v1.2.1, sanitizers on): decrypting EvalMult(ct, 1.0) on the input
// {1,2,3,4} yields (-1, ~0, 1, 2) — slot 0 wraps from +1 to -1 (the paper's
// Bug Study 1, polynomial 31x^2+32x+1 evaluated at the boundary). Fixed
// upstream by changing `large_abs > bound` to `large_abs >= bound` (cf579ba9).
//
// Build & run: ../build.sh (see bug_reports/openfhe/poc/build.sh)

#include "openfhe.h"
#include <iostream>
#include <vector>

using namespace lbcrypto;

int main() {
    CCParams<CryptoContextCKKSRNS> params;
    params.SetMultiplicativeDepth(1);
    params.SetScalingModSize(59);
    params.SetBatchSize(8);
    params.SetRingDim(64);
    params.SetSecurityLevel(HEStd_NotSet);  // toy ring dim; HE standard needs >= 16384

    auto cc = GenCryptoContext(params);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    std::vector<double> vals{1.0, 2.0, 3.0, 4.0};
    auto pt = cc->MakeCKKSPackedPlaintext(vals);
    auto ct = cc->Encrypt(keys.publicKey, pt);

    // BUG: operand 1.0 hits the 2^63 boundary in GetElementForEvalMult.
    auto ctOut = cc->EvalMult(ct, 1.0);

    Plaintext dec;
    cc->Decrypt(keys.secretKey, ctOut, &dec);
    dec->SetLength(4);
    std::cout << "BUG#01 PoC input  (1, 2, 3, 4)" << std::endl;
    std::cout << "BUG#01 PoC output " << dec << std::endl;
    std::cout << "Expected on v1.2.1: slot 0 wraps to -1 (silent overflow)" << std::endl;
    return 0;
}
