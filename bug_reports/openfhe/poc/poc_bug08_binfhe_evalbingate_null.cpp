// PoC for BUG#08 (CVE-2025-28184, OpenFHE v1.2.1)
// SIGSEGV in BinFHEContext::EvalBinGate due to missing null-pointer
// validation (src/binfhe/lib/binfhe-base-scheme.cpp).
//
// Trigger (Table 1 / issue #937, fixed by PR #939): EvalBinGate with null
// ciphertexts dereferences ct1 / ct2 / params without checks.
//
// Expected (v1.2.1): SIGSEGV.
//
// Build & run: ../build.sh (see bug_reports/openfhe/poc/build.sh)

#include "binfhecontext.h"

using namespace lbcrypto;

int main() {
    BinFHEContext cc;
    cc.GenerateBinFHEContext(TOY, GINX);

    // Mix a null and a non-null ciphertext so the `ct1 == ct2` guard does not
    // trip (two nulls compare equal and OpenFHE throws before the buggy
    // dereference). The null ct2 is then dereferenced without a check.
    LWECiphertext ct1 = std::make_shared<LWECiphertextImpl>();  // non-null
    LWECiphertext ct2;                                          // null shared_ptr

    // BUG: null ct2 dereferenced without a check.
    cc.EvalBinGate(AND, ct1, ct2);
    return 0;
}
