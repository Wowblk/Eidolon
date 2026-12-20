// PoC for BUG#03 (CVE-2025-28182, OpenFHE v1.2.1)
// SIGSEGV in BinFHEContext::Decrypt due to missing null-pointer validation
// (src/binfhe/lib/binfhecontext.cpp).
//
// Trigger (Table 1 / issue #937, fixed by PR #939): passing a null
// (default-constructed) LWEPrivateKey / LWECiphertext to Decrypt dereferences
// the empty shared_ptr in LWEEncryptionScheme::Decrypt.
//
// Expected (v1.2.1): SIGSEGV (ASan: SEGV in LWEEncryptionScheme::Decrypt).
//
// Build & run: ../build.sh (see bug_reports/openfhe/poc/build.sh)

#include "binfhecontext.h"

using namespace lbcrypto;

int main() {
    BinFHEContext cc;
    cc.GenerateBinFHEContext(TOY, GINX);

    LWEPrivateKey sk;    // null shared_ptr
    LWECiphertext ct;    // null shared_ptr
    LWEPlaintext m = 0;

    // BUG: null sk / ct dereferenced without a check.
    cc.Decrypt(sk, ct, &m);
    return 0;
}
