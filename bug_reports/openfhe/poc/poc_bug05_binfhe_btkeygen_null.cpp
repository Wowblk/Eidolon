// PoC for BUG#05 (CVE-2025-28186, OpenFHE v1.2.1)
// SIGSEGV in BinFHEContext::BTKeyGen due to missing null-pointer validation
// (src/binfhe/lib/binfhe-base-scheme.cpp, KeyGen / BTKeyGen).
//
// Trigger (Table 1 / issue #937, fixed by PR #939): BTKeyGen with a null
// private key dereferences LWEsk inside BinFHEScheme::KeyGen.
//
// Expected (v1.2.1): SIGSEGV.
//
// Build & run: ../build.sh (see bug_reports/openfhe/poc/build.sh)

#include "binfhecontext.h"

using namespace lbcrypto;

int main() {
    BinFHEContext cc;
    cc.GenerateBinFHEContext(TOY, GINX);

    LWEPrivateKey sk;    // null shared_ptr

    // BUG: null sk dereferenced without a check.
    cc.BTKeyGen(sk);
    return 0;
}
