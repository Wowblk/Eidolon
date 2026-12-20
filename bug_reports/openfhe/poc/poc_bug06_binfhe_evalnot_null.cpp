// PoC for BUG#06 (CVE-2025-28190, OpenFHE v1.2.1)
// SIGSEGV in BinFHEContext::EvalNOT due to missing null-pointer validation
// (src/binfhe/lib/binfhe-base-scheme.cpp).
//
// Trigger (Table 1 / issue #937, fixed by PR #939): EvalNOT on a null
// ciphertext dereferences ct->GetModulus() / ct->GetLength().
//
// Expected (v1.2.1): SIGSEGV.
//
// Build & run: ../build.sh (see bug_reports/openfhe/poc/build.sh)

#include "binfhecontext.h"

using namespace lbcrypto;

int main() {
    BinFHEContext cc;
    cc.GenerateBinFHEContext(TOY, GINX);

    LWECiphertext ct;    // null shared_ptr

    // BUG: null ct dereferenced without a check.
    cc.EvalNOT(ct);
    return 0;
}
