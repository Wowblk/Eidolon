// PoC for BUG#09 (CVE-2025-28187, OpenFHE v1.2.1)
// SIGSEGV in BinFHEContext::EvalFloor due to missing null-pointer validation
// (src/binfhe/lib/binfhe-base-scheme.cpp).
//
// Trigger (Table 1 / issue #937, fixed by PR #939): EvalFloor on a null
// ciphertext dereferences params->GetLWEParams() / ct->GetModulus().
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
    cc.EvalFloor(ct);
    return 0;
}
