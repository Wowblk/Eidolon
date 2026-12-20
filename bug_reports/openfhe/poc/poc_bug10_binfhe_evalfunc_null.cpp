// PoC for BUG#10 (CVE-2025-28185, OpenFHE v1.2.1)
// SIGSEGV in BinFHEContext::EvalFunc due to missing null-pointer validation
// (src/binfhe/lib/binfhe-base-scheme.cpp).
//
// Trigger (Table 1 / issue #937, fixed by PR #939): EvalFunc on a null
// ciphertext dereferences *ct / ct->GetModulus().
//
// Expected (v1.2.1): SIGSEGV.
//
// Build & run: ../build.sh (see bug_reports/openfhe/poc/build.sh)

#include "binfhecontext.h"
#include <vector>

using namespace lbcrypto;

int main() {
    BinFHEContext cc;
    cc.GenerateBinFHEContext(TOY, GINX);

    LWECiphertext ct;    // null shared_ptr
    std::vector<NativeInteger> LUT{0, 1, 1, 0};  // arbitrary truth table

    // BUG: null ct dereferenced without a check.
    cc.EvalFunc(ct, LUT);
    return 0;
}
