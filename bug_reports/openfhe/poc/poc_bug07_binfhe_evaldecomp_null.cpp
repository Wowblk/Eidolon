// PoC for BUG#07 (CVE-2025-28189, OpenFHE v1.2.1)
// SIGSEGV in BinFHEContext::EvalDecomp due to missing null-pointer validation
// (src/binfhe/lib/binfhe-base-scheme.cpp).
//
// Trigger (Table 1 / issue #937, fixed by PR #939): EvalDecomp on a null
// ciphertext dereferences ct->GetModulus() / params->GetLWEParams().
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
    cc.EvalDecomp(ct);
    return 0;
}
