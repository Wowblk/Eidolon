// PoC for BUG#16 (SEAL BUG#732-2, SEAL v4.1.2)
// Undefined behavior in CKKSEncoder::encode_internal: infinity converted to
// unsigned long (native/src/seal/ckks.h:534:71).
//
// Trigger (Table 1 / microsoft/SEAL#732, MWE reproduced verbatim from the
// upstream issue): the same extreme slot vector as BUG#732-1. Once the
// line-512 boundary check is bypassed (max_coeff_bit_count wraps), the
// decomposition loop reaches
//     std::uint64_t coeffu = static_cast<std::uint64_t>(std::fabs(coeffd));
// with coeffd == +inf (Eidolon: 35,280.84s to find).
//
// Expected (v4.1.2, -fsanitize=undefined,signed-integer-overflow):
//   runtime error: inf is outside the range of representable values of type
//   'unsigned long' at ckks.h:534:71
// (the line-512 report from BUG#732-1 fires first, then execution reaches 534.)
//
// Build & run: ../build.sh (see bug_reports/seal/poc/build.sh)

#include "seal/ckks.h"
#include "seal/context.h"
#include "seal/modulus.h"
#include <complex>
#include <cstdlib>
#include <vector>

using namespace seal;

int main() {
    size_t slots = 16;

    std::vector<std::complex<double>> values = {
        {-8.01058e-113, 0.0},
        {1.75577e-305,  0.0},
        {-8.01058e-113, 0.0},
        {-8.45655e-116, 0.0},
        {-8.01058e-113, 0.0},
        {-8.65801e+306, 0.0},
        {3.09548e+267,  0.0},
        {3.02669e+267,  0.0},
        {3.02669e+267,  0.0},
        {-9.36336e-97,  0.0},
        {-1.67792e-93,  0.0},
        {1.48447e-308,  0.0},
        {2.122e-313,    0.0},
        {3.23791e-318,  0.0},
        {1.3961e-308,   0.0},
        {2.12203e-313,  0.0}
    };

    EncryptionParameters parms(scheme_type::ckks);
    parms.set_poly_modulus_degree(slots << 1);
    parms.set_coeff_modulus(CoeffModulus::Create(slots << 1, {40, 40, 40, 40}));

    SEALContext context(parms, false, sec_level_type::none);
    CKKSEncoder encoder(context);

    double delta = 1 << 16;
    Plaintext plain;
    encoder.encode(values, context.first_parms_id(), delta, plain);  // BUG: ckks.h:534

    return 0;
}
