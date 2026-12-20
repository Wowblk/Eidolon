// PoC for BUG#15 (SEAL BUG#732-1, SEAL v4.1.2)
// Undefined behavior in CKKSEncoder::encode_internal: infinity converted to
// int (native/src/seal/ckks.h:512:56).
//
// Trigger (Table 1 / microsoft/SEAL#732, MWE reproduced verbatim from the
// upstream issue): encoding a slot vector whose inverse FFT produces an
// infinite coefficient makes
//     int max_coeff_bit_count =
//         static_cast<int>(std::ceil(std::log2(std::max<>(max_coeff, 1.0)))) + 1;
// convert +inf to int (Eidolon: 15,102.15s to find).
//
// Expected (v4.1.2, -fsanitize=undefined,signed-integer-overflow):
//   runtime error: inf is outside the range of representable values of type 'int'
//   at ckks.h:512:56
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

    // Extreme-magnitude values from the upstream MWE: the -8.65801e+306 entry
    // drives the inverse FFT output to +inf.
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
    encoder.encode(values, context.first_parms_id(), delta, plain);  // BUG: ckks.h:512

    return 0;
}
