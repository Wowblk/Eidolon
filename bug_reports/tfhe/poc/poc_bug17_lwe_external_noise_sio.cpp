// PoC for BUG#17 (TFHE BUG#271-1, TFHE v1.0.1)
// Signed integer overflow in lweSymEncryptWithExternalNoise
// (src/libtfhe/lwe-functions.cpp:60:19).
//
// Trigger (Table 1 / BUG17 report): encrypting with a freshly generated key
// whose secret coefficients are +/-1 makes
//     result->b += result->a[i] * key->key[i];
// overflow int32_t when result->b, result->a[i] and key->key[i] all hit the
// extremes of the Torus32 range. Eidolon reached this line in 512.87s with a
// noise-aware real/integer seed; this MWE drives the same arithmetic
// deterministically by calling the function in a loop over random keys and
// extreme messages, which hits the overflow with high probability.
//
// Expected (v1.0.1, built with -fsanitize=signed-integer-overflow,undefined):
//   runtime error: signed integer overflow: ... cannot be represented in type 'int'
//   at lwe-functions.cpp:60
//
// Build & run: ../build.sh  (or see bug_reports/tfhe/poc/build.sh)

#include <cstdint>
#include <cstdio>
#include <tfhe/lwe-functions.h>
#include <tfhe/lwekey.h>
#include <tfhe/lweparams.h>
#include <tfhe/lwesamples.h>

int main() {
    const int n = 630;            // standard TFHE v1.0.1 LWE dimension
    const double alpha = 1e-6;    // small noise; overflow comes from a[i]*key[i]
    LweParams* params = new_LweParams(n, alpha, alpha);
    LweKey* key = new_LweKey(params);
    LweSample* sample = new_LweSample(params);

    lweKeyGen(key);

    // Repeatedly encrypt extreme torus messages. With random a[i] in the full
    // Torus32 range and key[i] in {-1, 1}, the running sum
    // b + sum_i a[i]*key[i] crosses INT32_{MIN,MAX} within a few iterations.
    const Torus32 msgs[] = {INT32_MAX, INT32_MIN, INT32_MAX / 2, INT32_MIN / 2};
    for (int iter = 0; iter < 4000; ++iter) {
        Torus32 mu = msgs[iter % 4];
        lweSymEncryptWithExternalNoise(sample, mu, alpha, alpha, key);
    }

    printf("BUG#17 PoC finished without sanitizer report (bug not triggered)\n");
    delete_LweSample(sample);
    delete_LweKey(key);
    delete_LweParams(params);
    return 0;
}
