// PoC for BUG#18 (TFHE BUG#271-2, TFHE v1.0.1)
// Signed integer overflow in lweCreateKeySwitchKey
// (src/libtfhe/lwe-keyswitch-functions.cpp:206:50).
//
// Trigger (Table 1 / BUG18 report): key-switch key generation computes
//     Torus32 mess = (in_key->key[i]*h) * (1 << (32-(j+1)*basebit));
// With in_key->key[i] in {-1,1} and h up to base-1 = 2^basebit - 1, the shift
// term (1 << (32-(j+1)*basebit)) is INT32_MIN at j == 0, and multiplying it by
// -1 overflows int32_t (Eidolon: 1,024.55s to find).
//
// Expected (v1.0.1, -fsanitize=signed-integer-overflow,undefined):
//   runtime error: signed integer overflow ... lwe-keyswitch-functions.cpp:206
//
// Build & run: ../build.sh (see bug_reports/tfhe/poc/build.sh)

#include <cstdio>
#include <tfhe/lwe-functions.h>
#include <tfhe/lwekey.h>
#include <tfhe/lwekeyswitch.h>
#include <tfhe/lweparams.h>

int main() {
    const int n_in = 630;    // input LWE dimension
    const int n_out = 630;   // output LWE dimension
    const int t = 8;         // decomposition length
    const int basebit = 2;   // decomposition base = 2^basebit
    const double alpha = 1e-6;

    LweParams* params_in = new_LweParams(n_in, alpha, alpha);
    LweParams* params_out = new_LweParams(n_out, alpha, alpha);
    LweKey* key_in = new_LweKey(params_in);
    LweKey* key_out = new_LweKey(params_out);

    lweKeyGen(key_in);
    lweKeyGen(key_out);

    LweKeySwitchKey* ks = new_LweKeySwitchKey(n_in, t, basebit, params_out);
    lweCreateKeySwitchKey(ks, key_in, key_out);   // BUG: line 206 overflows

    printf("BUG#18 PoC finished without sanitizer report (bug not triggered)\n");
    delete_LweKeySwitchKey(ks);
    delete_LweKey(key_in);
    delete_LweKey(key_out);
    delete_LweParams(params_in);
    delete_LweParams(params_out);
    return 0;
}
