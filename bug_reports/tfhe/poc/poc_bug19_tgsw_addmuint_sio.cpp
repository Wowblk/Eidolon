// PoC for BUG#19 (TFHE BUG#271-3, TFHE v1.0.1)
// Signed integer overflow in tGswAddMuIntH
// (src/libtfhe/tgsw-functions.cpp:122:60).
//
// Trigger (Table 1 / BUG19 report): adding mu*H into a TGsw sample computes
//     result->bloc_sample[bloc][i].a[bloc].coefsT[0] += message * h[i];
// where h[i] = 1 << (32 - (i+1)*Bgbit). For the first row (i == 0) with the
// default Bgbit = 10, h[0] = 1 << 22, and message * h[0] exceeds int32_t as
// soon as message > 1024 (Eidolon: 182.45s to find).
//
// Expected (v1.0.1, -fsanitize=signed-integer-overflow,undefined):
//   runtime error: signed integer overflow ... tgsw-functions.cpp:122
//
// Build & run: ../build.sh (see bug_reports/tfhe/poc/build.sh)

#include <cstdio>
#include <tfhe/tgsw.h>
#include <tfhe/tgsw_functions.h>
#include <tfhe/tlwe.h>

int main() {
    const int N = 1024;          // TLWE polynomial degree (TFHE default)
    const int k = 1;             // TLWE dimension
    const double alpha = 1e-6;
    const int l = 3;             // decomposition length
    const int Bgbit = 10;        // decomposition base bit, h[0] = 1 << 22

    TLweParams* tlwe_params = new_TLweParams(N, k, alpha, alpha);
    TGswParams* tgsw_params = new_TGswParams(l, Bgbit, tlwe_params);
    TGswSample* sample = new_TGswSample(tgsw_params);

    // message * h[0] = 4096 * (1<<22) = 2^24 * 2^2 ... exceeds INT32_MAX.
    const int message = 4096;
    tGswAddMuIntH(sample, message, tgsw_params);   // BUG: line 122 overflows

    printf("BUG#19 PoC finished without sanitizer report (bug not triggered)\n");
    delete_TGswSample(sample);
    delete_TGswParams(tgsw_params);
    delete_TLweParams(tlwe_params);
    return 0;
}
