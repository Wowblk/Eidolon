// PoC for BUG#11 (CVE-2025-28196, HElib v2.3.0)
// Memory leak in BGV mode during Context initialization with a bootstrappable
// configuration, surfaced by key generation (homenc/HElib#518).
//
// Trigger (Table 1 / upstream MWE reproduced verbatim): a bootstrappable BGV
// context with mvec/gens/ords as below, then SecKey::GenSecKey(). LSan reports
// leaked allocations during context init + keygen (Eidolon: 1,876.21s to find).
//
// Expected (v2.3.0, -fsanitize=address, leak detection on):
//   LeakSanitizer: detected memory leaks ... 63296 byte(s) leaked in 5 allocation(s)
//   (leaks originate in ContextBuilder + SecKey::GenSecKey; requires
//   ASAN_OPTIONS=detect_leaks=1, which build.sh --run sets.)
//
// Build & run: ../build.sh (see bug_reports/helib/poc/build.sh)

#include <iostream>
#include <helib/helib.h>
#include <helib/binaryArith.h>
#include <helib/intraSlot.h>

int main() {
    long p = 2;
    long m = 4095;
    long r = 1;
    long bits = 500;
    long c = 2;
    std::vector<long> mvec = {7, 5, 9, 13};
    std::vector<long> gens = {2341, 3277, 911};
    std::vector<long> ords = {6, 4, 6};

    helib::Context context = helib::ContextBuilder<helib::BGV>()
                                 .m(m)
                                 .p(p)
                                 .r(r)
                                 .gens(gens)
                                 .ords(ords)
                                 .bits(bits)
                                 .c(c)
                                 .bootstrappable(true)
                                 .mvec(mvec)
                                 .build();

    std::cout << "Security: " << context.securityLevel() << std::endl;
    helib::SecKey secret_key(context);
    secret_key.GenSecKey();   // BUG: leaks memory (CVE-2025-28196)
    return 0;
}
