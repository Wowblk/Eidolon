// PoC for BUG#12 (CVE-2025-28195, HElib v2.3.0)
// Heap-buffer-overflow in BGV mode during Context initialization with a
// bootstrappable configuration (homenc/HElib#517).
//
// Trigger (Table 1 / upstream MWE reproduced verbatim): the same
// bootstrappable BGV context as CVE-2025-28196 (Eidolon: 2,450.67s to find).
//
// NOTE (honest scope): on this machine the defect that reproduces is the
// shared bootstrappable-context memory leak (63296 bytes in 5 allocations
// under ASAN_OPTIONS=detect_leaks=1, same as CVE-2025-28196); the distinct
// heap-buffer-overflow ASan report from issue #517 is allocator- and
// NTL-build-dependent and did not fire against this Homebrew NTL/GMP build.
// The configuration is preserved verbatim so the PoC still exercises the
// exact buggy bootstrappable-context construction.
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
    secret_key.GenSecKey();   // BUG: heap-buffer-overflow (CVE-2025-28195)
    return 0;
}
