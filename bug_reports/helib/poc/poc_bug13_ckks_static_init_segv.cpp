// PoC for BUG#13 (HElib BUG#521, HElib v2.3.0)
// Segmentation fault in HElib logging due to a null-pointer reference binding
// in an ostream during static initialization (homenc/HElib#521).
//
// Trigger (Table 1 / upstream MWE reproduced verbatim): declaring a
// ContextBuilder<CKKS> context at global/static scope so HElib's logging
// subsystem runs before the underlying std::ostream pointer is initialized,
// binding a null reference and crashing before main() (Eidolon: 48,600.45s).
//
// Expected (v2.3.0): SIGSEGV during program static initialization.
//
// Build & run: ../build.sh (see bug_reports/helib/poc/build.sh)

#include <helib/helib.h>

using namespace helib;

// BUG: global (static-init-time) Context construction drives HElib's logging
// before its ostream pointer is ready -> SEGV before main.
Context context = ContextBuilder<CKKS>()
                      .m(1024)
                      .precision(20)
                      .scale(4)
                      .bits(150)
                      .c(2)
                      .build();

int main() {
    return 0;
}
