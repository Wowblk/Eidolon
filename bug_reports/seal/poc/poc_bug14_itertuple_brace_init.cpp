// PoC for BUG#14 (SEAL BUG#719, SEAL v4.1.2)
// C++ conformance / compilation defect in seal::util::IterTuple
// (native/src/seal/util/iterator.h).
//
// Trigger (Table 1 / microsoft/SEAL#719): the variadic IterTuple
// tuple-constructor delegates through a lambda that returns
//     [](auto &&... args) -> IterTuple { return { std::forward<decltype(args)>(args)... }; }
// i.e. it brace-initializes an IterTuple (which holds reference members
// first_/rest_) instead of calling a matching constructor. Under
// clang++ 10.0 with libstdc++ in debug mode (-D_GLIBCXX_DEBUG), the
// std::tuple element types no longer match the single-parameter constructor
// overloads, the braced-init-list binds invalidly to the reference members,
// and compilation of the IterTuple instantiation fails:
//     error: invalid initialization of reference ... from braced-init-list
//
// This file instantiates that exact constructor path (IterTuple over two
// SEAL iterators, constructed from an std::tuple) so that a strict toolchain
// rejecting the braced-init reports the defect.
//
// NOTE (honest scope): the diagnostic is toolchain-specific. The maintainers
// reproduced it with clang++ 10.0 + libstdc++ (-D_GLIBCXX_DEBUG); it is a
// libstdc++ debug-mode interaction, NOT reproducible with clang + libc++
// (e.g. Apple/Homebrew clang on macOS), which accept the braced-init. It is
// therefore compiled here as a syntax/instantiation probe and documented,
// rather than claimed to fail on this machine. Fixed upstream by returning
// self_type(...) explicitly instead of a braced-init-list.
//
// Build: ../build.sh (see bug_reports/seal/poc/build.sh)

#include <seal/util/iterator.h>
#include <tuple>
#include <vector>

int main() {
    std::vector<int> v{1, 2, 3};

    // The zipped-iterator construction exercised by SEAL's nested IterTuple
    // usage. Constructing the outer IterTuple from an std::tuple routes
    // through the buggy brace-initializing lambda above.
    // The zipped-iterator construction exercised by SEAL's nested IterTuple
    // usage. Constructing the outer IterTuple from an std::tuple routes
    // through the buggy brace-initializing lambda above.
    using Iter = seal::util::PtrIter<int *>;
    seal::util::IterTuple<Iter, Iter> zipped{std::make_tuple(Iter(v.data()), Iter(v.data()))};

    // Force a dereference so the full IterTuple machinery is instantiated.
    auto first = *zipped;
    (void)first;
    return 0;
}
