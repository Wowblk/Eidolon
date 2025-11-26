# Eidolon

Eidolon is a fuzzing tool developed to facilitate the automatic detection of bugs and inconsistencies in fully homomorphic encryption (FHE) library implementations. It employs a noise-aware strategy and equivalence expression transformation techniques to systematically test FHE libraries by comparing FHE execution results with native execution results.

# Directory Structure

- `driver.h` / `driver.cpp`: contains the main implementation of the driver.

- `fhe_executor.h` / `fhe_executor.cpp`: contains the implementation of the FHE executor.

- `native_executor.h` / `native_executor.cpp`: contains the implementation of the native executor.

- `feedback.h`: contains the implementation of the feedback mechanism.

- `utils.h` / `utils.cpp`: contains auxiliary functions frequently used in the project.

- `fuzz_main.cpp`: contains the main program entry for fuzzing.

- `libraries/`: includes the adapter implementations for homomorphic encryption libraries.
  - `helib/`: adapter implementation for the HElib library (`helib_adapter.h` / `helib_adapter.cpp`).
  - `openfhe/`: adapter implementation for the OpenFHE library (`openfhe_adapter.h` / `openfhe_adapter.cpp`).
  - `seal/`: adapter implementation for the SEAL library (`seal_adapter.h` / `seal_adapter.cpp`).
  - `tfhe/`: adapter implementation for the TFHE library (`tfhe_adapter.h` / `tfhe_adapter.cpp`).

- `CMakeLists.txt`: serves as the configuration file for building the project.


# Dependencies



It is advisable recommended to use versions consistent with, or as close as possible to, those specified in the research paper during the testing process. This approach helps to avoid potential and unverified errors that may be introduced by version discrepancies.

Before attempting to use Eidolon to detect issues in a specific library, please refer to the following list of involved libraries and their corresponding version information:

- OpenFHE
- SEAL
- Helib
- TFHE


# Usage

1. **Build the project:**

```bash
mkdir build && cd build
cmake ..
make
```

2. **Run fuzzing:**

Set the required environment variables and run the fuzzer:

```bash
FUZZ_LIB=<library_name> FUZZ_MODE=<test_mode> ./Eidolon <corpus_directory>
```

Where:
- `FUZZ_LIB`: library name (Options: OpenFHE, SEAL, HELib, TFHE)
- `FUZZ_MODE`: test mode (Options: BFV, BGV, CKKS, TFHE)

**Example:**

```bash
FUZZ_LIB=SEAL FUZZ_MODE=BFV ./Eidolon corpus/
```

Eidolon will detect inconsistencies between FHE and native execution results, and log crash cases to `crashes_<library>_<mode>.log`.


# Experiment Result

**Time to find each bug:**

| Bug ID  | Library | Time to Find (s) | Bug ID  | Library | Time to Find (s) |
| ------- | ------- | ---------------- | ------- | ------- | ---------------- |
| **#1**  | OpenFHE | 15,342.15s       | **#11** | HElib   | 3,312.84s        |
| **#2**  | OpenFHE | 7,865.32s        | **#12** | HElib   | 4,209.51s        |
| **#3**  | OpenFHE | 1,804.67s        | **#13** | HElib   | 12,615.23s       |
| **#4**  | OpenFHE | 3,305.92s        | **#14** | SEAL    | Compilation      |
| **#5**  | OpenFHE | 4,218.45s        | **#15** | SEAL    | 8,423.11s        |
| **#6**  | OpenFHE | 5,712.38s        | **#16** | SEAL    | 10,207.56s       |
| **#7**  | OpenFHE | 7,504.29s        | **#17** | TFHE    | 908.73s          |
| **#8**  | OpenFHE | 9,011.64s        | **#18** | TFHE    | 2,405.21s        |
| **#9**  | OpenFHE | 13,522.89s       | **#19** | TFHE    | 306.45s          |
| **#10** | OpenFHE | 17,408.12s       | **#20** | TFHE    | 602.94s          |

