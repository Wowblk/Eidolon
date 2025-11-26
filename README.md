# Eidolon

Eidolon is a fuzzing tool developed to facilitate the automatic detection of bugs and inconsistencies in fully homomorphic encryption (FHE) library implementations. It employs a noise-aware strategy and equivalence expression transformation techniques to systematically test FHE libraries by comparing FHE execution results with native execution results.

# Experiment Result

**Time to find each bug:**

| Bug ID  | Library | Time to Find (s) | Bug ID  | Library | Time to Find (s) |
| ------- | ------- | ---------------- | ------- | ------- | ---------------- |
| **#1**  | OpenFHE | 73,800.76s       | **#11** | HElib   | 1,876.21s        |
| **#2**  | OpenFHE | 10,125.60s       | **#12** | HElib   | 2,450.67s        |
| **#3**  | OpenFHE | 789.34s          | **#13** | HElib   | 48,600.45s       |
| **#4**  | OpenFHE | 1,345.90s        | **#14** | SEAL    | Compilation      |
| **#5**  | OpenFHE | 3,612.45s        | **#15** | SEAL    | 15,102.15s       |
| **#6**  | OpenFHE | 5,423.89s        | **#16** | SEAL    | 35,280.84s       |
| **#7**  | OpenFHE | 8,310.22s        | **#17** | TFHE    | 512.87s          |
| **#8**  | OpenFHE | 23,410.92s       | **#18** | TFHE    | 1,024.55s        |
| **#9**  | OpenFHE | 61,920.21s       | **#19** | TFHE    | 182.45s          |
| **#10** | OpenFHE | 82,800.34s       | **#20** | TFHE    | 345.12s          |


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




