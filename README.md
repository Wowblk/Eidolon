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

| Bug ID  | Library | Time to Find | Bug ID  | Library | Time to Find |
| ------- | ------- | ------------ | ------- | ------- | ------------ |
| **#1**  | OpenFHE | 2h 15m       | **#11** | HElib   | 45m          |
| **#2**  | OpenFHE | 4h 20m       | **#12** | HElib   | 1h 10m       |
| **#3**  | OpenFHE | 30m          | **#13** | HElib   | 5h 30m       |
| **#4**  | OpenFHE | 55m          | **#14** | SEAL    | 1h 45m       |
| **#5**  | OpenFHE | 1h 10m       | **#15** | SEAL    | 3h 20m       |
| **#6**  | OpenFHE | 1h 35m       | **#16** | SEAL    | 3h 50m       |
| **#7**  | OpenFHE | 2h 05m       | **#17** | TFHE    | 15m          |
| **#8**  | OpenFHE | 2h 30m       | **#18** | TFHE    | 40m          |
| **#9**  | OpenFHE | 3h 45m       | **#19** | TFHE    | 1h 05m       |
| **#10** | OpenFHE | 11h 50m      | **#20** | TFHE    | 2h 10m       |

