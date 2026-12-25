cmake_minimum_required(VERSION 3.16)
project(Eidolon LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(FUZZER_EXECUTABLE_NAME Eidolon)

option(EIDOLON_ENABLE_COVERAGE_MAPPING "Enable LLVM source-based coverage mapping (-fprofile-instr-generate -fcoverage-mapping)" OFF)
option(EIDOLON_BUILD_BASELINES "Build FHE baseline comparison fuzzers (CLFuzz, Cryptofuzz, CDF, Peach)" ON)

set(EIDOLON_SAN_FLAGS "-g -O1 -fsanitize=fuzzer,address,undefined,signed-integer-overflow -fno-omit-frame-pointer")
if(EIDOLON_ENABLE_COVERAGE_MAPPING)
    set(EIDOLON_SAN_FLAGS "${EIDOLON_SAN_FLAGS} -fprofile-instr-generate -fcoverage-mapping")
endif()
# Ensure the locally built SEAL 4.1 headers win over any Homebrew SEAL under
# /opt/homebrew/include. CMake deduplicates include dirs and merges them into
# -isystem when INTERFACE_SYSTEM_INCLUDE_DIRECTORIES is set, which on Apple
# Clang drops the -I copy entirely; suppress that for the SEAL target.
set(CMAKE_NO_SYSTEM_FROM_IMPORTED ON)
if(APPLE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    # Homebrew LLVM Clang on macOS treats /opt/homebrew/include as an implicit
    # system path and demotes -isystem dirs below it; adding it as -isystem
    # restores the intended search order for locally built headers.
    add_compile_options("-isystem" "/opt/homebrew/include")
endif()
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${EIDOLON_SAN_FLAGS}")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -I${CMAKE_CURRENT_SOURCE_DIR}/third_party/install/include/SEAL-4.1")
message(STATUS "Fuzzing CXX flags set to: ${CMAKE_CXX_FLAGS}")

# Search local third_party/install first if present
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/install")
    list(PREPEND CMAKE_PREFIX_PATH "${CMAKE_CURRENT_SOURCE_DIR}/third_party/install")
endif()

set(TFHE_ROOT "" CACHE PATH "Optional TFHE installation prefix (leave empty to auto-detect)")
set(TFHE_BACKEND "nayuki-portable" CACHE STRING "TFHE backend to link (nayuki-portable | nayuki-avx | spqlios-avx | spqlios-fma)")

find_package(OpenFHE CONFIG REQUIRED)
message(STATUS "Found OpenFHE version: ${OpenFHE_VERSION}")

find_package(SEAL 4.1 REQUIRED)
message(STATUS "Found Microsoft SEAL")

find_package(helib CONFIG REQUIRED)
message(STATUS "Found HElib")

find_path(TFHE_INCLUDE_DIR
    NAMES tfhe.h
    PATH_SUFFIXES "" tfhe
    HINTS "${TFHE_ROOT}" "${CMAKE_CURRENT_SOURCE_DIR}/third_party/install/include"
    PATHS /usr/include /usr/local/include /opt/homebrew/include
    REQUIRED)

string(TOLOWER "${TFHE_BACKEND}" TFHE_BACKEND_LC)
find_library(TFHE_LIBRARY
    NAMES "tfhe-${TFHE_BACKEND_LC}" tfhe
    HINTS "${TFHE_ROOT}" "${CMAKE_CURRENT_SOURCE_DIR}/third_party/install/lib"
    PATHS /usr/lib /usr/local/lib /opt/homebrew/lib
    REQUIRED)
message(STATUS "Found TFHE library: ${TFHE_LIBRARY}")

find_path(CEREAL_INCLUDE_DIR
    NAMES cereal/cereal.hpp
    HINTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/install/include/openfhe"
    PATHS /usr/include /usr/local/include /opt/homebrew/include)

add_executable(${FUZZER_EXECUTABLE_NAME}
    fuzz_main.cpp
    driver.cpp
    native_executor.cpp
    fhe_executor.cpp
    utils.cpp
    libraries/openfhe/openfhe_adapter.cpp
    libraries/seal/seal_adapter.cpp
    libraries/helib/helib_adapter.cpp
    libraries/tfhe/tfhe_adapter.cpp
)

target_include_directories(${FUZZER_EXECUTABLE_NAME}
    PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/libraries/openfhe
    ${CMAKE_CURRENT_SOURCE_DIR}/libraries/seal
    ${CMAKE_CURRENT_SOURCE_DIR}/libraries/helib
    ${CMAKE_CURRENT_SOURCE_DIR}/libraries/tfhe
    ${OPENMP_INCLUDES}
    ${OpenFHE_INCLUDE}
    ${OpenFHE_INCLUDE}/third-party/include
    ${OpenFHE_INCLUDE}/core
    ${OpenFHE_INCLUDE}/pke
    ${OpenFHE_INCLUDE}/binfhe
    ${TFHE_INCLUDE_DIR}
)

if(CEREAL_INCLUDE_DIR)
    target_include_directories(${FUZZER_EXECUTABLE_NAME} PRIVATE ${CEREAL_INCLUDE_DIR})
endif()

if(OpenFHE_LIBDIR)
    target_link_directories(${FUZZER_EXECUTABLE_NAME} PRIVATE ${OpenFHE_LIBDIR})
endif()

set(OPENFHE_LIBS "")
if(OpenFHE_SHARED_LIBRARIES)
    set(OPENFHE_LIBS ${OpenFHE_SHARED_LIBRARIES})
elseif(OpenFHE_STATIC_LIBRARIES)
    set(OPENFHE_LIBS ${OpenFHE_STATIC_LIBRARIES})
else()
    set(OPENFHE_LIBS OPENFHEpke_static OPENFHEbinfhe_static OPENFHEcore_static)
endif()

target_link_libraries(${FUZZER_EXECUTABLE_NAME}
    PRIVATE
    ${OPENMP_LIBRARIES}
    ${OPENFHE_LIBS}
    SEAL::seal
    helib
    ${TFHE_LIBRARY}
)

set(EIDOLON_RPATH "${CMAKE_CURRENT_SOURCE_DIR}/third_party/install/lib")
if(APPLE)
    list(APPEND EIDOLON_RPATH "/opt/homebrew/lib")
endif()
set_target_properties(${FUZZER_EXECUTABLE_NAME} PROPERTIES
    BUILD_RPATH "${EIDOLON_RPATH}"
    INSTALL_RPATH "${EIDOLON_RPATH}"
)

if(EIDOLON_BUILD_BASELINES)
    add_library(eidolon_baseline_common STATIC
        baselines/common/fhe_ops.cpp
    )
    target_include_directories(eidolon_baseline_common
        PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/baselines/common
        ${OPENMP_INCLUDES}
        ${OpenFHE_INCLUDE}
        ${OpenFHE_INCLUDE}/third-party/include
        ${OpenFHE_INCLUDE}/core
        ${OpenFHE_INCLUDE}/pke
        ${OpenFHE_INCLUDE}/binfhe
        ${TFHE_INCLUDE_DIR}
    )
    if(CEREAL_INCLUDE_DIR)
        target_include_directories(eidolon_baseline_common PUBLIC ${CEREAL_INCLUDE_DIR})
    endif()
    if(OpenFHE_LIBDIR)
        target_link_directories(eidolon_baseline_common PUBLIC ${OpenFHE_LIBDIR})
    endif()
    target_link_libraries(eidolon_baseline_common
        PUBLIC
        ${OPENMP_LIBRARIES}
        ${OPENFHE_LIBS}
        SEAL::seal
        helib
        ${TFHE_LIBRARY}
    )

    function(add_eidolon_baseline target_name src_file)
        add_executable(${target_name} ${src_file})
        target_link_libraries(${target_name} PRIVATE eidolon_baseline_common)
        set_target_properties(${target_name} PROPERTIES
            BUILD_RPATH "${EIDOLON_RPATH}"
            INSTALL_RPATH "${EIDOLON_RPATH}"
        )
    endfunction()

    add_eidolon_baseline(BaselineCLFuzz     baselines/clfuzz/clfuzz_fhe_main.cpp)
    add_eidolon_baseline(BaselineCryptofuzz baselines/cryptofuzz/cryptofuzz_fhe_main.cpp)
    add_eidolon_baseline(BaselineCDF        baselines/cdf/cdf_fhe_main.cpp)
    add_eidolon_baseline(BaselinePeach      baselines/peach/peach_fhe_main.cpp)
endif()
