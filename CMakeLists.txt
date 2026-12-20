cmake_minimum_required(VERSION 3.16)
project(Eidolon LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(FUZZER_EXECUTABLE_NAME Eidolon)

option(EIDOLON_ENABLE_COVERAGE_MAPPING "Enable LLVM source-based coverage mapping (-fprofile-instr-generate -fcoverage-mapping)" OFF)

set(EIDOLON_SAN_FLAGS "-g -O1 -fsanitize=fuzzer,address,undefined,signed-integer-overflow -fno-omit-frame-pointer")
if(EIDOLON_ENABLE_COVERAGE_MAPPING)
    set(EIDOLON_SAN_FLAGS "${EIDOLON_SAN_FLAGS} -fprofile-instr-generate -fcoverage-mapping")
endif()
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${EIDOLON_SAN_FLAGS}")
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

if(APPLE)
    set_target_properties(${FUZZER_EXECUTABLE_NAME} PROPERTIES
        BUILD_RPATH "${CMAKE_CURRENT_SOURCE_DIR}/third_party/install/lib;/opt/homebrew/lib"
        INSTALL_RPATH "${CMAKE_CURRENT_SOURCE_DIR}/third_party/install/lib;/opt/homebrew/lib"
    )
endif()
