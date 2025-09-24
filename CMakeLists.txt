cmake_minimum_required(VERSION 3.13)
project(Eidolon LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)


set(FUZZER_EXECUTABLE_NAME Eidolon)


set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -g -O1 -fsanitize=fuzzer,address,undefined,signed-integer-overflow -fno-omit-frame-pointer -fprofile-instr-generate -fcoverage-mapping")
message(STATUS "Fuzzing CXX flags set to: ${CMAKE_CXX_FLAGS}")



set(TFHE_ROOT "" CACHE PATH "Optional TFHE installation prefix (leave empty to auto-detect)")
set(TFHE_BACKEND "nayuki-portable" CACHE STRING "TFHE backend to link (nayuki-portable | nayuki-avx | spqlios-avx | spqlios-fma)")


find_package(OpenFHE CONFIG REQUIRED)
find_package(SEAL CONFIG) 

find_path(TFHE_INCLUDE_DIR
          NAMES tfhe.h
          PATH_SUFFIXES "" tfhe
          HINTS "${TFHE_ROOT}"
          PATHS /usr /usr/local /opt/homebrew
          REQUIRED)

string(TOLOWER "${TFHE_BACKEND}" TFHE_BACKEND_LC)
find_library(TFHE_LIBRARY
             NAMES "tfhe-${TFHE_BACKEND_LC}" tfhe
             HINTS "${TFHE_ROOT}"
             PATHS /usr /usr/local /opt/homebrew
             REQUIRED)

if(NOT OpenFHE_FOUND)
    message(FATAL_ERROR "Could not find OpenFHE. Make sure it is installed correctly.")
endif()

message(STATUS "Found OpenFHE version: ${OpenFHE_VERSION}")


find_package(SEAL 4.1 REQUIRED) 
if (SEAL_FOUND)
    message(STATUS "SEAL Library found")
    message(STATUS "SEAL include directory")
else()
    message(FATAL_ERROR "Cannot find SEAL library!")
endif()

find_package(helib)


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

set(CMAKE_EXE_LINKER_FLAGS ${OpenFHE_EXE_LINKER_FLAGS})

target_link_libraries(${FUZZER_EXECUTABLE_NAME}
    PRIVATE
    
    ${OpenFHE_LIBDIR}
    ${OPENMP_LIBRARIES}
    ${OpenFHE_SHARED_LIBRARIES}
    ${SEAL_LIBRARIES}
    ${TFHE_LIBRARY} 
    SEAL::seal
    helib
)