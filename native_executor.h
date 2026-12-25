#pragma once

#include <cstdint> 
#include <cstddef> 
#include <iostream>
#include <vector>
#include "fhe_executor.h" 

enum class NativeOutputFormat {
    DECIMAL_SYMMETRIC, 
    HEX_MODULAR       
};

class NativeExecutor {
public:
    NativeExecutor();
    ~NativeExecutor();

    std::string execute(int64_t input_x, const std::vector<int64_t>& coeffs, int64_t modulus, NativeOutputFormat format);

    std::string execute(double input_x, const std::vector<double>& coeffs);

    std::string execute_logical_expression(const std::string& expr);

private:
    bool eval_logic_recursive_native(std::istringstream& iss);

};
