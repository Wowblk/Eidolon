#include "native_executor.h"
#include "utils.h" 
#include <vector>
#include <cstring> 
#include <iostream>
#include <string>
#include <sstream>
#include <stack> 
#include <algorithm> 
#include <cctype>

NativeExecutor::NativeExecutor() {
    std::cout << "[NativeExecutor] Created. Mode: Polynomial Evaluation." << std::endl;
}

NativeExecutor::~NativeExecutor() = default;

static int64_t true_mod(int64_t a, int64_t b) {
    int64_t r = a % b;
    return r < 0 ? r + b : r;
}

std::string NativeExecutor::execute(int64_t input_x, const std::vector<int64_t>& coeffs, int64_t modulus, NativeOutputFormat format) {
    if (coeffs.empty()) {
        return "0";
    }
    
    const int64_t p = modulus;
    int64_t result = 0;

    if (!coeffs.empty()) {
        result = coeffs[0];
        for (size_t i = 1; i < coeffs.size(); ++i) {
            __int128_t temp_result = static_cast<__int128_t>(result) * input_x;
            temp_result += coeffs[i];
            result = static_cast<int64_t>(temp_result);
        }
    }
    
    result = true_mod(result, p);
    
    switch (format) {
        case NativeOutputFormat::DECIMAL_SYMMETRIC: {
            const int64_t p_half = p / 2;
            if (result > p_half) {
                result -= p;
            }
            return std::to_string(result);
        }
        case NativeOutputFormat::HEX_MODULAR: {
            if (result == 0) {
                return "0"; 
            }

            std::ostringstream oss;
            oss << "0x" << std::hex << std::uppercase << result;
            return oss.str();
        }
    }
    
    return "ERROR_UNKNOWN_NATIVE_FORMAT";
}


std::string NativeExecutor::execute(double input_x, const std::vector<double>& coeffs) {
    if (coeffs.empty()) {
        return std::to_string(0.0);
    }
    
    double result = 0.0;
    if (!coeffs.empty()) {
        result = coeffs[0];
    }
    
    for (size_t i = 1; i < coeffs.size(); ++i) {
        result = result * input_x + coeffs[i];
    }
    return std::to_string(result);
}


std::string NativeExecutor::execute_logical_expression(const std::string& expr) {
    if (expr.empty()) return "0";
    
    try {
        std::stack<int> ope; 
        std::stack<std::string> sym;
        
        for(std::string::size_type i = 0; i < expr.size(); i++) {
            char currentChar = expr[i];

            if(isspace(currentChar) || currentChar == '(') {
                continue;
            } else if(currentChar == '0' || currentChar == '1') {
                ope.push(currentChar - '0');
            } else if (expr.substr(i, 3) == "AND") {
                sym.push("&"); i += 2;
            } else if (expr.substr(i, 2) == "OR") {
                sym.push("|"); i += 1;
            } else if (expr.substr(i, 4) == "NAND") {
                sym.push("⊼"); i += 3;
            } else if (expr.substr(i, 3) == "NOR") {
                sym.push("⊽"); i += 2;
            } else if (expr.substr(i, 4) == "XNOR") {
                sym.push("≣"); i += 3;
            } else if (expr.substr(i, 3) == "XOR") {
                sym.push("^"); i += 2;
            } else if (expr.substr(i, 3) == "NOT") {
                sym.push("!"); i += 2;
            } else if(currentChar == ')') {
                if (sym.empty()) return "ERROR_NATIVE_PARSER_NO_OPERATOR";
                std::string sy = sym.top(); sym.pop();

                if (sy == "!") { 
                    if (ope.empty()) return "ERROR_NATIVE_PARSER_NO_OPERAND_UNARY";
                    int ct = ope.top(); ope.pop();
                    ope.push(!ct);
                } else {
                    if (ope.size() < 2) return "ERROR_NATIVE_PARSER_NO_OPERAND_BINARY";
                    int ct2 = ope.top(); ope.pop();
                    int ct1 = ope.top(); ope.pop();

                    if (sy == "|") ope.push(ct1 || ct2);
                    else if (sy == "&") ope.push(ct1 && ct2);
                    else if (sy == "⊼") ope.push(!(ct1 && ct2));
                    else if (sy == "⊽") ope.push(!(ct1 || ct2));
                    else if (sy == "^") ope.push(ct1 != ct2);
                    else if (sy == "≣") ope.push(ct1 == ct2);
                    else return "ERROR_NATIVE_PARSER_UNKNOWN_OPERATOR";
                }
            }
        }
        
        if (ope.size() != 1) return "ERROR_NATIVE_PARSER_FINAL_STACK_SIZE_NOT_ONE";
        
        return std::to_string(ope.top());
    } catch (const std::exception& e) {
        return std::string("ERROR_NATIVE_LOGIC_EXCEPTION: ") + e.what();
    }
}