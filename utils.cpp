#include "utils.h"
#include <sstream> 
#include <numeric>

Polynomial::Polynomial(const std::vector<int64_t>& coeffs) : coefficients(coeffs) {
    if (coefficients.empty()) {
        coefficients.push_back(0);
    }
}

int64_t Polynomial::evaluate(int64_t x) const {
    int64_t result = 0;
    for (const auto& coeff : coefficients) {
        result = result * x + coeff;
    }
    return result;
}

std::string Polynomial::print() const {
    std::ostringstream oss;
    bool firstTerm = true;
    int degree = coefficients.size() - 1;

    for (const auto& coeff : coefficients) {
        if (coeff != 0) {
            if (!firstTerm && coeff > 0) {
                oss << " + ";
            } else if (!firstTerm && coeff < 0) {
                oss << " - ";
            }
            
            int64_t abs_coeff = std::abs(coeff);
            if (abs_coeff != 1 || degree == 0) {
                oss << abs_coeff;
            }

            if (degree > 0) {
                oss << "x";
                if (degree > 1) {
                    oss << "^" << degree;
                }
            }
            firstTerm = false;
        }
        degree--;
    }

    if (firstTerm) { 
        return "0";
    }

    return oss.str();
}

const std::vector<int64_t>& Polynomial::getCoefficients() const {
    return coefficients;
}