#pragma once

#include <vector>
#include <string>
#include <cstdint>

class Polynomial {
private:
    std::vector<int64_t> coefficients;

public:
    Polynomial(const std::vector<int64_t>& coeffs);

    int64_t evaluate(int64_t x) const;

    std::string print() const;

    const std::vector<int64_t>& getCoefficients() const;
};