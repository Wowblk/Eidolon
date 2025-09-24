#pragma once

#include <string>
#include <memory>
#include <cstdint>
#include <vector>
#include <cstddef>
#include <optional>

enum class EvaluationStrategy {
    HORNER,
    STANDARD,
    POWER,
    FACTOR
};


class FheImplementation {
public:
    virtual ~FheImplementation() = default;

    virtual void setup() = 0;
    
    virtual std::string evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs, EvaluationStrategy strategy) = 0;

    virtual std::string evaluate_polynomial(double input_x, const std::vector<double>& coeffs, EvaluationStrategy strategy) = 0;

    virtual std::string evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) = 0;

    virtual std::optional<int64_t> get_plaintext_modulus() const {
        return std::nullopt;
    }

};

class FheExecutor {
public:
    FheExecutor(const std::string& library_name, const std::string& test_mode);
    ~FheExecutor();

    std::string execute(int64_t input_x, const std::vector<int64_t>& coeffs, EvaluationStrategy strategy);

    std::string execute(double input_x, const std::vector<double>& coeffs, EvaluationStrategy strategy);

    std::string execute_logical_expression(const std::string& expr, EvaluationStrategy strategy);

    std::optional<int64_t> get_plaintext_modulus() const;


private:
    std::unique_ptr<FheImplementation> implementation;
};