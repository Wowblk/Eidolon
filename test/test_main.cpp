class FheImplementation {
public:
    virtual ~FheImplementation() = default;
    virtual void run() = 0;
};

// OpenfheAdapter.h
#pragma once
class OpenfheAdapter : public FheImplementation {
public:
    explicit OpenfheAdapter(bool) {}
    void run() override {}
};

// fhe_executor.cpp
#include <memory>

void foo(bool test_mode) {
    std::unique_ptr<FheImplementation> implementation;
    implementation = std::make_unique<OpenfheAdapter>(test_mode); // ✅ OK
}

int main(void) {

    return 0;
}