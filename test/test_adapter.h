// test_adapter.h
#pragma once
#include "test_executor.h" // 关键点：包含基类定义
#include <iostream>

class TestAdapter : public TestImplementation { // 关键点：公有继承
public:
    void do_work() override {
        std::cout << "Adapter is working!" << std::endl;
    }
};