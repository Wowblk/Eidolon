// test_executor.h
#pragma once
#include <memory>

class TestImplementation {
public:
    virtual ~TestImplementation() = default; // 关键点：虚析构函数
    virtual void do_work() = 0;
};