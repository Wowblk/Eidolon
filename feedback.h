#pragma once

#include <cstdint>
#include <mutex>
#include <optional>

class FeedbackContext {
public:
    static FeedbackContext& getInstance() {
        static FeedbackContext instance;
        return instance;
    }

    FeedbackContext(const FeedbackContext&) = delete;
    void operator=(const FeedbackContext&) = delete;

    void updateNoiseBudget(double noise) {
        std::lock_guard<std::mutex> lock(mtx);
        last_known_noise = noise;
    }

    std::optional<double> getNoiseBudget() {
        std::lock_guard<std::mutex> lock(mtx);
        return last_known_noise;
    }

    void setLastRunSuccess(bool success) {  
        std::lock_guard<std::mutex> lock(mtx);
        last_run_was_successful = success;
    }

    std::optional<bool> getLastRunSuccess() { 
        std::lock_guard<std::mutex> lock(mtx);
        return last_run_was_successful;
    }

private:
    FeedbackContext() = default;
    std::mutex mtx;
    std::optional<double> last_known_noise;
    std::optional<bool> last_run_was_successful; 

};