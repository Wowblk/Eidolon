#pragma once

#include <atomic>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <optional>
#include <string>

class FeedbackContext {
public:
    static FeedbackContext& getInstance() {
        static FeedbackContext instance;
        return instance;
    }

    FeedbackContext(const FeedbackContext&) = delete;
    void operator=(const FeedbackContext&) = delete;

    void setInitialNoiseBudget(double noise) {
        std::lock_guard<std::mutex> lock(mtx);
        if (noise > 0.0) {
            initial_noise = noise;
        }
    }

    std::optional<double> getInitialNoiseBudget() {
        std::lock_guard<std::mutex> lock(mtx);
        return initial_noise;
    }

    void updateNoiseBudget(double noise) {
        std::lock_guard<std::mutex> lock(mtx);
        last_known_noise = noise;
        if (!initial_noise.has_value() && noise > 0.0) {
            initial_noise = noise;
        } else if (initial_noise.has_value() && noise > *initial_noise) {
            initial_noise = noise;
        }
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

    void setRunMetadata(const std::string& lib, const std::string& mode,
                        const std::string& mutator, double tau_low, double tau_high) {
        std::lock_guard<std::mutex> lock(mtx);
        library_name = lib;
        test_mode = mode;
        mutator_name = mutator;
        tau_low_ratio = tau_low;
        tau_high_ratio = tau_high;
    }

    void setSICLimit(uint64_t limit) { sic_limit.store(limit); }
    uint64_t getSICLimit() const { return sic_limit.load(); }

    void setStatsFile(const std::string& path) {
        std::lock_guard<std::mutex> lock(mtx);
        stats_file_path = path;
    }

    uint64_t recordSupportedInput() { return sic_count.fetch_add(1) + 1; }
    uint64_t recordValidInput() { return vic_count.fetch_add(1) + 1; }
    void recordRawMismatch() { raw_mismatches.fetch_add(1); }
    void recordConfirmedBug() { confirmed_bugs.fetch_add(1); }

    uint64_t getSIC() const { return sic_count.load(); }
    uint64_t getVIC() const { return vic_count.load(); }
    uint64_t getRawMismatches() const { return raw_mismatches.load(); }
    uint64_t getConfirmedBugs() const { return confirmed_bugs.load(); }

    bool isSICLimitReached() const {
        uint64_t lim = sic_limit.load();
        return lim > 0 && sic_count.load() >= lim;
    }

    void writeStatsIfConfigured() {
        std::lock_guard<std::mutex> lock(mtx);
        if (stats_file_path.empty()) return;
        std::ofstream out(stats_file_path);
        if (!out.is_open()) return;
        uint64_t sic = sic_count.load();
        uint64_t vic = vic_count.load();
        double ratio = (sic > 0) ? (100.0 * static_cast<double>(vic) / static_cast<double>(sic)) : 0.0;
        out << "{\n"
            << "  \"library\": \"" << library_name << "\",\n"
            << "  \"mode\": \"" << test_mode << "\",\n"
            << "  \"mutator\": \"" << mutator_name << "\",\n"
            << "  \"tau_low_ratio\": " << std::fixed << std::setprecision(4) << tau_low_ratio << ",\n"
            << "  \"tau_high_ratio\": " << std::fixed << std::setprecision(4) << tau_high_ratio << ",\n"
            << "  \"sic\": " << sic << ",\n"
            << "  \"vic\": " << vic << ",\n"
            << "  \"valid_ratio_pct\": " << std::fixed << std::setprecision(2) << ratio << ",\n"
            << "  \"raw_mismatches\": " << raw_mismatches.load() << ",\n"
            << "  \"confirmed_bugs\": " << confirmed_bugs.load() << "\n"
            << "}\n";
    }

private:
    FeedbackContext() = default;
    std::mutex mtx;
    std::optional<double> initial_noise;
    std::optional<double> last_known_noise;
    std::optional<bool> last_run_was_successful;

    std::atomic<uint64_t> sic_count{0};
    std::atomic<uint64_t> vic_count{0};
    std::atomic<uint64_t> sic_limit{0};
    std::atomic<uint64_t> raw_mismatches{0};
    std::atomic<uint64_t> confirmed_bugs{0};

    std::string library_name;
    std::string test_mode;
    std::string mutator_name = "noise_aware";
    double tau_low_ratio = 0.10;
    double tau_high_ratio = 0.80;
    std::string stats_file_path;
};
