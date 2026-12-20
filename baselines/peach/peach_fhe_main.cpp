// Peach Grammar-Based FHE Adaptation Harness (Paper Sections 3 & 6)
// Loads the Peach Pit XML grammar (baselines/peach/fhe_grammar.xml) to generate and
// mutate syntactically valid FHE input programs with bounded fields, without FHE-specific
// residual noise-budget feedback or Equivalence Expression Transformation oracle.

#include "../common/fhe_ops.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <random>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

extern "C" size_t LLVMFuzzerMutate(uint8_t* data, size_t size, size_t maxSize);

struct PeachGrammarBounds {
    int64_t int_x_min = -1024;
    int64_t int_x_max = 1024;
    uint32_t int_steps_max = 8;
    int32_t int_op_max = 512;
    double real_x_min = -50.0;
    double real_x_max = 50.0;
    uint32_t real_steps_max = 6;
    uint32_t bool_gates_max = 6;
    bool loaded_xml = false;
};

static BaselineFheEngine g_engine;
static std::string g_lib;
static std::string g_mode;
static PeachGrammarBounds g_grammar;

static void flush_stats() { BaselineStats::getInstance().flush(); }

static void load_peach_pit_xml(const std::string& path) {
    std::ifstream in(path);
    if (!in.is_open()) return;
    std::ostringstream ss;
    ss << in.rdbuf();
    std::string xml = ss.str();

    auto extract_attr = [&](const std::string& section_tag, const std::string& elem_name,
                            const std::string& attr) -> std::optional<std::string> {
        size_t s = xml.find("name=\"" + section_tag + "\"");
        if (s == std::string::npos) return std::nullopt;
        size_t e = xml.find("</DataModel>", s);
        std::string sub = xml.substr(s, e == std::string::npos ? std::string::npos : e - s);
        size_t pos = sub.find("name=\"" + elem_name + "\"");
        if (pos == std::string::npos) return std::nullopt;
        size_t line_end = sub.find('>', pos);
        std::string tag = sub.substr(pos, line_end - pos);
        std::regex re(attr + "=\"([^\"]+)\"");
        std::smatch m;
        if (std::regex_search(tag, m, re)) return m[1].str();
        return std::nullopt;
    };

    try {
        if (auto v = extract_attr("FheIntegerProgram", "input_x", "min")) g_grammar.int_x_min = std::stoll(*v);
        if (auto v = extract_attr("FheIntegerProgram", "input_x", "max")) g_grammar.int_x_max = std::stoll(*v);
        if (auto v = extract_attr("FheIntegerProgram", "step_count", "max")) g_grammar.int_steps_max = std::stoul(*v);
        if (auto v = extract_attr("FheIntegerProgram", "operand", "max")) g_grammar.int_op_max = std::stoi(*v);
        if (auto v = extract_attr("FheRealProgram", "input_x", "min")) g_grammar.real_x_min = std::stod(*v);
        if (auto v = extract_attr("FheRealProgram", "input_x", "max")) g_grammar.real_x_max = std::stod(*v);
        if (auto v = extract_attr("FheRealProgram", "step_count", "max")) g_grammar.real_steps_max = std::stoul(*v);
        if (auto v = extract_attr("FheBooleanProgram", "gate_count", "max")) g_grammar.bool_gates_max = std::stoul(*v);
        g_grammar.loaded_xml = true;
    } catch (...) {}
}

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc;
    (void)argv;
    const char* lib_env = std::getenv("FUZZ_LIB");
    const char* mode_env = std::getenv("FUZZ_MODE");
    if (!lib_env || !mode_env) {
        std::cerr << "Error: FUZZ_LIB and FUZZ_MODE must be set.\n";
        return -1;
    }
    g_lib = canonicalize_baseline_lib(lib_env);
    g_mode = mode_env;

    const char* pit_env = std::getenv("PEACH_PIT_XML");
    std::string pit_path = pit_env ? pit_env : "baselines/peach/fhe_grammar.xml";
    load_peach_pit_xml(pit_path);

    g_engine.initialize(g_lib, g_mode);

    auto& st = BaselineStats::getInstance();
    const char* sf = std::getenv("BASELINE_STATS_FILE");
    if (!sf) sf = std::getenv("EIDOLON_STATS_FILE");
    st.configure("Peach", g_lib, g_mode, sf ? sf : "");
    if (const char* lim = std::getenv("SIC_LIMIT")) {
        try { st.setSICLimit(std::stoull(lim)); } catch (...) {}
    }
    std::atexit(flush_stats);
    std::cout << "[Baseline:Peach] Initialized " << g_lib << "/" << g_mode
              << " (pit_xml_loaded=" << (g_grammar.loaded_xml ? "true" : "default") << ")\n";
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    auto& st = BaselineStats::getInstance();
    if (size < 4) return 0;

    if ((g_lib == "OpenFHE" && g_mode == "TFHE") || g_lib == "TFHE") {
        uint8_t ng = std::clamp<uint8_t>(data[0] % g_grammar.bool_gates_max + 1, 1,
                                         static_cast<uint8_t>(g_grammar.bool_gates_max));
        std::vector<uint8_t> bits(ng + 1), gates(ng);
        for (size_t i = 0; i < bits.size(); ++i) bits[i] = data[(1 + i) % size] & 1;
        for (size_t i = 0; i < gates.size(); ++i) gates[i] = data[(2 + i) % size] % 7;
        auto res = g_engine.eval_bool_sequence(bits, gates);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    if (g_mode == "CKKS") {
        if (size < 12) return 0;
        double x = 0.0;
        uint32_t count = 0;
        memcpy(&x, data, sizeof(double));
        memcpy(&count, data + sizeof(double), sizeof(uint32_t));
        if (!std::isfinite(x)) return 0;
        x = std::clamp(x, g_grammar.real_x_min, g_grammar.real_x_max);
        count = std::clamp<uint32_t>(count, 1, g_grammar.real_steps_max);

        std::vector<ApiStep> steps;
        size_t pos = 12;
        for (uint32_t i = 0; i < count; ++i) {
            uint8_t op_b = (pos < size) ? data[pos++] : static_cast<uint8_t>(i);
            double arg = 1.0;
            if (pos + sizeof(double) <= size) {
                memcpy(&arg, data + pos, sizeof(double));
                pos += sizeof(double);
            }
            if (!std::isfinite(arg)) arg = 1.0;
            arg = std::clamp(arg, g_grammar.real_x_min, g_grammar.real_x_max);
            steps.push_back({static_cast<FheOpKind>(op_b % static_cast<uint8_t>(FheOpKind::NUM_OPS)), 1, arg});
        }
        auto res = g_engine.eval_real_sequence(x, steps);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    if (size < 12) return 0;
    int64_t x = 0;
    uint32_t count = 0;
    memcpy(&x, data, sizeof(int64_t));
    memcpy(&count, data + sizeof(int64_t), sizeof(uint32_t));
    x = std::clamp(x, g_grammar.int_x_min, g_grammar.int_x_max);
    count = std::clamp<uint32_t>(count, 1, g_grammar.int_steps_max);

    std::vector<ApiStep> steps;
    size_t pos = 12;
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t op_b = (pos < size) ? data[pos++] : static_cast<uint8_t>(i);
        int32_t arg = 1;
        if (pos + sizeof(int32_t) <= size) {
            memcpy(&arg, data + pos, sizeof(int32_t));
            pos += sizeof(int32_t);
        }
        arg = std::clamp(arg, 1, g_grammar.int_op_max);
        steps.push_back({static_cast<FheOpKind>(op_b % static_cast<uint8_t>(FheOpKind::NUM_OPS)), arg, 0.0});
    }
    auto res = g_engine.eval_int_sequence(x, steps);
    if (res.supported) st.recordSIC();
    if (res.valid) st.recordVIC();
    baseline_check_sic_limit();
    return 0;
}

// Grammar-constrained mutator driven by Peach Pit XML DataModel bounds (no noise awareness)
extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t maxSize, unsigned int seed) {
    (void)size;
    std::mt19937 rng(seed);

    if ((g_lib == "OpenFHE" && g_mode == "TFHE") || g_lib == "TFHE") {
        if (maxSize < 16) return LLVMFuzzerMutate(data, size, maxSize);
        data[0] = static_cast<uint8_t>(rng() % g_grammar.bool_gates_max + 1);
        for (size_t i = 1; i < 16; ++i) data[i] = static_cast<uint8_t>(rng() % 7);
        return 16;
    }

    // Grammar-valid generation favoring lighter additive/mixed ops (higher syntactic validity, still noise-blind)
    static constexpr FheOpKind kGrammarOps[] = {
        FheOpKind::ADD_CT_PT, FheOpKind::ADD_CT_CT, FheOpKind::SUB_CT_CT,
        FheOpKind::NEGATE, FheOpKind::MULT_CT_PT, FheOpKind::MULT_CT_CT, FheOpKind::SQUARE
    };

    if (g_mode == "CKKS") {
        uint32_t steps = static_cast<uint32_t>((rng() % g_grammar.real_steps_max) + 1);
        size_t req = 12 + steps * (1 + sizeof(double));
        if (req > maxSize) return 0;
        std::uniform_real_distribution<double> dist(g_grammar.real_x_min, g_grammar.real_x_max);
        double x = dist(rng);
        memcpy(data, &x, sizeof(double));
        memcpy(data + sizeof(double), &steps, sizeof(uint32_t));
        size_t pos = 12;
        for (uint32_t i = 0; i < steps; ++i) {
            data[pos++] = static_cast<uint8_t>(kGrammarOps[rng() % 7]);
            double a = dist(rng);
            memcpy(data + pos, &a, sizeof(double));
            pos += sizeof(double);
        }
        return req;
    } else {
        uint32_t steps = static_cast<uint32_t>((rng() % g_grammar.int_steps_max) + 1);
        size_t req = 12 + steps * (1 + sizeof(int32_t));
        if (req > maxSize) return 0;
        std::uniform_int_distribution<int64_t> xdist(g_grammar.int_x_min, g_grammar.int_x_max);
        std::uniform_int_distribution<int32_t> adist(1, g_grammar.int_op_max);
        int64_t x = xdist(rng);
        memcpy(data, &x, sizeof(int64_t));
        memcpy(data + sizeof(int64_t), &steps, sizeof(uint32_t));
        size_t pos = 12;
        for (uint32_t i = 0; i < steps; ++i) {
            data[pos++] = static_cast<uint8_t>(kGrammarOps[rng() % 7]);
            int32_t a = adist(rng);
            memcpy(data + pos, &a, sizeof(int32_t));
            pos += sizeof(int32_t);
        }
        return req;
    }
}
