// Peach Grammar-Based FHE Adaptation Harness (Paper Sections 3 & 6)
// Parses Peach Pit XML grammar (baselines/peach/fhe_grammar.xml) to generate
// syntactically valid Standard-form arithmetic expressions, WITHOUT noise-budget
// feedback and WITHOUT Equivalence Expression Transformation (Horner / Factored).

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
    int64_t int_x_min = 0;
    int64_t int_x_max = 256;
    uint32_t int_terms_max = 6;
    int32_t int_coeff_max = 256;
    double real_x_min = -10.0;
    double real_x_max = 10.0;
    uint32_t real_terms_max = 5;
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
        if (auto v = extract_attr("FheIntegerExpression", "input_x", "min")) g_grammar.int_x_min = std::stoll(*v);
        if (auto v = extract_attr("FheIntegerExpression", "input_x", "max")) g_grammar.int_x_max = std::stoll(*v);
        if (auto v = extract_attr("FheIntegerExpression", "coeff_count", "max")) g_grammar.int_terms_max = std::stoul(*v);
        if (auto v = extract_attr("FheIntegerExpression", "coeff", "max")) g_grammar.int_coeff_max = std::stoi(*v);
        if (auto v = extract_attr("FheRealExpression", "input_x", "min")) g_grammar.real_x_min = std::stod(*v);
        if (auto v = extract_attr("FheRealExpression", "input_x", "max")) g_grammar.real_x_max = std::stod(*v);
        if (auto v = extract_attr("FheRealExpression", "coeff_count", "max")) g_grammar.real_terms_max = std::stoul(*v);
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
    load_peach_pit_xml(pit_env ? pit_env : "baselines/peach/fhe_grammar.xml");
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

    if ((g_lib == "OpenFHE" && g_mode == "TFHE") || g_lib == "TFHE") {
        if (size < 3) return 0;
        auto res = g_engine.eval_bool_gate(data[0], data[1], data[2]);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    if (size < 12) return 0;

    if (g_mode == "CKKS") {
        double x = 0.0;
        uint32_t count = 0;
        memcpy(&x, data, sizeof(double));
        memcpy(&count, data + sizeof(double), sizeof(uint32_t));
        if (!std::isfinite(x) || count == 0 || count > 64) return 0;
        if (size != 12 + count * sizeof(double)) return 0;
        std::vector<double> coeffs(count);
        memcpy(coeffs.data(), data + 12, count * sizeof(double));
        auto res = g_engine.eval_real_poly_standard(x, coeffs);
        if (res.supported) st.recordSIC();
        if (res.valid) st.recordVIC();
        baseline_check_sic_limit();
        return 0;
    }

    uint64_t x_u64 = 0;
    uint32_t count = 0;
    memcpy(&x_u64, data, sizeof(uint64_t));
    memcpy(&count, data + sizeof(uint64_t), sizeof(uint32_t));
    if (count == 0 || count > 64) return 0;
    if (size != 12 + count * sizeof(int32_t)) return 0;
    std::vector<int32_t> ci(count);
    memcpy(ci.data(), data + 12, count * sizeof(int32_t));
    std::vector<int64_t> coeffs(ci.begin(), ci.end());
    auto res = g_engine.eval_int_poly_standard(static_cast<int64_t>(x_u64), coeffs);
    if (res.supported) st.recordSIC();
    if (res.valid) st.recordVIC();
    baseline_check_sic_limit();
    return 0;
}

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t maxSize, unsigned int seed) {
    (void)size;
    std::mt19937 rng(seed);

    if ((g_lib == "OpenFHE" && g_mode == "TFHE") || g_lib == "TFHE") {
        if (maxSize < 3) return LLVMFuzzerMutate(data, size, maxSize);
        data[0] = static_cast<uint8_t>(rng() & 1);
        data[1] = static_cast<uint8_t>(rng() & 1);
        data[2] = static_cast<uint8_t>(rng() % 7);
        return 3;
    }

    if (g_mode == "CKKS") {
        uint32_t count = static_cast<uint32_t>((rng() % g_grammar.real_terms_max) + 2);
        size_t req = 12 + count * sizeof(double);
        if (req > maxSize) return 0;
        std::uniform_real_distribution<double> dist(g_grammar.real_x_min, g_grammar.real_x_max);
        double x = dist(rng);
        memcpy(data, &x, sizeof(double));
        memcpy(data + sizeof(double), &count, sizeof(uint32_t));
        std::vector<double> coeffs(count);
        for (auto& c : coeffs) c = dist(rng);
        memcpy(data + 12, coeffs.data(), count * sizeof(double));
        return req;
    } else {
        uint32_t count = static_cast<uint32_t>((rng() % g_grammar.int_terms_max) + 2);
        size_t req = 12 + count * sizeof(int32_t);
        if (req > maxSize) return 0;
        std::uniform_int_distribution<int64_t> xdist(g_grammar.int_x_min, g_grammar.int_x_max);
        std::uniform_int_distribution<int32_t> cdist(1, g_grammar.int_coeff_max);
        uint64_t x = static_cast<uint64_t>(xdist(rng));
        memcpy(data, &x, sizeof(uint64_t));
        memcpy(data + sizeof(uint64_t), &count, sizeof(uint32_t));
        std::vector<int32_t> coeffs(count);
        for (auto& c : coeffs) c = cdist(rng);
        memcpy(data + 12, coeffs.data(), count * sizeof(int32_t));
        return req;
    }
}
