#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace secvault {

struct SecretFinding {
    std::string rule_id;
    std::string cwe;
    std::string severity;
    std::size_t line;
    std::size_t column;
    double entropy;
    std::string message;
    std::string snippet;
};

double shannon_entropy(std::string_view input) noexcept;
std::string redact_value(std::string_view value);
std::vector<SecretFinding> scan_text_secrets(std::string_view text);

}

extern "C" {

typedef struct SvFinding {
    char rule_id[16];
    char cwe[16];
    char severity[16];
    size_t line;
    size_t column;
    double entropy;
    char message[128];
    char snippet[160];
} SvFinding;

const char* sv_core_version(void);
double sv_shannon_entropy(const char* data, size_t len);
size_t sv_scan_buffer(const char* data, size_t len, SvFinding* out, size_t max_out);

}
