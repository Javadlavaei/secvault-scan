#include "secvault_core.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstring>

namespace secvault {

namespace {

inline bool is_upper_alnum(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

inline bool is_alnum_byte(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

inline bool is_ident_byte(unsigned char c) noexcept {
    return is_alnum_byte(c) || c == '_';
}

inline bool is_b64url_byte(unsigned char c) noexcept {
    return is_alnum_byte(c) || c == '-' || c == '_';
}

inline bool is_word_boundary_left(std::string_view s, std::size_t pos) noexcept {
    return pos == 0 || !is_ident_byte(static_cast<unsigned char>(s[pos - 1]));
}

inline bool is_word_boundary_right(std::string_view s, std::size_t pos) noexcept {
    return pos >= s.size() || !is_ident_byte(static_cast<unsigned char>(s[pos]));
}

void copy_cstr(char* dst, std::size_t cap, std::string_view src) noexcept {
    if (cap == 0) {
        return;
    }
    const std::size_t n = std::min(cap - 1, src.size());
    std::memcpy(dst, src.data(), n);
    dst[n] = '\0';
}

std::string build_redacted_snippet(std::string_view line, std::size_t start, std::size_t len) {
    const std::string masked = redact_value(line.substr(start, len));
    const std::size_t ctx_start = start > 24 ? start - 24 : 0;
    const std::size_t ctx_end = std::min(line.size(), start + len + 24);
    std::string out;
    out.reserve((start - ctx_start) + masked.size() + (ctx_end - (start + len)) + 6);
    if (ctx_start > 0) {
        out += "...";
    }
    out.append(line.data() + ctx_start, start - ctx_start);
    out += masked;
    out.append(line.data() + start + len, ctx_end - (start + len));
    if (ctx_end < line.size()) {
        out += "...";
    }
    if (out.size() > 155) {
        out.resize(152);
        out += "...";
    }
    return out;
}

bool match_aws_key(std::string_view line, std::size_t pos, std::size_t& out_len) noexcept {
    if (pos + 20 > line.size() || !is_word_boundary_left(line, pos)) {
        return false;
    }
    if (line.substr(pos, 4) != "AKIA") {
        return false;
    }
    for (std::size_t i = 4; i < 20; ++i) {
        if (!is_upper_alnum(static_cast<unsigned char>(line[pos + i]))) {
            return false;
        }
    }
    if (!is_word_boundary_right(line, pos + 20)) {
        return false;
    }
    out_len = 20;
    return true;
}

bool match_github_token(std::string_view line, std::size_t pos, std::size_t& out_len) noexcept {
    if (!is_word_boundary_left(line, pos)) {
        return false;
    }
    const std::string_view rem = line.substr(pos);
    if (rem.starts_with("ghp_") || rem.starts_with("gho_") || rem.starts_with("ghu_")) {
        if (rem.size() < 40) {
            return false;
        }
        std::size_t i = 4;
        while (i < rem.size() && is_alnum_byte(static_cast<unsigned char>(rem[i]))) {
            ++i;
        }
        if (i >= 40 && is_word_boundary_right(line, pos + i)) {
            out_len = i;
            return true;
        }
        return false;
    }
    if (rem.starts_with("github_pat_")) {
        std::size_t i = 11;
        while (i < rem.size() && is_ident_byte(static_cast<unsigned char>(rem[i]))) {
            ++i;
        }
        if (i >= 33 && is_word_boundary_right(line, pos + i)) {
            out_len = i;
            return true;
        }
    }
    return false;
}

bool match_pem_header(std::string_view line, std::size_t pos, std::size_t& out_len) noexcept {
    constexpr std::string_view kPrefix = "-----BEGIN ";
    constexpr std::string_view kSuffix = "PRIVATE KEY-----";
    if (!line.substr(pos).starts_with(kPrefix)) {
        return false;
    }
    const std::size_t end = line.find(kSuffix, pos + kPrefix.size());
    if (end == std::string_view::npos || end - pos > 64) {
        return false;
    }
    for (std::size_t i = pos + kPrefix.size(); i < end; ++i) {
        const unsigned char c = static_cast<unsigned char>(line[i]);
        if (!is_upper_alnum(c) && c != ' ') {
            return false;
        }
    }
    out_len = (end + kSuffix.size()) - pos;
    return true;
}

bool match_jwt(std::string_view line, std::size_t pos, std::size_t& out_len) noexcept {
    if (!is_word_boundary_left(line, pos) || !line.substr(pos).starts_with("eyJ")) {
        return false;
    }
    std::size_t i = pos;
    while (i < line.size() && is_b64url_byte(static_cast<unsigned char>(line[i]))) {
        ++i;
    }
    const std::size_t seg1 = i - pos;
    if (seg1 < 10 || i >= line.size() || line[i] != '.') {
        return false;
    }
    ++i;
    const std::size_t seg2_start = i;
    if (!line.substr(seg2_start).starts_with("eyJ")) {
        return false;
    }
    while (i < line.size() && is_b64url_byte(static_cast<unsigned char>(line[i]))) {
        ++i;
    }
    const std::size_t seg2 = i - seg2_start;
    if (seg2 < 10 || i >= line.size() || line[i] != '.') {
        return false;
    }
    ++i;
    const std::size_t seg3_start = i;
    while (i < line.size() && is_b64url_byte(static_cast<unsigned char>(line[i]))) {
        ++i;
    }
    const std::size_t seg3 = i - seg3_start;
    if (seg3 < 8) {
        return false;
    }
    out_len = i - pos;
    return true;
}

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.resize(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
    }
    return out;
}

bool contains_secret_key_name(std::string_view lhs) {
    static constexpr std::array<std::string_view, 6> kKeys = {
        "api_key", "apikey", "secret", "password", "passwd", "token"
    };
    const std::string lower = to_lower_ascii(lhs);
    for (const auto key : kKeys) {
        std::size_t pos = lower.find(key);
        while (pos != std::string::npos) {
            const bool ok_left = (pos == 0) || !is_alnum_byte(static_cast<unsigned char>(lower[pos - 1]));
            const std::size_t end = pos + key.size();
            const bool ok_right = (end == lower.size()) || !is_alnum_byte(static_cast<unsigned char>(lower[end]));
            if (ok_left && ok_right) {
                return true;
            }
            pos = lower.find(key, pos + 1);
        }
    }
    return false;
}

bool is_placeholder_value(std::string_view val) {
    const std::string lower = to_lower_ascii(val);
    static constexpr std::array<std::string_view, 6> kIgnore = {
        "example", "placeholder", "changeme", "your_", "replace_me", "xxxxxxx"
    };
    for (const auto marker : kIgnore) {
        if (lower.find(marker) != std::string::npos) {
            return true;
        }
    }
    return false;
}

void scan_assignment_entropy(
    std::string_view line,
    std::size_t line_no,
    std::size_t existing_count,
    std::vector<SecretFinding>& findings
) {
    if (findings.size() > existing_count) {
        return;
    }
    const std::size_t sep = line.find_first_of("=:");
    if (sep == std::string_view::npos || sep == 0) {
        return;
    }
    const std::string_view lhs = line.substr(0, sep);
    if (!contains_secret_key_name(lhs)) {
        return;
    }
    std::size_t pos = sep + 1;
    while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) {
        ++pos;
    }
    if (pos >= line.size()) {
        return;
    }

    std::size_t val_start = pos;
    std::size_t val_end = pos;
    const char q = line[pos];
    if (q == '"' || q == '\'') {
        val_start = pos + 1;
        val_end = line.find(q, val_start);
        if (val_end == std::string_view::npos) {
            return;
        }
    } else {
        while (val_end < line.size()) {
            const unsigned char c = static_cast<unsigned char>(line[val_end]);
            if (c == ' ' || c == '\t' || c == ',' || c == ';' || c == '#' || c == ')') {
                break;
            }
            ++val_end;
        }
    }

    if (val_end <= val_start) {
        return;
    }
    const std::string_view value = line.substr(val_start, val_end - val_start);
    if (value.size() < 16 || value.size() > 256) {
        return;
    }
    if (value.find('$') != std::string_view::npos || value.find("os.getenv") != std::string_view::npos) {
        return;
    }
    if (is_placeholder_value(value)) {
        return;
    }

    const double ent = shannon_entropy(value);
    if (ent < 3.4) {
        return;
    }

    findings.push_back(SecretFinding{
        .rule_id = "SEC005",
        .cwe = "CWE-798",
        .severity = "high",
        .line = line_no,
        .column = val_start + 1,
        .entropy = ent,
        .message = "High-entropy hardcoded credential assignment detected",
        .snippet = build_redacted_snippet(line, val_start, value.size()),
    });
}

void scan_line(std::string_view line, std::size_t line_no, std::vector<SecretFinding>& findings) {
    if (line.empty()) {
        return;
    }
    const std::size_t before = findings.size();

    bool has_a = false;
    bool has_g = false;
    bool has_dash = false;
    bool has_e = false;
    bool has_sep = false;

    for (char ch : line) {
        switch (ch) {
            case 'A': has_a = true; break;
            case 'g': has_g = true; break;
            case '-': has_dash = true; break;
            case 'e': has_e = true; break;
            case '=':
            case ':': has_sep = true; break;
            default: break;
        }
    }

    if (has_a) {
        std::size_t pos = line.find("AKIA");
        while (pos != std::string_view::npos) {
            std::size_t len = 0;
            if (match_aws_key(line, pos, len)) {
                const std::string_view val = line.substr(pos, len);
                findings.push_back(SecretFinding{
                    .rule_id = "SEC001",
                    .cwe = "CWE-798",
                    .severity = "critical",
                    .line = line_no,
                    .column = pos + 1,
                    .entropy = shannon_entropy(val),
                    .message = "Hardcoded AWS access key ID",
                    .snippet = build_redacted_snippet(line, pos, len),
                });
            }
            pos = line.find("AKIA", pos + 4);
        }
    }

    if (has_g) {
        static constexpr std::array<std::string_view, 4> kPrefixes = {
            "ghp_", "gho_", "ghu_", "github_pat_"
        };
        for (const auto prefix : kPrefixes) {
            std::size_t pos = line.find(prefix);
            while (pos != std::string_view::npos) {
                std::size_t len = 0;
                if (match_github_token(line, pos, len)) {
                    const std::string_view val = line.substr(pos, len);
                    findings.push_back(SecretFinding{
                        .rule_id = "SEC002",
                        .cwe = "CWE-798",
                        .severity = "critical",
                        .line = line_no,
                        .column = pos + 1,
                        .entropy = shannon_entropy(val),
                        .message = "Hardcoded GitHub personal access token",
                        .snippet = build_redacted_snippet(line, pos, len),
                    });
                }
                pos = line.find(prefix, pos + prefix.size());
            }
        }
    }

    if (has_dash) {
        std::size_t pos = line.find("-----BEGIN ");
        while (pos != std::string_view::npos) {
            std::size_t len = 0;
            if (match_pem_header(line, pos, len)) {
                findings.push_back(SecretFinding{
                    .rule_id = "SEC003",
                    .cwe = "CWE-321",
                    .severity = "critical",
                    .line = line_no,
                    .column = pos + 1,
                    .entropy = shannon_entropy(line.substr(pos, len)),
                    .message = "Embedded PEM private key header",
                    .snippet = build_redacted_snippet(line, pos, len),
                });
            }
            pos = line.find("-----BEGIN ", pos + 11);
        }
    }

    if (has_e) {
        std::size_t pos = line.find("eyJ");
        while (pos != std::string_view::npos) {
            std::size_t len = 0;
            if (match_jwt(line, pos, len)) {
                const std::string_view val = line.substr(pos, len);
                findings.push_back(SecretFinding{
                    .rule_id = "SEC004",
                    .cwe = "CWE-798",
                    .severity = "high",
                    .line = line_no,
                    .column = pos + 1,
                    .entropy = shannon_entropy(val),
                    .message = "Hardcoded JSON Web Token (JWT)",
                    .snippet = build_redacted_snippet(line, pos, len),
                });
                pos = line.find("eyJ", pos + len);
                continue;
            }
            pos = line.find("eyJ", pos + 3);
        }
    }

    if (has_sep) {
        scan_assignment_entropy(line, line_no, before, findings);
    }
}

}

double shannon_entropy(std::string_view input) noexcept {
    if (input.empty()) {
        return 0.0;
    }
    std::array<std::size_t, 256> counts{};
    for (unsigned char c : input) {
        ++counts[c];
    }
    const double inv_len = 1.0 / static_cast<double>(input.size());
    double entropy = 0.0;
    for (std::size_t count : counts) {
        if (count == 0) {
            continue;
        }
        const double p = static_cast<double>(count) * inv_len;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

std::string redact_value(std::string_view value) {
    if (value.size() < 6) {
        return "***";
    }
    std::string out;
    out.reserve(7);
    out.append(value.data(), 2);
    out += "***";
    out.append(value.data() + value.size() - 2, 2);
    return out;
}

std::vector<SecretFinding> scan_text_secrets(std::string_view text) {
    std::vector<SecretFinding> findings;
    std::size_t start = 0;
    std::size_t line_no = 1;

    while (start < text.size()) {
        const std::size_t nl = text.find('\n', start);
        const std::size_t end = (nl == std::string_view::npos) ? text.size() : nl;
        std::string_view line = text.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        scan_line(line, line_no, findings);
        if (nl == std::string_view::npos) {
            break;
        }
        start = nl + 1;
        ++line_no;
    }
    return findings;
}

}

extern "C" {

const char* sv_core_version(void) {
    return "0.1.0";
}

double sv_shannon_entropy(const char* data, size_t len) {
    if (data == nullptr || len == 0) {
        return 0.0;
    }
    return secvault::shannon_entropy(std::string_view(data, len));
}

size_t sv_scan_buffer(const char* data, size_t len, SvFinding* out, size_t max_out) {
    if (data == nullptr || len == 0 || out == nullptr || max_out == 0) {
        return 0;
    }
    const auto findings = secvault::scan_text_secrets(std::string_view(data, len));
    const size_t count = std::min(findings.size(), max_out);
    for (size_t i = 0; i < count; ++i) {
        const auto& f = findings[i];
        secvault::copy_cstr(out[i].rule_id, sizeof(out[i].rule_id), f.rule_id);
        secvault::copy_cstr(out[i].cwe, sizeof(out[i].cwe), f.cwe);
        secvault::copy_cstr(out[i].severity, sizeof(out[i].severity), f.severity);
        out[i].line = f.line;
        out[i].column = f.column;
        out[i].entropy = f.entropy;
        secvault::copy_cstr(out[i].message, sizeof(out[i].message), f.message);
        secvault::copy_cstr(out[i].snippet, sizeof(out[i].snippet), f.snippet);
    }
    return count;
}

}
