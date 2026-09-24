#include "secvault_core.hpp"

#include <cassert>
#include <cmath>
#include <cstring>
#include <iostream>
#include <string>

static void test_entropy() {
    assert(secvault::shannon_entropy("") == 0.0);
    assert(secvault::shannon_entropy("aaaaaaaa") == 0.0);
    const double two_sym = secvault::shannon_entropy("abababab");
    assert(std::abs(two_sym - 1.0) < 1e-9);
    const double high = secvault::shannon_entropy("Kx9!mP2@qR7#vL4$");
    assert(high > 3.8);
}

static void test_redaction() {
    assert(secvault::redact_value("abc") == "***");
    assert(secvault::redact_value("abcdefghij") == "ab***ij");
}

static void test_rules_detection_and_redaction() {
    const std::string fake_aws = std::string("AKIA") + "IOSFODNN7EXAMPLE";
    const std::string fake_gh = std::string("ghp_") + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
    const std::string fake_pem = std::string("-----BEGIN RSA ") + "PRIVATE KEY-----";
    const std::string fake_jwt =
        std::string("eyJhbGciOiJIUzI1NiJ9.") +
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0." +
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    const std::string fake_assign = "db_password = \"s3cr3t!P9xK2mQ7wR4v\"";

    const std::string sample =
        "aws_id = \"" + fake_aws + "\"\n" +
        "token_gh = \"" + fake_gh + "\"\n" +
        fake_pem + "\n" +
        "bearer = \"" + fake_jwt + "\"\n" +
        fake_assign + "\n" +
        "api_key = \"your_example_key_here\"\n" +
        "greeting = \"hello world\"\n";

    const auto findings = secvault::scan_text_secrets(sample);
    assert(findings.size() == 5);

    assert(findings[0].rule_id == "SEC001");
    assert(findings[0].severity == "critical");
    assert(findings[0].line == 1);
    assert(findings[0].snippet.find(fake_aws) == std::string::npos);

    assert(findings[1].rule_id == "SEC002");
    assert(findings[1].severity == "critical");
    assert(findings[1].line == 2);
    assert(findings[1].snippet.find(fake_gh) == std::string::npos);

    assert(findings[2].rule_id == "SEC003");
    assert(findings[2].severity == "critical");
    assert(findings[2].line == 3);

    assert(findings[3].rule_id == "SEC004");
    assert(findings[3].severity == "high");
    assert(findings[3].line == 4);
    assert(findings[3].snippet.find(fake_jwt) == std::string::npos);

    assert(findings[4].rule_id == "SEC005");
    assert(findings[4].severity == "high");
    assert(findings[4].line == 5);
    assert(findings[4].snippet.find("s3cr3t!P9xK2mQ7wR4v") == std::string::npos);
}

static void test_c_abi() {
    assert(std::strcmp(sv_core_version(), "0.1.0") == 0);
    const std::string payload = std::string("key=") + "AKIA" + "1234567890ABCDEF\n";
    SvFinding out[4]{};
    const size_t n = sv_scan_buffer(payload.data(), payload.size(), out, 4);
    assert(n == 1);
    assert(std::strcmp(out[0].rule_id, "SEC001") == 0);
    assert(std::strcmp(out[0].cwe, "CWE-798") == 0);
    assert(sv_shannon_entropy("ab", 2) > 0.99);
}

int main() {
    test_entropy();
    test_redaction();
    test_rules_detection_and_redaction();
    test_c_abi();
    std::cout << "secvault_core tests passed (4/4)\n";
    return 0;
}
