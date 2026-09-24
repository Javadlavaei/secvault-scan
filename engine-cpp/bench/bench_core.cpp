#include "secvault_core.hpp"

#include <chrono>
#include <iomanip>
#include <iostream>
#include <string>

int main() {
    constexpr std::size_t kTargetBytes = 5ULL * 1024ULL * 1024ULL;
    const std::string normal_line = "def fetch_user(user_id: int) -> dict:\n    return {\"id\": user_id, \"role\": \"viewer\"}\n";
    const std::string secret_line = std::string("aws_access_key = \"AKIA") + "9876543210ZYXWVU\"\n";

    std::string buf;
    buf.reserve(kTargetBytes + 256);
    std::size_t idx = 0;
    while (buf.size() < kTargetBytes) {
        if ((idx % 250) == 0) {
            buf += secret_line;
        } else {
            buf += normal_line;
        }
        ++idx;
    }

    const auto t0 = std::chrono::steady_clock::now();
    const auto findings = secvault::scan_text_secrets(buf);
    const auto t1 = std::chrono::steady_clock::now();

    const double seconds = std::chrono::duration<double>(t1 - t0).count();
    const double mb = static_cast<double>(buf.size()) / (1024.0 * 1024.0);
    const double mb_per_sec = mb / seconds;

    std::cout << std::fixed << std::setprecision(2)
              << "scanned_mb=" << mb
              << " findings=" << findings.size()
              << " elapsed_ms=" << (seconds * 1000.0)
              << " throughput_mb_s=" << mb_per_sec << "\n";
    return 0;
}
