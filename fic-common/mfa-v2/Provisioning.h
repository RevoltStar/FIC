#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fic::mfa {

enum class OtpAlgorithm { Sha1, Sha256, Sha512 };

struct Provisioning {
    std::string key, uri;

    // The caller supplies provisioning from the accepted enrollment snapshot.
    // A missing period denotes HOTP with an initial counter of zero.
    Provisioning(std::string_view seed, std::string_view issuer, std::string_view account,
                 OtpAlgorithm algorithm, unsigned digits, std::optional<unsigned> period);
};

struct Matrix {
    int width;
    std::vector<unsigned char> modules;
    explicit Matrix(const std::string& uri);
    bool dark(int x, int y) const { return modules[y * width + x] != 0; }
};

// One complete row per message, including restoration of ANSI attributes.
// A limit of zero disables the per-message byte limit. No partial QR is returned.
std::optional<std::vector<std::string>> terminalQrRows(
    const Matrix&, unsigned columns, unsigned rows, std::size_t maxMessageBytes = 0);

} // namespace fic::mfa
