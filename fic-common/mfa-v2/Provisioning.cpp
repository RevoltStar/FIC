#include "Provisioning.h"
#include <algorithm>
#include <stdexcept>
#include <qrencode.h>
#include <memory>

namespace fic::mfa {
namespace {
std::string encode(std::string_view value) {
    constexpr char hex[] = "0123456789ABCDEF";
    if (value.empty() || value.find(':') != value.npos ||
        std::any_of(value.begin(), value.end(), [](unsigned char c) { return c < 32 || c == 127; }))
        throw std::invalid_argument("invalid OTP provisioning");
    std::string result;
    for (unsigned char c : value) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
            c == '_' || c == '.' || c == '~')
            result += c;
        else {
            result += '%';
            result += hex[c >> 4];
            result += hex[c & 15];
        }
    }
    return result;
}
} // namespace

Provisioning::Provisioning(std::string_view seed, std::string_view issuer, std::string_view account,
                           OtpAlgorithm algorithm, unsigned digits, std::optional<unsigned> period) {
    const char* name = nullptr;
    std::size_t expectedBytes = 0;
    switch (algorithm) {
    case OtpAlgorithm::Sha1: name = "SHA1"; expectedBytes = 20; break;
    case OtpAlgorithm::Sha256: name = "SHA256"; expectedBytes = 32; break;
    case OtpAlgorithm::Sha512: name = "SHA512"; expectedBytes = 64; break;
    }
    if (!name || seed.size() != expectedBytes || (digits != 6 && digits != 8) ||
        (period ? (*period != 30 && *period != 60) : algorithm != OtpAlgorithm::Sha1))
        throw std::invalid_argument("invalid OTP provisioning");

    constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    unsigned buffer = 0;
    unsigned bits = 0;
    for (unsigned char byte : seed) {
        buffer = (buffer << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            key += alphabet[(buffer >> bits) & 31];
        }
    }
    if (bits) key += alphabet[(buffer << (5 - bits)) & 31];

    const auto encodedIssuer = encode(issuer);
    uri = std::string(period ? "otpauth://totp/" : "otpauth://hotp/") +
          encodedIssuer + ":" + encode(account) + "?secret=" + key + "&issuer=" + encodedIssuer +
          "&algorithm=" + name + "&digits=" + std::to_string(digits) +
          (period ? "&period=" + std::to_string(*period) : "&counter=0");
}

Matrix::Matrix(const std::string& uri) {
    if (uri.empty() || uri.size() > 4096) throw std::runtime_error("QR encoding failed");
    std::unique_ptr<QRcode, decltype(&QRcode_free)> qr(
        QRcode_encodeData(static_cast<int>(uri.size()), reinterpret_cast<const unsigned char*>(uri.data()), 0,
                          QR_ECLEVEL_M),
        QRcode_free);
    if (!qr) throw std::runtime_error("QR encoding failed");
    width = qr->width + 8;
    modules.resize(width * width);
    for (int y = 0; y < qr->width; ++y)
        for (int x = 0; x < qr->width; ++x)
            modules[(y + 4) * width + x + 4] = qr->data[y * qr->width + x] & 1;
}
std::optional<std::vector<std::string>> terminalQrRows(
    const Matrix& matrix, unsigned columns, unsigned rows, std::size_t maxMessageBytes) {
    const auto width = static_cast<unsigned>(matrix.width);
    if (columns <= width || rows < (width + 1) / 2 + 10) return {};

    std::vector<std::string> output;
    for (int y = 0; y < matrix.width; y += 2) {
        std::string line = "\033[30;107m";
        for (int x = 0; x < matrix.width; ++x) {
            const bool bottom = y + 1 < matrix.width && matrix.dark(x, y + 1);
            line += matrix.dark(x, y) ? (bottom ? "█" : "▀") : (bottom ? "▄" : " ");
        }
        line += "\033[0m";
        // Include the terminating NUL when checking a conversation limit.
        if (maxMessageBytes && line.size() >= maxMessageBytes) return {};
        output.push_back(std::move(line));
    }
    return output;
}
} // namespace fic::mfa
