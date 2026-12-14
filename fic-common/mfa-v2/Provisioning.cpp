#include "AdminClient.h"
#include <qrencode.h>
#include <memory>

namespace fic::mfa {
namespace {
std::string encode(const std::string& value) {
    constexpr char hex[] = "0123456789ABCDEF";
    if (value.empty() || value.find(':') != value.npos ||
        std::any_of(value.begin(), value.end(), [](unsigned char c) { return c < 32 || c == 127; }))
        throw Error{"Protocol"};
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

Provisioning::Provisioning(const Json& j) {
    const auto& p = j.at("profile");
    validateProfile(p);
    const bool hotp = p.at("provider") == "HOTP";
    if (p.at("provider") == "FIDO" ||
        (hotp && (!j.at("counter").is_number_unsigned() || j.at("counter") != 0)) ||
        (!hotp && j.contains("counter")))
        throw Error{"Protocol"};
    auto alg = p.at("algorithm").get<std::string>();
    const auto& seed = j.at("seed_hex").get_ref<const std::string&>();
    if (seed.size() != (alg == "SHA1" ? 40u : alg == "SHA256" ? 64u : 128u)) throw Error{"Protocol"};
    constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    unsigned buffer = 0, bits = 0;
    for (char c : seed) {
        auto n = std::string_view("0123456789abcdef").find(c);
        if (n == std::string_view::npos) throw Error{"Protocol"};
        buffer = (buffer << 4) | static_cast<unsigned>(n);
        bits += 4;
        if (bits >= 5) {
            bits -= 5;
            key += alphabet[(buffer >> bits) & 31];
        }
    }
    if (bits) key += alphabet[(buffer << (5 - bits)) & 31];
    const auto issuer = encode(j.at("issuer"));
    uri = std::string(hotp ? "otpauth://hotp/" : "otpauth://totp/") + issuer + ":" + encode(j.at("user")) +
          "?secret=" + key + "&issuer=" + issuer + "&algorithm=" + alg + "&digits=" + p.at("digits").dump() +
          (hotp ? "&counter=0" : "&period=" + p.at("period").dump());
}

Matrix::Matrix(const std::string& uri) {
    if (uri.empty() || uri.size() > 4096) throw Error{"QR"};
    std::unique_ptr<QRcode, decltype(&QRcode_free)> qr(
        QRcode_encodeData(static_cast<int>(uri.size()), reinterpret_cast<const unsigned char*>(uri.data()), 0,
                          QR_ECLEVEL_M),
        QRcode_free);
    if (!qr) throw Error{"QR"};
    width = qr->width + 8;
    modules.resize(width * width);
    for (int y = 0; y < qr->width; ++y)
        for (int x = 0; x < qr->width; ++x)
            modules[(y + 4) * width + x + 4] = qr->data[y * qr->width + x] & 1;
}
} // namespace fic::mfa
