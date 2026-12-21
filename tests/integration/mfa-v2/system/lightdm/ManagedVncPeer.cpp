#include "ManagedVnc.h"

#include <charconv>
#include <cstring>
#include <iostream>
#include <unistd.h>

namespace {
template <typename Id>
bool parseId(const char* value, Id& result) {
    const char* end = value + std::strlen(value);
    const auto parsed = std::from_chars(value, end, result);
    return parsed.ec == std::errc{} && parsed.ptr == end && result > 1;
}
}

int main(int argc, char** argv) {
    pid_t server{};
    uid_t owner{};
    uid_t delegate{};
    if (argc != 7 || !parseId(argv[1], server) || !parseId(argv[2], owner) ||
        !parseId(argv[3], delegate) || owner == delegate) {
        return 2;
    }
    using fic::identity::pam::mfa_v2::proveManagedVncPeer;
    const auto ownerProof = proveManagedVncPeer(server, owner, argv[4]);
    const auto delegateProof = proveManagedVncPeer(server, owner, argv[5]);
    if (!ownerProof || ownerProof != delegateProof ||
        proveManagedVncPeer(server, owner, argv[6]) ||
        proveManagedVncPeer(server, delegate, argv[5]) ||
        proveManagedVncPeer(getpid(), owner, argv[5])) {
        std::cerr << "managed TigerVNC peer proof contract failed\n";
        return 1;
    }
    std::cout << "TIGERVNC PEER OWNER_CROSS_UID_AND_DENIALS PASS\n";
}
