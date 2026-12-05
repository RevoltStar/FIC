// Renderer/verifier of the KDE/XFCE outer authentication envelope.
//
// The outer service must delegate the whole authentication to exactly one
// mandatory FIC proxy, keep its own service-specific pre-gates and optional
// wallet consumers, and never run a second Primary. The verifier proves the
// rendered body against the current one and against the approved private
// envelopes. Everything runs against a disposable fixture tree.
#include "modules/identity_access/pam/PamUnlockEnvelopeRenderer.h"
#include "modules/identity_access/pam/PamUnlockEnvelopes.h"

#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using namespace fic::identity::pam;

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

struct Fixture {
    std::filesystem::path root;
    std::filesystem::path pam;
    MfaAuthGraphPaths paths;
    MfaAuthGraphOptions options;

    explicit Fixture(const std::filesystem::path& base) {
        root = base;
        pam = root / "pam.d";
        options.enforceRootOwnership = false;
        paths.packageProfiles = root / "pam-configs";
        paths.pamServices = pam;
        paths.unlockEnvelopes = root / "unlock-pam";
        paths.unlockPasswordEnvelopes = root / "unlock-pam-password";
        for (const auto& directory : {pam, paths.packageProfiles, paths.unlockEnvelopes,
                                      paths.unlockPasswordEnvelopes}) {
            std::filesystem::create_directories(directory);
            ::chmod(directory.c_str(), 0700);
        }
        write(pam, "fic-mfa-before",
              "auth [success=1 ignore=ignore default=die] pam_fic_unlock_totp.so "
              "forward_pass\n");
        write(pam, "common-auth", "@include fic-mfa-before\nauth required pam_unix.so\n");
        write(pam, "kde", "@include common-auth\n-auth optional pam_kwallet5.so\n");
        write(pam, "xfce4-screensaver", "@include common-auth\n");
        for (const char* name : {unlockEnvelopeKde, unlockEnvelopeXfce}) {
            write(paths.unlockEnvelopes, name, unlockFullEnvelopeBody);
            write(paths.unlockPasswordEnvelopes, name, unlockPasswordEnvelopeBody);
        }
    }

    static void write(const std::filesystem::path& directory, const std::string& name,
                      const std::string& body) {
        std::ofstream stream(directory / name, std::ios::binary | std::ios::trunc);
        stream << body;
        stream.close();
        require(::chmod((directory / name).c_str(), 0644) == 0, "fixture chmod failed");
    }

    std::string body(const std::string& name) const {
        std::ifstream stream(pam / name);
        std::string content((std::istreambuf_iterator<char>(stream)),
                            std::istreambuf_iterator<char>());
        return content;
    }

    const UnlockEnvelopeRoute& route(const std::string& service) const {
        for (const auto& entry : unlockEnvelopeRoutes())
            if (entry.service == service) return entry;
        throw std::runtime_error("unknown fixture route");
    }

    UnlockEnvelopeVerification verify(const std::string& service,
                                      const std::string& rendered) {
        return verifyUnlockOuterEnvelope(route(service), body(service), rendered, paths,
                                         pam, options);
    }
};

void testRenderAndVerify(const std::filesystem::path& base) {
    Fixture fixture(base);
    const auto& kde = fixture.route(unlockEnvelopeKde);
    const auto rendered = renderUnlockOuterEnvelope(kde, fixture.body(unlockEnvelopeKde),
                                                    fixture.pam);
    require(rendered.ok, "kde envelope render failed: " + rendered.detail);
    require(rendered.body.find("auth [success=ok default=die] pam_fic_unlock_totp.so "
                               "forward_pass") != std::string::npos,
            "the rendered kde envelope has no single-input proxy");
    require(rendered.body.find("common-auth") == std::string::npos,
            "the rendered kde envelope still includes the shared chain");
    require(rendered.body.find("pam_kwallet5.so") != std::string::npos,
            "the optional wallet consumer was dropped");
    auto verified = fixture.verify(unlockEnvelopeKde, rendered.body);
    require(verified.ok, "kde envelope verify failed: " + verified.detail);

    const auto& xfce = fixture.route(unlockEnvelopeXfce);
    const auto renderedXfce =
        renderUnlockOuterEnvelope(xfce, fixture.body(unlockEnvelopeXfce), fixture.pam);
    require(renderedXfce.ok, "xfce envelope render failed: " + renderedXfce.detail);
    require(renderedXfce.body.find("forward_pass") == std::string::npos,
            "the interactive route must not forward the password");
    verified = fixture.verify(unlockEnvelopeXfce, renderedXfce.body);
    require(verified.ok, "xfce envelope verify failed: " + verified.detail);
}

void testVerifierRejectsUnsafeEnvelopes(const std::filesystem::path& base) {
    Fixture fixture(base);
    const std::string good =
        "auth [success=ok default=die] pam_fic_unlock_totp.so forward_pass\n"
        "-auth optional pam_kwallet5.so\n";
    require(fixture.verify(unlockEnvelopeKde, good).ok, "sanity: a good body must pass");

    struct Rejected {
        std::string body;
        const char* label;
    };
    const Rejected rejected[] = {
        {"-auth optional pam_kwallet5.so\n", "no proxy at all"},
        {"auth [success=ok default=ignore] pam_fic_unlock_totp.so forward_pass\n"
         "-auth optional pam_kwallet5.so\n",
         "proxy is not fail-closed"},
        {"auth [success=ok default=die] pam_fic_unlock_totp.so\n"
         "-auth optional pam_kwallet5.so\n",
         "interactive proxy on the single-input route"},
        {"auth [success=ok default=die] pam_fic_unlock_totp.so forward_pass\n",
         "the wallet consumer was dropped"},
        {"auth [success=ok default=die] pam_fic_unlock_totp.so forward_pass\n"
         "auth required pam_unix.so\n-auth optional pam_kwallet5.so\n",
         "a second Primary is present"},
        {"auth [success=ok default=die] pam_fic_unlock_totp.so forward_pass\n"
         "@include common-auth\n-auth optional pam_kwallet5.so\n",
         "the shared chain is still included"},
        {"auth [success=ok default=die] pam_fic_unlock_totp.so forward_pass\n"
         "auth [success=ok default=die] pam_fic_unlock_totp.so forward_pass\n"
         "-auth optional pam_kwallet5.so\n",
         "two proxies"},
    };
    for (const auto& entry : rejected) {
        require(!fixture.verify(unlockEnvelopeKde, entry.body).ok,
                std::string("the verifier accepted: ") + entry.label);
    }
    // The interactive route must reject a forwarding proxy as well.
    require(!fixture
                 .verify(unlockEnvelopeXfce,
                         "auth [success=ok default=die] pam_fic_unlock_totp.so "
                         "forward_pass\n")
                 .ok,
            "the interactive route accepted a forwarding proxy");
}

void testVerifierRejectsUnapprovedPrivateEnvelopes(const std::filesystem::path& base) {
    Fixture fixture(base);
    const std::string good =
        "auth [success=ok default=die] pam_fic_unlock_totp.so forward_pass\n"
        "-auth optional pam_kwallet5.so\n";
    // A private envelope that lost its receipt stage is not an approved graph.
    Fixture::write(fixture.paths.unlockEnvelopes, unlockEnvelopeKde,
                   "@include /etc/pam.d/common-auth\n");
    require(!fixture.verify(unlockEnvelopeKde, good).ok,
            "a full envelope without the receipt stage was accepted");
    // A password-only envelope that would skip the Primary is not approved
    // either: the fixed body is exact.
    Fixture::write(fixture.paths.unlockEnvelopes, unlockEnvelopeKde,
                   unlockFullEnvelopeBody);
    Fixture::write(fixture.paths.unlockPasswordEnvelopes, unlockEnvelopeKde,
                   "@include /etc/pam.d/common-auth\n");
    require(!fixture.verify(unlockEnvelopeKde, good).ok,
            "a password envelope without the skip stage was accepted");
    Fixture::write(fixture.paths.unlockPasswordEnvelopes, unlockEnvelopeKde,
                   unlockPasswordEnvelopeBody);
    require(fixture.verify(unlockEnvelopeKde, good).ok,
            "the restored approved envelopes must verify");
}

} // namespace

int main() {
    char pattern[] = "/tmp/fic-unlock-envelope-renderer-XXXXXX";
    const char* created = ::mkdtemp(pattern);
    require(created != nullptr, "mkdtemp failed");
    const std::filesystem::path base(created);
    try {
        testRenderAndVerify(base / "render");
        testVerifierRejectsUnsafeEnvelopes(base / "reject");
        testVerifierRejectsUnapprovedPrivateEnvelopes(base / "private");
    } catch (const std::exception& failure) {
        std::cerr << "PamUnlockEnvelopeRendererTests failed: " << failure.what() << '\n';
        std::filesystem::remove_all(base);
        return 1;
    }
    std::filesystem::remove_all(base);
    std::cout << "PamUnlockEnvelopeRendererTests passed\n";
    return 0;
}
