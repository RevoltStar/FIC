#ifndef FIC_PAM_UNLOCK_ENVELOPE_RENDERER_H
#define FIC_PAM_UNLOCK_ENVELOPE_RENDERER_H

// Renderer/verifier of the KDE/XFCE outer authentication envelope.
//
// The privileged unlock transaction runs Primary and OTP exactly once, from the
// fixed private envelope (`<share>/unlock-pam*`). The live display-manager
// service therefore must not run them again: its outer auth section keeps the
// service-specific pre-gates and the optional wallet consumers and delegates the
// whole authentication to ONE mandatory FIC proxy line.
//
// Renderer and verifier are a pair: the verifier proves that the rendered body
// still contains every non-Primary auth rule of the current body, that exactly
// one mandatory proxy exists, that no outer Primary/OTP/include of the shared
// chain remains, and that the fixed private envelopes are installed with their
// approved bodies.
#include "modules/identity_access/pam/PamMfaAuthGraph.h"

#include <filesystem>
#include <string>
#include <vector>

namespace fic::identity::pam {

struct UnlockEnvelopeRoute {
    // Display-manager PAM service name (must exist in the System MFA catalog).
    std::string service;
    // The route accepts one combined password+OTP field.
    bool singleInput = false;
    // Root DM keeps the live common-auth and session path in its own handle.
    bool rootDm = false;
};

const std::vector<UnlockEnvelopeRoute>& unlockEnvelopeRoutes();

struct UnlockEnvelopeRenderResult {
    bool ok = false;
    std::string body;
    std::string fullBody;
    std::string passwordBody;
    std::string detail;
};

// Renders the outer auth envelope of one route from its CURRENT body.
UnlockEnvelopeRenderResult renderUnlockOuterEnvelope(const UnlockEnvelopeRoute& route,
                                                     const std::string& currentBody,
                                                     const std::filesystem::path& pamDirectory);

struct UnlockEnvelopeVerification {
    bool ok = false;
    std::string detail;
};

// Proves that `renderedBody` is the coherent outer envelope for `route`, that it
// preserves every non-Primary auth rule of `currentBody`, and that the private
// envelopes carry their approved bodies in the given directories.
UnlockEnvelopeVerification verifyUnlockOuterEnvelope(
    const UnlockEnvelopeRoute& route, const std::string& currentBody,
    const std::string& renderedBody, const MfaAuthGraphPaths& paths,
    const std::filesystem::path& pamDirectory,
    const MfaAuthGraphOptions& options = {});

// Symbolic preflight of the prospective FULL/PASSWORD graphs, before any write.
bool proveUnlockEnvelopeGraphs(const UnlockEnvelopeRoute &, const std::string &original,
                               const std::filesystem::path &pamDirectory, std::string &error);

// Bounded reversible projection, bound to the existing System mutation id.
// This witness authorizes no operation without that owner; private resources
// and the complete generated projection must still match before release.
UnlockEnvelopeRenderResult renderOwnedUnlockOuterEnvelope(const UnlockEnvelopeRoute &,
                                                          const std::string &original,
                                                          const std::filesystem::path &pamDirectory,
                                                          std::uint64_t systemMutation,
                                                          bool createdOverride = false);
bool inspectOwnedUnlockOuterEnvelope(const UnlockEnvelopeRoute &, const std::string &body,
                                     const std::filesystem::path &pamDirectory,
                                     std::uint64_t &systemMutation, std::string &original,
                                     std::string &error, bool *createdOverride = nullptr);

} // namespace fic::identity::pam

#endif // FIC_PAM_UNLOCK_ENVELOPE_RENDERER_H
