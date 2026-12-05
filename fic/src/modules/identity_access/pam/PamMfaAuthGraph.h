#ifndef FIC_PAM_MFA_AUTH_GRAPH_H
#define FIC_PAM_MFA_AUTH_GRAPH_H

#include <cstdint>
#include <filesystem>
#include <string>

namespace fic::identity::pam {

// Fingerprint of the ACTUAL auth resources an unlock runs through, instead of a
// fingerprint of the expected profile template.
//
// Scope: the three System MFA profiles and the live shared auth chain
// (common-auth) in the PAM configuration directory. Those are exactly the files
// the System MFA verifier proved before the applied state was published, so the
// daemon can publish their fingerprint and any later trusted reader (the
// privileged unlock helper) can re-read them and detect a change.
//
// This is NOT a proof that a graph is correct. It detects that the graph
// changed under an already published activation; the daemon's structural
// verifier remains the only authority for "this graph is approved". A changed
// or unreadable resource is therefore "no proof", never "MFA off".
struct MfaAuthGraphSnapshot {
    // Canonical concatenation of the fixed profile bodies (name, size, body).
    std::string profiles;
    // Body of the live shared auth chain.
    std::string commonAuth;
};

// A PAM file larger than this is not a configuration resource we can trust.
inline constexpr std::uintmax_t mfaAuthGraphFileMaxBytes = 8192;

struct MfaAuthGraphOptions {
    // Production: every resource is root-owned, single-link and an exact mode
    // inside a root-controlled directory. Only a disposable fixture of the
    // contract tests relaxes exactly this; the framing and the content checks
    // stay identical.
    bool enforceRootOwnership = true;
};

// Reads the snapshot through the same trusted reader as the rest of the PAM
// code (root-controlled directory, regular single-link file, exact mode, bounded
// size). Returns false when any resource cannot be proven: without a snapshot
// there is no approved graph proof, so no grace is granted.
bool readMfaAuthGraphSnapshot(const std::filesystem::path& pamDirectory,
                              MfaAuthGraphSnapshot& snapshot, std::string& error,
                              const MfaAuthGraphOptions& options = {});

// Canonical sha256 over the snapshot. Empty when the snapshot is unusable.
std::string mfaAuthGraphDigest(const MfaAuthGraphSnapshot& snapshot);

} // namespace fic::identity::pam

#endif // FIC_PAM_MFA_AUTH_GRAPH_H
