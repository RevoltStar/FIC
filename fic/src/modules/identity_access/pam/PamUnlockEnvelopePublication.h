#pragma once
#include "modules/identity_access/pam/PamMfaAuthGraph.h"
#include <cstdint>
#include <string>

namespace fic::identity::pam {
// Called only under existing identity -> SSH -> PAM locks with the existing
// System MutationJournal record prepared/applied. No independent owner/engine.
// A crash can leave a bounded partial projection; that SAME owner can release
// it from its inline witness. Foreign/drifted files are never adopted.
bool preflightUnlockEnvelopePublication(std::uint64_t systemMutation, const MfaAuthGraphPaths &,
                                        bool &changes, std::string &error,
                                        const MfaAuthGraphOptions & = {});
bool preflightUnlockEnvelopeRelease(std::uint64_t systemMutation, const MfaAuthGraphPaths &,
                                    std::string &error, const MfaAuthGraphOptions & = {});
bool publishUnlockEnvelopes(std::uint64_t systemMutation, const MfaAuthGraphPaths &,
                            std::string &error, const MfaAuthGraphOptions & = {});
bool releaseUnlockEnvelopes(std::uint64_t systemMutation, const MfaAuthGraphPaths &, bool &changed,
                            std::string &error, const MfaAuthGraphOptions & = {});
bool verifyPublishedUnlockEnvelopes(std::uint64_t systemMutation, const MfaAuthGraphPaths &,
                                    std::string &error, const MfaAuthGraphOptions & = {});
} // namespace fic::identity::pam
