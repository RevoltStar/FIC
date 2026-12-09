// Renderer/verifier of the KDE/XFCE outer authentication envelope.
//
// The outer service must delegate the whole authentication to exactly one
// mandatory FIC proxy, keep its own service-specific pre-gates and optional
// wallet consumers, and never run a second Primary. The verifier proves the
// rendered body against the current one and against the approved private
// envelopes. Everything runs against a disposable fixture tree.
#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "modules/identity_access/pam/PamUnlockEnvelopePublication.h"
#include "modules/identity_access/pam/PamUnlockEnvelopeRenderer.h"
#include "modules/identity_access/pam/PamUnlockEnvelopes.h"

#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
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
        paths.otpEnvelopeDirectory = paths.unlockEnvelopes;
        paths.unlockPasswordEnvelopes = root / "unlock-pam-password";
        for (const auto& directory : {pam, paths.packageProfiles, paths.unlockEnvelopes,
                                      paths.unlockPasswordEnvelopes}) {
            std::filesystem::create_directories(directory);
            ::chmod(directory.c_str(), 0700);
        }
        write(pam, "fic-mfa-before",
              "auth [success=1 ignore=ignore default=die] pam_fic_unlock_totp.so "
              "forward_pass\n");
        PamSystemMfaProfileContent profiles;
        std::string error;
        require(buildDebian13SystemMfaProfiles(profiles, error), "profile generation");
        const auto authBody = [](const std::string &profile) {
            const auto start = profile.find("Auth:\n");
            require(start != std::string::npos, "profile Auth body");
            std::string result;
            std::istringstream input(profile.substr(start + 6));
            std::string line;
            while (std::getline(input, line)) {
                if (line.empty() || (line[0] != '\t' && line[0] != ' '))
                    break;
                result += "auth " + line.substr(line.find_first_not_of(" \t")) + '\n';
            }
            return result;
        };
        write(pam, "common-auth",
              authBody(profiles.before) +
                  "auth [success=1 default=ignore] pam_unix.so nullok try_first_pass\n"
                  "auth requisite pam_deny.so\nauth required pam_permit.so\n" +
                  authBody(profiles.guard) + authBody(profiles.after));
        write(pam, "common-account", "account required pam_permit.so\n");
        write(pam, "common-password", "password required pam_permit.so\n");
        write(pam, "common-session", "session required pam_permit.so\n");
        write(pam, "kde", "@include common-auth\n-auth optional pam_kwallet5.so\n");
        write(pam, "xfce4-screensaver", "@include common-auth\n");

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

void installVerifierBodies(const Fixture& f) {
    for(const char* name:{unlockEnvelopeKde,unlockEnvelopeXfce}) {
        Fixture::write(f.paths.unlockEnvelopes,name,unlockFullEnvelopeBody);
        Fixture::write(f.paths.unlockPasswordEnvelopes,name,unlockPasswordEnvelopeBody);
    }
}

void testRenderAndVerify(const std::filesystem::path& base) {
    Fixture fixture(base);
    installVerifierBodies(fixture);
    const auto& kde = fixture.route(unlockEnvelopeKde);
    const auto rendered = renderUnlockOuterEnvelope(kde, fixture.body(unlockEnvelopeKde),
                                                    fixture.pam);
    require(rendered.ok, "kde envelope render failed: " + rendered.detail);
    require(rendered.body.find("auth [success=ok default=die] pam_fic_unlock_totp.so "
                               "transaction forward_pass") != std::string::npos,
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
    installVerifierBodies(fixture);
    const std::string good =
        "auth [success=ok default=die] pam_fic_unlock_totp.so transaction forward_pass\n"
        "-auth optional pam_kwallet5.so\n";
    require(fixture.verify(unlockEnvelopeKde, good).ok, "sanity: a good body must pass");

    struct Rejected {
        std::string body;
        const char* label;
    };
    const Rejected rejected[] = {
        {"-auth optional pam_kwallet5.so\n", "no proxy at all"},
        {"auth [success=ok default=ignore] pam_fic_unlock_totp.so transaction forward_pass\n"
         "-auth optional pam_kwallet5.so\n",
         "proxy is not fail-closed"},
        {"auth [success=ok default=die] pam_fic_unlock_totp.so transaction\n"
         "-auth optional pam_kwallet5.so\n",
         "interactive proxy on the single-input route"},
        {"auth [success=ok default=die] pam_fic_unlock_totp.so transaction forward_pass\n",
         "the wallet consumer was dropped"},
        {"auth [success=ok default=die] pam_fic_unlock_totp.so transaction forward_pass\n"
         "auth required pam_unix.so\n-auth optional pam_kwallet5.so\n",
         "a second Primary is present"},
        {"auth [success=ok default=die] pam_fic_unlock_totp.so transaction forward_pass\n"
         "@include common-auth\n-auth optional pam_kwallet5.so\n",
         "the shared chain is still included"},
        {"auth [success=ok default=die] pam_fic_unlock_totp.so transaction forward_pass\n"
         "auth [success=ok default=die] pam_fic_unlock_totp.so transaction forward_pass\n"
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
    installVerifierBodies(fixture);
    const std::string good =
        "auth [success=ok default=die] pam_fic_unlock_totp.so transaction forward_pass\n"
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

void testMandatoryGatesAndOwnership(const std::filesystem::path &base) {
    Fixture fixture(base);
    const std::string original = "auth requisite pam_nologin.so\n@include common-auth\n"
                                 "auth required pam_succeed_if.so user != root quiet_success\n"
                                 "-auth optional pam_kwallet5.so\naccount include common-account\n";
    Fixture::write(fixture.pam, "kde", original);
    std::string error;
    bool changes = false;
    require(
        preflightUnlockEnvelopePublication(11, fixture.paths, changes, error, fixture.options) &&
            changes,
        "publication preflight failed: " + error);
    require(publishUnlockEnvelopes(11, fixture.paths, error, fixture.options),
            "publication failed: " + error);
    const auto rendered =
        renderOwnedUnlockOuterEnvelope(fixture.route("kde"), original, fixture.pam, 11);
    require(fixture.body("kde") == rendered.body, "published body mismatch");
    require(rendered.fullBody.find("pam_nologin.so") != std::string::npos &&
                rendered.fullBody.find("user != root") != std::string::npos,
            "mandatory service gates missing");
    require(
        preflightUnlockEnvelopePublication(11, fixture.paths, changes, error, fixture.options) &&
            !changes,
        "idempotent reapply requested mutations");
    require(!publishUnlockEnvelopes(12, fixture.paths, error, fixture.options),
            "foreign owner adopted");
    Fixture::write(fixture.paths.unlockEnvelopes, "kde", rendered.fullBody + "# drift\n");
    require(!releaseUnlockEnvelopes(11, fixture.paths, changes, error, fixture.options),
            "drift overwritten on release");
    require(fixture.body("kde") == rendered.body, "failed preflight mutated outer");
    // Native restart recovery is separate; this fixture represents a legitimate
    // interrupted release with one policy-owned private file already removed.
    std::filesystem::remove(fixture.paths.unlockEnvelopes / "kde");
    require(preflightUnlockEnvelopeRelease(11, fixture.paths, error, fixture.options),
            "partial release admission: " + error);
    require(releaseUnlockEnvelopes(11, fixture.paths, changes, error, fixture.options) && changes,
            "release failed: " + error);
    require(fixture.body("kde") == original, "original service bytes were not restored");
    require(releaseUnlockEnvelopes(11, fixture.paths, changes, error, fixture.options) && !changes,
            "repeat release changed files");
    std::filesystem::remove(fixture.pam / "kde");
    require(publishUnlockEnvelopes(13, fixture.paths, error, fixture.options),
            "optional KDE absence blocked XFCE: " + error);
    require(!std::filesystem::exists(fixture.pam / "kde"), "missing optional service was created");
    require(releaseUnlockEnvelopes(13, fixture.paths, changes, error, fixture.options),
            "XFCE-only release: " + error);
}

void testFailedCompensationRetainsWitness(const std::filesystem::path &base) {
    Fixture fixture(base);
    Fixture::write(fixture.pam, "kde", "auth requisite pam_nologin.so\n" + fixture.body("kde"));
    const auto original = fixture.body("kde");
    const auto target = fixture.paths.unlockPasswordEnvelopes / "kde";
    std::string admission;
    bool differs = false;
    require(
        preflightUnlockEnvelopePublication(31, fixture.paths, differs, admission, fixture.options),
        "compensation fixture preflight: " + admission);
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [&](const std::string &path) { return path != target.string(); });
    std::string error;
    const bool published = publishUnlockEnvelopes(31, fixture.paths, error, fixture.options);
    AtomicFileWriter::setDirectoryFsyncHookForTests({});
    require(!published && error.find("compensation conflict/failure") != std::string::npos,
            "publication/compensation durability faults were not observed: " + error);
    require(fixture.body("kde") != original &&
                fixture.body("kde").find("# FIC unlock system=31") == 0,
            "failed compensation removed the recovery witness");
    bool changed = false;
    require(releaseUnlockEnvelopes(31, fixture.paths, changed, error, fixture.options),
            "retained witness could not recover through normal release: " + error);
    require(fixture.body("kde") == original, "recovery did not restore original bytes");
}

void testReleaseRequiresPrivateProofAndDurability(const std::filesystem::path &base) {
    Fixture fixture(base);
    Fixture::write(fixture.pam, "kde", "auth requisite pam_nologin.so\n" + fixture.body("kde"));
    const auto original = fixture.body("kde");
    std::string error;
    bool changed = false;
    require(publishUnlockEnvelopes(41, fixture.paths, error, fixture.options), error);
    const auto witness = fixture.body("kde");
    std::filesystem::remove(fixture.pam / "kde");
    require(!releaseUnlockEnvelopes(41, fixture.paths, changed, error, fixture.options) && !changed,
            "missing outer hid generated private resources");
    Fixture::write(fixture.pam, "kde", original);
    require(!releaseUnlockEnvelopes(41, fixture.paths, changed, error, fixture.options) && !changed,
            "unmanaged outer hid generated private resources");
    Fixture::write(fixture.pam, "kde", witness);
    // A previous replacement may be visible without durable directory publication.
    std::filesystem::remove(fixture.paths.unlockEnvelopes / "kde");
    AtomicFileWriter::setDirectoryFsyncHookForTests([&](const std::string &path) {
        return path != (fixture.paths.unlockEnvelopes / "kde").string();
    });
    const bool released =
        releaseUnlockEnvelopes(41, fixture.paths, changed, error, fixture.options);
    AtomicFileWriter::setDirectoryFsyncHookForTests({});
    require(!released && fixture.body("kde") == witness,
            "private durability failure lost the recovery witness");
    require(releaseUnlockEnvelopes(41, fixture.paths, changed, error, fixture.options), error);
    require(fixture.body("kde") == original, "durable retry failed to restore outer");
    require(releaseUnlockEnvelopes(41, fixture.paths, changed, error, fixture.options) && !changed,
            "durable repeated release changed resources");
}

void testVendorKdeOverride(const std::filesystem::path &base) {
    Fixture fixture(base);
    std::filesystem::remove(fixture.pam / "kde");
    fixture.paths.vendorPamServices = fixture.root / "vendor-pam";
    std::filesystem::create_directory(fixture.paths.vendorPamServices);
    ::chmod(fixture.paths.vendorPamServices.c_str(), 0700);
    const std::string vendor =
        "auth requisite pam_nologin.so\n"
        "auth required pam_succeed_if.so user != root quiet_success\n@include common-auth\n"
        "auth optional pam_kwallet5.so\n@include common-account\n@include common-session\n";
    Fixture::write(fixture.paths.vendorPamServices, "kde", vendor);
    std::string error;
    bool changes = false;
    require(publishUnlockEnvelopes(21, fixture.paths, error, fixture.options),
            "vendor publication: " + error);
    std::uint64_t owner = 0;
    std::string original;
    bool created = false;
    const auto body = fixture.body("kde");
    require(inspectOwnedUnlockOuterEnvelope(fixture.route("kde"), body, fixture.pam, owner,
                                            original, error, &created) &&
                created && owner == 21 && original == vendor,
            "exclusive creation provenance missing");
    require(releaseUnlockEnvelopes(21, fixture.paths, changes, error, fixture.options) && changes,
            "created override release: " + error);
    require(!std::filesystem::exists(fixture.pam / "kde"),
            "created override was restored as a foreign file instead of removed");
    require(publishUnlockEnvelopes(22, fixture.paths, error, fixture.options),
            "second override publication: " + error);
    bool fail = true;
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [&](const std::string &path) { return !fail || path != (fixture.pam / "kde").string(); });
    require(!releaseUnlockEnvelopes(22, fixture.paths, changes, error, fixture.options),
            "unlink without durability claimed release");
    AtomicFileWriter::setDirectoryFsyncHookForTests({});
    fail = false;
    require(!std::filesystem::exists(fixture.pam / "kde"),
            "failed durability test did not reach actual unlink");
    require(releaseUnlockEnvelopes(22, fixture.paths, changes, error, fixture.options),
            "durable absence retry: " + error);
    require(publishUnlockEnvelopes(23, fixture.paths, error, fixture.options),
            "third override publication: " + error);
    std::filesystem::remove(fixture.paths.vendorPamServices / "kde");
    require(
        preflightUnlockEnvelopePublication(23, fixture.paths, changes, error, fixture.options) &&
            changes,
        "removed KDE was not reconciled: " + error);
    require(publishUnlockEnvelopes(23, fixture.paths, error, fixture.options),
            "KDE removal reconciliation: " + error);
    require(!std::filesystem::exists(fixture.pam / "kde"),
            "uninstalled KDE retained a synthetic override");
    require(releaseUnlockEnvelopes(23, fixture.paths, changes, error, fixture.options),
            "final release: " + error);
    // Race a real foreign file into the previously absent target. Exclusive
    // creation must preserve it and cannot claim creation ownership.
    Fixture::write(fixture.paths.vendorPamServices, "kde", vendor);
    AtomicFileWriter::setPreInstallHookForTests([&](const std::string &path) {
        if (path == (fixture.pam / "kde").string())
            Fixture::write(fixture.pam, "kde", "# foreign concurrent file\n");
    });
    require(!publishUnlockEnvelopes(24, fixture.paths, error, fixture.options),
            "concurrent foreign target overwritten");
    AtomicFileWriter::setPreInstallHookForTests({});
    require(fixture.body("kde") == "# foreign concurrent file\n",
            "exclusive creation did not preserve the foreign file");
}

void testRootDm(const std::filesystem::path& base) {
    Fixture f(base);
    Fixture::write(f.pam,"common-session","session required pam_unix.so\nsession optional pam_systemd.so\n");
    const std::string original="auth requisite pam_nologin.so\nauth required pam_succeed_if.so user != root quiet_success\n@include common-auth\nauth optional pam_gnome_keyring.so\n@include common-account\n@include common-session\nsession required pam_env.so\n@include common-password\n";
    for(const auto* name:{"sddm","lightdm","gdm-password"}) {
        Fixture::write(f.pam,name,original);
        const auto rendered=renderOwnedUnlockOuterEnvelope(f.route(name),original,f.pam,67);
        require(rendered.ok,"root DM rendering: "+rendered.detail);
        require(rendered.body.find("@include common-auth")!=std::string::npos,"lost live Primary");
        require(rendered.body.find("role=session")>rendered.body.find("@include common-session"),"pre-systemd hook");
        const auto proof=f.verify(name,rendered.body);
        require(proof.ok,"root graph proof: "+proof.detail);
        auto drift=rendered.body;drift.erase(drift.find("auth required pam_fic_mfa_session.so role=auth-tail"));
        require(!f.verify(name,drift).ok,"root tail removal accepted");
    }
    std::string error;bool changed=false;
    require(publishUnlockEnvelopes(67,f.paths,error,f.options),"root publication: "+error);
    require(releaseUnlockEnvelopes(67,f.paths,changed,error,f.options),"root release: "+error);
    require(f.body("lightdm")==original,"root original not restored");
    const auto canonical=f.body("common-auth");
    const auto replace=[](std::string& value,const std::string& from,const std::string& to) {
        const auto at=value.find(from);require(at!=std::string::npos,"matrix replacement missing");
        value.replace(at,from.size(),to);
    };
    for(bool sssd:{false,true})for(const auto* strategy:{"none","required","requisite"}) {
        auto common=canonical;
        if(sssd)replace(common,"[success=1 default=ignore] pam_unix.so nullok try_first_pass\n",
            "[success=2 default=ignore] pam_unix.so nullok try_first_pass\n"
            "auth [success=1 auth_err=ignore user_unknown=ignore default=die] pam_sss.so use_first_pass\n");
        if(std::string(strategy)!="none") {
            replace(common,sssd?"[success=2 default=ignore] pam_unix.so":"[success=1 default=ignore] pam_unix.so",
                sssd?"[success=3 default=ignore] pam_unix.so":"[success=2 default=ignore] pam_unix.so");
            if(sssd)replace(common,"[success=1 auth_err=ignore","[success=2 auth_err=ignore");
            replace(common,"auth requisite pam_deny.so\n","auth [default=die] pam_faillock.so authfail local_users_only\nauth requisite pam_deny.so\n");
            common="auth "+std::string(strategy)+" pam_faillock.so preauth local_users_only\n"+common;
        }
        Fixture::write(f.pam,"common-auth",common);
        for(const auto* name:{"sddm","lightdm","gdm-password"}) {
            require(proveUnlockEnvelopeGraphs(f.route(name),original,f.pam,error),
                std::string("root UNIX/SSSD/faillock proof ")+name+"/"+strategy+": "+error);
        }
        auto unsafe=common;replace(unsafe,"[success=ok default=die] pam_google_authenticator.so",
            "[success=ok default=ignore] pam_google_authenticator.so");
        Fixture::write(f.pam,"common-auth",unsafe);
        require(!proveUnlockEnvelopeGraphs(f.route("gdm-password"),original,f.pam,error),"weak FULL OTP accepted");
    }
    Fixture::write(f.pam,"common-auth",canonical);
    Fixture::write(f.pam,"common-session","session required pam_unix.so\n");
    require(!renderUnlockOuterEnvelope(f.route("gdm-password"),original,f.pam).ok,"missing systemd accepted");
    for(const auto* unsafe:{"session sufficient pam_permit.so\nsession optional pam_systemd.so\n",
        "session [default=1] pam_permit.so\nsession optional pam_systemd.so\n",
        "session optional pam_exec.so /bin/true\nsession optional pam_systemd.so\n"}) {
        Fixture::write(f.pam,"common-session",unsafe);
        require(!renderUnlockOuterEnvelope(f.route("gdm-password"),original,f.pam).ok,"unproved session path accepted");
    }
    Fixture::write(f.pam,"common-session","session [default=1] pam_permit.so\nsession requisite pam_deny.so\nsession required pam_permit.so\nsession optional pam_systemd.so\n");
    require(renderUnlockOuterEnvelope(f.route("gdm-password"),original,f.pam).ok,"stock session priming refused");
    Fixture::write(f.pam,"common-session","session optional pam_systemd.so\nsession optional pam_systemd.so\n");
    require(!renderUnlockOuterEnvelope(f.route("gdm-password"),original,f.pam).ok,"duplicate systemd accepted");
    Fixture::write(f.pam,"common-session","session optional pam_systemd.so\nauth sufficient pam_permit.so\n");
    require(!renderUnlockOuterEnvelope(f.route("gdm-password"),original,f.pam).ok,"auth bypass in session include accepted");
}

} // namespace

int main() {
    char pattern[] = "/tmp/fic-unlock-envelope-renderer-XXXXXX";
    const char* created = ::mkdtemp(pattern);
    require(created != nullptr, "mkdtemp failed");
    const std::filesystem::path base(created);
    try {
        testRootDm(base / "root");
        testRenderAndVerify(base / "render");
        testVerifierRejectsUnsafeEnvelopes(base / "reject");
        testVerifierRejectsUnapprovedPrivateEnvelopes(base / "private");
        testMandatoryGatesAndOwnership(base / "publication");
        testVendorKdeOverride(base / "vendor");
        testFailedCompensationRetainsWitness(base / "compensation");
        testReleaseRequiresPrivateProofAndDurability(base / "release-proof");
    } catch (const std::exception& failure) {
        std::cerr << "PamUnlockEnvelopeRendererTests failed: " << failure.what() << '\n';
        std::filesystem::remove_all(base);
        return 1;
    }
    std::filesystem::remove_all(base);
    std::cout << "PamUnlockEnvelopeRendererTests passed\n";
    return 0;
}
