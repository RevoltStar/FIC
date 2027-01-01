#include "modules/identity_access/pam/MfaIdentitySources.h"
#include "SshIdentityScope.h"
#include "modules/identity_access/sssd/SssdConfiguration.h"
#include "platform/PlatformProfile.h"
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>
#include <fic/core/process/VerifiedProcessExecutor.h>
#include <algorithm>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <linux/magic.h>
#include <sys/vfs.h>
#include <linux/memfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <array>
#include <cerrno>
#include <charconv>
#include <pwd.h>
#include <map>
#include <set>
#include <openssl/crypto.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2 {
namespace {
bool name(std::string_view s) {
    return !s.empty() && s.size() <= 127 && s.find_first_not_of(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == s.npos;
}
std::optional<std::uint32_t> id(std::string_view s) {
    if (s.empty() || (s.size() > 1 && s.front() == '0')) return {};
    std::uint32_t v{};
    const auto result = std::from_chars(s.data(),s.data()+s.size(),v);
    if (result.ec != std::errc{} || result.ptr != s.data()+s.size() || v == UINT32_MAX) return {};
    return v;
}
std::optional<std::string> trusted(const char* path, std::size_t limit) {
    fic::core::SecureStateFileExpectation e;
    e.owner = 0; e.parentOwner = 0; e.forbiddenMode = 0022; e.requireSingleLink = true;
    auto input = fic::core::readSecureFileBounded(path,e,limit);
    if (input.status != fic::core::SecureStateReadStatus::Proven) return {};
    return std::move(input.content);
}
struct Range {
    std::string realm;
    std::uint32_t low, high;
    bool contains(std::uint32_t n) const { return n >= low && n <= high; }
};
std::optional<Range> configuredRange(bool admission) {
    using namespace fic::identity::sssd;
    static const bool ubuntu = fic::platform::makeBuildPlatformProfile().pam.experimentalSystemMfaLocal;
    auto options = SssdConfigurationOptions::forMfaPasswordRoute(ubuntu);
    if (!options) return {};
    SssdConfiguration config(std::move(*options));
    std::string error;
    SssdConfiguration::EffectiveValues values;
    if (!config.readEffectiveValues(values,error)) return {};
    const auto read = [&](const std::string& group, const char* setting) -> std::optional<std::string> {
        const auto found = values.find({group,setting});
        if (found == values.end()) return {};
        return found->second;
    };
    const auto realm = read("sssd","domains");
    if (!realm || !name(*realm)) return {};
    const auto section = "domain/" + *realm;
    const auto equals = [&](const std::string& group,const char* setting,const char* expected) {
        return read(group,setting).value_or("") == expected;
    };
    const auto locked = [&](const std::string& group) {
        const auto out = read(group,"pwfield");
        return !out || *out == "*";
    };
    const auto low = read(section,"min_id"), high = read(section,"max_id");
    if (!low || !high) return {};
    if (admission && ((!equals(section,"domain_type","") && !equals(section,"domain_type","posix")) ||
        !equals("sssd","default_domain_suffix","") || !equals("sssd","domain_resolution_order","") ||
        !equals("sssd","full_name_format","") || !equals("sssd","re_expression","") ||
        !equals("pam","pam_app_services","") || !equals("pam","pam_cert_auth","false") ||
        !equals("pam","pam_passkey_auth","false") || !equals(section,"id_provider","ldap") ||
        !equals(section,"auth_provider","ldap") || !equals(section,"subdomains_provider","none") ||
        !equals(section,"use_fully_qualified_names","true") || !equals(section,"ldap_id_mapping","false") ||
        !equals(section,"full_name_format","") || !equals(section,"re_expression","") ||
        !equals(section,"cache_credentials","false") || !equals(section,"cached_auth_timeout","0") ||
        !equals(section,"ldap_id_use_start_tls","true") || !equals(section,"ldap_tls_reqcert","demand") ||
        !equals(section,"ldap_auth_disable_tls_never_use_in_production","") ||
        !locked("nss") || !locked(section)))
        return {};
    const auto a = id(*low), b = id(*high);
    if (!a || !b || !*a || *a > *b) return {};
    return Range{*realm,*a,*b};
}
std::optional<std::string> configWitness() {
    namespace fs = std::filesystem;
    constexpr char path[] = "/etc/sssd/conf.d";
    const auto main = trusted("/etc/sssd/sssd.conf",1024*1024);
    if (!main) return {};
    auto witness = fic::core::ContentDigest::sha256Hex(*main);
    if (witness.empty()) return {};
    std::error_code error;
    const auto metadata = fs::symlink_status(path,error);
    if (error == std::errc::no_such_file_or_directory || metadata.type() == fs::file_type::not_found)
        return witness;
    if (error || !fs::is_directory(metadata)) return {};
    std::string detail;
    const int dir = fic::core::openRootControlledDirectory(path,detail);
    if (dir < 0) return {};
    close(dir);
    std::map<std::string,std::string> snippets;
    unsigned entries = 0;
    for (fs::directory_iterator it(path,error), end; !error && it != end; it.increment(error)) {
        if (++entries > 256) return {};
        const auto file = it->path().filename().string();
        // Any unmanaged non-conf artifacts are left alone, and do not enter
        // the SSSD effective configuration; its reader rejects unsafe inputs.
        if (file.empty() || file.front() == '.' || file.size() < 5 || file.compare(file.size()-5,5,".conf") != 0) continue;
        const auto source = trusted(it->path().c_str(),1024*1024);
        if (!source) return {};
        const auto digest = fic::core::ContentDigest::sha256Hex(*source);
        if (digest.empty()) return {};
        snippets.emplace(file,digest);
    }
    if (error) return {};
    for (const auto& [file,digest] : snippets)
        witness += std::to_string(file.size()) + ":" + file + digest;
    return fic::core::ContentDigest::sha256Hex(witness);
}
struct Fd {
    int n;
    explicit Fd(int fd) : n(fd) {}
    ~Fd() { if (n >= 0) close(n); }
    Fd(const Fd&) = delete;
};

bool trustedSssdDirectory(int fd, uid_t uid, gid_t gid) {
    struct stat status{};
    if (fd < 0 || fstat(fd, &status) || !S_ISDIR(status.st_mode) ||
        (status.st_uid != 0 && status.st_uid != uid) || (status.st_mode & 0002) ||
        ((status.st_mode & 0020) && status.st_gid != gid)) return false;
    for (const char* attribute : {"system.posix_acl_access", "system.posix_acl_default"}) {
        if (fgetxattr(fd, attribute, nullptr, 0) >= 0 ||
            (errno != ENODATA && errno != EOPNOTSUPP)) return false;
    }
    return true;
}

std::optional<std::string> readDb(int fd,bool memory = false) {
    struct stat info{};
    if (fstat(fd,&info) || !S_ISREG(info.st_mode) || info.st_size <= 0 ||
        info.st_size > 16*1024*1024 || info.st_nlink != (!memory ? 1u : 0u) || (info.st_mode & 0077))
        return {};
    std::string bytes(static_cast<std::size_t>(info.st_size),'\0');
    for (std::size_t pos = 0; pos < bytes.size();) {
        const auto n = pread(fd,bytes.data()+pos,bytes.size()-pos,pos);
        if (n <= 0) return {};
        pos += n;
    }
    return bytes;
}

std::optional<std::string> processStart(const std::string& proc) {
    std::ifstream in(proc + "/stat");
    std::string row;
    if (!std::getline(in,row) || row.size() > 8192) return {};
    const auto comm = row.rfind(')');
    if (comm == row.npos || comm + 2 >= row.size()) return {};
    std::istringstream fields(row.substr(comm+2));
    std::string token;
    // The suffix starts at Linux procfs field 3 (state); field 22 is starttime.
    for (unsigned field=3; field<=22; ++field)
        if (!(fields >> token)) return {};
    if (token.empty() || token.find_first_not_of("0123456789") != token.npos) return {};
    return token;
}

std::optional<std::string> proveRuntime(const Range& range) {
    constexpr char socketPath[] = "/var/lib/sss/pipes/nss";
    constexpr char dbPath[] = "/var/lib/sss/db/config.ldb";
    struct statfs procfs{};
    if (statfs("/proc",&procfs) || procfs.f_type != PROC_SUPER_MAGIC) return {};
    std::string error;
    uid_t serviceUid = 0;
    gid_t serviceGid = 0;
    const bool ubuntu = fic::platform::makeBuildPlatformProfile().pam.experimentalSystemMfaLocal;
    if (ubuntu) {
        passwd entry{}, *found = nullptr;
        std::array<char,16384> bytes{};
        if (getpwnam_r("sssd", &entry, bytes.data(), bytes.size(), &found) || !found ||
            !entry.pw_uid || !entry.pw_gid || std::string_view(entry.pw_name) != "sssd") return {};
        serviceUid = entry.pw_uid;
        serviceGid = entry.pw_gid;
    }
    constexpr int dirFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    const Fd parent(ubuntu ? fic::core::openRootControlledDirectory("/var/lib",error) : -1);
    const Fd native(ubuntu && parent.n >= 0 ? openat(parent.n,"sss",dirFlags) : -1);
    if (ubuntu && !trustedSssdDirectory(native.n,serviceUid,serviceGid)) return {};
    const Fd pipes(ubuntu ? openat(native.n,"pipes",dirFlags) :
        fic::core::openRootControlledDirectory("/var/lib/sss/pipes",error));
    const Fd database(ubuntu ? openat(native.n,"db",dirFlags) :
        fic::core::openRootControlledDirectory("/var/lib/sss/db",error));
    if (ubuntu && (!trustedSssdDirectory(pipes.n,serviceUid,serviceGid) ||
                   !trustedSssdDirectory(database.n,serviceUid,serviceGid))) return {};
    const Fd workers(fic::core::openRootControlledDirectory("/usr/libexec/sssd",error));
    struct stat listener{};
    if (pipes.n < 0 || database.n < 0 || workers.n < 0 ||
        fstatat(pipes.n,"nss",&listener,AT_SYMLINK_NOFOLLOW) ||
        !S_ISSOCK(listener.st_mode) || listener.st_uid != serviceUid || listener.st_gid != serviceGid) return {};
    const Fd connection(socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0));
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path,socketPath,sizeof(socketPath));
    if (connection.n < 0 ||
        connect(connection.n,reinterpret_cast<sockaddr*>(&address),sizeof(address))) return {};
    ucred peer{};
    socklen_t size = sizeof(peer);
    if (getsockopt(connection.n,SOL_SOCKET,SO_PEERCRED,&peer,&size) ||
        size != sizeof(peer) || peer.pid <= 1 || peer.uid != serviceUid || peer.gid != serviceGid) return {};
    const auto proc = "/proc/" + std::to_string(peer.pid);
    const Fd pidfd(static_cast<int>(syscall(SYS_pidfd_open,peer.pid,0)));
    if (pidfd.n < 0) return {};
    const auto start = processStart(proc);
    struct stat exe{}, db{};
    if (!start || fstatat(workers.n,"sssd_nss",&exe,AT_SYMLINK_NOFOLLOW) ||
        !S_ISREG(exe.st_mode) || exe.st_uid || exe.st_gid || (exe.st_mode & 0022)) return {};
    const Fd file(openat(database.n,"config.ldb",O_RDONLY|O_NOFOLLOW|O_NOCTTY|O_CLOEXEC|O_NONBLOCK));
    if (file.n < 0 || fstat(file.n,&db) || db.st_uid != serviceUid || db.st_gid != serviceGid) return {};
    const auto pinned = [&] {
        struct stat current{}, running{}, bound{};
        if (syscall(SYS_pidfd_send_signal,pidfd.n,0,nullptr,0) || processStart(proc) != start ||
            stat((proc+"/exe").c_str(),&running) ||
            exe.st_dev != running.st_dev || exe.st_ino != running.st_ino ||
            lstat(socketPath,&bound) || bound.st_dev != listener.st_dev || bound.st_ino != listener.st_ino ||
            lstat(dbPath,&current) || current.st_dev != db.st_dev || current.st_ino != db.st_ino)
            return false;
        std::error_code error;
        unsigned count = 0;
        for (std::filesystem::directory_iterator it(proc+"/fd",error), end;
             !error && it != end; it.increment(error)) {
            if (++count > 4096) return false;
            if (std::filesystem::read_symlink(it->path(),error) != dbPath) {
                error.clear();
                continue;
            }
            struct stat descriptor{};
            if (!stat(it->path().c_str(),&descriptor) && descriptor.st_dev == db.st_dev &&
                descriptor.st_ino == db.st_ino) return true;
        }
        return false;
    };
    if (!pinned()) return {};
    const auto snapshot = readDb(file.n);
    if (!snapshot) return {};
    const Fd copy(static_cast<int>(syscall(SYS_memfd_create,"fic-ssh-confdb-query",
                                            MFD_CLOEXEC|MFD_ALLOW_SEALING)));
    if (copy.n < 0 || fchmod(copy.n,0600)) return {};
    for (std::size_t pos = 0; pos < snapshot->size();) {
        const auto n = write(copy.n,snapshot->data()+pos,snapshot->size()-pos);
        if (n <= 0) return {};
        pos += n;
    }
    if (fcntl(copy.n,F_ADD_SEALS,F_SEAL_GROW|F_SEAL_SHRINK)) return {};
    const auto copyPath = "/proc/" + std::to_string(getpid()) + "/fd/" + std::to_string(copy.n);
    ProcessOptions options;
    options.timeout = std::chrono::milliseconds{700};
    options.clearEnvironment = true;
    options.environment = {{"LANG","C"},{"LC_ALL","C"},{"PATH","/usr/sbin:/usr/bin:/sbin:/bin"}};
    options.maxOutputBytes = 32768;
    const auto query = VerifiedProcessExecutor::execute("/usr/bin/ldbsearch",
        {"-H",copyPath,"-b","cn=config","-s","sub","(cn=*)","cn","domains","enabled","domain_resolution_order",
         "default_domain_suffix","full_name_format","re_expression","pam_app_services","pam_cert_auth",
         "pam_passkey_auth","domain_type","id_provider","auth_provider","subdomains_provider","use_fully_qualified_names",
         "ldap_id_mapping","cache_credentials","cached_auth_timeout","ldap_id_use_start_tls",
         "ldap_tls_reqcert","ldap_auth_disable_tls_never_use_in_production","pwfield","min_id","max_id"},
        options);
    if (!query.success() || readDb(copy.n,true) != snapshot || !pinned() || readDb(file.n) != snapshot)
        return {};
    // Explicit narrow LDIF grammar. Base64/continuation/duplicate values are
    // out of scope, rather than being interpreted as missing attributes.
    std::map<std::string,std::map<std::string,std::string>> records;
    std::istringstream output(query.standardOutput);
    std::string dn;
    for (std::string line; std::getline(output,line);) {
        if (line.empty()) { dn.clear(); continue; }
        if (line.front() == '#') continue;
        if (line.front() == ' ' || line.find("::") != line.npos) return {};
        const auto colon = line.find(": ");
        if (colon == line.npos) return {};
        const auto key = line.substr(0,colon), value = line.substr(colon+2);
        if (key == "dn") {
            dn = value;
            if (!records.emplace(dn,std::map<std::string,std::string>{}).second) return {};
        } else if (dn.empty() || !records.at(dn).emplace(key,value).second) return {};
    }
    const auto domain = "cn=" + range.realm + ",cn=domain,cn=config";
    const auto equals = [&](const std::string& entry,const char* key,const std::string& expected) {
        const auto r = records.find(entry);
        if (r == records.end()) return expected.empty();
        const auto a = r->second.find(key);
        return a == r->second.end() ? expected.empty() : a->second == expected;
    };
    const auto locked = [&](const std::string& entry) {
        return equals(entry,"pwfield","") || equals(entry,"pwfield","*");
    };
    constexpr std::string_view domainSuffix = ",cn=domain,cn=config";
    for (const auto& [entry,attrs] : records) {
        (void)attrs;
        if (entry == domain || entry.size() <= domainSuffix.size() ||
            std::string_view(entry).substr(entry.size()-domainSuffix.size()) != domainSuffix)
            continue;
        if (!equals(entry,"enabled","false")) return {};
    }
    if ((!equals(domain,"enabled","") && !equals(domain,"enabled","true")) ||
        (!equals(domain,"domain_type","") && !equals(domain,"domain_type","posix"))) return {};
    const std::string monitor = "cn=sssd,cn=config", pam = "cn=pam,cn=config", nss = "cn=nss,cn=config";
    if (!equals(monitor,"domains",range.realm) || !equals(monitor,"domain_resolution_order","") ||
        !equals(monitor,"default_domain_suffix","") || !equals(monitor,"full_name_format","") ||
        !equals(monitor,"re_expression","") || !equals(pam,"pam_app_services","") ||
        !equals(pam,"pam_cert_auth","false") || !equals(pam,"pam_passkey_auth","false") ||
        !equals(domain,"id_provider","ldap") || !equals(domain,"auth_provider","ldap") ||
        !equals(domain,"subdomains_provider","none") || !equals(domain,"use_fully_qualified_names","true") ||
        !equals(domain,"ldap_id_mapping","false") || !equals(domain,"full_name_format","") ||
        !equals(domain,"re_expression","") || !equals(domain,"cache_credentials","false") ||
        !equals(domain,"cached_auth_timeout","0") || !equals(domain,"ldap_id_use_start_tls","true") ||
        !equals(domain,"ldap_tls_reqcert","demand") ||
        !equals(domain,"ldap_auth_disable_tls_never_use_in_production","") || !locked(domain) || !locked(nss) ||
        !equals(domain,"min_id",std::to_string(range.low)) ||
        !equals(domain,"max_id",std::to_string(range.high))) return {};
    return fic::core::ContentDigest::sha256Hex(
        std::to_string(peer.pid) + ":" + *start + ":" + std::to_string(db.st_dev) + ":" +
        std::to_string(db.st_ino) + ":" + query.standardOutput);
}

std::optional<std::string> shadowNamespace() {
    auto bytes = trusted("/etc/shadow",4*1024*1024);
    if (!bytes || bytes->empty()) return {};
    struct Cleanse {
        std::string& data;
        ~Cleanse() { OPENSSL_cleanse(data.data(),data.size()); }
    } cleanup{*bytes};
    std::string_view remaining = *bytes;
    std::set<std::string> users;
    while (!remaining.empty()) {
        const auto end = remaining.find('\n');
        const auto row = remaining.substr(0,end);
        const auto first = row.find(':');
        const auto user = row.substr(0,first);
        if (!name(user) || first == row.npos ||
            std::count(row.begin(),row.end(),':') != 8 || row.find('\0') != row.npos ||
            !users.emplace(user).second) return {};
        if (end == remaining.npos) break;
        remaining.remove_prefix(end+1);
    }
    std::string inventory;
    for (const auto& user : users) inventory += user + "\n";
    return fic::core::ContentDigest::sha256Hex(inventory);
}
struct Input {
    std::optional<Range> range;
    std::string witness;
};
// nscd can answer before the proven files/sss dispatch. The supported
// mixed profile excludes its socket, including socket activation.
bool noPasswdCache() {
    struct stat state{};
    return lstat("/run/nscd/socket",&state) != 0 && errno == ENOENT &&
           lstat("/var/run/nscd/socket",&state) != 0 && errno == ENOENT;
}

std::optional<Input> input() {
    auto nss = trusted("/etc/nsswitch.conf",65536);
    if (!nss) return {};
    std::string detail;
    const auto sources = mfaIdentitySources(*nss, detail);
    if (!sources) return {};
    if (!sources->mixed) return Input{std::nullopt, sources->systemdPasswd || sources->systemdShadow
        ? "files-systemd" : "files"};
    if (!noPasswdCache()) return {};
    const auto range = configuredRange(false);
    if (!range) return {};
    return Input{range,range->realm + ":" + std::to_string(range->low) +
        ":" + std::to_string(range->high)};
}

bool localNamespaceDisjoint(const Range& range, const std::string& passwd) {
    if (passwd.empty()) return false;
    std::istringstream users(passwd);
    for (std::string row; std::getline(users,row);) {
        const auto first = row.find(':');
        if (first == row.npos || !name(std::string_view(row).substr(0,first)) ||
            std::count(row.begin(),row.end(),':') != 6 || row.find('\0') != row.npos) return false;
        const auto start = row.find(':',first+1)+1;
        const auto uid = id(std::string_view(row).substr(start,row.find(':',start)-start));
        if (!uid || range.contains(*uid)) return false;
    }
    return true;
}
bool exact(const passwd* found,const Subject& subject,bool domain) {
    return found && found->pw_uid == subject.uid && found->pw_name && subject.name == found->pw_name &&
        (!domain || (found->pw_passwd && std::string_view(found->pw_passwd) == "*"));
}
bool matching(const Subject& subject,bool domain) {
    std::array<char,16384> bytes{};
    passwd row{}, *found = nullptr;
    if (getpwnam_r(subject.name.c_str(),&row,bytes.data(),bytes.size(),&found) ||
        !exact(found,subject,domain)) return false;
    found = nullptr;
    return !getpwuid_r(subject.uid,&row,bytes.data(),bytes.size(),&found) &&
        exact(found,subject,domain);
}
}
std::string sshMixedIdentityProfile() {
    const auto policy = input();
    return policy && policy->range ? fic::core::ContentDigest::sha256Hex(policy->witness) : std::string{};
}

std::string proveSshMixedIdentityConfiguration() {
    const auto before = input();
    if (!before || !before->range) return {};
    const auto initialConfig = configWitness();
    const auto passwd = trusted("/etc/passwd",4*1024*1024);
    const auto shadow = shadowNamespace();
    const auto range = configuredRange(true);
    if (!initialConfig || !passwd || !shadow || !range ||
        before->range->realm != range->realm ||
        before->range->low != range->low || before->range->high != range->high ||
        !localNamespaceDisjoint(*range,*passwd) || !proveRuntime(*range)) return {};
    const auto after = input();
    if (!after || before->witness != after->witness || configWitness() != initialConfig ||
        trusted("/etc/passwd",4*1024*1024) != passwd || shadowNamespace() != shadow) return {};
    return fic::core::ContentDigest::sha256Hex(before->witness);
}

// Callers in the PAM worker prove the joint SSH/System publication first.
// Its verified SSH reference covers NSS, passwd and the effective SSSD
// inputs. Runtime classification has no dependency on the responder for Local.
SshScopeEvidence classifySshIdentity(const Subject& subject,const MfaSubjectStore& store) {
    const auto policy = input();
    if (!policy) return {};
    auto scope = SshIdentityScope::Unproven;
    const auto at = subject.name.find('@');
    if (policy->range && at != std::string::npos) {
        const auto& range = *policy->range;
        const auto identity = std::string_view(subject.name);
        if (name(identity.substr(0,at)) && identity.substr(at+1) == range.realm &&
            range.contains(subject.uid) && matching(subject,true))
            scope = SshIdentityScope::Domain;
    } else if (!policy->range || !policy->range->contains(subject.uid)) {
        const auto subjectFromFiles = store.resolve(subject.name);
        if (subjectFromFiles && subjectFromFiles->uid == subject.uid && matching(subject,false))
            scope = SshIdentityScope::Local;
    }
    if (scope == SshIdentityScope::Unproven) return {};
    return {scope,fic::core::ContentDigest::sha256Hex(policy->witness + ":" +
        std::to_string(subject.uid) + ":" + subject.name)};
}
}
