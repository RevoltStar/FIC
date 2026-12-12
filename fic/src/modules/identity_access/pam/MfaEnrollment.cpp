#include "MfaEnrollment.h"
#include "PamMfaCredential.h"
#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>
#include <fic/core/integrity/ContentDigest.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <unistd.h>
#include <chrono>
#include <ctime>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

namespace fic::identity::pam {
namespace {
using namespace fic::core;
using json = nlohmann::json;
using Clock = std::chrono::steady_clock;
namespace fs = std::filesystem;
void check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}
bool validName(const std::string& name) {
    return !name.empty() && name.size()<=128 && name!="." && name!=".." &&
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-$")==std::string::npos;
}
void privateDirectory(const fs::path& path, bool create) {
    std::string error;
    int parent=openRootControlledDirectory(path.parent_path(),error);
    check(parent>=0,"Untrusted TOTP parent");
    const bool created=create && mkdirat(parent,path.filename().c_str(),0700)==0;
    bool ok=!created || fsync(parent)==0;
    close(parent);
    int fd=openRootControlledDirectory(path,error);
    struct stat s{};
    ok=ok && fd>=0 && fstat(fd,&s)==0 && s.st_uid==0 && (s.st_mode&07777)==0700;
    if(fd>=0) close(fd);
    check(ok,"TOTP directory must be root-private (0700)");
}
SecureStateReadResult readPrivate(const fs::path& path) {
    SecureStateFileExpectation e;
    e.owner=0; e.parentOwner=0; e.exactParentMode=0700; e.exactMode=0600; e.requireSingleLink=true;
    auto r=readSecureFileBounded(path,e,1024);
    check(r.status!=SecureStateReadStatus::Unprovable,"TOTP file trust unproven");
    return r;
}
AtomicWriteOptions writer() {
    AtomicWriteOptions o;
    o.createIfMissing=true; o.rejectSymlink=true; o.fileMode=0600; o.fileOwner=0; o.fileGroup=0;
    o.metadataPolicy=FileMetadataPolicy::EnforceProvided;
    return o;
}
std::string witness(const AtomicTargetState& s) {
    auto digest=ContentDigest::sha256Hex(s.content);
    check(!digest.empty(),"TOTP ownership digest failed");
    return std::to_string(s.identity.device)+":"+std::to_string(s.identity.inode)+":"+digest;
}
struct Record {
    SecureStateReadResult file, receipt;
    bool owned=false;
    bool present() const { return file.status==SecureStateReadStatus::Proven; }
    std::string version() const { return present()?witness(file.targetState):""; }
};
Record load(const fs::path& file,const fs::path& receipt) {
    Record r{readPrivate(file),readPrivate(receipt)};
    if(r.present()) {
        std::istringstream lines(r.receipt.content);
        for(std::string line;std::getline(lines,line);)
            if(line==r.version()) r.owned=true;
    }
    return r;
}
struct Inventory {
    std::set<std::string> locals, names, confirmed;
    std::map<std::string,std::string> states;
    unsigned files=0;
};
Inventory inventory(const fs::path& store,const fs::path& receipts,const fs::path& passwd,bool create) {
    privateDirectory(store,create);
    privateDirectory(receipts,create);
    Inventory out;
    AtomicTargetState source;
    check(AtomicFileWriter::captureTargetState(passwd,source) && source.owner==0 &&
          !(source.mode&0022) && !source.content.empty(),"Local account source unproven");
    std::istringstream input(source.content);
    for(std::string line;std::getline(input,line);) {
        auto sep=line.find(':');
        check(sep!=std::string::npos && std::count(line.begin(),line.end(),':')==6,"Malformed local account source");
        auto name=line.substr(0,sep);
        if(!validName(name)) continue;
        check(out.locals.insert(name).second,"Ambiguous local account");
        out.states[name]="absent";
    }
    out.names=out.locals;
    for(const auto& item:fs::directory_iterator(store)) {
        auto leaf=item.path().filename().string();
        check(++out.files<=4096 && leaf.rfind("totp-",0)==0 && validName(leaf.substr(5)),
              "Unexpected TOTP store entry");
        auto user=leaf.substr(5);
        out.names.insert(user);
        auto r=load(item.path(),receipts/leaf);
        check(r.present(),"TOTP inventory changed");
        if(r.owned && validGoogleTotpCredential(r.file.content)) {
            out.states[user]="confirmed";
            if(out.locals.count(user)) out.confirmed.insert(user);
        } else out.states[user]=validGoogleTotpCredential(r.file.content)?"unmanaged":"invalid";
    }
    return out;
}
std::string base32(const unsigned char* bytes) {
    static constexpr char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    unsigned buffer=0, bits=0;
    std::string result;
    for(int i=0;i<20;++i) {
        buffer=(buffer<<8)|bytes[i]; bits+=8;
        while(bits>=5) { bits-=5; result+=alphabet[(buffer>>bits)&31]; }
    }
    return result;
}
struct Pending {
    unsigned char key[20]{};
    std::string user, version, ticket;
    Clock::time_point expires;
    ~Pending() { OPENSSL_cleanse(key,sizeof(key)); }
};
}
bool verifyEnrollmentCode(const unsigned char* key, std::uint64_t counter,const std::string& code) {
    if(code.size()!=6) return false;
    unsigned char msg[8], mac[EVP_MAX_MD_SIZE];
    for(int i=7;i>=0;--i) { msg[i]=counter&255; counter>>=8; }
    unsigned int length=0;
    if(!HMAC(EVP_sha1(),key,20,msg,8,mac,&length) || length!=20) return false;
    const auto offset=mac[19]&15;
    unsigned value=mac[offset]&127;
    for(int i=1;i<4;++i) value=(value<<8)|mac[offset+i];
    auto expected=std::to_string(1000000+value%1000000);
    return CRYPTO_memcmp(expected.data()+1,code.data(),6)==0;
}

bool MfaEnrollment::ready(std::string& error) const {
    try {
        auto inv=inventory(store,receipts,passwd,false);
        check(!inv.confirmed.empty(),"MFA requires a confirmed local TOTP registration");
        for(const auto& [user,state]:inv.states)
            check(state=="absent" || state=="confirmed","Invalid or unconfirmed TOTP file; replace or revoke explicitly");
        return true;
    } catch(...) { error="MFA requires confirmed local TOTP enrollment and a trusted store; check registrations"; return false; }
}

json MfaEnrollment::request(const json& req,uid_t uid,bool active, std::string* verifiedTarget) const {
    if (verifiedTarget) verifiedTarget->clear();
    // Serialized by the identity -> SSH -> PAM locks. No persistent pending secrets.
    static std::map<uid_t,Pending> pending;
    const auto ok=[](const char* message) { return json{{"ok",true},{"message",message}}; };
    try {
        const auto op=req.at("operation").get<std::string>();
        const auto user=req.value("user","");
        for(auto it=pending.begin();it!=pending.end();)
            if(it->second.expires<=Clock::now()) it=pending.erase(it); else ++it;
        if(op=="cancel") {
            if (verifiedTarget && pending.count(uid)) *verifiedTarget=pending.at(uid).user;
            pending.erase(uid);
            return ok("Enrollment cancelled");
        }
        auto inv=inventory(store,receipts,passwd,true);
        if(op=="list") {
            auto result=ok("TOTP registrations");
            auto rows=json::array();
            for(const auto& name:inv.names)
                rows.push_back({{"user",name},{"local",inv.locals.count(name)!=0},{"status",inv.states.at(name)}});
            result["users"]=std::move(rows);
            return result;
        }
        check(validName(user) && inv.names.count(user),"Unknown local account");
        if (verifiedTarget && (inv.locals.count(user) || inv.confirmed.count(user)))
            *verifiedTarget=user;
        auto leaf="totp-"+user;
        auto file=store/leaf, receipt=receipts/leaf;
        auto r=load(file,receipt);
        std::string error;
        if(op=="remove") {
            check(r.present(),"No registration");
            check(!active || !inv.confirmed.count(user) || inv.confirmed.size()>1,
                  "Cannot revoke the last confirmed local registration until MFA is released");
            AtomicRemoveResult removed;
            check(AtomicFileWriter::removeIfCurrentState(file,r.file.targetState,&error,&removed) &&
                  removed.removed && removed.durabilityConfirmed,"TOTP removal not confirmed; refresh status");
            if(r.receipt.status==SecureStateReadStatus::Proven)
                check(AtomicFileWriter::removeIfCurrentState(receipt,r.receipt.targetState,&error,&removed),
                      "Registration removed; receipt cleanup failed");
            return ok("Registration removed");
        }
        check(inv.locals.count(user),"Only local accounts can enroll");
        if(op=="create" || op=="replace") {
            check(r.present()==(op=="replace"),"Registration state changed; refresh status");
            check(r.present() || inv.files<4096,"Registration limit reached");
            pending.erase(uid);
            auto& p=pending[uid];
            unsigned char ticket[20];
            check(RAND_bytes(p.key,20)==1 && RAND_bytes(ticket,20)==1,"Secure random source unavailable");
            p.ticket=base32(ticket); p.user=user; p.version=r.version();
            p.expires=Clock::now()+std::chrono::minutes(5);
            auto result=ok("Confirm TOTP within five minutes");
            result["manual_key"]=base32(p.key); result["ticket"]=p.ticket;
            return result;
        }
        check(op=="confirm" && pending.count(uid),"No pending enrollment");
        auto node=pending.extract(uid);
        const auto& p=node.mapped();
        check(p.user==user && p.version==r.version() && p.ticket==req.value("ticket",""),
              "Enrollment changed or expired");
        check(verifyEnrollmentCode(p.key,std::time(nullptr)/30,req.value("code","")),
              "Invalid TOTP; start enrollment again");
        auto options=writer();
        if(r.present()) options.expectedTargetState=r.file.targetState;
        else options.exclusiveCreate=true;
        // The previous receipt remains valid if the credential rename fails.
        options.beforePublish=[&](const AtomicTargetState& staged,std::string& detail) {
            auto proof=writer();
            if(r.receipt.status==SecureStateReadStatus::Proven) proof.expectedTargetState=r.receipt.targetState;
            else proof.exclusiveCreate=true;
            return AtomicFileWriter::write(receipt,(r.owned?r.version()+"\n":"")+witness(staged)+"\n",proof,&detail);
        };
        AtomicWriteResult published;
        if(!AtomicFileWriter::writeWithResult(file,base32(p.key)+"\n\" TOTP_AUTH\n",options,&error,&published))
            throw std::runtime_error(published.installed?"TOTP installed; durability unproven":"TOTP publication failed");
        return ok("Registration confirmed");
    } catch(const std::filesystem::filesystem_error&) {
        return {{"ok",false},{"message","TOTP store unavailable"}};
    } catch(const std::runtime_error& e) {
        return {{"ok",false},{"message",e.what()}};
    } catch(...) { return {{"ok",false},{"message","Invalid enrollment request"}}; }
}
}
