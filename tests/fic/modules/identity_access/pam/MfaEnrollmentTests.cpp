#include "modules/identity_access/pam/MfaEnrollment.h"
#include <openssl/hmac.h>
#include <ctime>
#include <fstream>
#include <unistd.h>
#include <sys/stat.h>
using namespace fic::identity::pam;
using json=nlohmann::json;
namespace fs=std::filesystem;
static void check(bool value) { if(!value) throw std::runtime_error("MFA enrollment contract failed"); }
int main() {
    // RFC 6238, SHA-1, T=59 (six low digits).
    const auto* key=reinterpret_cast<const unsigned char*>("12345678901234567890");
    check(verifyEnrollmentCode(key,1,"287082"));
    check(!verifyEnrollmentCode(key,1,"287083"));
    if(getuid()!=0) return 0;
    char pattern[]="/root/fic-enroll-XXXXXX";
    check(mkdtemp(pattern)!=nullptr);
    fs::path dir=pattern;
    struct Cleanup { fs::path dir; ~Cleanup(){fs::remove_all(dir);} } cleanup{dir};
    MfaEnrollment api{dir/"store",dir/"proof",dir/"passwd"};
    std::ofstream(api.passwd)<<"alice:x:1000:1000::/home/alice:/bin/sh\n";
    chmod(api.passwd.c_str(),0644);
    std::string error;
    auto request=[&](std::string op,bool active=false) {
        return api.request({{"operation",op},{"user","alice"}},0,active);
    };
    check(!api.ready(error));
    check(!api.request({{"operation","create"},{"user","domain@example"}},0,false).at("ok").get<bool>());
    auto start=request("create");
    check(start.at("ok").get<bool>() && !api.ready(error));
    auto confirm=[&](std::string code) {
        return api.request({{"operation","confirm"},{"user","alice"},{"ticket",start.at("ticket")},{"code",code}},0,false);
    };
    check(!confirm("invalid").at("ok").get<bool>() && !api.ready(error));
    start=request("create");
    // Use a separate Base32 decoder and the cryptographic library for the authenticator.
    auto authenticate=[&]() {
        auto seed=start.at("manual_key").get<std::string>();
        const std::string alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        unsigned buffer=0,bits=0;
        std::string bytes;
        for(char c:seed) {
            buffer=(buffer<<5)|alphabet.find(c); bits+=5;
            if(bits>=8) { bits-=8; bytes.push_back(char(buffer>>bits)); }
        }
        unsigned char msg[8],digest[EVP_MAX_MD_SIZE];
        uint64_t counter=time(nullptr)/30;
        for(int i=7;i>=0;--i){msg[i]=counter&255;counter>>=8;}
        unsigned len=0;
        check(HMAC(EVP_sha1(),bytes.data(),20,msg,8,digest,&len)!=nullptr);
        auto off=digest[19]&15;
        uint32_t n=0;
        for(int i=0;i<4;i++) n=(n<<8)|digest[off+i];
        check(confirm(std::to_string(1000000+(n&0x7fffffff)%1000000).substr(1)).at("ok").get<bool>());
    };
    authenticate();
    check(api.ready(error));
    auto path=api.store/"totp-alice";
    auto original=std::ifstream(path);
    std::string old; original>>old;
    check(request("list").dump().find(old)==std::string::npos);
    check(!request("remove",true).at("ok").get<bool>());
    start=request("replace");
    check(request("cancel").at("ok").get<bool>() && api.ready(error));
    std::string current;std::ifstream(path)>>current;check(current==old);
    start=request("replace"); authenticate();
    std::ifstream(path)>>current;check(current!=old && api.ready(error));
    std::ofstream(api.passwd)<<"bob:x:1001:1001::/home/bob:/bin/sh\n";
    check(!api.ready(error) && request("list").dump().find("alice")!=std::string::npos);
    check(request("remove").at("ok").get<bool>() && !fs::exists(path));
}
