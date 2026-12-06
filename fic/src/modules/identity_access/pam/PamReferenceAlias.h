#pragma once
// Read-only pinned source for PAM reference inspection/snapshotting. This is
// deliberately unrelated to mutation/attach/CAS path admission.
#include <fic/core/fs/RootControlledDirectory.h>
#include <filesystem>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
namespace fic::identity::pam {
class PamReferenceAlias {
    struct Pin { std::filesystem::path path; struct stat state; };
    std::vector<Pin> pins_;
    int descriptor_=-1;
    uid_t owner_;
    bool link(const std::filesystem::path& path,std::filesystem::path& target,std::string& error) {
        struct stat parent{},before{};
        if(::lstat(path.parent_path().c_str(),&parent)||!S_ISDIR(parent.st_mode)||
           parent.st_uid!=owner_||(parent.st_mode&0022)||::lstat(path.c_str(),&before)||
           !S_ISLNK(before.st_mode)||before.st_uid!=owner_||before.st_nlink!=1) {
            error="untrusted PAM reference alias: "+path.string();return false;
        }
        std::error_code ec;target=std::filesystem::read_symlink(path,ec);
        if(ec){error="unreadable PAM reference alias";return false;}
        pins_.push_back({path,before});return recheck(error);
    }
public:
    std::filesystem::path physical;
    explicit PamReferenceAlias(uid_t owner):owner_(owner){}
    PamReferenceAlias(const PamReferenceAlias&)=delete;
    PamReferenceAlias& operator=(const PamReferenceAlias&)=delete;
    ~PamReferenceAlias(){if(descriptor_>=0)::close(descriptor_);}
    int descriptor() const{return descriptor_;}
    bool open(const std::filesystem::path& path,std::string& error) {
        if(descriptor_>=0){error="PAM alias already pinned";return false;}
        const auto directory=path.parent_path();std::filesystem::path target;
        if(owner_==0&&directory=="/etc/pam.d") {
            const int fd=::fic::core::openRootControlledDirectory(directory,error);
            if(fd<0)return false;::close(fd);
        }
        if(!link(path,target,error))return false;
        if(!target.empty()&&target==target.filename()&&target!="."&&target!="..")physical=directory/target;
        else {
            const auto alternative=directory.parent_path()/"alternatives/gdm-smartcard";
            if(path.filename()!="gdm-smartcard"||target!=alternative||!target.is_absolute()) {
                error="escaping PAM reference alias";return false;
            }
            if(!link(alternative,physical,error))return false;
            const auto leaf=physical.filename().string();
            if(physical.parent_path()!=directory||
               (leaf!="gdm-smartcard-sssd-or-password"&&leaf!="gdm-smartcard-sssd-exclusive"&&
                leaf!="gdm-smartcard-pkcs11-exclusive")) {
                error="unapproved GDM alternatives target";return false;
            }
        }
        descriptor_=::open(physical.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        struct stat st{};
        if(descriptor_<0||::fstat(descriptor_,&st)||!S_ISREG(st.st_mode)||st.st_uid!=owner_||
           st.st_nlink!=1||(st.st_mode&0022)) {
            error="untrusted PAM alias target";return false;
        }
        return recheck(error);
    }
    bool recheck(std::string& error) const {
        for(const auto& pin:pins_) {
            struct stat now{};
            if(::lstat(pin.path.c_str(),&now)||now.st_dev!=pin.state.st_dev||
               now.st_ino!=pin.state.st_ino||now.st_uid!=pin.state.st_uid||
               now.st_ctim.tv_sec!=pin.state.st_ctim.tv_sec||now.st_ctim.tv_nsec!=pin.state.st_ctim.tv_nsec) {
                error="PAM reference alias changed during read";return false;
            }
        }
        return true;
    }
};
}
