// Module-entry contract only. This executable is never a real DM worker and
// cannot generate factor evidence; native DM acceptance is a separate level.
#include <security/pam_appl.h>
#include <dlfcn.h>
#include <pwd.h>
#include <unistd.h>
#include <iostream>
#include <stdexcept>
namespace {
void check(bool value,const char* message) {if(!value)throw std::runtime_error(message);}
int prompts=0;
int conversation(int,const pam_message**,pam_response**,void*) {++prompts;return PAM_CONV_ERR;}
}
int main(int argc,char** argv) {
    try {
        check(argc==2,"module path required");
        void* library=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
        if(!library)throw std::runtime_error(dlerror());
        using Entry=int(*)(pam_handle_t*,int,int,const char**);
        auto auth=reinterpret_cast<Entry>(dlsym(library,"pam_sm_authenticate"));
        auto cred=reinterpret_cast<Entry>(dlsym(library,"pam_sm_setcred"));
        auto open=reinterpret_cast<Entry>(dlsym(library,"pam_sm_open_session"));
        auto close=reinterpret_cast<Entry>(dlsym(library,"pam_sm_close_session"));
        check(auth&&cred&&open&&close,"missing PAM lifecycle exports");
        pam_handle_t* handle=nullptr;pam_conv conv{conversation,nullptr};
        const auto* subject=getpwuid(getuid());check(subject,"NSS subject missing");
        check(pam_start("sddm",subject->pw_name,&conv,&handle)==PAM_SUCCESS,"pam_start failed");
        const char* begin[]={"role=begin"};const char* tail[]={"role=auth-tail"};
        const char* session[]={"role=session"};const char* unknown[]={"role=unknown"};
        for(auto entry:{auth,cred,open,close}) {
            check(entry(nullptr,0,1,begin)==PAM_SERVICE_ERR,"null handle accepted");
            check(entry(handle,0,1,nullptr)==PAM_SERVICE_ERR,"null argv accepted");
            check(entry(handle,0,1,unknown)==PAM_SERVICE_ERR,"unknown role accepted");
        }
        for(const auto* name:{"sddm","lightdm","gdm-password","sudo"}) {
            check(pam_set_item(handle,PAM_SERVICE,name)==PAM_SUCCESS,"service set failed");
            check(auth(handle,0,1,begin)==PAM_IGNORE,"non-DM process admitted");
            check(auth(handle,0,1,tail)==PAM_IGNORE,"non-DM process made a candidate");
            for(int flags:{PAM_ESTABLISH_CRED,PAM_REINITIALIZE_CRED,PAM_DELETE_CRED})
                check(cred(handle,flags,1,tail)==PAM_IGNORE,"non-DM process got eligibility");
            check(open(handle,0,1,session)==PAM_SUCCESS,"optional session hook rejected caller");
            check(close(handle,0,1,session)==PAM_SUCCESS,"empty cleanup failed");
        }
        check(prompts==0,"root lifecycle module collected credentials");
        check(pam_end(handle,0)==PAM_SUCCESS,"pam_end failed");
        dlclose(library);
        std::cout<<"root DM module entry/admission contracts PASS\n";
    } catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
}
