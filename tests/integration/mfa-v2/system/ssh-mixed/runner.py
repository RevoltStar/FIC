import hashlib
import json
import os
import pwd
import re
import resource
import secrets
import socket
import statistics
import subprocess as sp
import sys
import termios
import time
import tty
from pathlib import Path
import pexpect
from pexpect.fdpexpect import fdspawn
import enrollment
import stock_fixture as stock
from ldap_fixture import certificate_command, configuration, records

REBOOT = Path("/var/lib/fic-mixed-reboot-test")

def until(predicate, label):
    deadline = time.monotonic() + 25
    while not predicate():
        stock.demand(time.monotonic() < deadline, label)
        time.sleep(.1)

def start_sssd():
    stock.run("systemctl","start","sssd.service")
    stock.run("systemctl","is-active","--quiet","sssd.service")
    until(lambda: Path("/var/lib/sss/pipes/pam").exists(),"SSSD readiness")

def ldap_listening():
    with socket.socket() as probe:
        return probe.connect_ex(("127.0.0.1",1389)) == 0


def measure_classification(label,user,expected):
    uid=str(pwd.getpwnam(user).pw_uid)
    for temperature, count in (("warm",15),("cold",5)):
        elapsed=[]
        for _ in range(count):
            if temperature=="cold":
                os.sync()
                Path("/proc/sys/vm/drop_caches").write_text("3")
            started=time.monotonic()
            result=stock.run("/usr/local/sbin/fic-ssh-identity-probe","lookup",user,uid)
            elapsed.append((time.monotonic()-started)*1000)
            stock.demand(result.strip().decode()==expected,"unexpected classification")
        print(f"MIXED BENCH {label} {temperature} n={count} "
              f"median_ms={statistics.median(elapsed):.2f} max_ms={max(elapsed):.2f}",flush=True)

def start_ldap(conf):
    server=sp.Popen(["/usr/sbin/slapd","-d","0","-f",str(conf),"-h","ldap://127.0.0.1:1389"],
                   stdout=sp.DEVNULL,stderr=sp.DEVNULL,
                   preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_NOFILE,(1024,1024)))
    until(ldap_listening,"LDAP readiness")
    return server


def setup_domain(ldap, provision_ssh_key=True, preserve_quality=False, combined_ssh=False,
                 public_ca=None, runtime=None):
    (ldap/"db").mkdir(parents=True,mode=0o700)
    ldap.chmod(0o700)
    password=secrets.token_hex(24)
    sp.run(certificate_command(ldap),check=True,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    ca = ldap / "cert.pem"
    if public_ca is not None:
        # A non-root SSSD needs the public certificate, while slapd's key
        # and database stay inside the root-only fixture directory.
        public_ca.write_bytes(ca.read_bytes())
        public_ca.chmod(0o644)
        ca = public_ca
    conf=ldap/"slapd.conf"
    admin_password=secrets.token_hex(20)
    conf.write_text(configuration(ldap,Path("/etc/ldap/schema"),
                    next(Path("/usr/lib/ldap").glob("back_mdb.so")),admin_password,runtime))
    conf.chmod(0o600)
    bind_file=ldap/"admin-password"
    bind_file.touch(mode=0o600,exist_ok=False)
    bind_file.write_text(admin_password)
    stock.run("/usr/sbin/slapadd","-f",str(conf),
              data=records(password, "/home/research", "/bin/sh").encode())
    server=start_ldap(conf)
    settings=Path("/etc/sssd/sssd.conf")
    settings.write_text(f"""[sssd]
services = nss,pam
domains = lab
[pam]
pam_cert_auth = false
pam_passkey_auth = false
[domain/lab]
id_provider = ldap
auth_provider = ldap
access_provider = permit
subdomains_provider = none
use_fully_qualified_names = true
ldap_id_mapping = false
min_id = 160000
max_id = 169999
cache_credentials = false
cached_auth_timeout = 0
ldap_uri = ldap://127.0.0.1:1389
ldap_search_base = dc=example,dc=test
ldap_id_use_start_tls = true
ldap_tls_reqcert = demand
ldap_tls_cacert = {ca}
ldap_network_timeout = 2
ldap_opt_timeout = 2
""")
    settings.chmod(0o600)
    for d in ("/var/lib/sss/db","/var/lib/sss/pipes/private","/var/lib/sss/mc","/var/log/sssd","/run/sssd"):
        Path(d).mkdir(parents=True,exist_ok=True)
    nss=Path("/etc/nsswitch.conf")
    nss_config = re.sub(r"(?m)^(passwd|group):.*$", r"\1: files sss", nss.read_text())
    if combined_ssh:
        # The supported combined SSH profile keeps shadow local. Domain
        # authentication still goes through SSSD's PAM provider.
        nss_config, count = re.subn(r"(?m)^shadow:.*$", "shadow: files", nss_config)
        stock.demand(count == 1, "expected exactly one NSS shadow database")
    nss.write_text(nss_config)
    start_sssd()
    domain="research@lab"
    stock.demand(pwd.getpwnam(domain).pw_uid==160001,"canonical domain NSS pair")
    home=Path("/home/research")
    home.mkdir(mode=0o700,exist_ok=True)
    os.chown(home,160001,160001)
    if provision_ssh_key:
        folder=home/".ssh"
        folder.mkdir(mode=0o700)
        key=folder/"authorized_keys"
        key.write_bytes((stock.D/"id.pub").read_bytes())
        key.chmod(0o600)
        for target in (folder,key):
            os.chown(target,160001,160001)
    with_systemd = os.environ.get("FIC_SSH_MIXED_PAM_SYSTEMD") == "1"
    enabled = ["sss", "systemd"] if with_systemd else ["sss"]
    disabled = ["pwquality"] if with_systemd else ["pwquality", "systemd"]
    if preserve_quality:
        disabled = [name for name in disabled if name != "pwquality"]
    stock.run("/usr/sbin/pam-auth-update", "--package",
              *(["--disable", *disabled] if disabled else []), "--enable", *enabled)
    if with_systemd:
        session = Path("/etc/pam.d/common-session").read_text().splitlines()
        rules = [row.split() for row in session if row.strip() and not row.lstrip().startswith("#")]
        stock.demand(rules and rules[-1] == ["session", "optional", "pam_systemd.so"],
                     "pam-auth-update did not enable the stock pam_systemd session hook")
    for path in ("common-auth","common-account","common-password","common-session"):
        print(f"MIXED canonical {path}:",flush=True)
        print("\n".join(row for row in (Path("/etc/pam.d")/path).read_text().splitlines()
                        if row and not row.startswith("#")),flush=True)
    return domain,password,server,ldap


def update_domain_uid(domain,ldap):
    change=b"dn: uid=research,dc=example,dc=test\nchangetype: modify\nreplace: uidNumber\nuidNumber: 160002\n"
    command=["ldapmodify","-x","-ZZ","-H","ldap://127.0.0.1:1389","-D",
             "cn=admin,dc=example,dc=test","-y",str(ldap/"admin-password")]
    result=sp.run(command,input=change,env=dict(os.environ,LDAPTLS_CACERT=str(ldap/"cert.pem")),
                  capture_output=True,timeout=15)
    stock.demand(result.returncode==0,"LDAP identity update failed")
    stock.run("sss_cache","-u",domain)
    until(lambda: pwd.getpwnam(domain).pw_uid==160002,"updated domain NSS pair")
    home=Path("/home/research")
    for target in (home,home/".ssh",home/".ssh/authorized_keys"):
        os.chown(target,160002,160001)


def subject_store_snapshot():
    state=Path("/var/lib/fic-mfa-v2-system")
    return {path.relative_to(state):hashlib.sha256(path.read_bytes()).digest()
            for folder in ("records","receipts") for path in (state/folder).iterdir()
            if path.is_file()}


def setup_managed_faillock(strategy):
    for name in ("IDENTITY_ACCESS.conf","AUDIT.conf"):
        path=Path("/opt/fic/config")/name
        os.chown(path,0,path.parent.stat().st_gid)
        path.chmod(0o640)
    hooks=["fic-faillock-hook-"+role for role in ("preauth","authfail","authsucc","account")]
    stock.run("/usr/sbin/pam-auth-update","--package","--enable",*hooks)
    policy_writer("bootstrap",guard=False)
    policy_writer("lockout-activate",strategy,guard=False)
    policy_writer("lockout-deny","3",guard=False)
    print(f"MIXED MANAGED_FAILLOCK {strategy} configured",flush=True)


def policy_writer(*args,guard=True):
    env=dict(os.environ,DEBIAN_FRONTEND="noninteractive",
             FIC_PAM_C2_JOURNAL_PATH="/opt/fic/db/mutation-journal.json")
    if guard:
        env["FIC_MFA_SYSTEM_POLICY_GUARD"]="1"
    result=sp.run(["/usr/local/sbin/fic-test-pam-writer",*args],env=env,stdin=sp.DEVNULL,
                  capture_output=True,text=True,timeout=120)
    diagnostic=result.stdout if args[0].startswith("sssd-") else result.stderr
    stock.demand(result.returncode==0,f"{args[0]} exit={result.returncode}: {diagnostic.strip()[-500:]}")
    return result.stdout


def sssd_operation(kind, action, days=0):
    started=time.monotonic()
    result=policy_writer("sssd-expiration",kind,action,str(days))
    stock.demand("finalized=1" in result,f"SSSD {kind} {action} has no finalized receipt")
    print(f"MIXED SSSD_POLICY {kind} {action} finalized PASS",flush=True)
    # Stock Debian allows five starts per 50 seconds. Separate consecutive
    # writer requests without changing the unit or resetting its counters.
    time.sleep(max(0,13-(time.monotonic()-started)))


def verify_sssd_without_mfa():
    nss=Path("/etc/nsswitch.conf")
    mixed=nss.read_bytes()
    files=mixed.replace(b"files sss",b"files")
    stock.demand(files!=mixed,"fixture needs a mixed starting NSS profile")
    stock.run("/usr/sbin/pam-auth-update","--package","--disable","sss")
    nss.write_bytes(files)
    try:
        for kind,days in (("offline",8),("account",15),("cache",0)):
            sssd_operation(kind,"apply",days)
        for kind in ("cache","account","offline"):
            sssd_operation(kind,"release")
        stock.demand(not Path("/etc/sssd/conf.d/zzzz-fic.conf").exists(),
                     "files-only SSSD release did not restore original snippet inventory")
    finally:
        nss.write_bytes(mixed)
        stock.run("/usr/sbin/pam-auth-update","--package","--enable","sss")
    print("MIXED SSSD_POLICY FILES_ONLY_WITHOUT_AUTHORITY PASS",flush=True)


def verify_sssd_writers(password,domain,remote,known,seeds,generation):
    source=Path("/etc/sssd/conf.d/zzzz-fic.conf")
    journal=Path("/opt/fic/db/mutation-journal.json")
    def protected_bytes():
        return tuple(path.read_bytes() if path.exists() else None for path in
                     (journal,source,Path("/etc/sssd/sssd.conf")))
    before=protected_bytes()
    policy_writer("sssd-cache-guard")
    stock.demand(before==protected_bytes(),
                 "incompatible password cache changed durable resources")
    for kind,action,days in (("offline","apply",8),("account","apply",15),("offline","refresh",9),
                             ("account","refresh",16),("account","release",0),("offline","release",0)):
        predecessor=source.read_bytes() if source.exists() else None
        sssd_operation(kind,action,days)
        current=source.read_bytes() if source.exists() else None
        stock.demand(predecessor!=current,"SSSD transaction did not change the protected source")
        status=stock.admin("status")
        stock.demand(status["lifecycle"]=="RecoveryRequired" and status["generation"]==generation,
                     f"SSSD {kind} {action} did not invalidate the old SSH proof")
        if (kind,action)==("account","apply"):
            login("fickey","publickey",password["fickey"],known,success=False)
            stock.admin("enable")
            reapplied=stock.admin("status")
            stock.demand(reapplied["lifecycle"]=="Applied" and reapplied["generation"]==generation,
                         "compatible SSSD apply could not reprove SSH authority")
    login("fickey","publickey",password["fickey"],known,success=False)
    stock.admin("enable")
    status=stock.admin("status")
    stock.demand(status["lifecycle"]=="Applied" and status["generation"]==generation,
                 "SSSD compatible mutation changed experimental generation")
    login("fickey","publickey",password["fickey"],known,stock.otp(seeds["fickey"],2))
    login("ficpw","password",password["ficpw"],known,stock.otp(seeds["ficpw"],2))
    login(domain,"password",remote,known)
    login(domain,"publickey",remote,known)
    stock.admin("disable")
    stock.demand(stock.admin("status")["lifecycle"]=="Released","joint release after SSSD reapply")
    sssd_operation("cache","apply")
    stock.demand(b"cache_credentials = true" in source.read_bytes(),"released profile did not enable password cache")
    sssd_operation("cache","release")
    stock.demand(not source.exists(),"SSSD release did not restore original snippet inventory")
    print("MIXED SSSD_POLICY REAPPLY_RELEASE PASS",flush=True)


def login(user, method, password, known, code=None, success=True, auth_refusal=False):
    expected_uid=pwd.getpwnam(user).pw_uid if success else None
    started=time.monotonic()
    args=["-F","/dev/null","-o",f"UserKnownHostsFile={known}","-o","StrictHostKeyChecking=yes",
          "-o","IdentitiesOnly=yes","-o","ControlMaster=no","-o","NumberOfPasswordPrompts=1",
          "-o",f"PreferredAuthentications={method},keyboard-interactive"]
    args+=["-i",str(stock.D/"id")] if method=="publickey" else ["-o","PubkeyAuthentication=no"]
    args+=["-l",user,"127.0.0.1","printf 'FICMIXED %s %s\\n' \"$(id -un)\" \"$(id -u)\""]
    child=pexpect.spawn("/usr/bin/ssh",args,encoding="utf-8",timeout=45,echo=False)
    answered=0
    session=False
    try:
        ended = False
        if method=="password":
            ended = child.expect([r"(?i)password:", pexpect.EOF]) == 1
            stock.demand(auth_refusal or not ended, "SSH password prompt not observed")
            if not ended:
                child.sendline(password)
        while not ended:
            index=child.expect([r"(?i)verification code:",r"(?i)enrollment token:|touch your|ready for ssh enrollment",
                                rf"FICMIXED {re.escape(user)} {expected_uid}",pexpect.EOF])
            if index==0:
                stock.demand(code is not None and answered==0,"unexpected FIC OTP prompt")
                answered+=1
                child.sendline(code() if callable(code) else code)
            elif index==1:
                stock.demand(False,"unexpected Enrollment Token prompt")
            elif index==2:
                session=True
            else:
                ended = True
        if auth_refusal:
            stock.demand(not success and "Permission denied" in child.before, "SSH authentication denial not observed")
        child.close()
        stock.demand(session==success and (child.exitstatus==0)==success,"SSH session outcome")
        stock.demand(answered == int(code is not None),"mandatory factor prompt count")
        elapsed = time.monotonic()-started
        print(f"MIXED SSH {method} {user} session={session} otp_prompts={answered} elapsed={elapsed:.3f} PASS",flush=True)
    finally:
        child.close(force=True)

def main():
    stock.guard()
    scenario=os.environ["FIC_MIXED_FACTOR"]
    if scenario == "SSSD_POLICY":
        # Match the existing I3–I5 fixture: publication requires non-shared
        # parents in the guest's own systemd mount namespace.
        stock.run("mount","--bind","/etc","/etc")
        stock.run("mount","--make-private","/etc")
        stock.run("mount","--make-private","/run")
    if scenario == "REBOOT" and (REBOOT/"state.json").exists():
        return resume_after_reboot()
    factor="HOTP" if scenario in ("REBOOT","OPERATIONS","RECOVERY","SSSD_POLICY") else scenario
    stock.run("/usr/local/libexec/fic-stage9-fixture-trust")
    stock.start_real_ssh()
    password=stock.install_fixture(("ficpw","fickey","enrollpw","enrollkey","enrolllocked"))
    stock.run("chage","-E","1","enrolllocked")
    if scenario == "HOTP": measure_classification("files-local","ficpw","Local")
    if scenario == "REBOOT": REBOOT.mkdir(mode=0o700)
    domain,remote,ldap,ldap_directory=setup_domain(REBOOT/"ldap" if scenario=="REBOOT" else Path("/run/fic-mixed-ldap"))
    faillock=os.environ["FIC_SSH_MIXED_FAILLOCK"]
    if faillock != "none": setup_managed_faillock(faillock)
    if scenario == "HOTP":
        measure_classification("mixed-local","ficpw","Local")
        measure_classification("mixed-domain",domain,"Domain")
    hostkey=Path("/etc/ssh/ssh_host_ed25519_key.pub").read_bytes().split()[:2]
    known=stock.D/"known"
    known.write_bytes(b"127.0.0.1 "+b" ".join(hostkey)+b"\n")
    daemon="/usr/local/sbin/fic-stage9-admin"
    baseline=ssh_files() if scenario=="REBOOT" else {}
    if scenario=="SSSD_POLICY":
        verify_sssd_without_mfa()
    stock.run(daemon,"init",str(stock.ADMIN_ROOT))
    process=sp.Popen([daemon,"serve",str(stock.ADMIN_ROOT)],stdout=sp.DEVNULL)
    def code(seed,step):
        if factor == "HOTP": return stock.otp(seed,step)
        return lambda: stock.otp(seed,stock.current_step())

    try:
        until(stock.ADMIN_SOCKET.is_socket,"admin socket")
        if factor == "FIDO":
            verify_fido(password,domain,remote,known)
            return
        stock.admin("profile",profile={"provider":factor,"limit":10})
        seeds={}
        initial_step=0 if factor == "HOTP" else stock.current_step()
        for user in ("ficpw","fickey"):
            uid=pwd.getpwnam(user).pw_uid
            entry=stock.admin("create",user=user,uid=uid)
            stock.admin("confirm",ticket=entry["ticket"],answer=stock.otp(entry["seed_hex"],initial_step))
            seeds[user]=entry["seed_hex"]
        if scenario=="RECOVERY":
            verify_recovery(password,known,seeds)
            return
        started=time.monotonic()
        stock.admin("enable")
        print(f"MIXED ENABLE elapsed={time.monotonic()-started:.3f}",flush=True)
        applied=stock.admin("status")
        stock.demand(applied["lifecycle"]=="Applied" and applied["ssh"],"joint mixed Applied")
        started=time.monotonic()
        stock.admin("enable")
        print(f"MIXED IDEMPOTENT_ENABLE elapsed={time.monotonic()-started:.3f}",flush=True)
        stock.demand(stock.admin("status")["generation"]==applied["generation"],"idempotent ENABLE changed generation")
        pairs=[("fickey","publickey"),("ficpw","password")]
        if factor == "TOTP":
            until(lambda: int(time.time())//30 > initial_step,"next TOTP time step")
        for user,method in pairs:
            login(user,method,password[user],known,code(seeds[user],1))
        if scenario=="SSSD_POLICY":
            verify_sssd_writers(password,domain,remote,known,seeds,applied["generation"])
            return
        if factor == "HOTP":
            login("ficpw","password","fixture-wrong",known,success=False)
            login("fickey","publickey",password["fickey"],known,code(seeds["fickey"],1),success=False)
            if faillock != "none":
                tally=lambda user: len(re.findall(rb"\sV\s*$",stock.run("faillock","--user",user),re.M))
                stock.demand(tally("ficpw")==1 and tally("fickey")==0,"wrong managed faillock tally")
                policy_writer("lockout-deny","4")
                stock.demand(stock.admin("status")["generation"]==applied["generation"],"faillock changed generation")
                for user,method in pairs:
                    login(user,method,password[user],known,code(seeds[user],2))
                print("MIXED MANAGED_FAILLOCK TALLY_AND_REFRESH PASS",flush=True)
        before_domain=subject_store_snapshot()
        login(domain,"password",remote,known)
        login(domain,"publickey",remote,known)
        login(domain,"password","fixture-wrong",known,success=False)
        stock.demand(subject_store_snapshot()==before_domain,"domain changed FIC store bytes")
        if scenario == "REBOOT":
            prior={"password":password,"seeds":seeds,"domain_password":remote,
                   "generation":applied["generation"],"boot":boot_id(),"invocation":ssh_invocation(),
                   "baseline":baseline,"key":(stock.D/"id").read_text()}
            descriptor=os.open(REBOOT/"state.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(descriptor,"w") as stream:
                json.dump(prior,stream)
                stream.flush()
                os.fsync(stream.fileno())
            stock.run("sync")
            print("MIXED FIRST_BOOT durable authority PASS",flush=True)
            return 42
        if faillock != "none":
            stock.demand(tally(domain)==0,"domain incurred local faillock tally")
            journal=Path("/opt/fic/db/mutation-journal.json")
            scope=Path("/etc/sssd/conf.d")
            before_writer=(journal.read_bytes(),{p.name:p.read_bytes() for p in scope.glob("*.conf")})
            policy_writer("sssd-cache-guard")
            stock.demand(before_writer==(journal.read_bytes(),{p.name:p.read_bytes() for p in scope.glob("*.conf")}),
                         "refused SSSD writer mutated persistent resources")
            print("MIXED SSSD_CACHE_WRITER_REFUSED PASS",flush=True)
            stock.admin("disable")
            stock.demand(stock.admin("status")["lifecycle"]=="Released","managed mixed release")
            print("MIXED MANAGED LIFECYCLE PASS",flush=True)
            return
        enrollment_routes=() if scenario=="OPERATIONS" else (("enrollkey","publickey"),("enrollpw","password"))
        for user,method in enrollment_routes:
            uid=pwd.getpwnam(user).pw_uid
            grant=stock.admin("token-issue",uid=uid,user=user,ttl=300,uses=1)
            started=time.monotonic()
            seed,step=enrollment.enroll(user,method,password[user],grant["token"],known,factor)
            print(f"MIXED ENROLL_SESSION {factor} {method} elapsed={time.monotonic()-started:.3f}",flush=True)
            enrollment.verify_registration(user,uid)
            if factor == "TOTP":
                time.sleep(max(0,(step+1)*30-time.time()+.2))
            login(user,method,password[user],known,code(seed,step+1))
        if factor == "HOTP":
            update_domain_uid(domain,ldap_directory)
            before_domain=subject_store_snapshot()
            login(domain,"password",remote,known)
            login(domain,"publickey",remote,known)
            stock.demand(subject_store_snapshot()==before_domain,"updated domain identity changed FIC store")
            stock.demand(stock.admin("status")["generation"]==applied["generation"],"directory update changed generation")
            print("MIXED DOMAIN_UID_UPDATE PASS",flush=True)
            expired="enrolllocked"
            expired_uid=pwd.getpwnam(expired).pw_uid
            stock.admin("token-issue",uid=expired_uid,user=expired,ttl=300,uses=1)
            login(expired,"publickey",password[expired],known,success=False)
            stock.demand(stock.admin("token-status",uid=expired_uid,user=expired)["remaining"]==1,
                         "expired account consumed a grant")
            ldap.terminate()
            ldap.wait(timeout=10)
            login(domain,"password",remote,known,success=False)
            login(domain,"publickey",remote,known)
            stock.run("systemctl","stop","sssd.service")
            for user,method in pairs:
                login(user,method,password[user],known,code(seeds[user],2))
            stock.demand(stock.admin("status")["generation"]==applied["generation"],"outage changed generation")
            config=Path("/etc/sssd/sssd.conf")
            ctime=config.stat().st_ctime_ns
            start_sssd()
            stock.demand(config.stat().st_ctime_ns!=ctime,"stock SSSD restart did not touch config metadata")
            resumed=stock.admin("status")
            stock.demand(resumed["lifecycle"]=="Applied" and resumed["generation"]==applied["generation"],
                         f"SSSD restart changed authority: {resumed['lifecycle']}")
            for user,method in pairs:
                login(user,method,password[user],known,code(seeds[user],3))
            print("MIXED SSSD_RESTART PRESERVED_AUTHORITY PASS",flush=True)
            login(domain,"publickey",remote,known)
            stock.run("systemctl","stop","sssd.service")
            for name in ("db/cache_lab.ldb","db/timestamps_lab.ldb","mc/passwd","mc/group","mc/initgroups"):
                (Path("/var/lib/sss")/name).unlink(missing_ok=True)
            start_sssd()
            login(domain,"publickey",remote,known,success=False)
            for user,method in pairs:
                login(user,method,password[user],known,code(seeds[user],4))
            print("MIXED EMPTY_IDENTITY_CACHE PASS",flush=True)
            config_before_drift=config.read_bytes()
            config_drift=config_before_drift.replace(b"max_id = 169999\n",b"max_id = 169998\n")
            stock.demand(config_drift!=config_before_drift,"expected mixed range in fixture")
            config.write_bytes(config_drift)
            try:
                stock.demand(stock.admin("status")["lifecycle"]=="RecoveryRequired","mixed config drift was accepted")
                login("fickey","publickey",password["fickey"],known,success=False)
            finally:
                config.write_bytes(config_before_drift)
            print("MIXED SSSD_CONFIG_DRIFT REFUSED PASS",flush=True)
            stock.run("systemctl","restart","ssh.service")
            login("fickey","publickey",password["fickey"],known,success=False)
            started=time.monotonic()
            stock.admin("enable")
            print(f"MIXED REAPPLY elapsed={time.monotonic()-started:.3f}",flush=True)
            stock.demand(stock.admin("status")["generation"]==applied["generation"],"reapply changed generation")
            login("fickey","publickey",password["fickey"],known,code(seeds["fickey"],5))
            process.terminate()
            process.wait(timeout=15)
            stock.ADMIN_SOCKET.unlink(missing_ok=True)
            process=sp.Popen([daemon,"serve",str(stock.ADMIN_ROOT)],stdout=sp.DEVNULL)
            until(stock.ADMIN_SOCKET.is_socket,"restarted admin socket")
            resumed=stock.admin("status")
            stock.demand(resumed["lifecycle"]=="Applied" and resumed["generation"]==applied["generation"],
                         "admin restart changed joint authority")
            login("ficpw","password",password["ficpw"],known,code(seeds["ficpw"],5))
            print("MIXED ADMIN_RESTART PRESERVED_AUTHORITY PASS",flush=True)
        started=time.monotonic()
        stock.admin("disable")
        print(f"MIXED RELEASE elapsed={time.monotonic()-started:.3f}",flush=True)
        stock.demand(stock.admin("status")["lifecycle"]=="Released","joint mixed release")
        print("MIXED LIFECYCLE PASS",flush=True)
    finally:
        process.terminate()
        process.wait(timeout=15)
        stock.run("systemctl","stop","sssd.service")
        if ldap.poll() is None:
            ldap.terminate()


def verify_recovery(password,known,seeds):
    baseline=ssh_files()
    fault=Path("/var/lib/fic-mfa-v2-system/fail-login-rename")
    fault.touch(mode=0o600,exist_ok=False)
    try:
        try:
            stock.admin("enable")
        except RuntimeError as error:
            stock.demand(str(error)=="enable: Partial","expected Partial after System PAM publication fault")
        else:
            raise RuntimeError("System PAM publication fault was ignored")
        partial=stock.admin("status")
        stock.demand(partial["lifecycle"]=="Partial" and partial["ssh"] and partial["generation"],
                     "expected durable joint Partial ownership")
        login("fickey","publickey",password["fickey"],known,success=False)
    finally:
        fault.unlink()
    stock.admin("enable")
    recovered=stock.admin("status")
    stock.demand(recovered["lifecycle"]=="Applied" and recovered["generation"]==partial["generation"],
                 "mixed recovery did not reuse generation")
    login("fickey","publickey",password["fickey"],known,stock.otp(seeds["fickey"],1))
    stock.admin("disable")
    stock.demand(stock.admin("status")["lifecycle"]=="Released" and ssh_files()==baseline,
                 "mixed recovery release did not restore baseline")
    stock.admin("enable")
    current=stock.admin("status")
    stock.demand(current["lifecycle"]=="Applied" and current["generation"]!=partial["generation"],
                 "fresh mixed ENABLE reused a released generation")
    login("fickey","publickey",password["fickey"],known,stock.otp(seeds["fickey"],2))
    stock.admin("disable")
    stock.demand(stock.admin("status")["lifecycle"]=="Released" and ssh_files()==baseline,
                 "final mixed release did not restore baseline")
    print("MIXED PARTIAL_RECOVERY_AND_FRESH_ENABLE PASS",flush=True)


def verify_fido(password,domain,remote,known):
    shell=Path("/usr/local/bin/fic-mixed-tty-marker")
    shell.write_text('#!/bin/sh\nprintf "\\nFIC_TTY_USER=%s\\n" "$(/usr/bin/id -un)"\n')
    shell.chmod(0o755)
    stock.run("usermod","-s",str(shell),"ficpw")
    for module in ("vhci_hcd","hid_generic","usbhid"):
        stock.run("modprobe",module)
    device=sp.Popen(["/usr/local/libexec/fic-stage9-virtual-fido",str(stock.D/"vault"),"y"],
                    stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    try:
        time.sleep(2)
        stock.demand(device.poll() is None,"virtual FIDO emulator unavailable")
        stock.run("/usr/sbin/usbip","--tcp-port","3240","attach","-r","127.0.0.1","-b","2-2")
        until(lambda: bool(list(Path("/dev").glob("hidraw*"))),"virtual FIDO HID unavailable")
        stock.admin("profile",profile={"provider":"FIDO"})
        for user in ("ficpw","fickey"):
            ticket=stock.admin("create",user=user,uid=pwd.getpwnam(user).pw_uid)["ticket"]
            until(lambda: stock.admin("poll",ticket=ticket)["state"]=="Pending","FIDO begin")
            stock.admin("confirm",ticket=ticket)
            until(lambda: stock.admin("poll",ticket=ticket)["state"]=="Confirmed","FIDO confirmation")
        stock.admin("enable")
        stock.demand(stock.admin("status")["lifecycle"]=="Applied","FIDO mixed publication unproven")
        stock.run("systemctl","stop","serial-getty@ttyS1.service","serial-getty@ttyS2.service")
        with open("/dev/ttyS2","r+b",buffering=0) as peer, open("/dev/ttyS1","r+b",buffering=0) as line:
            tty.setraw(peer.fileno())
            for stream in (peer,line): termios.tcflush(stream.fileno(),termios.TCIOFLUSH)
            login_process=sp.Popen(["/bin/setsid","-c","/usr/bin/login","ficpw"],stdin=line,stdout=line,
                                    stderr=line,env={"LANG":"C","TERM":"vt100","PATH":"/usr/bin:/bin"})
            console=fdspawn(os.dup(peer.fileno()),encoding="utf-8",timeout=55)
            try:
                console.expect(r"(?i)password:")
                console.sendline(password["ficpw"])
                console.expect(r"(?i)touch your registered security key")
                console.expect(r"(?m)^FIC_TTY_USER=ficpw\r?$")
                stock.demand(login_process.wait(timeout=8)==0,"virtual FIDO TTY session did not exit cleanly")
            finally:
                console.close()
                if login_process.poll() is None: login_process.terminate()
        print("MIXED VIRTUAL_FIDO_TTY PASS",flush=True)
        for user,method in (("ficpw","password"),("fickey","publickey")):
            login(user,method,password[user],known,success=False)
        before=subject_store_snapshot()
        login(domain,"password",remote,known)
        login(domain,"publickey",remote,known)
        stock.demand(subject_store_snapshot()==before,"domain changed FIDO registration store")
        stock.admin("disable")
        stock.demand(stock.admin("status")["lifecycle"]=="Released","FIDO release unproven")
        print("MIXED FIDO LIFECYCLE PASS",flush=True)
    finally:
        device.terminate()
        device.wait(timeout=8)


def ssh_files():
    paths=[Path("/etc/ssh/sshd_config"),*Path("/etc/pam.d").iterdir()]
    return {str(path):hashlib.sha256(path.read_bytes()).hexdigest() for path in paths if path.is_file()}


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def ssh_invocation():
    return stock.run("systemctl","show","-p","InvocationID","--value","ssh.service").strip().decode()


def resume_after_reboot():
    state=REBOOT/"state.json"
    stock.demand(state.is_file() and not state.is_symlink() and
                 state.stat().st_uid==0 and state.stat().st_mode&0o777==0o600,"unsafe reboot fixture")
    prior=json.loads(state.read_text())
    stock.start_real_ssh()
    stock.demand(boot_id()!=prior["boot"] and ssh_invocation()!=prior["invocation"],"expected a new guest boot and SSH listener")
    ldap=start_ldap(REBOOT/"ldap/slapd.conf")
    start_sssd()
    key=stock.D/"id"
    key.touch(mode=0o600,exist_ok=False)
    key.write_text(prior["key"])
    known=stock.D/"known"
    hostkey=Path("/etc/ssh/ssh_host_ed25519_key.pub").read_bytes().split()[:2]
    known.write_bytes(b"127.0.0.1 "+b" ".join(hostkey)+b"\n")
    (stock.ADMIN_ROOT/"ipc").mkdir(parents=True,mode=0o700)
    daemon="/usr/local/sbin/fic-stage9-admin"
    process=sp.Popen([daemon,"serve",str(stock.ADMIN_ROOT)],stdout=sp.DEVNULL)
    try:
        until(stock.ADMIN_SOCKET.is_socket,"reboot admin socket")
        stale=stock.admin("status")
        stock.demand(stale["lifecycle"]!="Applied" and stale["generation"]==prior["generation"],"reboot kept stale Applied")
        login("fickey","publickey",prior["password"]["fickey"],known,success=False)
        started=time.monotonic()
        stock.admin("enable")
        print(f"MIXED REBOOT_REAPPLY elapsed={time.monotonic()-started:.3f}",flush=True)
        fresh=stock.admin("status")
        stock.demand(fresh["lifecycle"]=="Applied" and fresh["generation"]==prior["generation"],"reboot reapply changed generation")
        for user,method in (("fickey","publickey"),("ficpw","password")):
            login(user,method,prior["password"][user],known,stock.otp(prior["seeds"][user],2))
        login("research@lab","password",prior["domain_password"],known)
        ldap.terminate()
        ldap.wait(timeout=10)
        profile=Path("/var/lib/fic-mfa-v2-system/profile")
        previous_profile=profile.read_bytes()
        profile.write_bytes(b"invalid fixture profile\n")
        try:
            stock.admin("disable")
        finally:
            profile.write_bytes(previous_profile)
        stock.demand(ssh_files()==prior["baseline"],"mixed release altered baseline SSH/PAM bytes")
        stock.demand(stock.admin("status")["lifecycle"]=="Released","mixed reboot release")
        state.unlink()
        print("MIXED REBOOT_AND_DAMAGED_PROFILE_RELEASE PASS",flush=True)
    finally:
        process.terminate()
        process.wait(timeout=15)
        if ldap.poll() is None: ldap.terminate()

if __name__=="__main__":
    try:
        sys.exit(main())
    except (RuntimeError,pexpect.ExceptionPexpect) as error:
        print(f"MIXED FAIL: {type(error).__name__}: {error if isinstance(error,RuntimeError) else 'SSH conversation'}",file=sys.stderr)
        sp.run(["journalctl","-u","ssh.service","-n","35","--no-pager","-o","cat"],check=False)
        sp.run(["journalctl","--grep","FIC System MFA v2|SSSD|experimental System/SSH","-n","25","--no-pager","-o","cat"],check=False)
        sys.exit(1)
