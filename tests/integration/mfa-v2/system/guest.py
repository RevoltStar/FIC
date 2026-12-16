"""PID 1 launches this private RPC driver in the offline VM."""
import hashlib
import fcntl
import json
import os
import re
import resource
import pwd
import socket
import signal
import shutil
import struct
import subprocess as sp
import termios
import time
from pathlib import Path

ROOT = "/run/fic-mfa-v2-test"
STATE = Path("/var/lib/fic-mfa-v2-system")
SOCKET = ROOT + "/ipc/admin.sock"
daemon = None
device = None
logins = {}
ldap_server = None
sssd = None
privilege_drift = {}


class FixtureReadinessError(RuntimeError):
    pass


def boot(request):
    global daemon
    Path("/etc/passwd").write_text(
        "root:x:0:0:root:/root:/bin/sh\n"
        "alice:x:1001:1001:Alice:/home/alice:/bin/fic-session\n"
        "bob:x:1002:1002:Bob:/home/bob:/bin/fic-session\n")
    Path("/etc/group").write_text("root:x:0:\nfic:x:987:\nalice:x:1001:\nbob:x:1002:\n")
    config = Path("/etc/login.defs")
    lines = [line for line in config.read_text().splitlines()
             if not line.split() or line.split()[0] not in {"LOGIN_RETRIES","FAIL_DELAY"}]
    config.write_text("\n".join(lines)+"\nLOGIN_RETRIES 1\nFAIL_DELAY 0\n")
    shadow = Path("/etc/shadow")
    day = int(time.time() // 86400)
    shadow.write_text(f"root:!:1:0:99999:7:::\nalice:{request['hash']}:{day}:0:99999:7:::\n"
                      f"bob:{request['hash']}:{day}:0:99999:7:::\n")
    shadow.chmod(0o600)
    for name in ("alice", "bob"):
        home = Path("/home") / name
        home.mkdir(parents=True, exist_ok=True)
        os.chown(home, 1001 if name == "alice" else 1002, 1001 if name == "alice" else 1002)
    if not STATE.exists():
        sp.run(["/admin", "init", ROOT], check=True)
    restart()


def restart():
    global daemon
    if daemon:
        daemon.terminate()
        daemon.wait(timeout=10)
    daemon = sp.Popen(["/admin", "serve", ROOT], stdout=sp.DEVNULL)
    for _ in range(200):
        if daemon.poll() is not None:
            raise RuntimeError("daemon exited")
        if Path(SOCKET).exists():
            return
        time.sleep(.05)
    raise RuntimeError("daemon startup")


def faillock_baseline(strategy):
    if strategy not in {"none", "preauth-required", "notify", "authsucc", "guard"}:
        raise ValueError("unknown faillock test baseline")
    source = Path("/faillock-fixtures") / strategy
    for name in ("common-auth", "common-account"):
        (Path("/etc/pam.d") / name).write_bytes((source / name).read_bytes())
    if strategy == "guard":
        (Path("/etc/pam.d")/"fic-empty-password").write_bytes((source/"fic-empty-password").read_bytes())


def run_policy_writer(*arguments):
    if not Path("/policy-writer").is_file():
        raise FixtureReadinessError("managed PAM writer was not packed")
    env = dict(os.environ,DEBIAN_FRONTEND="noninteractive",
               FIC_MFA_SYSTEM_POLICY_GUARD="1",
               FIC_PAM_C2_JOURNAL_PATH="/opt/fic/db/mutation-journal.json")
    result = sp.run(["/policy-writer",*arguments],env=env,stdin=sp.DEVNULL,
                    capture_output=True,text=True,timeout=60)
    error = result.stderr + "\n".join(line for line in result.stdout.splitlines()
                                      if line.startswith("error=") or "[ERROR]" in line)
    return {"exit":result.returncode,"error":error.strip()[-700:]}


def managed_pam_setup():
    env = dict(os.environ,DEBIAN_FRONTEND="noninteractive",LANG="C",LC_ALL="C")
    hooks = ["fic-faillock-hook-"+role for role in ("preauth","authfail","authsucc","account")]
    Path("/var/lib/pam").mkdir(exist_ok=True)
    Path("/var/lib/dpkg/info").mkdir(parents=True,exist_ok=True)
    templates = Path("/libpam-runtime.templates")
    if not templates.is_file():
        raise FixtureReadinessError("missing packaged libpam-runtime templates")
    shutil.copyfile(templates,"/var/lib/dpkg/info/libpam-runtime.templates")
    result = sp.run(["/usr/sbin/pam-auth-update","--force","--enable","unix","fic-empty-password-hook",*hooks],
                    env=env,capture_output=True,text=True)
    if result.returncode:
        raise FixtureReadinessError(result.stderr.strip()[-500:])
    selection = Path("/var/lib/pam/auth")
    if not selection.is_file():
        raise FixtureReadinessError("pam-auth-update did not publish the auth selection. " +
                                    (result.stdout + result.stderr).strip()[-1000:])
    auth = selection.read_text()
    for hook in ["fic-empty-password-hook",*hooks[:3]]:
        if f"Module: {hook}\n" not in auth:
            raise FixtureReadinessError(f"missing {hook} after profile generation")
    return run_policy_writer("bootstrap")


def tally(user):
    output = sp.check_output(["/usr/sbin/faillock", "--user", user], text=True)
    return len(re.findall(r"\sV\s*$", output, re.MULTILINE))


def ipc(request):
    request = dict(request, api_version=1, command="mfa_v2")
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(35)
        conn.connect(SOCKET)
        conn.sendall(json.dumps(request).encode())
        result = bytearray()
        while True:
            packet = conn.recv(65536)
            magic, length, offset, chunk = struct.unpack("!4I",packet[:16])
            if magic != 0x464943 or offset != len(result) or len(packet) != chunk + 16:
                raise RuntimeError("IPC framing")
            result += packet[16:]
            if length == len(result):
                return json.loads(result)


def start_login(user, channel):
    if channel in logins:
        logins[channel].wait(timeout=12)
    path = {"serial": "/dev/ttyS1", "parallel": "/dev/ttyS3", "vt": "/dev/tty1"}[channel]
    with open(path, "r+b", buffering=0) as tty:
        logins[channel] = sp.Popen(["/bin/setsid", "-c", "/usr/bin/login", user],
                                   stdin=tty, stdout=tty, stderr=tty)


def privilege_setup(password_hash):
    passwd = Path("/etc/passwd")
    passwd.write_text(passwd.read_text().replace(":/bin/fic-session", ":/bin/sh"))
    shadow = Path("/etc/shadow")
    shadow.write_text(shadow.read_text().replace("root:!:1:", f"root:{password_hash}:1:"))
    fragment = Path("/etc/sudoers.d/83-fic-fixture")
    fragment.write_text("Defaults passwd_tries=1\n"
                        "bob ALL=(ALL:ALL) ALL\n"
                        "alice ALL=(ALL:ALL) ALL\n"
                        "bob ALL=(root) NOPASSWD: /usr/bin/id\n")
    fragment.chmod(0o440)


def polkit_setup():
    with open("/etc/passwd", "a") as output:
        output.write(Path("/polkit-passwd").read_text())
    with open("/etc/group", "a") as output:
        output.write(Path("/polkit-group").read_text())
        output.write("sudo:x:27:alice\n")
    helper = Path("/usr/lib/dbus-1.0/dbus-daemon-launch-helper")
    mode = helper.stat().st_mode & 0o7777
    os.chown(helper, 0, pwd.getpwnam("messagebus").pw_gid)
    helper.chmod(mode)
    Path("/run/dbus").mkdir(exist_ok=True)
    sp.run(["/usr/bin/dbus-uuidgen", "--ensure=/etc/machine-id"], check=True, stdout=sp.DEVNULL)
    sp.run(["/usr/bin/dbus-daemon", "--system", "--fork"], check=True, stdout=sp.DEVNULL)


def start_directory():
    global ldap_server
    with open("/dev/console", "wb", buffering=0) as diagnostics:
        ldap_server = sp.Popen(
            ["/usr/sbin/slapd", "-d", "0", "-f", "/run/sssd-ldap/slapd.conf",
             "-h", "ldap://127.0.0.1:1389"],
            stdout=sp.DEVNULL, stderr=diagnostics,
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024)))
    for _ in range(100):
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", 1389)) == 0:
                return
        if ldap_server.poll() is not None:
            break
        time.sleep(.05)
    raise FixtureReadinessError("LDAP readiness")


def start_sssd():
    global sssd
    with open("/dev/console", "wb", buffering=0) as diagnostics:
        sssd = sp.Popen(["/usr/sbin/sssd", "-i"], stdout=sp.DEVNULL, stderr=diagnostics)
    for _ in range(100):
        if sssd.poll() is not None:
            break
        if Path("/var/lib/sss/pipes/pam").exists():
            return
        time.sleep(.05)
    raise FixtureReadinessError("SSSD PAM socket readiness")


def sssd_setup(password, strategy, cache):
    from ldap_fixture import certificate_command, configuration, records
    if strategy not in {"mixed", "mixed-lockout"}:
        raise ValueError("invalid SSSD baseline")
    for name in ("passwd", "group"):
        with open("/etc/"+name, "a") as output:
            output.write(Path("/sssd-"+name).read_text())
    source = Path("/sssd-fixtures") / strategy
    for name in ("common-auth", "common-account", "common-session", "common-password"):
        (Path("/etc/pam.d") / name).write_bytes((source / name).read_bytes())
    Path("/etc/nsswitch.conf").write_text(
        "passwd: files sss\ngroup: files sss\nshadow: files sss\nhosts: files dns\n")
    fixture = Path("/run/sssd-ldap")
    fixture.mkdir(mode=0o700)
    (fixture/"db").mkdir(mode=0o700)
    sp.run(certificate_command(fixture), check=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
           env=dict(os.environ, OPENSSL_CONF="/etc/ssl/openssl.cnf"))
    module = next(Path("/usr/lib/ldap").glob("back_mdb.so"))
    config = fixture/"slapd.conf"
    config.write_text(configuration(fixture,Path("/etc/ldap/schema"),module,os.urandom(24).hex()))
    sp.run(["/usr/sbin/slapadd", "-f", str(config)], input=records(password, "/home/research", "/bin/fic-session"),
           text=True, check=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    home = Path("/home/research")
    home.mkdir()
    os.chown(home, 160001, 160001)
    Path("/etc/sssd").mkdir(exist_ok=True)
    for path in ("/run/sssd", "/var/lib/sss/db", "/var/lib/sss/mc", "/var/lib/sss/pipes/private",
                 "/var/lib/sss/pubconf", "/var/log/sssd"):
        Path(path).mkdir(parents=True, exist_ok=True)
    Path("/var/lib/sss/pipes/private").chmod(0o700)
    Path("/var/lib/sss/db").chmod(0o700)
    settings = Path("/etc/sssd/sssd.conf")
    settings.write_text(f"""[sssd]
services = nss,pam
domains = test

[pam]
pam_cert_auth = false
pam_passkey_auth = false

[domain/test]
id_provider = ldap
auth_provider = ldap
subdomains_provider = none
use_fully_qualified_names = true
cache_credentials = {"true" if cache else "false"}
cached_auth_timeout = 0
ldap_uri = ldap://127.0.0.1:1389
ldap_search_base = dc=example,dc=test
ldap_id_use_start_tls = true
ldap_tls_reqcert = demand
ldap_tls_cacert = /run/sssd-ldap/cert.pem
ldap_network_timeout = 2
ldap_opt_timeout = 2
""")
    settings.chmod(0o600)
    start_directory()
    start_sssd()
    sp.run(["/usr/bin/getent", "passwd", "research@test"], check=True,
           stdout=sp.DEVNULL, timeout=20)


def start_privilege(route, caller):
    commands = {
        "sudo": ["/usr/bin/sudo", "-k", "--", "/bin/fic-op"],
        "sudo-i": ["/usr/bin/sudo", "-k", "-i", "/bin/fic-op"],
        "sudo-alice": ["/usr/bin/sudo", "-k", "-u", "alice", "--", "/bin/fic-op"],
        "sudo-nopasswd": ["/usr/bin/sudo", "-n", "--", "/usr/bin/id", "-u"],
        "sudo-cache": ["/bin/sh", "-ec", "/usr/bin/sudo /bin/fic-op && /usr/bin/sudo -n /bin/fic-op"],
        "polkit": ["/usr/bin/pkexec", "--user", "root", "/bin/fic-op"],
        "passwd": ["/usr/bin/passwd"],
        "su": ["/usr/bin/su", "root", "-c", "/bin/fic-op"],
        "su-alice": ["/usr/bin/su", "alice", "-c", "/bin/fic-op"],
        "su-l": ["/usr/bin/su", "-l", "root", "-c", "/bin/fic-op"],
        "su-l-alice": ["/usr/bin/su", "-l", "alice", "-c", "/bin/fic-op"],
        "su-bob": ["/usr/bin/su", "bob", "-c", "/bin/fic-op"],
    }
    uid = {"root": 0, "alice": 1001, "bob": 1002}[caller]
    if "serial" in logins:
        logins["serial"].wait(timeout=12)
    with open("/dev/ttyS1", "r+b", buffering=0) as tty:
        def bind():
            os.setsid()
            fcntl.ioctl(tty, termios.TIOCSCTTY, 0)
            os.setgroups([uid])
            os.setgid(uid)
            os.setuid(uid)
        logins["serial"] = sp.Popen(commands[route], stdin=tty, stdout=tty, stderr=tty,
                                    preexec_fn=bind)


def account_mode(mode):
    shadow = Path("/etc/shadow")
    lines = shadow.read_text().splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith("bob:"))
    record = lines[index].split(":")
    record[1] = record[1].lstrip("!")
    day = int(time.time() // 86400)
    record[2] = str(0 if mode == "change" else day)
    record[7] = str(day) if mode == "expired" else ""
    if mode == "locked":
        record[1] = "!" + record[1]
    lines[index] = ":".join(record)
    shadow.write_text("\n".join(lines)+"\n")


def vt_setup(geometry):
    with open("/dev/tty1", "r+b", buffering=0) as tty:
        tty.write(b"\033%G\033[2J\033[H")
        fcntl.ioctl(tty, 0x4B45, 3)  # KDSKBMODE, K_UNICODE
        sp.run(["/usr/bin/setfont", "-C", "/dev/tty1", "/console.psf"], check=True)
        actual = termios.tcgetwinsize(tty)
        if geometry is not None:
            termios.tcsetwinsize(tty, geometry)
        return {"geometry": actual}


def vt_text():
    data = Path("/dev/vcsa1").read_bytes()
    cols = data[1]
    chars = data[4::2]
    return b"\n".join(chars[n:n+cols].rstrip() for n in range(0, len(chars), cols))


def grant_verifier():
    # Read only from the synthetic bob record, using the FIC2 test fixture.
    data = (STATE/"records"/"1002").read_bytes()
    offset = 4

    def number():
        nonlocal offset
        value = struct.unpack_from(">Q", data, offset)[0]
        offset += 8
        return value

    def blob():
        nonlocal offset
        size = number()
        value = data[offset:offset+size]
        offset += size
        return value

    if data[:4] != b"FIC2" or number() != 1 or number() != 1002 or blob() != b"bob":
        raise RuntimeError("unexpected Grant record")
    blob()  # incarnation
    number()  # revision
    attempts = number()
    offset += 8 * attempts
    if number() != 1:
        raise RuntimeError("expected Grant")
    number()  # Grant ID
    profile_words = {2:6, 3:4, 4:0}[number()]
    offset += 8 * (profile_words + 4)  # profile, activation, issued, expires, remaining
    verifier = blob()
    if len(verifier) != 32:
        raise RuntimeError("unexpected Grant verifier")
    return verifier


def audit_check(request):
    samples = [bytes.fromhex(sample) for sample in request["samples"]]
    samples.extend((b"otpauth://", b"Setup key:"))
    if request.get("grant_active"):
        verifier = grant_verifier()
        samples.extend((verifier, verifier.hex().encode()))
    paths = [STATE/"audit", STATE/"journal"]
    for process in [daemon, *logins.values()]:
        if process.poll() is None:
            paths.extend(Path(f"/proc/{process.pid}/{item}") for item in ("cmdline", "environ"))
    for path in paths:
        content = path.read_bytes()
        if any(re.search(rb"(?<![0-9])" + sample + rb"(?![0-9])", content) if sample.isdigit()
               else sample in content for sample in samples if sample):
            raise RuntimeError("credential found outside the private conversation")


def attach(kind):
    global device
    if device is not None:
        raise RuntimeError("one virtual device per boot")
    port = "3240" if kind == "dual" else "3241"
    device = sp.Popen(["/"+kind, "/mnt/vault-"+kind, "y"], stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    time.sleep(2)
    if device.poll() is not None:
        raise RuntimeError("virtual device exited")
    sp.run(["/usr/sbin/usbip","--tcp-port",port,"attach","-r","127.0.0.1","-b","2-2"],
           check=True, stdout=sp.DEVNULL)
    for _ in range(100):
        if list(Path("/dev").glob("hidraw*")):
            return
        time.sleep(.05)
    raise RuntimeError("virtual HID missing")


with open("/dev/ttyS2","r+b",buffering=0) as bus:
    bus.write(b'{"ready":true}\n')
    for line in bus:
        try:
            request = json.loads(line)
            action = request.pop("action")
            if action == "boot":
                boot(request)
                reply = {"ok":True}
            elif action == "ipc":
                reply = ipc(request)
            elif action == "login":
                start_login(request["user"], request.get("channel", "serial"))
                reply = {"ok":True}
            elif action == "login-result":
                reply = {"exit": logins[request.get("channel", "serial")].wait(timeout=15)}
            elif action == "privilege-setup":
                privilege_setup(request["hash"])
                reply = {"ok": True}
            elif action == "polkit-setup":
                polkit_setup()
                reply = {"ok": True}
            elif action == "sssd-setup":
                sssd_setup(request["password"], request["strategy"], request["cache"])
                reply = {"ok": True}
            elif action == "ldap-offline":
                ldap_server.terminate()
                ldap_server.wait(timeout=10)
                sssd.send_signal(signal.SIGUSR1)
                reply = {"ok": True}
            elif action == "ldap-online":
                start_directory()
                sssd.send_signal(signal.SIGUSR2)
                reply = {"ok": True}
            elif action == "privilege":
                start_privilege(request["route"], request["caller"])
                reply = {"ok": True}
            elif action == "kill-login":
                process = logins[request.get("channel", "serial")]
                process.kill()
                reply = {"exit": process.wait(timeout=10)}
            elif action == "hangup":
                with open("/dev/ttyS1", "rb", buffering=0) as tty:
                    fcntl.ioctl(tty, 0x5437)  # TIOCVHANGUP
                reply = {"exit": logins["serial"].wait(timeout=10)}
            elif action == "vt-setup":
                reply = vt_setup(request.get("geometry"))
            elif action == "vt-expect":
                reply = {"found": request["marker"].encode() in vt_text()}
            elif action == "vt-key":
                length = {"SHA1":32, "SHA256":52, "SHA512":103}[request.get("algorithm", "SHA1")]
                flattened = vt_text().replace(b"\n", b"")
                match = re.search(rb"Setup key: ([A-Z2-7]{%d})" % length, flattened)
                reply = {"key": match[1].decode() if match else ""}
            elif action == "vt-color":
                color = Path("/dev/vcsa1").read_bytes()[5::2]
                reply = {"background_cells": sum(bool(attribute & 0x70) for attribute in color)}
            elif action == "audit-check":
                audit_check(request)
                reply = {"ok": True}
            elif action == "account":
                account_mode(request["mode"])
                reply = {"ok": True}
            elif action == "session-limit":
                path = Path("/etc/security/limits.d/99-fic-native-test.conf")
                if request["enable"]:
                    path.parent.mkdir(exist_ok=True)
                    path.write_text("bob hard maxlogins 0\n")
                else:
                    path.unlink()
                reply = {"ok": True}
            elif action == "clock-set":
                time.clock_settime(time.CLOCK_REALTIME, request["time"])
                reply = {"ok": True}
            elif action == "restart":
                restart()
                reply = {"ok":True}
            elif action == "faillock-baseline":
                faillock_baseline(request["strategy"])
                reply = {"ok": True}
            elif action == "managed-pam-setup":
                reply = managed_pam_setup()
            elif action == "managed-lockout":
                strategy = request["strategy"]
                if strategy not in {"preauth_required","preauth_requisite","authsucc"}:
                    raise ValueError("managed faillock test strategy")
                reply = run_policy_writer("lockout-activate",strategy)
            elif action == "managed-empty-password":
                reply = run_policy_writer("empty-password")
            elif action == "managed-lockout-disable":
                reply = run_policy_writer("rollback","enable_authentication_lockout")
            elif action == "managed-lockout-option":
                name = request["name"]
                if name not in {"deny","fail-interval","unlock-time"}:
                    raise ValueError("managed faillock option")
                reply = run_policy_writer("lockout-"+name,str(int(request["value"])))
            elif action == "managed-password":
                intent = run_policy_writer("intent",str(int(request["quality"])),str(int(request["history"])))
                reply = run_policy_writer("apply") if intent["exit"] == 0 else intent
            elif action == "managed-policy-digest":
                pam = Path("/etc/pam.d")
                names = ["common-auth","common-account","common-password"]
                paths = [pam/name for name in [*names,"fic-empty-password"]]
                paths += sorted(pam.glob("fic-faillock-*")) + sorted(pam.glob("fic-password-*"))
                reply = {path.name:hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
            elif action == "managed-transition-digest":
                paths = (Path("/opt/fic/db/mutation-journal.json"),Path("/etc/security/faillock.conf"),
                         STATE/"journal",STATE/"activation")
                reply = {str(path):hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None
                         for path in paths}
            elif action == "empty-shadow":
                path = Path("/etc/shadow")
                path.write_text(re.sub(r"^alice:[^:]*:", "alice::", path.read_text(), flags=re.MULTILINE))
                reply = {"ok": True}
            elif action == "hide-registration":
                record = STATE / "records" / "1001"
                hidden = STATE / "hidden-alice"
                if request["enable"]:
                    record.rename(hidden)
                else:
                    hidden.rename(record)
                reply = {"ok": True}
            elif action == "guard-digest":
                reply = {"digest": hashlib.sha256(Path("/etc/pam.d/fic-empty-password").read_bytes()).hexdigest()}
            elif action == "tally":
                reply = {"count": tally(request["user"])}
            elif action == "reset-tally":
                sp.run(["/usr/sbin/faillock", "--reset", "--user", request["user"]], check=True)
                reply = {"ok": True}
            elif action == "clock":
                reply = {"time": time.time()}
            elif action == "login-digest":
                reply = {"digest":hashlib.sha256(Path("/etc/pam.d/login").read_bytes()).hexdigest()}
            elif action == "login-identity":
                target = Path("/etc/pam.d/login")
                identity = target.stat()
                reply = {"device": identity.st_dev, "inode": identity.st_ino,
                         "digest": hashlib.sha256(target.read_bytes()).hexdigest()}
            elif action == "detach":
                sp.run(["/usr/sbin/usbip","detach","-p","0"],check=True,
                       stdout=sp.DEVNULL,stderr=sp.DEVNULL)
                reply = {"ok":True}
            elif action == "activation-fsync-fault":
                flag = STATE / "fail-sync"
                if request["enable"]:
                    flag.touch()
                else:
                    flag.unlink()
                reply = {"ok":True}
            elif action == "login-rename-fault":
                flag = STATE / "fail-login-rename"
                if request["enable"]:
                    flag.touch()
                else:
                    flag.unlink()
                reply = {"ok": True}
            elif action == "privilege-rename-fault":
                flag = STATE / "fail-privilege-rename"
                if request["enable"]:
                    flag.touch()
                else:
                    flag.unlink()
                reply = {"ok": True}
            elif action == "privilege-drift":
                target = Path("/etc/pam.d/sudo-i")
                if request["enable"]:
                    privilege_drift["sudo-i"] = target.read_bytes()
                    change = (b"\nauth sufficient pam_permit.so\n" if request.get("incompatible")
                              else b"\n# external fixture drift\n")
                    target.write_bytes(privilege_drift["sudo-i"] + change)
                else:
                    target.write_bytes(privilege_drift.pop("sudo-i"))
                reply = {"digest": hashlib.sha256(target.read_bytes()).hexdigest()}
            elif action == "privilege-drift-digest":
                reply = {"digest": hashlib.sha256(Path("/etc/pam.d/sudo-i").read_bytes()).hexdigest()}
            elif action == "profile-damage":
                path = STATE / "profile"
                if request["enable"]:
                    saved_profile = path.read_bytes()
                    path.write_bytes(b"invalid profile fixture")
                else:
                    path.write_bytes(saved_profile)
                reply = {"ok":True}
            elif action == "attach":
                attach(request["kind"])
                reply = {"ok":True}
            elif action == "drift":
                path = Path("/etc/nsswitch.conf")
                if request["enable"]:
                    path.write_text(path.read_text()+"\n# proof drift\n")
                else:
                    path.write_text(path.read_text().removesuffix("\n# proof drift\n"))
                reply = {"ok":True}
            elif action == "account-drift":
                path = Path("/etc/pam.d/common-account")
                extra = "\naccount optional pam_permit.so\n"
                existing = path.read_text()
                path.write_text(existing + extra if request["enable"] else existing.removesuffix(extra))
                reply = {"ok": True}
            elif action == "reboot":
                daemon.terminate()
                daemon.wait(timeout=10)
                if device:
                    device.terminate()
                    device.wait(timeout=10)
                break
            else:
                raise RuntimeError("unknown test action")
            bus.write(json.dumps(reply).encode()+b"\n")
        except Exception as error:
            # Avoid writing requests, responses or secrets to console logs.
            reason = type(error).__name__
            if isinstance(error, sp.CalledProcessError) and isinstance(error.cmd, list):
                reason += f" ({Path(error.cmd[0]).name}, exit {error.returncode})"
            if isinstance(error, FixtureReadinessError):
                reason += f" ({error})"
            bus.write(json.dumps({"test_error":reason}).encode()+b"\n")
