"""Fresh Debian systemd native FIC runner. Starts only the guest's ssh.service."""
import hmac
import json
import os
import pwd
import re
import secrets
import socket
import struct
import subprocess as sp
import time
from pathlib import Path
import pexpect

D=Path("/run/fic-stage9-v2")
ADMIN_ROOT=Path("/run/fic-mfa-v2-test")
ADMIN_SOCKET=ADMIN_ROOT/"ipc/admin.sock"

def demand(value,label):
    if not value:
        raise RuntimeError(label)

def proof(path):
    s=Path(path).stat()
    return f"{s.st_dev}:{s.st_ino}"

def guard():
    token=os.environ.get("FIC_LAB_TOKEN")
    demand(os.geteuid()==0 and os.environ.get("FIC_LAB_QEMU")=="1"
           and token and (D/"runner-marker").read_text()==token
           and Path("/etc/fic-stage9-guest-token").read_text()==token,
           "disposable QEMU marker required")
    mode=sp.check_output(["systemd-detect-virt","--vm"], text=True).strip()
    root=sp.check_output(["findmnt","-n","-o","SOURCE","/"],text=True).strip()
    demand(mode=="qemu" and root=="/dev/vda"
           and Path("/proc/sys/kernel/random/boot_id").read_text().strip()!=os.environ["FIC_LAB_HOST_BOOT"]
           and Path("/proc/1/comm").read_text().strip()=="systemd"
           and proof("/proc/self/ns/mnt")==proof("/proc/1/ns/mnt")
           and Path("/proc/self/uid_map").read_text().split()==["0","0","4294967295"]
           and sorted(p.name for p in Path("/sys/class/net").iterdir())==["lo"],
           "guest kernel, initial user namespace, systemd, and loopback isolation required")
    demand('VERSION_ID="13"' in Path("/etc/os-release").read_text(), "Debian 13 required")

def run(*a, data=None, timeout=25):
    p=sp.run(a,input=data,capture_output=True,timeout=timeout)
    demand(p.returncode == 0,f"{Path(a[0]).name} exit={p.returncode}")
    return p.stdout

def admin(operation, **fields):
    # Same framing and message vocabulary as tests/integration/mfa-v2/system/guest.py.
    request=dict(fields,operation=operation,api_version=1,command="mfa_v2")
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(210)
        conn.connect(str(ADMIN_SOCKET))
        conn.sendall(json.dumps(request).encode())
        result=bytearray()
        while True:
            packet=conn.recv(65536)
            demand(len(packet)>=16, f"{operation}: incomplete IPC frame")
            magic, length, offset, chunk=struct.unpack("!4I",packet[:16])
            demand(magic==0x464943 and offset==len(result) and len(packet)==chunk+16
                   and offset+chunk<=length<=1024*1024,
                   f"{operation}: malformed IPC frame")
            result+=packet[16:]
            if len(result)==length:
                reply=json.loads(result)
                if not reply.get("ok"):
                    code=reply.get("message","failure")
                    if not isinstance(code,str) or not re.fullmatch(r"[A-Za-z0-9_]{1,60}",code):
                        code="failure"
                    raise RuntimeError(f"{operation}: {code}")
                return reply

def otp(seed, step):
    mac=hmac.digest(bytes.fromhex(seed), struct.pack(">Q",step), "sha1")
    off=mac[-1]&15
    return f"{(int.from_bytes(mac[off:off+4],'big')&0x7fffffff)%1000000:06d}"

def current_step():
    now=time.time()
    if now%30>25:
        time.sleep(30-now%30 + .3)
    return int(time.time())//30

def start_real_ssh():
    run("ssh-keygen","-A")
    run("systemctl","reset-failed","ssh.service")
    run("systemctl","start","ssh.service")
    run("systemctl","is-active","--quiet","ssh.service")
    with socket.create_connection(("127.0.0.1",22),timeout=4) as connection:
        demand(connection.recv(512).startswith(b"SSH-2.0-OpenSSH"),"actual OpenSSH listener absent")
    return run("systemctl","show","-p","InvocationID","--value","ssh.service").strip()

def provision_ssh_keys(users):
    D.mkdir(mode=0o700, parents=True, exist_ok=True)
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(D/"id"))
    for user in users:
        account = pwd.getpwnam(user)
        folder = Path(account.pw_dir)/".ssh"
        folder.mkdir(mode=0o700)
        key = folder/"authorized_keys"
        key.write_bytes((D/"id.pub").read_bytes())
        key.chmod(0o600)
        for path in (folder, key):
            os.chown(path, account.pw_uid, account.pw_gid)


def install_fixture(users):
    os.umask(0o022)
    password={}
    for user in users:
        run("useradd","-m","-s","/bin/sh",user)
        password[user]=secrets.token_urlsafe(24)
    run("chpasswd",data="".join(f"{u}:{v}\n" for u,v in password.items()).encode())
    run("groupadd","--system","fic")
    # Reproduce packaged configuration authority, with the exact shipped
    # PASSIVE default. The real required incident PAM gate remains installed.
    import grp
    group = grp.getgrnam("fic").gr_gid
    product = Path("/opt/fic")
    conf = product/"config"
    conf.mkdir(exist_ok=True)
    for path in (product,conf):
        os.chown(path,0,group)
        path.chmod(0o2750)
    global_conf = conf/"GLOBAL.conf"
    global_conf.write_bytes((D/"GLOBAL.conf").read_bytes())
    os.chown(global_conf,0,group)
    global_conf.chmod(0o640)
    nss=Path("/etc/nsswitch.conf")
    data=nss.read_text()
    for db in ("passwd","group","shadow"):
        data,count=re.subn(rf"(?m)^{db}:.*$",db+": files",data)
        demand(count==1,"stock NSS database line not found")
    nss.write_text(data)
    provision_ssh_keys(password)
    ADMIN_ROOT.mkdir(mode=0o755)
    (ADMIN_ROOT/"ipc").mkdir(mode=0o755)
    run("install","-o","root","-g","root","-m","0755",str(D/"admin"),"/usr/local/sbin/fic-stage9-admin")
    pam=Path("/usr/lib/x86_64-linux-gnu/security")
    for so in ("pam_fic_factor.so","pam_fic_ssh_stage.so","pam_fic_ssh_stage_v2.so","pam_fic_access.so"):
        src=D/so
        if src.is_file():
            original = src.stat().st_size
            target = pam/so
            run("install","-o","root","-g","root","-m","0644",str(src),str(target))
            # Only the disposable container copy is stripped. Never change mounted
            # or caller build artifacts; preserve ELF exported/dynamic symbols.
            run("strip","--strip-unneeded",str(target))
            print(f"{so}: {original} -> {target.stat().st_size} bytes (guest copy)",flush=True)
    total=sum(p.stat().st_size for p in pam.glob("*.so") if p.is_file())
    print(f"guest PAM module directory regular shared objects: {total} bytes",flush=True)
    # Install only the existing required incident account prerequisite for
    # sshd in this disposable guest, before common-account numeric controls.
    # This is not MFA route generation; ENABLE must create its dedicated
    # v2 service, slot, runtime transition, graph, and journal receipt itself.
    sshd=Path("/etc/pam.d/sshd")
    original=sshd.read_text()
    demand("pam_fic_access.so" not in original and original.count("@include common-auth")==1,
           "expected stock guest sshd PAM baseline")
    sshd.write_text("account required pam_fic_access.so\n"+original)
    return password
