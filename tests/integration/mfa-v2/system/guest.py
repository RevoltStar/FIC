"""PID 1 launches this private RPC driver in the offline VM."""
import hashlib
import json
import os
import socket
import struct
import subprocess as sp
import time
from pathlib import Path

ROOT = "/run/fic-mfa-v2-test"
STATE = Path("/var/lib/fic-mfa-v2-system")
SOCKET = ROOT + "/ipc/admin.sock"
daemon = None
device = None
login = None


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


def ipc(request):
    request = dict(request, api_version=1, command="mfa_v2")
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(10)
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


def start_login(user):
    global login
    if login:
        login.wait(timeout=12)
    with open("/dev/ttyS1", "r+b", buffering=0) as tty:
        login = sp.Popen(["/bin/setsid", "-c", "/usr/bin/login", user],
                         stdin=tty, stdout=tty, stderr=tty)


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
                start_login(request["user"])
                reply = {"ok":True}
            elif action == "login-result":
                reply = {"exit":login.wait(timeout=15)}
            elif action == "restart":
                restart()
                reply = {"ok":True}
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
            bus.write(json.dumps({"test_error":type(error).__name__}).encode()+b"\n")
