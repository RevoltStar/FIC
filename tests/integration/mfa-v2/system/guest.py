"""PID 1 launches this private RPC driver in the offline VM."""
import hashlib
import fcntl
import json
import os
import re
import socket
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
            bus.write(json.dumps({"test_error":type(error).__name__}).encode()+b"\n")
