"""Debian 13 System MFA login acceptance, with private serial RPC and tty."""
import contextlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def make_credentials():
    global password, password_hash
    password = secrets.token_urlsafe(16)
    password_hash = sp.check_output(["openssl","passwd","-6","-stdin"],input=(password+"\n").encode()).decode().strip()


class Guest:
    def __init__(self, bus, terminal):
        self.bus = bus
        self.rpc = bus.makefile("rb")
        self.terminal = terminal
        self.pending = b""
        require(json.loads(self.rpc.readline()).get("ready"), "VM boot")
        self.call("boot", hash=password_hash)

    def call(self, action, **fields):
        self.bus.sendall(json.dumps(dict(action=action, **fields)).encode()+b"\n")
        reply = json.loads(self.rpc.readline())
        require("test_error" not in reply, action + ": " + reply.get("test_error",""))
        return reply

    def admin(self, operation, *, ok=True, **fields):
        reply = self.call("ipc", operation=operation, **fields)
        require(reply.get("ok") == ok,
                operation + ": " + (reply.get("message","") if not reply.get("ok") else "unexpected success"))
        return reply

    def expect(self, suffix):
        return self.expect_one(suffix)[0]

    def expect_one(self, *suffixes):
        end = time.monotonic()+30
        while True:
            matches = [(self.pending.find(suffix), suffix) for suffix in suffixes if suffix in self.pending]
            if matches:
                _, suffix = min(matches)
                prefix, self.pending = self.pending.split(suffix,1)
                return prefix, suffix
            self.terminal.settimeout(max(.1,end-time.monotonic()))
            chunk = self.terminal.recv(4096)
            require(bool(chunk), "serial tty closed")
            self.pending += chunk
            require(time.monotonic()<end and len(self.pending)<65536,"login prompt timeout")

    def login(self, *, user="alice", password_ok=True, answer=None, fido=False, success=False,
              before_answer=None):
        self.pending = b""
        self.call("login",user=user)
        self.expect(b"Password:")
        primary = password if password_ok else "deliberately-wrong"
        time.sleep(.15)
        self.terminal.sendall((primary+"\r").encode())
        if answer is not None:
            self.expect(b"Verification code:")
            if before_answer:
                before_answer()
            time.sleep(.15)
            self.terminal.sendall(answer.encode()+b"\r")
        if fido:
            self.expect(b"Touch your registered security key.")
        if success:
            uid = 1001 if user == "alice" else 1002
            self.expect(f"FIC_SESSION uid={uid} loginuid={uid}".encode())
        else:
            prefix = self.expect(b"Login incorrect")
            require(b"FIC_SESSION" not in prefix+self.pending, "unexpected unprivileged session")
            if answer is None and not fido:
                require(b"Verification code:" not in prefix and b"Touch your" not in prefix,
                        "unexpected second-factor conversation")
        outcome = self.call("login-result")
        if success:
            require(outcome["exit"]==0,"successful session exit status")
        # Drain final line endings before the next worker owns the terminal.
        self.terminal.setblocking(False)
        try:
            while self.terminal.recv(4096):
                pass
        except BlockingIOError:
            pass
        self.terminal.settimeout(20)

    def get_row(self):
        return next(row for row in self.admin("list")["entries"] if row["user"]=="alice")

    def remove(self):
        row = self.get_row()
        self.admin("revoke",**{k:row[k] for k in ("user","uid","instance","revision")})

    def code(self, seed, counter=None):
        if counter is None:
            now = self.call("clock")["time"]
            if 30-now%30 < 3:
                time.sleep(30-now%30+.2)
                now = self.call("clock")["time"]
            counter = int(now)//30
        digest = hmac.digest(bytes.fromhex(seed),struct.pack(">Q",counter),"sha1")
        offset = digest[-1]&15
        return "%06d" % ((int.from_bytes(digest[offset:offset+4],"big")&0x7fffffff)%1000000)

    def wait_step(self):
        now = self.call("clock")["time"]
        time.sleep(30-now%30+.2)

    def enroll(self, provider, user="alice"):
        profile = {"provider":provider}
        if provider != "FIDO":
            profile["limit"] = 10  # Exercise replay without triggering the rate limit.
        self.admin("profile",profile=profile)
        subject = self.admin("resolve",user=user)
        entry = self.admin("create",user=user,uid=subject["uid"])
        ticket = entry["ticket"]
        if provider=="FIDO":
            for desired in ("Pending","Confirmed"):
                if desired=="Confirmed":
                    self.admin("confirm",ticket=ticket)
                for _ in range(150):
                    state = self.admin("poll",ticket=ticket)["state"]
                    if state==desired:
                        break
                    require(state=="Working","FIDO job")
                    time.sleep(.1)
                else:
                    raise RuntimeError("FIDO job timeout")
            return None
        seed = entry["seed_hex"]
        self.admin("confirm",ticket=ticket,answer=self.code(seed,0 if provider=="HOTP" else None))
        return seed


@contextlib.contextmanager
def boot(directory, disk, *, renumber=False, enrollment=False, vt=False):
    with contextlib.ExitStack() as stack:
        servers = []
        for name in ("tty","rpc","parallel") if enrollment else ("tty","rpc"):
            server = stack.enter_context(socket.socket(socket.AF_UNIX))
            path = directory / name
            path.unlink(missing_ok=True)
            server.bind(str(path))
            server.listen(1)
            server.settimeout(25)
            servers.append(server)
        command = ["qemu-system-x86_64","-cpu","max","-accel","tcg","-smp","2","-m","768",
                   "-display","none","-nic","none","-no-reboot",
                   "-kernel","kernel","-initrd","init.gz",
                   "-append","console=ttyS0 quiet panic=1",
                   "-drive",f"file={disk},if=virtio,cache=none,format=raw",
                   "-serial","stdio","-serial",f"unix:{directory}/tty","-serial",f"unix:{directory}/rpc"]
        if enrollment:
            command += ["-serial", f"unix:{directory}/parallel",
                        "-qmp", f"unix:{directory}/qmp,server=on,wait=off"]
            (directory/"qmp").unlink(missing_ok=True)
        if vt:
            command[command.index("-append") + 1] += " vga=0x317"
        if renumber:
            dummy = directory / "dummy.raw"
            with dummy.open("wb") as image:
                image.truncate(1024*1024)
            append = command.index("-append") + 1
            command[append] += " fic-state=vdb"
            drive = command.index("-drive")
            command[drive:drive] = ["-drive", f"file={dummy},if=virtio,format=raw"]
        with open(directory/"console","wb") as log:
            host = sp.Popen(command,stdin=sp.DEVNULL,stdout=log,stderr=log)
            try:
                tty = stack.enter_context(servers[0].accept()[0])
                bus = stack.enter_context(servers[1].accept()[0])
                bus.settimeout(60)
                if enrollment:
                    parallel = stack.enter_context(servers[2].accept()[0])
                guest = Guest(bus,tty)
                if enrollment:
                    guest.parallel = parallel
                    guest.console = directory/"console"
                yield guest
                bus.sendall(b'{"action":"reboot"}\n')
                require(host.wait(timeout=20)==0,"VM orderly reboot")
            finally:
                if host.poll() is None:
                    host.kill()
                    host.wait()


def status(guest, expected):
    result = guest.admin("status")
    require(result["lifecycle"]==expected,"expected "+expected+", got "+result["lifecycle"])
    return result["generation"]


def run(directory, disk, which):
    if which == "retry":
        with boot(directory, disk) as guest:
            seed = guest.enroll("HOTP")
            identity = guest.call("login-identity")
            guest.call("login-rename-fault", enable=True)
            guest.admin("enable", ok=False)
            generation = status(guest, "Partial")
            require(guest.call("login-identity") == identity, "failed rename changed predecessor")
        with boot(directory, disk, renumber=True) as guest:
            moved = guest.call("login-identity")
            require(moved["device"] != identity["device"] and moved["inode"] == identity["inode"] and
                    moved["digest"] == identity["digest"], "predecessor was not renumbered intact")
            guest.call("login-rename-fault", enable=False)
            guest.admin("enable")
            require(status(guest, "Applied") == generation, "retry replaced generation")
            guest.login(answer=guest.code(seed, 1), success=True)
            guest.admin("disable")
            require(guest.call("login-digest") == {"digest": identity["digest"]}, "retry release baseline")
            print("System login: retried prepared publication after device renumbering", flush=True)
        return
    if which != "otp":
        with boot(directory,disk) as guest:
            baseline = guest.call("login-digest")
            guest.call("attach",kind=which)
            guest.enroll("FIDO")
            guest.admin("enable")
            require(status(guest,"Applied")>0,"System generation")
            guest.login(fido=True,success=True)
            guest.call("detach")
            guest.login(fido=True)
            guest.call("profile-damage",enable=True)
            guest.admin("status",ok=False)
            guest.admin("disable")
            require(guest.call("login-digest")==baseline,"FIDO release did not restore original login bytes")
            guest.call("profile-damage",enable=False)
            status(guest,"Released")
            guest.login(success=True)
            print(which+": verified real login and release",flush=True)
        return
    with boot(directory,disk) as guest:
        status(guest,"Released")
        baseline = guest.call("login-digest")
        guest.login(success=True)
        guest.admin("enable",ok=False)
        seed = guest.enroll("TOTP")
        # Arm the rename-specific failpoint on a replacement of a durable
        # snapshot. The first publish uses a separate exclusive-create path.
        guest.admin("enable")
        previous = status(guest,"Applied")
        guest.admin("disable")
        guest.call("activation-fsync-fault",enable=True)
        guest.admin("enable",ok=False)
        prepared = status(guest,"Partial")
        guest.login()
        guest.call("activation-fsync-fault",enable=False)
        guest.admin("enable")
        first = status(guest,"Applied")
        require(first == prepared and first > previous,"retry changed prepared generation")
        guest.admin("enable")
        require(status(guest,"Applied")==first,"reapply changed generation")
        guest.call("restart")
        require(status(guest,"Applied")==first,"restart changed generation")
        guest.login(password_ok=False)
        guest.login(user="bob")
        slot = int(guest.call("clock")["time"]) // 30
        nearby = {guest.code(seed,counter) for counter in range(slot-1,slot+3)}
        wrong = next(f"{n:06}" for n in range(5) if f"{n:06}" not in nearby)
        guest.login(answer=wrong)
        guest.wait_step()
        code = guest.code(seed)
        guest.login(answer=code,before_answer=lambda:guest.call("drift",enable=True))
        guest.call("drift",enable=False)
        guest.login(answer=code,success=True)
        guest.login(answer=code)
        guest.call("drift",enable=True)
        status(guest,"RecoveryRequired")
        guest.login()
        guest.call("drift",enable=False)
        status(guest,"Applied")
        identity = guest.call("login-identity")
        print("TOTP: initialized, applied, restarted, login, rejection, reapply and drift",flush=True)
    with boot(directory,disk,renumber=True) as guest:
        moved = guest.call("login-identity")
        require(moved["device"] != identity["device"], "device must be renumbered")
        require((moved["inode"], moved["digest"]) == (identity["inode"], identity["digest"]),
                "renumbering changed the published PAM file")
        print("System login: preserved inode and bytes across device renumbering", flush=True)
        require(status(guest,"Applied")==first,"reboot changed generation")
        guest.admin("enable")
        require(status(guest,"Applied")==first,"reapply after device renumbering changed generation")
        guest.wait_step()
        guest.login(answer=guest.code(seed),success=True)
        before = guest.get_row()
        guest.admin("disable")
        status(guest,"Released")
        require(guest.get_row()==before,"release changed registration")
        require(guest.call("login-digest")==baseline,"OTP release did not restore original login bytes")
        guest.login(success=True)
        guest.admin("enable")
        require(status(guest,"Applied")>first,"new activation reused generation")
        guest.admin("disable")
        guest.remove()
        seed = guest.enroll("HOTP")
        guest.admin("enable")
        code = guest.code(seed,1)
        guest.login(answer=code,success=True)
        guest.login(answer=code)
        guest.admin("disable")
        status(guest,"Released")
        print("TOTP: reboot and new generation. HOTP: login, replay rejection and release",flush=True)


if __name__=="__main__":
    make_credentials()
    for which in sys.argv[1:] or ("otp","dual","legacy","retry"):
        with tempfile.TemporaryDirectory(dir="/tmp",prefix="fic81-") as tmp:
            directory = Path(tmp)
            disk = directory/"root.ext4"
            with open(disk,"wb") as target:
                target.truncate(96*1024*1024)
            sp.run(["mkfs.ext4","-q","-F",str(disk)],check=True)
            try:
                run(directory,disk,which)
            except Exception:
                # Console contains boot diagnostics only. Login runs on ttyS1.
                console = directory / "console"
                if console.exists():
                    print(console.read_text(errors="replace"),file=sys.stderr)
                raise
