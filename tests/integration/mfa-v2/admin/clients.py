"""Debian 13 root-only fixture. Keep all live provisioning and replies in memory."""
import base64
import fcntl
import hmac
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import struct
import subprocess as sp
import sys
import termios
import time

if os.geteuid():
    sys.exit(77)
server, cli, gui = sys.argv[1:4]
root = Path("/run/fic-mfa-v2-test")
path = root/"ipc/admin.sock"
records = root/"state"
os.environ.update(QT_QPA_PLATFORM="offscreen", LANG="C.UTF-8", LC_ALL="C.UTF-8")
secrets = []
log = bytearray()


def command(*args, fail=False):
    r = sp.run([cli, "mfa", *args], capture_output=True, start_new_session=True, timeout=10)
    log.extend(r.stdout+r.stderr)
    assert (r.returncode == 1 if fail else r.returncode == 0), args[0]
    return r.stdout


def start(mode="serve"):
    global process
    process = sp.Popen([server, mode, root], stdout=sp.PIPE, stderr=sp.STDOUT)
    for _ in range(500):
        if path.exists():
            return
        time.sleep(.01)
    raise RuntimeError("startup")


def stop():
    process.terminate()
    output, _ = process.communicate(timeout=10)
    log.extend(output)
    assert process.returncode == 0


def otp(key, counter, digits=6, algorithm="sha1"):
    raw = base64.b32decode(key+b"="*(-len(key) % 8))
    digest = hmac.digest(raw, struct.pack(">Q", counter), algorithm)
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset+4], "big") & 0x7fffffff
    code = str(value % (10**digits)).zfill(digits).encode()
    secrets.extend([key, raw.hex().encode(), b'"'+code+b'"'])
    return code+b"\n"


def step():
    left = 30-time.time()%30
    if left < 3:
        time.sleep(left+.1)
    return int(time.time())//30


def verify(key, hotp):
    if not hotp:
        time.sleep(30-time.time()%30+.1)
    proof = otp(key, 1 if hotp else step())
    result = sp.run([server, "verify-next", root], input=proof, capture_output=True)
    assert result.returncode == 0, "next code"


def decode(data):
    return sp.run(["zbarimg", "-q", "--raw", "-"], input=data,
                  capture_output=True, check=True).stdout.strip()


def terminal(data, directory=None):
    lines = re.findall(rb'\x1b\[30;107m(.*?)\x1b\[0m', data)
    assert lines
    w = len(lines[0].decode())
    assert len(lines) == (w+1)//2
    image = bytearray(f"P5\n{w*6} {w*6}\n255\n".encode())
    for y in range(w):
        line = lines[y//2].decode()
        assert len(line) == w
        image.extend(b"".join((b"\x00" if c in ("█▀", "█▄")[y%2] else b"\xff")*6 for c in line)*6)
    if directory:
        (directory/"terminal.pgm").write_bytes(image)
    return decode(image)


def private():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def tty(op="create", hotp=False, cancel=False, narrow=False, issue=False, restart=False, expired=False,
        account="alice", expected=None, directory=None):
    master, slave = pty.openpty()
    old = termios.tcgetattr(slave)
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 100, 25 if narrow else 160, 0, 0))
    args = ["token", "issue", "bob", "--ttl", "300", "--uses", "2"] if issue else [op, account]
    with sp.Popen([cli, "mfa", *args], stdin=slave, preexec_fn=private,
                  stdout=sp.PIPE, stderr=sp.PIPE) as p:
        data = bytearray()
        while select.select([master], [], [], 4)[0]:
            data.extend(os.read(master, 16384))
            if b"empty cancels" in data or (issue and re.search(rb'[A-Z2-7]{32}', data)):
                break
        if issue:
            secrets.append(re.search(rb'[A-Z2-7]{32}', data)[0])
            key = None
        else:
            assert not termios.tcgetattr(slave)[3] & termios.ECHO
            key = re.search(rb'Manual key: ([A-Z2-7]+)', data)[1]
            secrets.append(key)
            if narrow:
                assert b"Enlarge" in data and b"\033[30;" not in data
            else:
                uri = terminal(data, directory)
                assert b"secret="+key+b"&" in uri
                if expected:
                    assert uri == expected
                else:
                    assert uri.endswith(b"&counter=0" if hotp else b"&period=30")
                secrets.append(uri)
            if restart:
                stop()
                start()
            if expired:
                time.sleep(.6)
            if cancel:
                p.send_signal(signal.SIGINT)
            else:
                os.write(master, otp(key, 0 if hotp else step()))
        out, err = p.communicate(timeout=10)
        log.extend(out+err)
        assert p.returncode == int(cancel or restart or expired)
        assert termios.tcgetattr(slave) == old
    os.close(master)
    os.close(slave)
    return key


def panel(mode, hotp=False, *extra):
    r, w = os.pipe()
    env = dict(os.environ, TEST_WRITE=str(w), TEST_READ="0")
    with sp.Popen([gui, mode, *extra], stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT,
                  pass_fds=(w,), env=env) as p:
        os.close(w)
        key = None
        if mode == "otp":
            assert select.select([r], [], [], 15)[0]
            key = os.read(r, 1024).strip()
            if key:
                p.stdin.write(otp(key, 0 if hotp else step()))
                p.stdin.flush()
        os.close(r)
        output, _ = p.communicate(timeout=60)
        log.extend(output)
        assert p.returncode == 0, (mode, re.findall(rb'failed at line [0-9]+', output))
        return key


def run():
    sp.run([server, "init", root], check=True)
    start()
    try:
        assert b"Released" in command("status")
        assert not command("list")
        command("enable", fail=True)
        command("create", "alice", fail=True)
        assert not command("list")
        panel("profiles")
        panel("cancel")
        tty(cancel=True, narrow=True)
        tty(restart=True)
        stop()
        start("short")
        tty(expired=True)
        stop()
        start()
        for hotp in (False, True):
            if hotp:
                panel("set")
            command("profile", "HOTP" if hotp else "TOTP", "--limit", "10")
            key = tty(hotp=hotp)
            verify(key, hotp)
            assert b"confirmed" in command("list", "alice")
            verify(tty("replace", hotp, narrow=True), hotp)
            (records/"pause-system").touch()
            command("enable", fail=True)
            assert b"Transition incomplete" in command("status")
            panel("partial")
            (records/"pause-system").unlink()
            command("enable")
            command("profile", "FIDO", fail=True)
            command("revoke", "alice", fail=True)
            command("token", "issue", "bob", fail=True)
            tty(issue=True)
            command("token","issue","bob",fail=True)
            status = command("token", "status", "bob")
            assert b"Active" in status
            grant = re.search(rb'Grant ID=(\d+)', status)[1]
            command("token", "revoke", "bob", grant.decode())
            panel("issue")
            assert b"No record" in command("token", "status", "bob")
            command("disable")
            command("revoke", "alice")
            verify(panel("otp", hotp), hotp)
            command("revoke", "alice")
        command("profile", "FIDO")
        assert b"FIDO" in command("status")
    finally:
        stop()
    log.extend((records/"audit").read_bytes())
    log.extend((records/"journal").read_bytes())
    assert not any(s in log for s in secrets)


if __name__ == "__main__":
    root.mkdir(mode=0o755)
    try:
        run()
    finally:
        shutil.rmtree(root)
