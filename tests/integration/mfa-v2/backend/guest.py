"""Exercise the shipped daemon entry point and socket in a disposable guest."""
import base64
import fcntl
import hmac
import json
import os
from pathlib import Path
import pty
import pwd
import re
import select
import socket
import struct
import subprocess
import sys
import termios
import time
from urllib.parse import parse_qs, unquote, urlsplit


ASSETS = Path("/var/lib/fic-stage112")
SOCKET = "/run/fic/fic.sock"
JOURNAL = Path("/opt/fic/db/mutation-journal.json")
PROFILE = Path("/opt/fic/db/mfa-v2/profile")
REGISTRATIONS = Path("/etc/security/fic-mfa-v2")


def request(command, expected=True, **data):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(150)
        client.connect(SOCKET)
        client.sendall(json.dumps(dict(data, api_version=1, command=command)).encode())
        body = bytearray()
        while True:
            frame = client.recv(65536)
            assert len(frame) >= 16, f"{command}: incomplete frame"
            magic, total, offset, count = struct.unpack("!4I", frame[:16])
            assert magic == 0x464943 and offset == len(body) and count == len(frame) - 16
            assert offset + count <= total <= 1024 * 1024
            body.extend(frame[16:])
            if len(body) == total:
                break
    result = json.loads(body)
    assert result["api_version"] == 1 and result["ok"] is expected, (
        command, data.get("operation"), data.get("policy"), result.get("message"))
    return result


def admin(operation, expected=True, **data):
    return request("mfa_v2", expected, operation=operation, **data)


def run(*args):
    subprocess.run(args, check=True, timeout=150)


def restart():
    run("systemctl", "restart", "fic.service")
    run("systemctl", "is-active", "--quiet", "fic.service")


def register(user):
    entry = dict(user=user, uid=pwd.getpwnam(user).pw_uid)
    begin = admin("create", **entry)
    mac = hmac.digest(bytes.fromhex(begin["seed_hex"]), bytes(8), "sha1")
    offset = mac[-1] & 15
    otp = (int.from_bytes(mac[offset:offset + 4], "big") & 0x7fffffff) % 1000000
    admin("confirm", ticket=begin["ticket"], answer=f"{otp:06d}")
    return entry


CLI = ASSETS / "fic-cli"


def cli(*args, expected=0, timeout=40):
    result = subprocess.run([CLI, "mfa", *args], env=dict(os.environ, LC_ALL="C.UTF-8"),
                            capture_output=True, timeout=timeout)
    assert result.returncode == expected, ("fic-cli", args[0], result.returncode)
    return result.stdout


def private_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def cli_issue_grant(user):
    master, slave = pty.openpty()
    try:
        result = subprocess.run([CLI, "mfa", "token", "issue", user, "--ttl", "600"],
                                env=dict(os.environ, LC_ALL="C.UTF-8"), stdin=slave,
                                capture_output=True, preexec_fn=private_terminal, timeout=40)
        assert result.returncode == 0 and select.select([master], [], [], 2)[0]
        display = os.read(master, 8192)
        token = re.search(rb"[A-Z2-7]{32}", display)
        assert token and token[0] not in result.stdout + result.stderr
    finally:
        os.close(master)
        os.close(slave)


def cli_enroll(user, provider, cancel=False):
    master, slave = pty.openpty()
    mode = termios.tcgetattr(slave)
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 100, 160, 0, 0))
    process = subprocess.Popen([CLI, "mfa", "create", user],
                               env=dict(os.environ, LC_ALL="C.UTF-8"), stdin=slave,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               preexec_fn=private_terminal)
    try:
        output = bytearray()
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline and b"empty cancels" not in output:
            if select.select([master], [], [], 0.2)[0]:
                output.extend(os.read(master, 8192))
            if process.poll() is not None:
                break
        key = re.search(rb"Manual key: ([A-Z2-7]+)", output)
        assert key and not termios.tcgetattr(slave)[3] & termios.ECHO
        lines = re.findall(rb"\x1b\[30;107m(.*?)\x1b\[0m", output)
        width = len(lines[0].decode())
        assert len(lines) == (width + 1) // 2
        pgm = bytearray(f"P5\n{width * 6} {width * 6}\n255\n".encode())
        for y in range(width):
            line = lines[y // 2].decode()
            assert len(line) == width
            pgm.extend(b"".join((b"\x00" if c in ("█▀", "█▄")[y % 2] else b"\xff") * 6
                                for c in line) * 6)
        decoded = subprocess.run(["zbarimg", "-q", "--raw", "-"], input=pgm,
                                 capture_output=True, timeout=5)
        assert decoded.returncode == 0
        uri = urlsplit(decoded.stdout.decode().strip())
        params = parse_qs(uri.query)
        assert uri.scheme == "otpauth" and uri.netloc == provider.lower()
        assert params["secret"] == [key[1].decode()] and params["digits"] == ["6"]
        assert unquote(uri.path).endswith(":" + user) and params["algorithm"] == ["SHA1"]
        assert params["period" if provider == "TOTP" else "counter"] == [
            "30" if provider == "TOTP" else "0"]
        if cancel:
            os.write(master, b"\n")
        else:
            raw = key[1]
            seed = base64.b32decode(raw + b"=" * (-len(raw) % 8))
            if provider == "TOTP" and 30 - time.time() % 30 < 3:
                time.sleep(30 - time.time() % 30 + 0.1)
            counter = 0 if provider == "HOTP" else int(time.time()) // 30
            digest = hmac.digest(seed, struct.pack(">Q", counter), "sha1")
            offset = digest[-1] & 15
            code = (int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff) % 1000000
            os.write(master, f"{code:06d}\n".encode())
        stdout, stderr = process.communicate(timeout=40)
        assert process.returncode == int(cancel) and termios.tcgetattr(slave) == mode
        assert key[1] not in stdout + stderr and b"otpauth://" not in stdout + stderr
        return None if cancel else seed
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
        os.close(master)
        os.close(slave)


def check_clients():
    assert b"Released" in cli("status")
    assert b"TOTP" in cli("profile", "TOTP")
    cli_enroll("ficbackend", "TOTP")
    assert b"confirmed" in cli("list", "ficbackend")
    cli("revoke", "ficbackend")
    assert b"HOTP" in cli("profile", "HOTP")
    cli_enroll("ficbackend", "HOTP", cancel=True)
    cli_enroll("ficbackend", "HOTP")
    assert b"confirmed" in cli("list", "ficbackend")
    cli("revoke", "ficbackend")
    cli("grace", "2")
    run("env", "QT_QPA_PLATFORM=offscreen", str(ASSETS / "fic-gui"), "--gui-smoke-test")
    if (ASSETS / "gui_probe.py").exists():
        for lang in ("en", "ru"):
            request("set_policy_value", module="GLOBAL", policy="lang", value=lang)
            assert request("localization_bundle")["language"] == lang
            run("dbus-run-session", "--", "xvfb-run", "-a", "-s",
                "-screen 0 1280x900x24", "python3", str(ASSETS / "gui_probe.py"), lang)
    print("BACKEND standard CLI OTP profile, registration and cancellation; GUI smoke PASS", flush=True)


def check_state():
    assert Path("/var/lib/fic-lifecycle/status").read_text() == "INSTALLED\n"
    assert PROFILE.is_file() and JOURNAL.is_file()
    assert Path("/run/fic/mfa-v2/store.lock").stat().st_mode & 0o7777 == 0o600
    assert not Path("/opt/fic/db/mfa-v2/package").exists()
    assert not Path("/opt/fic/db/mfa-v2/journal").exists()


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--unprivileged":
        try:
            admin("status")
        except PermissionError:
            print("BACKEND unauthorized IPC refused", flush=True)
            return
        raise RuntimeError("unprivileged client reached protected IPC")
    marker = (ASSETS / "marker").read_text().strip()
    if (not marker or f"fic.stage112={marker}" not in Path("/proc/cmdline").read_text().split()
            or Path("/proc/1/comm").read_text().strip() != "systemd"
            or Path("/proc/sys/kernel/random/boot_id").read_text() == (ASSETS / "host-boot").read_text()
            or [link.name for link in Path("/sys/class/net").iterdir()] != ["lo"]
            or 'VERSION_ID="13"' not in Path("/etc/os-release").read_text()):
        raise RuntimeError("disposable Debian 13 guest required")
    if (ASSETS / "reboot").exists():
        run("systemctl", "start", "fic.service")
        check_state()
        previous = json.loads((ASSETS / "reboot").read_text())
        rows = admin("list")["entries"]
        assert any(row.get("user") == "ficbackend" and row["state"] == "Confirmed" for row in rows)
        assert Path("/proc/sys/kernel/random/boot_id").read_text().strip() != previous["boot"]
        state = admin("status")
        assert state["lifecycle"] == "Applied" and state["generation"] == previous["generation"]
        profile = PROFILE.read_bytes()
        try:
            PROFILE.write_text("damaged fixture profile\n")
            if CLI.exists():
                assert b"Operation completed" in cli("disable")
            else:
                admin("disable")
        finally:
            PROFILE.write_bytes(profile)
        assert admin("status")["lifecycle"] == "Released"
        assert Path("/etc/pam.d/login").read_bytes().hex() == previous["login"]
        assert any(row.get("user") == "ficbackend" and row["state"] == "Confirmed"
                   for row in admin("list")["entries"])
        request("disable_policy", module="IDENTITY_ACCESS", policy="disable_nopasswdlogin")
        request("disable_policy", module="IDENTITY_ACCESS", policy="user_default_shell")
        print("BACKEND shared journal and release after reboot PASS", flush=True)
        print("FIC_STAGE112_REBOOT_PASS", flush=True)
        return

    ssh = (ASSETS / "ssh-mode").exists()
    if ssh:
        run("ssh-keygen", "-A")
        run("systemctl", "reset-failed", "ssh.service")
        run("systemctl", "start", "ssh.service")
    else:
        run("dpkg", "--purge", "openssh-server")
    run("pam-auth-update", "--package", "--disable", "sss", "pwquality")
    nss = Path("/etc/nsswitch.conf")
    nss.write_text("".join(f"{line.partition(':')[0]}: files\n"
                           if line.partition(":")[0] in {"passwd","group","shadow"}
                           else line for line in nss.read_text().splitlines(keepends=True)))
    run("dpkg", "-i", str(ASSETS / "fic-dick.deb"), str(ASSETS / "fic.deb"))
    run("systemctl", "stop", "fic.service")
    run("install", "-m", "0755", str(ASSETS / "fic"), "/opt/fic/bin/fic")
    run("install", "-m", "0644", str(ASSETS / "pam_fic_factor.so"),
        "/usr/lib/x86_64-linux-gnu/security/pam_fic_factor.so")
    if ssh:
        run("install", "-m", "0644", str(ASSETS / "pam_fic_ssh_stage_v2.so"),
            "/usr/lib/x86_64-linux-gnu/security/pam_fic_ssh_stage_v2.so")
    if CLI.exists():
        for language in ("en", "ru"):
            run("install", "-m", "0644", str(ASSETS / f"{language}.lang"),
                f"/opt/fic/lang/{language}.lang")
    restart()
    check_state()
    assert admin("status")["lifecycle"] == "Released"
    run("useradd", "-m", "ficbackend")
    run("useradd", "-m", "ficbackend2")
    if CLI.exists():
        check_clients()
    admin("profile", profile={"provider": "HOTP", "limit": 10})
    first, second = register("ficbackend"), register("ficbackend2")
    assert len(admin("list")["entries"]) == 2
    uid_locks = [Path(f"/run/fic/mfa-v2/store-uid-{entry['uid']}.lock").stat() for entry in (first, second)]
    assert all((lock.st_uid,lock.st_gid,lock.st_mode & 0o7777,lock.st_nlink) == (0,0,0o600,1)
               for lock in uid_locks) and uid_locks[0].st_ino != uid_locks[1].st_ino
    run("runuser", "-u", "ficbackend", "--", "/usr/bin/python3", __file__, "--unprivileged")
    before = PROFILE.read_bytes()
    restart()
    assert PROFILE.read_bytes() == before and len(admin("list")["entries"]) == 2
    print("BACKEND provision, OTP registration, unauthorized IPC and restart PASS", flush=True)

    for operation in ("enable_policy", "apply_policy"):
        request(operation, module="IDENTITY_ACCESS", policy="disable_nopasswdlogin")
    login = Path("/etc/pam.d/login")
    baseline = login.read_bytes()
    journal_before = JOURNAL.read_bytes()
    run("mount", "--bind", str(JOURNAL), str(JOURNAL))
    try:
        run("mount", "-o", "remount,bind,ro", str(JOURNAL))
        if CLI.exists():
            cli("enable", expected=1)
        else:
            admin("enable", expected=False)
        assert JOURNAL.read_bytes() == journal_before and login.read_bytes() == baseline
    finally:
        run("umount", str(JOURNAL))
    print("BACKEND refused publication on journal write failure PASS", flush=True)
    if CLI.exists():
        assert b"Applied" in cli("enable")
    else:
        admin("enable")
    state = admin("status")
    assert state["lifecycle"] == "Applied" and state["generation"] and baseline != login.read_bytes()
    assert state["ssh"] is ssh
    admin("profile", expected=False, profile={"provider": "TOTP"})
    restart()
    assert admin("status")["lifecycle"] == "Applied"
    admin("enable")
    assert admin("status")["generation"] == state["generation"]
    useradd = Path("/etc/default/useradd").read_text().splitlines()
    shell = "/bin/sh" if "SHELL=/bin/bash" in useradd else "/bin/bash"
    request("set_policy_value", module="IDENTITY_ACCESS", policy="user_default_shell", value=shell)
    for operation in ("enable_policy", "apply_policy"):
        request(operation, module="IDENTITY_ACCESS", policy="user_default_shell")
    journal = JOURNAL.read_bytes()
    assert b"mfa_v2_system_login" in journal and b"user_default_shell" in journal
    assert f"SHELL={shell}" in Path("/etc/default/useradd").read_text().splitlines()
    assert admin("status")["generation"] == state["generation"]
    print("BACKEND applied MFA and retained independent policy ownership PASS", flush=True)
    row = next(row for row in admin("list")["entries"] if row["uid"] == second["uid"])
    admin("revoke", **second, revision=row["revision"], instance=row["instance"])
    if CLI.exists():
        cli_issue_grant(second["user"])
        grant = admin("token-status", **second)
        assert b"Active" in cli("token", "status", second["user"])
        cli("token", "revoke", second["user"], str(grant["grant"]))
    else:
        grant = admin("token-issue", **second)
        assert admin("token-status", **second)["grant"] == grant["grant"]
        admin("token-revoke", **second, grant=grant["grant"])
    assert any(row["uid"] == first["uid"] and row["state"] == "Confirmed" for row in admin("list")["entries"])
    print("BACKEND PolicyRegistry, shared journal and Grant lifecycle PASS", flush=True)
    (ASSETS / "reboot").write_text(json.dumps({
        "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "generation": state["generation"],
        "login": baseline.hex(),
    }))
    return 42


if __name__ == "__main__":
    sys.exit(main())
