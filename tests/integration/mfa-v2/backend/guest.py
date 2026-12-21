"""Exercise the shipped daemon entry point and socket in a disposable guest."""
import hmac
import json
import os
from pathlib import Path
import pwd
import socket
import struct
import subprocess
import sys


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
    restart()
    check_state()
    assert admin("status")["lifecycle"] == "Released"
    admin("profile", profile={"provider": "HOTP", "limit": 10})
    run("useradd", "-m", "ficbackend")
    run("useradd", "-m", "ficbackend2")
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
        admin("enable", expected=False)
        assert JOURNAL.read_bytes() == journal_before and login.read_bytes() == baseline
    finally:
        run("umount", str(JOURNAL))
    print("BACKEND refused publication on journal write failure PASS", flush=True)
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
