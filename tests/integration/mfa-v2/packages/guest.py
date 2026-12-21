"""Native package smoke test. All product artifacts come from apt."""
import hmac
import json
import os
from pathlib import Path
import pwd
import secrets
import struct
import subprocess
import sys
import termios
import time
import tty

import pexpect
from pexpect.fdpexpect import fdspawn

import backend_fixture as backend

ASSETS = Path("/var/lib/fic-stage114")
STATE = ASSETS / "reboot.json"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
USER = "fic-native"
PRODUCT_STATE = Path("/opt/fic/db/mfa-v2")
RUNTIME = Path("/run/fic/mfa-v2")
RECORDS = Path("/etc/security/fic-mfa-v2")
RECEIPTS = Path("/etc/security/fic-mfa-v2-confirmed")
RESTRICTIONS = (
    dict(module="IDENTITY_ACCESS", policy="disable_nopasswdlogin"),
    dict(module="OSS", policy="controlled_display_managers"),
    dict(module="OSS", policy="disable_autologin"),
)
backend.CLI = Path("/usr/bin/fic-cli")
request = backend.request
admin = backend.admin
cli = backend.cli


def run(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=140, **kwargs)


def apt(*args):
    options = ["-o", f"Dir::Etc::sourcelist={ASSETS / 'sources.list'}", "-o", "Dir::Etc::sourceparts=-"]
    run("apt-get", *options, "update")
    run("apt-get", *options, "-y", "--no-install-recommends", "install", *args)


def otp(seed, counter):
    digest = hmac.digest(bytes.fromhex(seed), struct.pack(">Q", counter), "sha1")
    offset = digest[-1] & 15
    return f"{(int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff) % 1000000:06d}"


def login_tty(password, factor=None, denied=False):
    stage = "password prompt"
    with open("/dev/ttyS2", "r+b", buffering=0) as peer, open("/dev/ttyS1", "r+b", buffering=0) as line:
        tty.setraw(peer.fileno())
        for stream in (peer, line):
            termios.tcflush(stream.fileno(), termios.TCIOFLUSH)
        process = subprocess.Popen(["/usr/bin/setsid", "-c", "/usr/bin/login", USER],
                                   stdin=line, stdout=line, stderr=line,
                                   env={"LANG": "C", "TERM": "vt100", "PATH": "/usr/bin:/bin"})
        console = fdspawn(os.dup(peer.fileno()), encoding="utf-8", timeout=35)
        try:
            console.expect(r"(?i)password:")
            console.sendline(password)
            if factor is not None:
                stage = "OTP prompt"
                console.expect(r"(?i)(verification|one.time|otp).*:")
                console.sendline(factor)
            stage = "TTY session outcome"
            marker = console.expect([r"FIC_PACKAGE_SESSION=[0-9]+:/dev/ttyS1", r"(?i)login incorrect"])
            assert marker == int(denied)
            if not denied:
                assert process.wait(timeout=10) == 0
        except pexpect.ExceptionPexpect:
            output = (console.before or "").replace(password, "[password]")
            if factor is not None:
                output = output.replace(factor, "[factor]")
            raise RuntimeError(f"native login failed at {stage}: {output[-300:]!r}") from None
        finally:
            console.close()
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def ssh_session(password, factor):
    session = pexpect.spawn("ssh", [
        "-F", "/dev/null",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "PreferredAuthentications=password,keyboard-interactive",
        "-o", "NumberOfPasswordPrompts=1", "-o", "PubkeyAuthentication=no",
        f"{USER}@127.0.0.1", """printf 'FIC_PACKAGE_SSH_SESSION=%s\\n' "$(id -u)" """],
        env=dict(os.environ, LC_ALL="C"),
        encoding="utf-8", timeout=45, echo=False)
    stage = "password prompt"
    try:
        session.expect(r"(?i)password:")
        session.sendline(password)
        stage = "OTP prompt"
        session.expect(r"(?i)(verification|one.time|otp).*:")
        session.sendline(factor)
        stage = "SSH session outcome"
        session.expect(r"FIC_PACKAGE_SSH_SESSION=[0-9]+")
        session.expect(pexpect.EOF)
        session.close()
        assert session.exitstatus == 0
    except pexpect.ExceptionPexpect:
        output = (session.before or "").replace(password, "[password]").replace(factor, "[factor]")
        raise RuntimeError(f"native SSH failed at {stage}: {output[-300:]!r}") from None
    finally:
        session.close(force=True)


def await_state(check, stage, timeout=45):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if result := check():
            return result
        time.sleep(0.2)
    raise RuntimeError(stage)


def configure_display():
    xorg = Path("/etc/X11/xorg.conf.d")
    xorg.mkdir(exist_ok=True)
    (xorg / "20-fic-vm-display.conf").write_text('''Section "Device"
    Identifier "FICTestDisplay"
    Driver "dummy"
    VideoRam 16384
EndSection
Section "Monitor"
    Identifier "FICTestMonitor"
    HorizSync 30-90
    VertRefresh 50-75
EndSection
Section "Screen"
    Identifier "FICTestScreen"
    Device "FICTestDisplay"
    Monitor "FICTestMonitor"
    DefaultDepth 24
    SubSection "Display"
        Depth 24
        Modes "1024x768"
    EndSubSection
EndSection
''')
    lightdm = Path("/etc/lightdm/lightdm.conf.d")
    lightdm.mkdir(exist_ok=True)
    (lightdm / "99-fic-package-smoke.conf").write_text(
        "[LightDM]\nlogind-check-graphical=false\n[Seat:*]\n"
        "greeter-show-manual-login=true\ngreeter-hide-users=true\nallow-guest=false\nuser-session=xfce\n")


def unlock_xfce(previous):
    run("systemctl", "start", "lightdm.service")
    log = Path("/var/log/lightdm/lightdm.log")
    display = dict(os.environ, DISPLAY=":0", XAUTHORITY="/run/lightdm/root/:0")
    contents = lambda: log.read_text(errors="replace") if log.exists() else ""

    def enter(value):
        run("xdotool", "key", "ctrl+a", env=display)
        run("xdotool", "type", "--file", "-", input=value.encode(), env=display)
        run("xdotool", "key", "Return", env=display)

    await_state(lambda: "Prompt greeter" in contents(), "LightDM username prompt unavailable")
    enter(USER)
    await_state(lambda: "Prompt greeter" in contents().split(f"username '{USER}'")[-1] and
                f"username '{USER}'" in contents(), "LightDM password prompt unavailable")
    offset = len(contents())
    enter(previous["password"])
    await_state(lambda: "Prompt greeter" in contents()[offset:], "LightDM MFA prompt unavailable")
    enter(otp(previous["seed"], 4))

    def session_id():
        for row in subprocess.check_output(["loginctl", "list-sessions", "--no-legend"]).splitlines():
            fields = row.split()
            if len(fields) >= 3 and fields[2].decode() == USER:
                info = subprocess.check_output(["loginctl", "show-session", fields[0], "-p", "Service", "-p", "Type"])
                if b"Service=lightdm" in info and b"Type=x11" in info:
                    return fields[0]
        return None

    original = await_state(session_id, "LightDM did not create an XFCE user session")
    print("DEB LightDM opened an MFA XFCE session PASS", flush=True)
    pid = await_state(lambda: subprocess.run(["pgrep", "-n", "-u", USER, "-x", "xfce4-session"],
                                             capture_output=True).stdout, "XFCE session process missing")
    session_env = dict(item.split(b"=", 1) for item in
                       Path(f"/proc/{pid.decode().strip()}/environ").read_bytes().split(b"\0") if b"=" in item)
    client = ["runuser", "-u", USER, "--", "env", "LC_ALL=C", *(
        (key + b"=" + session_env[key]).decode() for key in
        (b"DISPLAY", b"XAUTHORITY", b"XDG_RUNTIME_DIR", b"DBUS_SESSION_BUS_ADDRESS") if key in session_env)]
    locker = [*client, "xfce4-screensaver-command"]

    def query():
        return subprocess.run([*locker, "--query"], capture_output=True)

    def unlocked():
        result = query()
        return result.returncode == 0 and b"is active" not in result.stdout and not dialog()

    try:
        await_state(lambda: query().returncode == 0, "XFCE locker daemon unavailable", timeout=6)
    except RuntimeError:
        subprocess.Popen([*client, "xfce4-screensaver"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        await_state(lambda: query().returncode == 0, "XFCE locker daemon failed")
    assert b"pam_fic_unlock_v2.so" in Path("/etc/pam.d/xfce4-screensaver").read_bytes()
    run("modprobe", "uinput")
    os.environ.update(FIC_UNLOCK_DISPOSABLE_VM="1", FIC_UNLOCK_EVIDENCE=str(ASSETS / "unlock"))
    from unlock_gui_fixture import input_keys, type_text
    run(*locker, "--lock")
    await_state(lambda: b"is active" in query().stdout, "XFCE did not lock")

    def dialog():
        return subprocess.run(["pgrep", "-u", USER, "-f", "(^|/)xfce4-screensaver-dialog([[:space:]]|$)"],
                              stdout=subprocess.DEVNULL).returncode == 0

    def prompt():
        if not dialog():
            input_keys([42])
        return dialog()

    await_state(prompt, "XFCE password dialog unavailable")
    type_text(previous["password"])
    input_keys([28])
    time.sleep(1)
    type_text(otp(previous["seed"], 5))
    input_keys([28])
    await_state(unlocked, "installed helper did not unlock")
    assert session_id() == original
    evidence = subprocess.check_output(["journalctl", "-b", "--grep", "FIC MFA v2 unlock", "-o", "cat"])
    assert b"unlock xfce4-screensaver: verified FULL" in evidence
    print("DEB installed privileged helper unlocked the original XFCE session PASS", flush=True)


def check_gui(bundled):
    output = run("env", "QT_QPA_PLATFORM=xcb", "xvfb-run", "-a",
                 "/usr/bin/fic-gui", "--gui-smoke-test", capture_output=True).stdout
    assert b"jpeg-plugin=ok" in output
    assert (b"qt-core-path=/opt/fic/qt/" in output) == bundled
    kind = "bundled" if bundled else "system"
    print(f"DEB {kind} Qt GUI smoke PASS", flush=True)


def protected(path, mode):
    metadata = path.stat()
    assert (metadata.st_uid, metadata.st_gid, metadata.st_mode & 0o7777) == (0, 0, mode), path


def main():
    if STATE.exists():
        previous = json.loads(STATE.read_text())
        run("systemctl", "start", "fic.service")
        assert BOOT_ID.read_text() != previous["boot"]
        assert admin("status")["generation"] == previous["generation"]
        assert str(pwd.getpwnam(USER).pw_uid) in cli("list", USER).decode()
        protected(RUNTIME / "store.lock", 0o600)
        assert (PRODUCT_STATE / "rp").read_text() == previous["rp"]
        login_tty(previous["password"], otp(previous["seed"], 3))
        print("DEB reboot restored runtime and authenticated TTY PASS", flush=True)
        unlock_error = None
        try:
            unlock_xfce(previous)
        except (RuntimeError, subprocess.SubprocessError, AssertionError, OSError) as error:
            unlock_error = error
            print(f"DEB XFCE unlock failed: {error}", flush=True)
        finally:
            run("systemctl", "stop", "lightdm.service")
        cli("disable")
        assert admin("status")["lifecycle"] == "Released"
        login_tty(previous["password"])
        print("DEB DISABLE and restored password-only TTY PASS", flush=True)
        apt("fic-gui-system-qt", "fic-gui-")
        check_gui(False)
        if unlock_error or previous["ssh_error"]:
            return 1
        print("FIC_STAGE114_REBOOT_PASS", flush=True)
        return 0

    packages = run("dpkg-query", "-W", "-f", "${binary:Package}\n", capture_output=True).stdout.splitlines()
    assert not any(p.startswith(b"fic") or p.split(b":")[0].endswith(b"-dev") for p in packages)
    run("systemctl", "stop", "lightdm.service")
    configure_display()
    run("ssh-keygen", "-A")
    run("systemctl", "start", "ssh.service")
    apt("fic-dick", "fic", "fic-cli", "fic-session-agent", "fic-gui")
    run("systemctl", "is-active", "--quiet", "fic.service")
    assert Path("/var/lib/fic-lifecycle/status").read_text() == "INSTALLED\n"
    assert admin("status")["lifecycle"] == "Released"
    for directory in (PRODUCT_STATE, RUNTIME, RECORDS, RECEIPTS):
        protected(directory, 0o700)
    for file in (PRODUCT_STATE / "rp", PRODUCT_STATE / "profile", PRODUCT_STATE / "desired",
                 RUNTIME / "store.lock"):
        protected(file, 0o600)
    rp = (PRODUCT_STATE / "rp").read_text()
    for name, mode in (("pam_fic_factor.so", 0o644), ("pam_fic_ssh_stage_v2.so", 0o644),
                       ("pam_fic_unlock_v2.so", 0o644), ("fic-unlock-mfa-v2", 0o4755)):
        candidates = [p for p in run("dpkg-query", "-L", "fic", capture_output=True).stdout.decode().splitlines()
                      if p.endswith("/" + name)]
        assert len(candidates) == 1
        protected(Path(candidates[0]), mode)
    print("DEB pristine install, INSTALLED, Released and production module metadata PASS", flush=True)
    check_gui(True)
    request("set_policy_value", module="GLOBAL", policy="lang", value="en")
    run("dbus-run-session", "--", "xvfb-run", "-a", "-s", "-screen 0 1280x900x24",
        "python3", str(ASSETS / "gui_probe.py"), "en", "/usr/bin/fic-gui", str(ASSETS))
    print("DEB installed GUI opened the MFA v2 panel PASS", flush=True)

    password = "Fic-" + secrets.token_hex(12)
    run("useradd", "-m", "-s", "/bin/bash", USER)
    run("chpasswd", input=f"{USER}:{password}\n".encode())
    account = pwd.getpwnam(USER)
    profile = Path(account.pw_dir) / ".bash_profile"
    profile.write_text('if [ "$(tty)" = /dev/ttyS1 ]; then\n'
                       '    printf "FIC_PACKAGE_SESSION=%s:%s\\n" "$(id -u)" "$(tty)"\n'
                       '    exit 0\n'
                       'fi\n'
                       '. "$HOME/.profile"\n')
    os.chown(profile, account.pw_uid, account.pw_gid)
    login_tty(password)
    cli("profile", "HOTP", "--limit", "10")
    seed = backend.cli_enroll(USER, "HOTP").hex()
    assert any(row.get("user") == USER and row["state"] == "Confirmed" for row in admin("list")["entries"])
    protected(RUNTIME / f"store-uid-{pwd.getpwnam(USER).pw_uid}.lock", 0o600)
    print("DEB installed CLI OTP registration and terminal QR decode PASS", flush=True)

    request("set_policy_value", module="OSS", policy="controlled_display_managers", value="LIGHTDM")
    for policy in RESTRICTIONS:
        for operation in ("enable_policy", "apply_policy"):
            request(operation, **policy)
    cli("enable")
    state = admin("status")
    assert state["lifecycle"] == "Applied" and state["ssh"] is True
    print("DEB System/SSH/LightDM activation Applied PASS", flush=True)
    good = otp(seed, 1)
    accepted = {otp(seed, counter) for counter in range(2, 13)}
    wrong = next(f"{candidate:06d}" for candidate in range(12)
                 if f"{candidate:06d}" not in accepted)
    login_tty(password, good)
    print("DEB real MFA TTY session PASS", flush=True)
    login_tty(password, wrong, denied=True)
    print("DEB wrong factor refused by real TTY PASS", flush=True)
    ssh_error = None
    try:
        ssh_session(password, otp(seed, 2))
        print("DEB real MFA SSH session PASS", flush=True)
    except RuntimeError as error:
        ssh_error = str(error)
        print(ssh_error, flush=True)
    run("systemctl", "restart", "fic.service")
    assert admin("status")["generation"] == state["generation"]
    assert b"confirmed" in cli("list", USER)
    print("DEB daemon restart and preserved registration PASS", flush=True)
    STATE.write_text(json.dumps(dict(boot=BOOT_ID.read_text(), generation=state["generation"],
                                    password=password, seed=seed, rp=rp, ssh_error=ssh_error)))
    STATE.chmod(0o600)
    return 42


if __name__ == "__main__":
    sys.exit(main())
