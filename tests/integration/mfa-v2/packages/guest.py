"""Native package smoke test. All product artifacts come from apt."""
import hashlib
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


def stock_nss():
    package = run("dpkg-query", "-W", "-f", "${Status} ${Version}", "libnss-systemd",
                  capture_output=True).stdout.decode()
    assert package.startswith("install ok installed ")
    print("DEB libnss-systemd", package, flush=True)
    data = Path("/etc/nsswitch.conf").read_bytes()
    for db in ("passwd", "shadow"):
        assert [line.split() for line in data.decode().splitlines() if line.startswith(db + ":")] == [
            [db + ":", "files", "systemd"]]
    digest = hashlib.sha256(data).hexdigest()
    print("DEB NSS passwd/shadow files systemd SHA256", digest[:16], digest[16:32],
          digest[32:48], digest[48:], flush=True)
    return digest


PROVIDER = (ASSETS / "provider").read_text().strip()
assert PROVIDER in ("HOTP", "TOTP")


def fresh(seed, counter):
    if PROVIDER == "HOTP":
        return otp(seed, counter)
    # Confirmation and each successful verification consume a time step.
    # Wait before opening the conversation, outside PAM timeouts.
    time.sleep(30 - time.time() % 30 + .3)
    return otp(seed, int(time.time()) // 30)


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


def ssh_session(password, factor, key=False, denied=False, check_release=False):
    remote = """printf 'FIC_PACKAGE_SSH_SESSION=%s\\n' "$(id -u)" """
    if check_release:
        remote += '; read reply && echo "$reply"'
    session = pexpect.spawn("ssh", [
        "-F", "/dev/null", "-S", "none",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "NumberOfPasswordPrompts=1", "-o", "IdentitiesOnly=yes",
        *(["-i", str(ASSETS / "id"), "-o", "PreferredAuthentications=publickey,keyboard-interactive"]
          if key else ["-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "PubkeyAuthentication=no"]),
        f"{USER}@127.0.0.1", remote],
        env=dict(os.environ, LC_ALL="C"),
        encoding="utf-8", timeout=45, echo=False)
    stage = "password prompt"
    try:
        if not key:
            session.expect(r"(?i)password:")
            session.sendline(password)
        stage = "OTP prompt"
        session.expect(r"(?i)(verification|one.time|otp).*:")
        session.sendline(factor)
        stage = "SSH session outcome"
        if denied:
            session.expect("Permission denied")
            session.expect(pexpect.EOF)
            session.close()
            assert session.exitstatus == 255
            return
        session.expect(r"FIC_PACKAGE_SSH_SESSION=[0-9]+")
        if check_release:
            result = subprocess.run([backend.CLI, "mfa", "disable"], capture_output=True, timeout=60)
            assert result.returncode and b"Close SSH sessions" in result.stderr, result.stderr[:240]
            assert Path("/etc/pam.d/fic-sshd-mfa").exists()
            session.sendline("still-alive")
            session.expect("still-alive")
            print("DEB RELEASE protected live SSH and retained PAM PASS", flush=True)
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


def unlock_xfce(previous, before_enable=False):
    run("systemctl", "start", "lightdm.service")
    log = Path("/var/log/lightdm/lightdm.log")
    display = dict(os.environ, DISPLAY=":0", XAUTHORITY="/run/lightdm/root/:0")
    contents = lambda: log.read_text(errors="replace") if log.exists() else ""

    def enter(value):
        run("xdotool", "key", "ctrl+a", env=display)
        run("xdotool", "type", "--file", "-", input=value.encode(), env=display)
        run("xdotool", "key", "Return", env=display)

    await_state(lambda: "Prompt greeter" in contents(), "LightDM username prompt unavailable")
    if before_enable:
        result = subprocess.run([backend.CLI, "mfa", "enable"], capture_output=True, timeout=60)
        assert result.returncode and b"Graphical authentication is in progress" in result.stderr, result.stderr[:280]
        if PROVIDER == "HOTP":
            run("dbus-run-session", "--", "xvfb-run", "-a", "-s", "-screen 0 1280x900x24",
                "python3", str(ASSETS / "gui_probe.py"), "en", "/usr/bin/fic-gui", str(ASSETS), "blocked")
            cli("disable")
            assert admin("status")["desired"] == "DISABLE"
        journal = run("journalctl", "-b", "-u", "fic", "-o", "cat", capture_output=True).stdout
        assert b"[mfa2:MfaGraphicalPending]" in journal and b"[mfa2:MfaSshPending]" in journal
        assert b"component=SystemLogin stage=worker-drain service=lightdm code=MfaGraphicalPending cause=" in journal
        assert b"component=SshMfaPolicy stage=session-drain service=sshd code=MfaSshPending cause=" in journal
        print("DEB old LightDM conversation refused and journal diagnostics PASS", flush=True)
    else:
        factor = fresh(previous["seed"], 5)
    enter(USER)
    await_state(lambda: "Prompt greeter" in contents().split(f"username '{USER}'")[-1] and
                f"username '{USER}'" in contents(), "LightDM password prompt unavailable")
    offset = len(contents())
    enter(previous["password"])
    if not before_enable:
        await_state(lambda: "Prompt greeter" in contents()[offset:], "LightDM MFA prompt unavailable")
        enter(factor)

    def session_id():
        for row in subprocess.check_output(["loginctl", "list-sessions", "--no-legend"]).splitlines():
            fields = row.split()
            if len(fields) >= 3 and fields[2].decode() == USER:
                info = subprocess.check_output(["loginctl", "show-session", fields[0], "-p", "Service", "-p", "Type"])
                if b"Service=lightdm" in info and b"Type=x11" in info:
                    return fields[0]
        return None

    original = await_state(session_id, "LightDM did not create an XFCE user session")
    print("DEB LightDM opened XFCE session before ENABLE" if before_enable else "DEB LightDM MFA session PASS", flush=True)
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
    if before_enable:
        # Wait for logind to unmount the departed greeter's runtime dir.
        greeter = Path("/run/user") / str(pwd.getpwnam("lightdm").pw_uid)
        await_state(lambda: not greeter.exists(), "greeter runtime directory still present")
        if PROVIDER == "HOTP":
            probe = Path("/run/fic-gui-probe.py")
            probe.write_bytes((ASSETS / "gui_probe.py").read_bytes())
            probe.chmod(0o644)
            run(*client, "dbus-run-session", "--", "python3", str(probe), "en",
                "/usr/bin/fic-gui", "/tmp", "activate")
        else:
            running = established_commands(previous["password"])
            try:
                activate_live()
                assert all(child.isalive() for child in running), "running command was terminated"
            finally:
                for child in running:
                    child.close(force=True)
            print("DEB running sudo and su commands preserved after ENABLE PASS", flush=True)
        run(*client, "xdotool", "getdisplaygeometry")
        assert session_id() == original and query().returncode == 0
        print("DEB existing XFCE session usable after ENABLE PASS", flush=True)
        if PROVIDER == "HOTP":
            return  # Keep the first counter for the TTY test.
    assert b"pam_fic_unlock_v2.so" in Path("/etc/pam.d/xfce4-screensaver").read_bytes()
    run("modprobe", "uinput")
    os.environ.update(FIC_UNLOCK_DISPOSABLE_VM="1", FIC_UNLOCK_EVIDENCE=str(ASSETS / "unlock"))
    from unlock_gui_fixture import input_keys, type_text
    if before_enable:
        cli("grace", "2")
    factor = fresh(previous["seed"], 1 if before_enable else 6)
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
    time.sleep(1)  # let the greeter map the dialog before injecting key events
    type_text(previous["password"])
    input_keys([28])
    time.sleep(1)
    assert dialog() and not unlocked(), "FULL unlock requires a second prompt"
    type_text(factor)
    input_keys([28])
    await_state(unlocked, "installed helper did not unlock")
    assert session_id() == original
    evidence = subprocess.check_output(["journalctl", "-b", "--grep", "FIC MFA v2 unlock", "-o", "cat"])
    assert b"unlock xfce4-screensaver: verified FULL" in evidence
    print("DEB installed privileged helper unlocked the original XFCE session PASS", flush=True)
    if before_enable:
        run(*locker, "--lock")
        await_state(lambda: b"is active" in query().stdout, "second XFCE lock unavailable")
        await_state(prompt, "second XFCE password dialog unavailable")
        time.sleep(1)
        type_text(previous["password"])
        input_keys([28])
        await_state(unlocked, "XFCE Grace unlock failed")
        evidence = subprocess.check_output(["journalctl", "-b", "--grep", "FIC MFA v2 unlock", "-o", "cat"])
        assert b"unlock xfce4-screensaver: verified PASSWORD" in evidence and session_id() == original
        print("DEB Grace PASSWORD only after FULL on pre-existing XFCE session PASS", flush=True)
        cli("grace", "0")  # The independent post-reboot check expects FULL.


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


def pending_ssh():
    return pexpect.spawn("ssh", ["-F", "/dev/null", "-S", "none", "-o", "StrictHostKeyChecking=no",
        "-o", "PubkeyAuthentication=no", f"{USER}@127.0.0.1", "true"], encoding="utf-8", timeout=30)


def check_ssh_publication_race(password, seed):
    def listener():
        return run("systemctl", "show", "ssh", "-p", "MainPID", "--value", capture_output=True).stdout.strip()

    first = listener()
    with subprocess.Popen([backend.CLI, "mfa", "enable"], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as apply:
        # The dedicated file is installed before the verified restart.
        # Fail the test if we miss the old listener on a fast VM.
        deadline = time.monotonic() + 30
        while not Path("/etc/pam.d/fic-sshd-mfa").exists():
            assert apply.poll() is None and time.monotonic() < deadline
            time.sleep(.002)
        attempt = pending_ssh()
        try:
            attempt.expect("(?i)password:")
            assert listener() == first
            output, _ = apply.communicate(timeout=90)
            assert apply.returncode and b"A reboot is recommended" not in output
            assert listener() != first and attempt.isalive()
            state = admin("status")
            assert state["lifecycle"] == "Partial"
            print("DEB old SSH conversation survived restart, activation Partial PASS", flush=True)
        finally:
            attempt.close(force=True)
    time.sleep(2)
    assert b"A reboot is recommended" in cli("enable")
    current = admin("status")
    assert current["lifecycle"] == "Applied" and current["generation"] == state["generation"]
    print("DEB SSH Partial retry same generation PASS", flush=True)
    ssh_session(password, fresh(seed, 1), key=True, check_release=True)
    time.sleep(2)
    cli("disable")
    assert admin("status")["lifecycle"] == "Released"
    print("DEB SSH release retry PASS", flush=True)


def pending_local(kind):
    """Leave a real stock authentication at its password prompt."""
    if kind == "login":
        peer = open("/dev/ttyS2", "r+b", buffering=0)
        line = open("/dev/ttyS1", "r+b", buffering=0)
        tty.setraw(peer.fileno())
        for stream in (peer, line):
            termios.tcflush(stream.fileno(), termios.TCIOFLUSH)
        process = subprocess.Popen(["/usr/bin/setsid", "-c", "/usr/bin/login", USER],
                                   stdin=line, stdout=line, stderr=line,
                                   env={"LANG": "C", "TERM": "vt100", "PATH": "/usr/bin:/bin"})
        console = fdspawn(os.dup(peer.fileno()), encoding="utf-8", timeout=30)

        def close():
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)
            console.close()
            for stream in (peer, line):
                stream.close()
        console.expect(r"(?i)password:")
        return close
    if kind == "sudo":
        subprocess.run(["runuser", "-u", USER, "--", "/usr/bin/sudo", "-k"],
                       capture_output=True, timeout=30)
        child = pexpect.spawn("runuser", ["-u", USER, "--", "/usr/bin/sudo", "/usr/bin/true"],
                              encoding="utf-8", timeout=30, echo=False)
    elif kind == "sudoaskpass":
        helper = Path("/usr/local/bin/askpass-hold")
        if not helper.exists():
            helper.write_text("#!/bin/sh\nsleep 300\n")
            helper.chmod(0o755)
        subprocess.run(["runuser", "-u", USER, "--", "/usr/bin/sudo", "-k"],
                       capture_output=True, timeout=30)
        child = pexpect.spawn("runuser", ["-u", USER, "--", "/usr/bin/env",
                                          "SUDO_ASKPASS=/usr/local/bin/askpass-hold",
                                          "/usr/bin/sudo", "-A", "/usr/bin/true"],
                              encoding="utf-8", timeout=30, echo=False)
        time.sleep(2)
        assert child.isalive(), "sudo askpass helper did not stay pending"
        return lambda: child.close(force=True)
    elif kind == "su":
        child = pexpect.spawn("runuser", ["-u", USER, "--", "/usr/bin/su", "-c", "/usr/bin/true", USER],
                              encoding="utf-8", timeout=30, echo=False)
    else:
        child = pexpect.spawn("runuser", ["-u", USER, "--", "/usr/bin/pkexec", "/usr/bin/true"],
                              encoding="utf-8", timeout=40, echo=False)
    child.expect(r"(?i)password")
    return lambda: child.close(force=True)


def await_local_refusal(arguments):
    """The SSH preview may stay unavailable right after a drop-in change."""
    end = time.monotonic() + 60
    while True:
        result = subprocess.run([backend.CLI, *arguments], capture_output=True, timeout=60)
        output = (result.stdout + result.stderr).decode()
        if "Local authentication is in progress" in output:
            return result, output
        assert "SSH preflight failed" in output, output[:500]
        assert time.monotonic() < end, output[:500] + run(
            "journalctl", "-b", "-u", "fic", "-o", "cat", capture_output=True).stdout.decode()[-1500:]
        time.sleep(2)


def check_local_pending():
    """A conversation started before ENABLE must not complete without MFA."""
    await_state(lambda: subprocess.run(["pgrep", "-x", "sshd-session"],
                                       capture_output=True).returncode == 1,
                "SSH still draining before local pending check", timeout=30)
    for kind, service in (("login", "login"), ("su", "su"), ("sudo", "sudo"),
                          ("sudoaskpass", "sudo"), ("polkit", "polkit-1")):
        binary = "/usr/bin/sudo" if kind == "sudoaskpass" else f"/usr/bin/{kind}"
        if kind in ("sudo", "sudoaskpass", "su") and not Path(binary).exists():
            print("DEB stock", kind, "absent, pending check skipped", flush=True)
            continue
        if kind == "polkit" and not Path("/usr/libexec/polkit-agent-helper-1").exists():
            print("DEB polkit helper absent, pending check skipped", flush=True)
            continue
        if kind == "polkit":
            subprocess.run(["systemctl", "start", "polkit.service"], capture_output=True)
        close = pending_local(kind)
        try:
            for args in (["mfa", "enable"], ["policy", "apply", "IDENTITY_ACCESS", "mfa_required"]):
                result, output = await_local_refusal(args)
                assert result.returncode, output[:500]
                assert "A reboot is recommended" not in output
                if args[0] == "mfa":
                    assert "configuration was saved" in output
                    ru = subprocess.run([backend.CLI, *args], capture_output=True, timeout=60,
                                        env=dict(os.environ, LC_ALL="ru_RU.UTF-8"))
                    assert ru.returncode and "Не завершена локальная аутентификация" in ru.stderr.decode()
            journal = run("journalctl", "-b", "-u", "fic", "-o", "cat", capture_output=True).stdout
            assert b"[mfa2:MfaAuthPending]" in journal
            assert ("component=SystemLogin stage=worker-drain service=" + service +
                    " code=MfaAuthPending cause=").encode() in journal
            print("DEB pending", kind, "authentication refused and journal diagnostics PASS", flush=True)
        finally:
            close()
        time.sleep(1)
        status = admin("status")
        assert status["lifecycle"] == "Released" and status["desired"] == "ENABLE"
        assert not status["system"] and not status["ssh"] and status["generation"] == 0


def established_commands(password):
    """Running privileged commands hold a PAM handle and must stay admitted."""
    subprocess.run(["runuser", "-u", USER, "--", "/usr/bin/sudo", "-k"],
                   capture_output=True, timeout=30)
    children = []
    for command in (["/usr/bin/sudo", "/usr/bin/sleep", "90"],
                    ["/usr/bin/su", "-c", "/usr/bin/sleep 90", USER]):
        child = pexpect.spawn("runuser", ["-u", USER, "--", *command],
                              encoding="utf-8", timeout=30, echo=False)
        child.expect(r"(?i)password")
        child.sendline(password)
        children.append(child)
    time.sleep(2)
    assert all(child.isalive() for child in children), "privileged commands did not start"
    return children


def check_blocked_apply():
    # A real pre-auth sshd-session still has the old listener configuration.
    attempt = pending_ssh()
    try:
        attempt.expect("(?i)password:")
        for args in (["mfa", "enable"], ["policy", "apply", "IDENTITY_ACCESS", "mfa_required"]):
            result = subprocess.run([backend.CLI, *args], capture_output=True, timeout=60)
            output = (result.stdout + result.stderr).decode()
            assert result.returncode and "SSH authentication is in progress" in output and "revoke" not in output, output[:500]
            assert "A reboot is recommended" not in output
            if args[0] == "mfa":
                assert "configuration was saved" in output
                ru = subprocess.run([backend.CLI, *args], capture_output=True, timeout=60,
                                    env=dict(os.environ, LC_ALL="ru_RU.UTF-8"))
                assert ru.returncode and "Не завершена аутентификация SSH" in ru.stderr.decode()
            print("DEB", args[0], "pending SSH diagnostic PASS", flush=True)
    finally:
        attempt.close(force=True)
    time.sleep(1)
    status = admin("status")
    assert status["lifecycle"] == "Released" and status["desired"] == "ENABLE"
    assert not status["system"] and not status["ssh"] and status["generation"] == 0
    # Valid sshd syntax outside the supported MFA closure, never reloaded.
    dropin = Path("/etc/ssh/sshd_config.d/99-fic-fixture.conf")
    with dropin.open("x") as handle:
        handle.write("Banner none\n")
    try:
        result = subprocess.run([backend.CLI, "policy", "apply", "IDENTITY_ACCESS", "mfa_required"],
                                capture_output=True, timeout=60)
        assert result.returncode and b"MfaSshDirective" in result.stdout + result.stderr
        print("DEB unsupported sshd directive refused PASS", flush=True)
    finally:
        dropin.unlink()


def activate_live():
    options = ["-o", "StrictHostKeyChecking=no",
               "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes", "-i", str(ASSETS / "id"),
               f"{USER}@127.0.0.1"]
    socket = str(ASSETS / "control")
    command = ["ssh", "-F", "/dev/null", "-S", "none", *options]
    master = ["ssh", "-F", "/dev/null", "-M", "-S", socket, *options]
    with subprocess.Popen([*master, "echo ready; cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as other, \
         subprocess.Popen([*command, "echo ready; bash -s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as administrator:
        assert other.stdout.readline() == b"ready\n"
        assert b"ready" in administrator.stdout.readline() or b"ready" in administrator.stdout.readline()
        for step in ("ENABLE", "reapply"):
            administrator.stdin.write(b"LC_ALL=C.UTF-8 fic-cli mfa enable; echo result=$?\n")
            administrator.stdin.flush()
            lines = []
            while True:
                line = administrator.stdout.readline()
                assert line, "SSH administrator disconnected"
                if line.startswith(b"result="):
                    break
                lines.append(line)
            assert line.strip() == b"result=0" and b"A reboot is recommended" in b"".join(lines), lines[:6]
            other.stdin.write(b"still connected\n")
            other.stdin.flush()
            assert other.stdout.readline() == b"still connected\n"
            assert run("ssh", "-F", "/dev/null", "-S", socket, "-o", "BatchMode=yes",
                       f"{USER}@127.0.0.1", "echo channel", capture_output=True).stdout == b"channel\n"
            state = admin("status")
            assert state["lifecycle"] == "Applied" and state["ssh"] and state["system"]
            if step == "ENABLE":
                generation = state["generation"]
            assert state["generation"] == generation
            print("DEB SSH", step, "preserved both connections and generation PASS", flush=True)
        for channel in (administrator, other):
            channel.stdin.close()
            assert channel.wait(timeout=10) == 0
    assert subprocess.run([*command, "true"], capture_output=True, timeout=20).returncode
    print("DEB fresh key without OTP rejected PASS", flush=True)


def main():
    nss = stock_nss()
    if STATE.exists():
        previous = json.loads(STATE.read_text())
        assert nss == previous["nss"]
        run("systemctl", "start", "fic.service")
        assert BOOT_ID.read_text() != previous["boot"]
        assert admin("status")["generation"] == previous["generation"]
        assert str(pwd.getpwnam(USER).pw_uid) in cli("list", USER).decode()
        protected(RUNTIME / "store.lock", 0o600)
        assert (PRODUCT_STATE / "rp").read_text() == previous["rp"]
        login_tty(previous["password"], fresh(previous["seed"], 4))
        print("DEB reboot restored runtime and authenticated TTY PASS", flush=True)
        unlock_error = None
        try:
            unlock_xfce(previous)
        except (RuntimeError, subprocess.SubprocessError, AssertionError, OSError) as error:
            unlock_error = error
            print(f"DEB XFCE unlock failed: {error}", flush=True)
        finally:
            run("systemctl", "stop", "lightdm.service")
        if PROVIDER == "HOTP" and not unlock_error:
            ssh_session(previous["password"], fresh(previous["seed"], 7), key=True, check_release=True)
            await_state(lambda: subprocess.run(["pgrep", "-x", "sshd-session"],
                                               capture_output=True).returncode == 1, "SSH still draining")
        cli("disable")
        assert stock_nss() == nss
        assert admin("status")["lifecycle"] == "Released"
        login_tty(previous["password"])
        run("ssh", "-F", "/dev/null", "-S", "none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "BatchMode=yes", "-i", str(ASSETS / "id"), f"{USER}@127.0.0.1", "true")
        print("DEB DISABLE and restored password-only TTY and key-only SSH PASS", flush=True)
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
    run("useradd", "-m", "-G", "fic", "-s", "/bin/bash", USER)
    if subprocess.run(["getent", "group", "sudo"], capture_output=True).returncode == 0 and \
            Path("/usr/bin/sudo").exists():
        run("usermod", "-aG", "sudo", USER)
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
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ASSETS / "id"))
    folder = Path(account.pw_dir) / ".ssh"
    folder.mkdir(mode=0o700)
    key = folder / "authorized_keys"
    key.write_bytes((ASSETS / "id.pub").read_bytes())
    for path in (folder, key):
        os.chown(path, account.pw_uid, account.pw_gid)
    # Several real factor attempts in one minute, including deliberate failures.
    cli("profile", PROVIDER, "--limit", "10")
    seed = backend.cli_enroll(USER, PROVIDER).hex()
    assert any(row.get("user") == USER and row["state"] == "Confirmed" for row in admin("list")["entries"])
    protected(RUNTIME / f"store-uid-{pwd.getpwnam(USER).pw_uid}.lock", 0o600)
    print("DEB installed CLI OTP registration and terminal QR decode PASS", flush=True)

    request("set_policy_value", module="OSS", policy="controlled_display_managers", value="LIGHTDM")
    for policy in RESTRICTIONS:
        for operation in ("enable_policy", "apply_policy"):
            request(operation, **policy)
    if (ASSETS / "ssh-race").exists():
        # Do not race verified activation with logind unmounting the TTY runtime.
        await_state(lambda: not (Path("/run/user") / str(account.pw_uid)).exists(), "TTY runtime still mounted")
        check_ssh_publication_race(password, seed)
        return 0
    check_blocked_apply()
    check_local_pending()
    unlock_xfce(dict(seed=seed, password=password), before_enable=True)
    assert stock_nss() == nss
    state = admin("status")
    assert state["lifecycle"] == "Applied" and state["ssh"] is True
    print("DEB System/SSH/LightDM activation Applied PASS", flush=True)

    good = fresh(seed, 1)
    now = int(time.time()) // 30
    window = range(now - 4, now + 5) if PROVIDER == "TOTP" else range(1, 16)
    accepted = {otp(seed, counter) for counter in window}
    wrong = next(f"{candidate:06d}" for candidate in range(len(accepted) + 1)
                 if f"{candidate:06d}" not in accepted)
    login_tty(password, good)
    print("DEB real MFA TTY session PASS", flush=True)
    login_tty(password, wrong, denied=True)
    print("DEB wrong factor refused by real TTY PASS", flush=True)
    ssh_error = None
    try:
        ssh_session(password, fresh(seed, 2))
        print(f"DEB SSH password + {PROVIDER} PASS", flush=True)
        ssh_session(password, fresh(seed, 3), key=True)
        print(f"DEB SSH Ed25519 + {PROVIDER} PASS", flush=True)
        print("DEB real MFA SSH session PASS", flush=True)
        ssh_session(password, wrong, denied=True)
        print("DEB SSH password with wrong OTP refused PASS", flush=True)
    except RuntimeError as error:
        ssh_error = str(error)
        print(ssh_error, flush=True)
    run("systemctl", "restart", "fic.service")
    assert admin("status")["generation"] == state["generation"]
    assert b"confirmed" in cli("list", USER)
    print("DEB daemon restart and preserved registration PASS", flush=True)
    STATE.write_text(json.dumps(dict(nss=nss, boot=BOOT_ID.read_text(), generation=state["generation"],
                                    password=password, seed=seed, rp=rp, ssh_error=ssh_error)))
    STATE.chmod(0o600)
    return 42


if __name__ == "__main__":
    sys.exit(main())
