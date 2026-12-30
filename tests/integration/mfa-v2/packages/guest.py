"""Native package smoke test. All product artifacts come from apt."""
import ctypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import stat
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


def cli(*args, expected=0):
    timeout = 130 if args[0] in ("enable", "disable") else 40
    return backend.cli(*args, expected=expected, timeout=timeout)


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


def stock_wtmpdb():
    package = run("dpkg-query", "-W", "-f", "${Status} ${Version}", "libpam-wtmpdb",
                  capture_output=True).stdout.decode()
    assert package.startswith("install ok installed ")
    contents = Path("/etc/pam.d/common-session").read_bytes()
    rules = [line.split() for line in contents.splitlines() if not line.lstrip().startswith(b"#")]
    assert [rule for rule in rules if b"pam_wtmpdb.so" in rule] == [
        [b"session", b"optional", b"pam_wtmpdb.so", b"skip_if=sshd"]]
    assert [b"session", b"optional", b"pam_systemd.so"] in rules
    print("DEB stock libpam-wtmpdb and libpam-systemd PAM hooks present", flush=True)
    return hashlib.sha256(contents).hexdigest()


def keyring_installed():
    return subprocess.run(
        ["dpkg-query", "-W", "-f=${db:Status-Status}", "libpam-gnome-keyring"],
        capture_output=True, timeout=5).stdout == b"installed"


def stock_keyring():
    contents = Path("/etc/pam.d/common-password").read_bytes()
    rules = [line.split() for line in contents.splitlines() if not line.lstrip().startswith(b"#")]
    package = keyring_installed()
    expected = [[b"password", b"optional", b"pam_gnome_keyring.so"]] if package else []
    assert [rule for rule in rules if b"pam_gnome_keyring.so" in rule] == expected
    assert package or not KEYRING_CHECK, "GNOME Keyring scenario requires its stock PAM profile"
    print(f"DEB GNOME Keyring installed={package}", flush=True)
    return hashlib.sha256(contents).hexdigest()


def password_candidate():
    return secrets.token_urlsafe(24) + "aA7@"


def quality_password(previous=None, *, candidate_source=password_candidate):
    quality = ctypes.CDLL("libpwquality.so.1")
    opaque = ctypes.c_void_p
    auxiliaries = ctypes.POINTER(opaque)
    quality.pwquality_default_settings.restype = opaque
    quality.pwquality_free_settings.argtypes = [opaque]
    quality.pwquality_free_settings.restype = None
    quality.pwquality_read_config.argtypes = [opaque, ctypes.c_char_p, auxiliaries]
    quality.pwquality_check.argtypes = [opaque, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, auxiliaries]
    quality.pwquality_strerror.argtypes = [opaque, ctypes.c_size_t, ctypes.c_int, opaque]
    quality.pwquality_strerror.restype = ctypes.c_char_p
    settings = quality.pwquality_default_settings()
    assert settings, "could not allocate fixture password-quality settings"
    diagnostic = opaque()
    error_buffer = ctypes.create_string_buffer(256)
    try:
        code = quality.pwquality_read_config(settings, None, ctypes.byref(diagnostic))
        if code < 0:
            quality.pwquality_strerror(error_buffer, len(error_buffer), code, diagnostic)
            raise RuntimeError(f"could not read fixture password-quality configuration ({code})")
        old = previous.encode() if previous is not None else None
        user = USER.encode()
        for _ in range(32):
            candidate = candidate_source()
            diagnostic = opaque()
            code = quality.pwquality_check(settings, candidate.encode(), old, user, ctypes.byref(diagnostic))
            if code >= 0:
                return candidate
            quality.pwquality_strerror(error_buffer, len(error_buffer), code, diagnostic)
        raise RuntimeError("no generated password met the fixture password-quality policy")
    finally:
        quality.pwquality_free_settings(settings)


def change_password(password):
    # Exercise rejection and retry against the guest's real libpwquality.
    candidates = iter(("a",))
    updated = quality_password(password, candidate_source=lambda: next(candidates, None) or password_candidate())
    assert updated != "a", "libpwquality accepted the deliberately weak candidate"
    print("DEB rejected weak generated password before passwd PASS", flush=True)
    passwd_attempt(password, updated)
    print("DEB passwd with GNOME Keyring and active MFA PASS", flush=True)
    return updated


def passwd_attempt(password, updated, reused=False):
    stage = "current password prompt"
    with pexpect.spawn("runuser", ["-u", USER, "--", "/usr/bin/passwd"], encoding="utf-8",
                       env=dict(os.environ, LC_ALL="C"), echo=False, timeout=30) as child:
        try:
            child.expect(r"(?i)current password:")
            child.sendline(password)
            stage = "new password prompt"
            child.expect(r"(?i)new password:")
            child.sendline(updated)
            stage = "confirmation prompt"
            child.expect(r"(?i)retype new password:")
            child.sendline(updated)
            if reused:
                child.expect(r"(?i)(already used|password history)")
                return
            stage = "password change result"
            child.expect("password updated successfully")
            child.expect(pexpect.EOF)
            child.close()
            assert child.exitstatus == 0
        except pexpect.ExceptionPexpect:
            output = (child.before or "").replace(password, "[password]").replace(updated, "[password]")
            raise RuntimeError(f"native passwd failed at {stage}: {output[-300:]!r}") from None


PROVIDER = (ASSETS / "provider").read_text().strip()
KEYRING_CHECK = (ASSETS / "keyring-check").exists()
DELAYED_HELPER = ASSETS / "delayed-unlock-helper"
assert PROVIDER in ("HOTP", "TOTP")
TOTP_STEP = None


def fresh(seed, counter):
    global TOTP_STEP
    if PROVIDER == "HOTP":
        return otp(seed, counter)
    # Confirmation and each successful verification consume a time step.
    # Wait before opening the conversation, outside PAM timeouts.
    time.sleep(30 - time.time() % 30 + .3)
    TOTP_STEP = int(time.time()) // 30
    return otp(seed, TOTP_STEP)


def login_tty(password, factor=None, denied=False, acknowledge=False):
    before = len(wtmp_records())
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
            prompts = [r"(?i)password:"]
            if denied and factor is None:
                prompts.append(r"(?i)login incorrect")
            if console.expect(prompts) == 1:
                return
            console.sendline(password)
            if factor is not None:
                stage = "OTP prompt"
                console.expect(r"(?i)(verification|one.time|otp).*:")
                console.sendline(factor)
            stage = "TTY session outcome"
            marker = console.expect([r"FIC_PACKAGE_SESSION=[0-9]+:/dev/ttyS1", r"(?i)login incorrect"])
            assert marker == int(denied)
            if not denied:
                if acknowledge:
                    console.sendline("fic-tty-done")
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
    if not denied:
        prove_wtmp_session(before, "login", "ttyS1", closed=True)


def wtmp_records():
    output = run("wtmpdb", "last", "-j", "-S", "-n", "200", capture_output=True).stdout
    return [entry for entry in json.loads(output)["entries"] if entry["user"] == USER]


def wtmp_records_since(before):
    records = wtmp_records()
    return records[:len(records) - before] if len(records) > before else []


def prove_wtmp_session(before, service, terminal=None, closed=False):
    def accounted():
        return [entry for entry in wtmp_records_since(before)
                if entry["service"].strip() == service and
                (terminal is None or entry["tty"] == terminal) and
                (entry["logout"] != "still logged in") == closed]

    records = await_state(accounted, f"missing wtmpdb {service} session")
    assert len(records) == 1, records
    print(f"DEB wtmpdb {service} PASS {records[0]['tty']}", flush=True)


def ssh_session(password, factor, key=False, denied=False, check_release=False, accounting=False,
                pty=True):
    remote = """printf 'FIC_PACKAGE_SSH_SESSION=%s\\n' "$(id -u)" """
    if accounting:
        before = len(wtmp_records())
        remote += '; LC_ALL=C tty || test "$?" -eq 1'
    if check_release:
        remote += '; read reply && echo "$reply"'
    session = pexpect.spawn("ssh", [
        "-F", "/dev/null", "-S", "none",
        *(["-tt" if pty else "-T"] if accounting else []),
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
        if factor is not None:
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
        if accounting:
            if pty:
                session.expect(r"/dev/(pts/[0-9]+)")
                tty = session.match[1]
            else:
                session.expect_exact("not a tty")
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
        if accounting:
            def closed_records():
                added = wtmp_records_since(before)
                if added and all(entry["logout"] != "still logged in" for entry in added):
                    return added

            records = (await_state(closed_records, "missing closed wtmpdb SSH records")
                       if pty or factor is not None else wtmp_records_since(before))
            routes = [(entry["tty"], entry["service"].strip()) for entry in records]
            pam_record = ("ssh", "fic-sshd-mfa")
            if pty:
                assert routes.count((tty, "")) == 1, routes
                extras = [route for route in routes if route != (tty, "")]
                assert not extras or (factor is not None and extras == [pam_record]), routes
            else:
                assert routes == ([pam_record] if factor is not None else []), routes
            name = ("MFA" if factor is not None else "stock") + (" Ed25519" if key else " password")
            print(f"DEB wtmpdb {name} {'PTY' if pty else 'no PTY'} PASS {routes}", flush=True)
    except pexpect.ExceptionPexpect:
        output = (session.before or "").replace(password, "[password]")
        if factor is not None:
            output = output.replace(factor, "[factor]")
        raise RuntimeError(f"native SSH failed at {stage}: {output[-300:]!r}") from None
    finally:
        session.close(force=True)


def poll_request(command, expected=True, **data):
    """The daemon closes queued admin connections while a long pass runs."""
    deadline = time.monotonic() + 15
    while True:
        try:
            return request(command, expected, **data)
        except (ConnectionResetError, ConnectionRefusedError, BrokenPipeError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)


def await_state(check, stage, timeout=45):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if result := check():
            return result
        time.sleep(0.2)
    raise RuntimeError(stage)


def await_ssh_runtime_cleanup():
    def drained():
        return subprocess.run(["pgrep", "-x", "sshd-session"], capture_output=True).returncode == 1

    def user_mounts_released():
        return not any((Path("/run/user") / str(account.pw_uid)).is_mount()
                       for account in pwd.getpwall()
                       if account.pw_name in (USER, "fic-su-caller") or account.pw_name.startswith("fic-enroll-"))

    await_state(drained, "SSH still draining")
    await_state(user_mounts_released, "logind still cleaning up SSH session mounts")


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


def unlock_xfce(previous, before_enable=False, session_only=False):
    before = len(wtmp_records())
    run("systemctl", "start", "lightdm.service")
    log = Path("/var/log/lightdm/lightdm.log")
    display = dict(os.environ, DISPLAY=":0", XAUTHORITY="/run/lightdm/root/:0")
    contents = lambda: log.read_text(errors="replace") if log.exists() else ""

    def enter(value):
        run("xdotool", "key", "ctrl+a", env=display)
        run("xdotool", "type", "--file", "-", input=value.encode(), env=display)
        run("xdotool", "key", "Return", env=display)

    await_state(lambda: "Prompt greeter" in contents(), "LightDM username prompt unavailable")
    if not before_enable and PROVIDER == "TOTP":
        # Each successful verification consumes a step. The LightDM login must
        # not reuse the step already spent by the preceding TTY login.
        await_state(lambda: TOTP_STEP is None or int(time.time()) // 30 > TOTP_STEP,
                    "fresh LightDM TOTP step unavailable", timeout=62)
    enter(USER)
    await_state(lambda: "Prompt greeter" in contents().split(f"username '{USER}'")[-1] and
                f"username '{USER}'" in contents(), "LightDM password prompt unavailable")
    offset = len(contents())
    enter(previous["password"])
    if not before_enable:
        await_state(lambda: "Prompt greeter" in contents()[offset:], "LightDM MFA prompt unavailable")
        login_step = (int(time.time()) // 30 if PROVIDER == "TOTP"
                      else 5 + previous["hotp_offset"])
        login_otp = otp(previous["seed"], login_step)
        enter(login_otp)

    def session_id():
        for row in subprocess.check_output(["loginctl", "list-sessions", "--no-legend"]).splitlines():
            fields = row.split()
            if len(fields) >= 3 and fields[2].decode() == USER:
                # A closing TTY session can disappear between list and show.
                info = subprocess.run(["loginctl", "show-session", fields[0], "-p", "Service", "-p", "Type"],
                                      capture_output=True, timeout=3)
                if info.returncode == 0 and b"Service=lightdm" in info.stdout and b"Type=x11" in info.stdout:
                    return fields[0]
        return None

    original = await_state(session_id, "LightDM did not create an XFCE user session")
    prove_wtmp_session(before, "lightdm")
    if session_only:
        return
    print("DEB LightDM opened XFCE session before ENABLE" if before_enable else "DEB LightDM MFA session PASS", flush=True)
    if KEYRING_CHECK:
        if before_enable:
            await_state(lambda: not (Path("/run/user") / str(pwd.getpwnam("lightdm").pw_uid)).exists(),
                        "greeter runtime directory still present")
            reply = request("enable_policy", module="IDENTITY_ACCESS", policy="mfa_required")
            assert reply["saved"] and not reply["applied"]
            assert admin("status")["lifecycle"] == "Released"
            request("apply_policy", module="IDENTITY_ACCESS", policy="mfa_required")
            print("DEB separately saved ENABLE applied PASS", flush=True)
        return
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
        return result.returncode == 0 and b"is active" not in result.stdout and dialog_pid() is None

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
            attempt = pexpect.spawn("runuser", ["-u", USER, "--", "/usr/bin/su", "-c", "/usr/bin/true", USER],
                                    encoding="utf-8", timeout=30, echo=False)
            try:
                attempt.expect(r"(?i)password")
                activate_live()
                print("DEB ENABLE with pre-existing su authentication PASS", flush=True)
                assert all(child.isalive() for child in running), "running command was terminated"
            finally:
                attempt.close(force=True)
                for child in running:
                    child.close(force=True)
            print("DEB running sudo and su commands preserved after ENABLE PASS", flush=True)
        run(*client, "xdotool", "getdisplaygeometry")
        assert session_id() == original and query().returncode == 0
        print("DEB existing XFCE session usable after ENABLE PASS", flush=True)
    assert b"pam_fic_unlock_v2.so" in Path("/etc/pam.d/xfce4-screensaver").read_bytes()
    run("modprobe", "uinput")
    os.environ.update(FIC_UNLOCK_DISPOSABLE_VM="1", FIC_UNLOCK_EVIDENCE=str(ASSETS / "unlock"))
    from unlock_gui_fixture import input_keys, type_text
    run(*locker, "--lock")
    await_state(lambda: b"is active" in query().stdout, "XFCE did not lock")

    def dialog_pid():
        dialog = subprocess.run(
            ["pgrep", "-n", "-u", USER, "-f", "(^|/)xfce4-screensaver-dialog([[:space:]]|$)"],
            capture_output=True, timeout=2)
        return int(dialog.stdout) if dialog.returncode == 0 else None

    def wake():
        if dialog_pid() is None:
            input_keys([42])
        return dialog_pid()

    def attempt(password, verdict, answer=None):
        assert dialog_pid() is None, "previous XFCE dialog is still open"
        journal = run("journalctl", "-b", "-n", "1", "--show-cursor", "-o", "cat",
                      capture_output=True).stdout
        cursor = journal.rsplit(b"-- cursor: ", 1)[1].strip().decode()
        run(*locker, "--lock")
        await_state(lambda: b"is active" in query().stdout, "XFCE did not lock")
        pid = await_state(wake, "XFCE dialog unavailable", timeout=12)
        prompts.wait("primary", pid)
        type_text(password)
        start = time.monotonic()
        input_keys([28])
        if answer is not None:
            prompts.wait("otp", pid)
            if DELAYED_HELPER.exists():
                assert time.monotonic() - start >= 5, "diagnostic OTP prompt was not delayed"
                print("DEB delayed XFCE OTP prompt observed PASS", flush=True)
            assert session_id() == original and b"is active" in query().stdout
            factor_value = answer()
            prompts.wait("otp", pid, timeout=2)
            type_text(factor_value)
            input_keys([28])

        def observed():
            records = subprocess.run(
                ["journalctl", "-b", "--after-cursor", cursor, "--grep", "FIC MFA v2 unlock",
                 "-o", "cat", "--no-pager"], capture_output=True, timeout=3).stdout
            return f"FIC MFA v2 unlock xfce4-screensaver: {verdict}".encode() in records.splitlines()

        await_state(observed, f"XFCE {verdict} verdict unavailable")
        if verdict.startswith("verified"):
            await_state(unlocked, "XFCE verified but original session stayed locked")
        else:
            assert b"is active" in query().stdout, "invalid credentials unlocked XFCE"
            input_keys([1])
            await_state(lambda: dialog_pid() is None, "XFCE rejected dialog did not close")
        assert session_id() == original

    from xfce_prompt import XfcePrompt
    prompts = XfcePrompt(client, dialog_pid)

    def valid_otp():
        if PROVIDER == "HOTP":
            return otp(previous["seed"], 1 if before_enable else 6 + previous["hotp_offset"])
        # Reserve a later step before opening the locker, then sample the clock
        # at the actual OTP prompt. Avoid typing across the final seconds of a step.
        phase = time.time() % 30
        if phase >= 25:
            time.sleep(30 - phase + .2)
        return otp(previous["seed"], int(time.time()) // 30)

    def wrong_otp():
        counter = int(time.time()) // 30 if PROVIDER == "TOTP" else 6 + previous["hotp_offset"]
        window = range(max(0, counter - 2), counter + 12)
        used = {otp(previous["seed"], candidate) for candidate in window}
        return next(f"{value:06d}" for value in range(len(used) + 1) if f"{value:06d}" not in used)

    if before_enable:
        cli("grace", "2")
    else:
        def replay():
            if PROVIDER == "TOTP":
                now = time.time()
                assert int(now) // 30 >= login_step and (login_step + 2) * 30 - now > 5, (
                    "XFCE replay code lacks a valid submission window")
            return login_otp

        attempt(previous["password"], "denied FULL", replay)
        print("DEB XFCE replay denied PASS", flush=True)
        attempt(previous["password"] + "wrong", "denied FULL")
        print("DEB XFCE wrong password denied PASS", flush=True)
        attempt(previous["password"], "denied FULL", wrong_otp)
        print("DEB XFCE wrong OTP denied PASS", flush=True)

    if PROVIDER == "TOTP":
        last_step = previous["registered_step"] if before_enable else login_step
        await_state(lambda: int(time.time()) // 30 > last_step, "fresh XFCE TOTP step unavailable", timeout=32)
    attempt(previous["password"], "verified FULL", valid_otp)
    print("DEB installed privileged helper unlocked the original XFCE session PASS", flush=True)
    if before_enable:
        attempt(previous["password"], "verified PASSWORD")
        print("DEB Grace PASSWORD only after FULL on pre-existing XFCE session PASS", flush=True)
        cli("grace", "0")  # The independent post-reboot check expects FULL.


def prepare_enrollment_subjects(password):
    key = ASSETS / "id.pub"
    subjects = []
    for serial in range(1, 7):
        user = f"fic-enroll-{serial}"
        run("useradd", "-m", "-s", "/bin/sh", user)
        run("chpasswd", input=f"{user}:{password}\n".encode(), stderr=subprocess.DEVNULL)
        account = pwd.getpwnam(user)
        ssh_dir = Path(account.pw_dir) / ".ssh"
        ssh_dir.mkdir(mode=0o700)
        authorized = ssh_dir / "authorized_keys"
        authorized.write_bytes(key.read_bytes())
        authorized.chmod(0o600)
        for path in (ssh_dir, authorized):
            os.chown(path, account.pw_uid, account.pw_gid)
        subjects.append(dict(user=user, uid=account.pw_uid))
    return iter(subjects)


def check_incident_enrollment(password, subjects, scenario):
    import enrollment

    mode_policy = dict(module="GLOBAL", policy="incident_response_mode")
    known = ASSETS / "enrollment-known-hosts"
    host = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
    known.write_text("127.0.0.1 " + " ".join(host[:2]) + "\n")
    key = ASSETS / "id"

    def new_grant(ttl=300):
        target = next(subjects)
        state = admin("status")
        assert state["lifecycle"] == "Applied", state
        return target, admin("token-issue", ttl=ttl, uses=1, **target)

    def verify_allowed(mode):
        gate = request("access_gate_status")
        assert gate["response_mode_proven"] and gate["response_mode"] == mode, gate
        assert gate["ordinary_login_allowed"], gate
        for method in ("password", "publickey"):
            target, grant = new_grant()
            enrollment.enroll(target["user"], method, password, grant["token"], known, "HOTP", key)
            assert any(row["uid"] == target["uid"] and row["state"] == "Confirmed"
                       for row in admin("list")["entries"])
            admin("token-status", expected=False, **target)
        print(f"DEB self-enrollment {mode} password and Ed25519 PASS", flush=True)

    def record(target):
        uid = str(target["uid"])
        return tuple((directory / uid).read_bytes() for directory in (RECORDS, RECEIPTS))

    def verify_denied(target, method):
        # The request uses real primary credentials but must not receive the
        # readiness or token prompt. Never include the transcript in failures.
        client = enrollment.common_client(target["user"], method, known, key)
        try:
            if method == "password":
                client.expect(r"(?i)password:")
                client.sendline(password)
            if client.expect([pexpect.EOF, r"(?i)ready for SSH enrollment|enrollment token:|FICMIXED"]) != 0:
                raise RuntimeError(f"{method}: enrollment continued after admission denial")
            client.close()
            assert client.exitstatus != 0
        except pexpect.ExceptionPexpect as error:
            raise RuntimeError(f"{method}: enrollment denial not observed ({type(error).__name__})") from None
        finally:
            client.close(force=True)

    def verify_expired():
        target, grant = new_grant()
        before = record(target)
        assert grant["expires"] - grant["issued"] == 300
        # The runner has already proved that this is a disposable VM.
        # Advance only its wall clock so the real PAM worker sees expiry.
        wall, monotonic = time.time(), time.monotonic()
        try:
            time.clock_settime(time.CLOCK_REALTIME, grant["expires"] + 1)
            verify_denied(target, "publickey")
            assert record(target) == before
        finally:
            time.clock_settime(time.CLOCK_REALTIME, wall + time.monotonic() - monotonic)
        print("DEB expired enrollment grant preserved PASS", flush=True)

    if scenario == "expiry":
        verify_expired()
        print("DEB incident self-enrollment admission PASS", flush=True)
        return
    if scenario in ("active-first", "active-after"):
        verify_allowed("ACTIVE")
        if scenario == "active-after":
            target, _ = new_grant()
            before = record(target)
            request("incident_raise", value="STANDARD")
            try:
                assert not request("access_gate_status")["ordinary_login_allowed"]
                for method in ("password", "publickey"):
                    verify_denied(target, method)
                    assert record(target) == before
            finally:
                request("incident_clear")
            assert request("access_gate_status")["ordinary_login_allowed"]
            print("DEB managed ACTIVE denial retained Grant and receipt PASS", flush=True)
        print("DEB incident self-enrollment admission PASS", flush=True)
        return
    request("disable_policy", **mode_policy)
    verify_allowed("OFF")
    request("enable_policy", **mode_policy)
    request("apply_policy", **mode_policy)
    verify_allowed("PASSIVE")
    # Exercise the actual access socket during the window before a mode
    # change is reconciled. This fixture isolates the gate from listener
    # reconciliation, which is covered under managed ACTIVE separately.
    target, _ = new_grant()
    before = record(target)
    config = Path("/opt/fic/config/GLOBAL.conf")
    passive = config.read_bytes()
    active = passive.replace(b"incident_response_mode.value=PASSIVE",
                             b"incident_response_mode.value=ACTIVE")
    assert active != passive
    request("incident_raise", value="STANDARD")
    try:
        config.write_bytes(active)
        gate = request("access_gate_status")
        assert gate["response_mode_proven"] and gate["response_mode"] == "ACTIVE"
        assert not gate["ordinary_login_allowed"]
        for method in ("password", "publickey"):
            verify_denied(target, method)
            assert record(target) == before
    finally:
        config.write_bytes(passive)
        request("incident_clear")
    print("DEB ACTIVE denial before reconciliation preserved enrollment grant PASS", flush=True)

    try:
        config.write_bytes(active)
        run("systemctl", "kill", "--signal=STOP", "--kill-whom=main", "fic.service")
        try:
            for method in ("password", "publickey"):
                verify_denied(target, method)
                assert record(target) == before
        finally:
            run("systemctl", "kill", "--signal=CONT", "--kill-whom=main", "fic.service")
    finally:
        config.write_bytes(passive)
    print("DEB unavailable incident decision preserved enrollment grant PASS", flush=True)

    verify_expired()
    print("DEB incident self-enrollment admission PASS", flush=True)


def check_incident_ssh_negative():
    mode = dict(module="GLOBAL", policy="incident_response_mode")
    pam = {}
    for service in ("sshd", "common-account"):
        path = Path("/etc/pam.d") / service
        original = path.read_bytes()
        changed = b"".join(line for line in original.splitlines(keepends=True)
                           if b"pam_fic_access.so" not in line or line.lstrip().startswith(b"#"))
        if changed != original:
            pam[path] = (original, changed)
    assert pam
    try:
        for path, (_, changed) in pam.items():
            path.write_bytes(changed)
        response = request("set_policy_value", expected=False, value="ACTIVE", **mode)
        assert "incident account gate is absent" in response["message"], response
        assert request("access_gate_status")["response_mode"] == "PASSIVE"
        run("systemctl", "is-active", "--quiet", "ssh.service")
    finally:
        for path, (original, _) in pam.items():
            path.write_bytes(original)
    print("DEB missing Incident PAM gate prevented ACTIVE before SSH stop PASS", flush=True)

    run("systemctl", "stop", "ssh.service")
    request("set_policy_value", expected=False, value="ACTIVE", **mode)
    result = subprocess.run(["systemctl", "is-active", "ssh.service"],
                            text=True, capture_output=True)
    assert result.stdout.strip() == "inactive", result.stdout
    print("DEB administrator-stopped SSH remained inactive PASS", flush=True)
    print("DEB incident self-enrollment admission PASS", flush=True)


def ssh_listener_active():
    return subprocess.run(["systemctl", "is-active", "--quiet", "ssh.service"]).returncode == 0


def check_incident_exit_with_gate_drift(mfa, verify_mfa=None):
    # sshd shares common-account, which supplies the incident gate on this image.
    # For MFA, break a controlled service outside both the SSH and System MFA graphs.
    path = Path("/etc/pam.d") / ("gdm-password" if mfa else "sshd")
    previous = path.read_bytes() if path.exists() else None
    gate = dict(module="GLOBAL", policy="incident_response_mode")
    assert ssh_listener_active()
    try:
        path.write_text("account required pam_unix.so\n")
        if mfa:
            # The verified SSH adapter admits this locale. The ACTIVE bridge
            # intentionally uses a narrower systemd environment contract.
            run("systemctl", "set-environment", "LC_TIME=C.UTF-8")
        await_state(lambda: not ssh_listener_active(), "Gate drift did not stop SSH", timeout=65)
        assert not request("access_gate_status")["ordinary_login_allowed"]
        request("set_policy_value", value="PASSIVE", **gate)
        assert ssh_listener_active()
        assert request("access_gate_status")["ordinary_login_allowed"]
        if verify_mfa:
            verify_mfa()
    finally:
        if mfa:
            run("systemctl", "unset-environment", "LC_TIME")
        if previous is None:
            path.unlink()
        else:
            path.write_bytes(previous)
    print(f"DEB exit from Degraded ACTIVE with gate drift mfa={mfa} PASS", flush=True)


def check_incident_startup(generation):
    for policy in ("ssh_use_pam", "ssh_root_login"):
        request("set_policy_violation_severity", module="NET", policy=policy,
                violation_severity="STANDARD")
    request("set_policy_value", module="GLOBAL", policy="check_interval", value="60")
    run("systemctl", "restart", "fic.service")
    assert request("incident_status")["severity"] == "UNLOCKED", "healthy SSH restart raised an incident"
    status = admin("status")
    assert status["lifecycle"] == "Applied" and status["generation"] == generation
    assert request("access_gate_status")["ordinary_login_allowed"]
    print("DEB healthy startup with SSH failure reactions enabled PASS", flush=True)


def check_incident_periodic(generation):
    config = Path("/etc/ssh/sshd_config")
    mode = stat.S_IMODE(config.stat().st_mode)

    def completed_passes():
        journal = run("journalctl", "-b", "-u", "fic.service", "--no-pager", "-o", "cat",
                      capture_output=True).stdout
        return sum(b'"event":"policy_apply_pass"' in line and b'"reason":"periodic"' in line
                   for line in journal.splitlines())

    count = completed_passes()
    try:
        config.chmod(mode | 0o022)
        await_state(lambda: not ssh_listener_active(), "Drift did not produce an owned stop", timeout=65)
    finally:
        config.chmod(mode)
    await_state(lambda: completed_passes() > count, "Periodic apply did not finish", timeout=100)
    assert request("incident_status")["severity"] == "UNLOCKED", "healthy periodic recovery raised an incident"
    assert ssh_listener_active()
    status = admin("status")
    assert status["lifecycle"] == "Applied" and status["generation"] == generation
    print("DEB periodic apply after owned SSH stop PASS", flush=True)

    try:
        config.chmod(mode | 0o022)
        await_state(lambda: not ssh_listener_active(), "Drift did not stop SSH before failure test", timeout=65)
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as occupied:
            occupied.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            occupied.bind(("::", 22))
            occupied.listen()
            config.chmod(mode)
            await_state(lambda: poll_request("incident_status")["severity"] == "STANDARD",
                        "Real SSH recovery failure did not trigger STANDARD", timeout=100)
            assert not ssh_listener_active()
            assert not request("access_gate_status")["ordinary_login_allowed"]
    finally:
        config.chmod(mode)
    await_state(ssh_listener_active, "Listener was not restored after removing port conflict", timeout=70)
    request("incident_clear")
    await_state(lambda: poll_request("access_gate_status")["ordinary_login_allowed"],
                "Access gate did not recover after clearing incident", timeout=70)
    print("DEB real SSH recovery failure triggered configured STANDARD PASS", flush=True)


def check_incident_ssh_recovery(password, seed, generation, receipt_fault):
    config = Path("/etc/ssh/sshd_config")
    mode = stat.S_IMODE(config.stat().st_mode)

    def listener_active():
        return subprocess.run(["systemctl", "is-active", "--quiet", "ssh.service"]).returncode == 0

    assert listener_active()
    initial = run("systemctl", "show", "-p", "InvocationID", "--value", "ssh.service",
                  capture_output=True).stdout.strip()
    try:
        config.chmod(mode | 0o022)
        await_state(lambda: not listener_active(), "Incident SSH guard did not stop drifted listener",
                    timeout=65)
        assert not request("access_gate_status")["ordinary_login_allowed"]
        if receipt_fault:
            journal = Path("/opt/fic/db/mutation-journal.json")
            previous = journal.read_bytes()
            fic_pid = run("systemctl", "show", "-p", "MainPID", "--value", "fic.service",
                          capture_output=True).stdout.strip().decode()
            assert os.readlink("/proc/self/ns/mnt") == os.readlink(f"/proc/{fic_pid}/ns/mnt")
            run("mount", "--bind", str(journal), str(journal))
            try:
                config.chmod(mode)

                def publication_failed():
                    messages = run("journalctl", "-b", "-u", "fic.service", "--no-pager", "-o", "cat",
                                   capture_output=True).stdout
                    return any(b"runtime not confirmed: could not replace" in line and
                               b"mutation-journal.json: Device or resource busy" in line
                               for line in messages.splitlines())

                await_state(publication_failed, "SSH runtime receipt publication failure was not observed",
                            timeout=65)
                await_state(lambda: not listener_active(), "SSH remained active after failed receipt")
                assert not request("access_gate_status")["ordinary_login_allowed"]
                assert journal.read_bytes() == previous
                print("DEB ACTIVE SSH receipt publication failure retained containment PASS", flush=True)
            finally:
                run("umount", str(journal))
        else:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as occupied:
                occupied.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                occupied.bind(("::", 22))
                occupied.listen()
                config.chmod(mode)

                def start_failed():
                    messages = run("journalctl", "-b", "-u", "ssh.service", "--no-pager", "-o", "cat",
                                   capture_output=True).stdout
                    return b"Cannot bind any address" in messages

                await_state(start_failed, "SSH failed start was not observed", timeout=65)
                assert not listener_active()
                assert not request("access_gate_status")["ordinary_login_allowed"]
                print("DEB ACTIVE SSH start failure retained containment PASS", flush=True)
    finally:
        config.chmod(mode)
    await_state(listener_active, "Incident SSH guard did not restore listener", timeout=65)

    def restored():
        return request("access_gate_status")["ordinary_login_allowed"]

    await_state(restored, "Incident SSH recovery did not restore Ready", timeout=65)
    current = run("systemctl", "show", "-p", "InvocationID", "--value", "ssh.service",
                  capture_output=True).stdout.strip()
    assert initial and current and initial != current
    status = admin("status")
    assert status["lifecycle"] == "Applied" and status["generation"] == generation, status
    ssh_session(password, fresh(seed, 1), key=True)
    print("DEB ACTIVE SSH guard recovered new listener and MFA receipt without reapply PASS", flush=True)


def check_profile_change():
    assert admin("status")["lifecycle"] == "Released"
    target = "TOTP" if PROVIDER == "HOTP" else "HOTP"
    before = admin("list")["entries"]
    for answer, expected in (("n", 1), ("y", 0)):
        with pexpect.spawn("/usr/bin/fic-cli", ["mfa", "profile", target, "--limit", "10"], encoding="utf-8",
                           env=dict(os.environ, LC_ALL="C.UTF-8"), timeout=30) as client:
            client.expect_exact("Affected registrations 1")
            client.sendline(answer)
            client.expect(pexpect.EOF)
            client.close()
            assert client.exitstatus == expected
        if expected:
            assert admin("list")["entries"] == before
            assert admin("status")["profile"]["provider"] == PROVIDER
    assert admin("status")["profile"]["provider"] == target
    assert all(row["state"] == "Empty" for row in admin("list")["entries"])
    backend.cli_enroll(USER, target)
    run("dbus-run-session", "--", "xvfb-run", "-a", "-s", "-screen 0 1280x900x24",
        "python3", str(ASSETS / "gui_probe.py"), "en", "/usr/bin/fic-gui", str(ASSETS), "profile")
    assert admin("status")["profile"]["provider"] == "FIDO"
    assert all(row["state"] == "Empty" for row in admin("list")["entries"])
    print("DEB CLI and GUI profile retirement with re-enrollment PASS", flush=True)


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
    attempt = pending_ssh()
    try:
        attempt.expect("(?i)password:")
        assert listener() == first
        assert b"authentication attempts started before MFA was applied" in cli("enable")
        current = listener()
        assert current not in (b"", b"0", first)
        state = admin("status")
        assert state["lifecycle"] == "Applied" and state["system"] and state["ssh"]
        print("DEB ENABLE with pre-existing SSH authentication PASS", flush=True)
    finally:
        attempt.close(force=True)
    assert b"A reboot is recommended" in cli("enable")
    current = admin("status")
    assert current["lifecycle"] == "Applied" and current["generation"] == state["generation"]
    print("DEB SSH reapply same generation PASS", flush=True)
    ssh_session(password, fresh(seed, 1), key=True, check_release=True)
    time.sleep(2)
    cli("disable")
    assert admin("status")["lifecycle"] == "Released"
    print("DEB SSH release retry PASS", flush=True)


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


def policy_apply(module, policy, value=None, expected=True):
    ref = dict(module=module, policy=policy)
    if value is not None:
        request("set_policy_value", value=value, **ref)
    request("enable_policy", **ref)
    request("apply_policy", expected, **ref)


def prepare_independent_routes():
    descriptors = request("policy_list", module="IDENTITY_ACCESS")["policies"]
    mfa = next(item for item in descriptors if item["policy"] == "mfa_required")
    assert not mfa["required_dependencies"]
    assert {d["policy"] for d in mfa["dependencies"] if d["strength"] == "recommended"} == {
        "disable_autologin", "disable_nopasswdlogin", "mode_and_owner_profiles"}
    assert request("policy_is_disabled", module="DAC", policy="mode_and_owner_profiles")["disabled"]
    for ref in RESTRICTIONS:
        assert request("policy_is_disabled", **ref)["disabled"]
    listing = run(backend.CLI, "policy", "list", "IDENTITY_ACCESS", capture_output=True).stdout
    assert b"recommended=OSS:disable_autologin" in listing, "missing CLI recommendation"
    print("DEB Recommended metadata and disabled policies PASS", flush=True)
    dm = Path("/etc/lightdm/lightdm.conf")
    original = dm.read_bytes()
    try:
        dm.write_bytes(original + b"\n[Seat:*]\nautologin-user=fic-native\n")
        cli("enable", expected=1)
        assert admin("status")["lifecycle"] == "Released"
        print("DEB real autologin refused PASS", flush=True)
    finally:
        dm.write_bytes(original)
    config = Path("/etc/ssh/sshd_config")
    mode = config.stat().st_mode & 0o7777
    try:
        config.chmod(0o666)
        refused = subprocess.run([backend.CLI, "mfa", "enable"], capture_output=True, timeout=60,
                                 env=dict(os.environ, LC_ALL="C.UTF-8"))
        assert refused.returncode and b"SSH input ownership" in refused.stderr
        assert admin("status")["lifecycle"] == "Released"
        print("DEB untrusted sshd_config refused PASS", flush=True)
    finally:
        config.chmod(mode)
    # A safe, more restrictive mode is independent of the DAC profile.
    config.chmod(0o600)
    cli("disable")


def set_grace_fixture(value):
    path = Path("/opt/fic/config/IDENTITY_ACCESS.conf")
    parameter = "mfa_unlock_grace_period.value"
    lines = [line for line in path.read_text().splitlines()
             if line.partition("=")[0].strip() != parameter]
    if value is not None:
        lines.append(f"{parameter} = {value}")
    contents = "\n".join(lines) + "\n"
    path.write_text(contents)
    return path, parameter


def check_grace_fallback():
    activation = PRODUCT_STATE / "activation"
    assert "grace=0" in activation.read_text().splitlines()
    generation = admin("status")["generation"]
    cli("grace", "60")
    assert "grace=60" in activation.read_text().splitlines()
    path, parameter = set_grace_fixture("invalid")
    cli("enable")
    assert any(line.partition("=")[0].strip() == parameter and line.partition("=")[2].strip() == "invalid"
               for line in path.read_text().splitlines())
    assert "grace=0" in activation.read_text().splitlines()
    assert admin("status")["generation"] == generation
    request("set_policy_value", expected=False, module="IDENTITY_ACCESS",
            policy="mfa_unlock_grace_period", value="61")
    print("DEB Grace fallback cleared a previous window at the same generation PASS", flush=True)


def check_related_policies(generation):
    def applied():
        state = admin("status")
        assert state["lifecycle"] == "Applied" and state["generation"] == generation, state
        assert state["system"] and state["ssh"]

    applied()
    config = Path("/etc/ssh/sshd_config")
    assert config.stat().st_mode & 0o7777 == 0o600
    original = config.read_bytes()
    if PROVIDER == "TOTP":
        dm = Path("/etc/lightdm/lightdm.conf")
        saved = dm.read_bytes()
        request("disable_policy", False, module="OSS", policy="disable_autologin")
        assert dm.read_bytes() == saved and b"# FIC-DM BEGIN" in saved
        applied()
        print("DEB unsafe DM release rejected with owner intact PASS", flush=True)
        quality = Path("/etc/security/pwquality.conf")
        before = quality.read_bytes()
        policy_apply("IDENTITY_ACCESS", "password_min_length", "15")
        assert quality.read_bytes() != before and b"minlen" in quality.read_bytes()
        applied()
        request("disable_policy", module="IDENTITY_ACCESS", policy="password_min_length")
        assert quality.read_bytes() == before
        applied()
        print("DEB quality option and release PASS", flush=True)
        return
    policy_apply("NET", "ssh_max_auth_tries", "4")
    assert b"maxauthtries 4" in config.read_bytes().lower()
    request("apply_policy", module="NET", policy="ssh_max_auth_tries")
    applied()
    print("DEB SSH scalar apply and MFA authority PASS", flush=True)
    request("disable_policy", module="NET", policy="ssh_max_auth_tries")
    assert config.read_bytes() == original
    applied()
    print("DEB SSH scalar release and MFA authority PASS", flush=True)
    policy_apply("NET", "ssh_port", "2222")
    applied()
    assert b"port 2222" in run("sshd", "-T", capture_output=True).stdout.splitlines()
    request("disable_policy", module="NET", policy="ssh_port")
    assert config.read_bytes() == original
    applied()
    print("DEB SSH Port apply and release PASS", flush=True)
    request("set_policy_value", False, module="NET", policy="ssh_use_pam", value="no")
    assert config.read_bytes() == original
    applied()
    print("DEB incompatible UsePAM refused PASS", flush=True)
    dm = Path("/etc/lightdm/lightdm.conf")
    saved = dm.read_bytes()
    policy_apply("OSS", "controlled_display_managers", "LIGHTDM")
    policy_apply("OSS", "disable_autologin")
    assert b"# FIC-DM BEGIN" in dm.read_bytes()
    applied()
    request("disable_policy", module="OSS", policy="disable_autologin")
    assert dm.read_bytes() == saved
    applied()
    print("DEB safe DM suppression release PASS", flush=True)
    auth = Path("/etc/pam.d/common-auth")
    baseline = auth.read_bytes()
    policy_apply("IDENTITY_ACCESS", "enable_authentication_lockout", "authsucc", False)
    assert auth.read_bytes() == baseline
    request("disable_policy", module="IDENTITY_ACCESS", policy="enable_authentication_lockout")
    applied()
    print("DEB incompatible PAM change refused PASS", flush=True)
    policy_apply("IDENTITY_ACCESS", "disable_nopasswdlogin")
    request("disable_policy", module="IDENTITY_ACCESS", policy="disable_nopasswdlogin")
    applied()
    print("DEB safe PAM recommendation release PASS", flush=True)
    policy_apply("NET", "ssh_root_login", "no")
    assert b"permitrootlogin no" in run("sshd", "-T", capture_output=True).stdout.splitlines()
    assert config.stat().st_mode & 0o7777 == 0o600
    applied()
    cli("enable")
    applied()
    print("DEB MFA reapply with ordinary SSH owner PASS", flush=True)


def check_blocked_apply():
    # Valid sshd syntax outside the supported MFA closure, never reloaded.
    dropin = Path("/etc/ssh/sshd_config.d/99-fic-fixture.conf")
    with dropin.open("x") as handle:
        handle.write("Banner none\n")
    try:
        for locale, message in (("C.UTF-8", "SSH preflight rejected"),
                                ("ru_RU.UTF-8", "Проверка sshd_config отклонила")):
            result = subprocess.run([backend.CLI, "mfa", "enable"], capture_output=True, timeout=60,
                                    env=dict(os.environ, LC_ALL=locale))
            assert result.returncode and message in result.stderr.decode(), result.stderr[:280]
            assert b"A reboot is recommended" not in result.stdout + result.stderr
        status = admin("status")
        assert status["lifecycle"] == "Released" and status["desired"] == "ENABLE"
        assert not status["system"] and not status["ssh"] and status["generation"] == 0
        if PROVIDER == "HOTP":
            run("dbus-run-session", "--", "xvfb-run", "-a", "-s", "-screen 0 1280x900x24",
                "python3", str(ASSETS / "gui_probe.py"), "en", "/usr/bin/fic-gui", str(ASSETS), "blocked")
        result = subprocess.run([backend.CLI, "policy", "apply", "IDENTITY_ACCESS", "mfa_required"],
                                capture_output=True, timeout=60)
        assert result.returncode and b"MfaSshDirective" in result.stdout + result.stderr
        journal = run("journalctl", "-b", "-u", "fic", "-o", "cat", capture_output=True).stdout
        assert b"component=SshMfaPolicy stage=input-closure service=sshd code=MfaSshDirective cause=" in journal
        print("DEB unsupported sshd directive refused with RU/EN and journal diagnostics PASS", flush=True)
    finally:
        dropin.unlink()
    cli("disable")
    assert admin("status")["desired"] == "DISABLE"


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
            output = b"".join(lines)
            assert line.strip() == b"result=0" and b"A reboot is recommended" in output, lines[:6]
            assert b"authentication attempts started before MFA was applied" in output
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


def check_privilege(seed, password):
    """New sudo and su authentication with HOTP through production PAM."""
    assert PROVIDER == "HOTP", "privilege scenario requires HOTP"
    assert admin("status")["lifecycle"] == "Released"
    caller = "fic-su-caller"
    run("useradd", "-m", "-s", "/bin/bash", caller)
    assert pwd.getpwnam(caller).pw_uid != pwd.getpwnam(USER).pw_uid
    cli("enable")
    assert admin("status")["lifecycle"] == "Applied"
    accepted = {otp(seed, counter) for counter in range(1, 16)}
    wrong = next(f"{code:06d}" for code in range(len(accepted) + 1) if f"{code:06d}" not in accepted)

    def attempt(actor, argv, factor, marker, denied=False):
        child = pexpect.spawn("runuser", ["-u", actor, "--", *argv], encoding="utf-8",
                              env=dict(os.environ, LC_ALL="C"), timeout=40, echo=False)
        try:
            child.expect(r"(?i)password")
            child.sendline(password)
            child.expect(r"(?i)(verification|one\.time|otp).*:")
            child.sendline(factor)
            outcome = child.expect([marker, r"(?i)authentication failure",
                                    r"(?i)sorry, try again", r"(?i)incorrect password"])
            assert (outcome != 0) == denied, outcome
            if not denied:
                child.expect(pexpect.EOF)
                child.close()
                assert child.exitstatus == 0, child.exitstatus
        finally:
            if child.isalive():
                child.close(force=True)

    attempt(USER, ["/usr/bin/sudo", "-k", "/usr/bin/id"], otp(seed, 1), r"uid=0\(root\)")
    print("DEB sudo accepted HOTP PASS", flush=True)
    attempt(USER, ["/usr/bin/sudo", "-k", "/usr/bin/id"], wrong, r"uid=0\(root\)", denied=True)
    print("DEB sudo refused wrong HOTP PASS", flush=True)
    target = rf"uid={pwd.getpwnam(USER).pw_uid}\({USER}\)"
    attempt(caller, ["/usr/bin/su", "-c", "/usr/bin/id", USER], otp(seed, 2), target)
    print("DEB cross-user su accepted HOTP PASS", flush=True)
    attempt(caller, ["/usr/bin/su", "-c", "/usr/bin/id", USER], wrong, target, denied=True)
    print("DEB cross-user su refused wrong HOTP PASS", flush=True)
    await_ssh_runtime_cleanup()
    cli("disable")
    assert admin("status")["lifecycle"] == "Released"


def check_extra(seed, password):
    """Rate limiting, log hygiene and repeated ENABLE after DISABLE (HOTP)."""
    assert PROVIDER == "HOTP", "extra scenario requires HOTP"
    status = admin("status")
    assert status["lifecycle"] == "Released" and status["profile"]["limit"] == 3, status
    cli("enable")
    assert admin("status")["lifecycle"] == "Applied"
    accepted = {otp(seed, counter) for counter in range(1, 16)}
    wrong = next(f"{code:06d}" for code in range(len(accepted) + 1) if f"{code:06d}" not in accepted)
    for _ in range(3):
        login_tty(password, wrong, denied=True)
    print("DEB rate limit accepted three charged HOTP attempts PASS", flush=True)
    good = otp(seed, 1)
    login_tty(password, good, denied=True)
    print("DEB rate limit refused fresh HOTP within interval PASS", flush=True)
    # Each attempt completed before this bound, including the denied probe.
    time.sleep(61)
    login_tty(password, good)
    print("DEB rate limit accepted fresh HOTP after interval PASS", flush=True)
    import base64
    seed32 = base64.b32encode(bytes.fromhex(seed)).rstrip(b"=").lower()
    samples = {"hex seed": seed.lower().encode(), "base32 seed": seed32,
               "password": password.lower().encode()}
    leaked = []
    journal = run("journalctl", "-b", "-u", "fic.service", "-o", "cat",
                  capture_output=True).stdout
    transcripts = {"fic.service journal": journal.lower()}
    for path in sorted(Path("/opt/fic/log").glob("**/*")):
        if not path.is_file():
            continue
        transcripts[str(path)] = path.read_bytes().lower()
    for name, data in transcripts.items():
        leaked.extend((name, kind) for kind, value in samples.items() if value in data)
    assert not leaked, leaked
    print("DEB logs and journal contain no sampled MFA secrets PASS", flush=True)
    await_ssh_runtime_cleanup()
    cli("disable")
    assert admin("status")["lifecycle"] == "Released"
    assert any(row.get("user") == USER and row["state"] == "Confirmed"
               for row in admin("list")["entries"])
    cli("enable")
    assert admin("status")["lifecycle"] == "Applied"
    login_tty(password, otp(seed, 2))
    print("DEB repeated ENABLE after DISABLE kept registration PASS", flush=True)
    await_ssh_runtime_cleanup()
    cli("disable")
    assert admin("status")["lifecycle"] == "Released"


def minimal_system():
    apt("fic", "fic-cli")
    for binary in ("/usr/sbin/sshd", "/usr/sbin/lightdm", "/usr/bin/sddm", "/usr/sbin/gdm3"):
        assert not Path(binary).exists(), "minimal Debian contains SSH or a display manager"
    assert admin("status")["lifecycle"] == "Released"
    login_pam = Path("/etc/pam.d/login")
    baseline = login_pam.read_bytes()
    run("useradd", "-m", "-G", "fic", "-s", "/bin/bash", USER)
    account = pwd.getpwnam(USER)
    password = quality_password()
    run("chpasswd", input=f"{USER}:{password}\n".encode())
    profile = Path(account.pw_dir) / ".bash_profile"
    profile.write_text('printf "FIC_PACKAGE_SESSION=%s:%s\\n" "$(id -u)" "$(tty)"\nexit 0\n')
    os.chown(profile, account.pw_uid, account.pw_gid)
    login_tty(password)
    cli("profile", "HOTP")
    target = dict(user=USER, uid=account.pw_uid)
    registration = admin("create", **target)
    seed = registration["seed_hex"]
    admin("confirm", ticket=registration["ticket"], answer=otp(seed, 0))
    cli("enable")
    applied = admin("status")
    assert applied["lifecycle"] == "Applied" and applied["system"] and not applied["ssh"]
    login_tty(password, otp(seed, 1))
    run("systemctl", "restart", "fic.service")
    assert admin("status")["generation"] == applied["generation"]
    login_tty(password, otp(seed, 2))
    cli("disable")
    assert login_pam.read_bytes() == baseline and admin("status")["lifecycle"] == "Released"
    assert any(row["uid"] == account.pw_uid and row["state"] == "Confirmed"
               for row in admin("list")["entries"])
    login_tty(password)
    print("DEB minimal System MFA TTY and release PASS", flush=True)
    return 0


def check_local_policy(mode, seed, password):
    module = "IDENTITY_ACCESS"
    if mode == "history":
        policy_apply(module, "enable_password_history")
        policy_apply(module, "password_history_depth", "3")
    elif mode.startswith("lockout-"):
        policy_apply(module, "enable_authentication_lockout", "preauth_" + mode.split("-")[1])
        policy_apply(module, "failed_authentication_attempts", "3")
    elif mode == "dac":
        account_db = Path("/etc/passwd")
        before = account_db.read_bytes()
        assert stat.S_IMODE(account_db.stat().st_mode) == 0o644
        account_db.chmod(0o600)
        try:
            policy_apply("DAC", "mode_and_owner_profiles", "passwd=system")
            restored = account_db.stat()
            assert (restored.st_uid, restored.st_gid, stat.S_IMODE(restored.st_mode)) == (0, 0, 0o644)
            assert account_db.read_bytes() == before
        finally:
            account_db.chmod(0o644)
    cli("enable")
    generation = admin("status")["generation"]
    if mode == "history":
        updated = change_password(password)
        passwd_attempt(updated, password, reused=True)
        login_tty(updated, otp(seed, 1))
    elif mode.startswith("lockout-"):
        def tally():
            return len(re.findall(rb"\sV\s*$", run("faillock", "--user", USER, capture_output=True).stdout, re.M))

        assert tally() == 0
        for expected in (1, 2, 3):
            login_tty(password + "wrong", denied=True)
            assert tally() == expected
        login_tty(password, denied=True)
        run("faillock", "--user", USER, "--reset")
        login_tty(password, otp(seed, 1))
        assert tally() == 0
    elif mode == "polkit":
        assert Path("/usr/bin/pkexec").is_file(), "native pkexec required"
        with pexpect.spawn("runuser", ["-u", USER, "--", "/usr/bin/pkexec", "/usr/bin/id", "-u"],
                           env=dict(os.environ, LC_ALL="C"), echo=False, encoding="utf-8", timeout=40) as child:
            try:
                child.expect(r"(?i)password(?: for [^:\r\n]+)?:")
                child.sendline(password)
                child.expect(r"(?i)verification code:")
                child.sendline(otp(seed, 1))
                child.expect(r"(?m)^(?:\x1b\[[0-9;]*m)*0(?:\x1b\[[0-9;]*m)*\r?$")
                child.expect(pexpect.EOF)
                child.close()
                assert child.exitstatus == 0
            except pexpect.ExceptionPexpect as error:
                raise RuntimeError(f"native pkexec failed ({type(error).__name__})") from None
    elif mode == "dac":
        login_tty(password, otp(seed, 1))
    else:
        raise ValueError(f"unknown local policy scenario {mode}")
    assert admin("status")["generation"] == generation
    await_ssh_runtime_cleanup()
    cli("disable")
    if mode == "dac":
        request("disable_policy", module="DAC", policy="mode_and_owner_profiles")
    assert admin("status")["lifecycle"] == "Released"
    print(f"DEB local policy {mode} with MFA PASS", flush=True)


def main():
    extra_mode = (ASSETS / "extra").read_text().strip() if (ASSETS / "extra").exists() else ""
    if extra_mode == "minimal":
        return minimal_system()
    if DELAYED_HELPER.exists():
        Path("/run/fic-115e3a-delay").touch()
    nss = stock_nss()
    wtmpdb = stock_wtmpdb()
    keyring = stock_keyring()
    if STATE.exists():
        previous = json.loads(STATE.read_text())
        assert nss == previous["nss"] and wtmpdb == previous["wtmpdb"]
        assert keyring == previous["keyring"]
        run("systemctl", "start", "fic.service")
        assert BOOT_ID.read_text() != previous["boot"]
        if previous.get("incident_followup"):
            assert request("incident_status")["severity"] == "UNLOCKED", "healthy SSH reboot raised an incident"
            assert request("access_gate_status")["ordinary_login_allowed"]
            status = admin("status")
            assert status["lifecycle"] == "Applied" and status["generation"] == previous["generation"]
            assert admin("list")["entries"] == previous["registrations"]
            print("DEB reboot retained unlocked ACTIVE, generation and registrations PASS", flush=True)

            def verify_mfa():
                status = admin("status")
                assert status["lifecycle"] == "Applied" and status["generation"] == previous["generation"]
                assert admin("list")["entries"] == previous["registrations"]
                ssh_session(previous["password"], fresh(previous["seed"], 1), key=True)

            check_incident_exit_with_gate_drift(True, verify_mfa)
            return 0
        if previous.get("incident_active"):
            status = admin("status")
            assert status["lifecycle"] == "Applied" and status["generation"] == previous["generation"], status
            gate = request("access_gate_status")
            assert gate["response_mode"] == "ACTIVE" and gate["ordinary_login_allowed"], gate
            ssh_session(previous["password"], fresh(previous["seed"], 4), key=True)
            print("DEB ACTIVE reboot restored MFA generation and SSH PASS", flush=True)
            await_ssh_runtime_cleanup()
            cli("disable")
            assert admin("status")["lifecycle"] == "Released"
            gate = request("access_gate_status")
            assert gate["response_mode"] == "ACTIVE" and gate["ordinary_login_allowed"], gate
            print("DEB DISABLE MFA retained ACTIVE Incident Access Gate PASS", flush=True)
            return 0
        assert admin("status")["generation"] == previous["generation"]
        assert str(pwd.getpwnam(USER).pw_uid) in cli("list", USER).decode()
        protected(RUNTIME / "store.lock", 0o600)
        assert (PRODUCT_STATE / "rp").read_text() == previous["rp"]
        login_tty(previous["password"], fresh(previous["seed"], 4 + previous["hotp_offset"]))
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
            ssh_session(previous["password"], fresh(previous["seed"], 7 + previous["hotp_offset"]), key=True, check_release=True)
            await_state(lambda: subprocess.run(["pgrep", "-x", "sshd-session"],
                                               capture_output=True).returncode == 1, "SSH still draining")
        cli("disable")
        assert stock_nss() == nss and stock_wtmpdb() == wtmpdb
        assert stock_keyring() == keyring
        assert admin("status")["lifecycle"] == "Released"
        login_tty(previous["password"])
        for pty in (True, False):
            ssh_session(previous["password"], None, key=True, accounting=True, pty=pty)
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
    if (ASSETS / "related").exists():
        for key in ("rsa", "ecdsa"):
            for suffix in ("", ".pub"):
                Path(f"/etc/ssh/ssh_host_{key}_key{suffix}").unlink(missing_ok=True)
    run("systemctl", "start", "ssh.service")
    apt("fic-dick", "fic", "fic-cli", "fic-session-agent", "fic-gui")
    # Installing FIC may also enable Debian's libpam-pwquality profile.
    # Compare the stack as it stands before MFA changes.
    keyring = stock_keyring()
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
        path = Path(candidates[0])
        protected(path, mode)
        if name == "fic-unlock-mfa-v2" and DELAYED_HELPER.exists():
            run("install", "-o", "root", "-g", "root", "-m", "4755", str(DELAYED_HELPER), str(path))
    print("DEB pristine install, INSTALLED, Released and production module metadata PASS", flush=True)
    if not extra_mode:
        check_gui(True)
    request("set_policy_value", module="GLOBAL", policy="lang", value="en")
    if not extra_mode:
        run("dbus-run-session", "--", "xvfb-run", "-a", "-s", "-screen 0 1280x900x24",
            "python3", str(ASSETS / "gui_probe.py"), "en", "/usr/bin/fic-gui", str(ASSETS))
        print("DEB installed GUI opened the MFA v2 panel PASS", flush=True)

    password = quality_password()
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
    cli("profile", PROVIDER, "--limit", "3" if extra_mode == "1" else "10")
    if extra_mode == "gui":
        run("dbus-run-session", "--", "xvfb-run", "-a", "-s", "-screen 0 1280x900x24",
            "python3", str(ASSETS / "gui_probe.py"), "en", "/usr/bin/fic-gui", str(ASSETS),
            "register-hotp", USER)
        material = ASSETS / "gui-hotp-seed"
        seed = material.read_bytes().hex()
        material.unlink()
        assert any(row["uid"] == account.pw_uid and row["state"] == "Confirmed"
                   for row in admin("list")["entries"])
        await_ssh_runtime_cleanup()
        cli("enable")
        login_tty(password, otp(seed, 1))
        await_ssh_runtime_cleanup()
        cli("disable")
        assert admin("status")["lifecycle"] == "Released"
        print("DEB GUI HOTP registration authenticated real TTY PASS", flush=True)
        return 0
    if KEYRING_CHECK:
        enrollment = admin("create", user=USER, uid=account.pw_uid)
        seed = enrollment["seed_hex"]
        admin("confirm", ticket=enrollment["ticket"], answer=fresh(seed, 0))
    else:
        seed = backend.cli_enroll(USER, PROVIDER).hex()
    registered_step = int(time.time()) // 30
    assert any(row.get("user") == USER and row["state"] == "Confirmed" for row in admin("list")["entries"])
    protected(RUNTIME / f"store-uid-{pwd.getpwnam(USER).pw_uid}.lock", 0o600)
    print("DEB administrative TOTP registration PASS" if KEYRING_CHECK else
          "DEB installed CLI OTP registration and terminal QR decode PASS", flush=True)
    if extra_mode:
        await_ssh_runtime_cleanup()
        if extra_mode == "priv":
            check_privilege(seed, password)
        elif extra_mode == "1":
            check_extra(seed, password)
        else:
            check_local_policy(extra_mode, seed, password)
        return 0
    if (ASSETS / "profile").exists():
        check_profile_change()
        return 0

    if (ASSETS / "enrollment").exists():
        await_state(lambda: not (Path("/run/user") / str(account.pw_uid)).exists(), "TTY runtime still mounted")
        subjects = prepare_enrollment_subjects(password)
        prepare_independent_routes()
        policy_apply("NET", "ssh_use_pam", "yes")
        scenario = (ASSETS / "enrollment").read_text().strip()
        if scenario == "negative":
            check_incident_ssh_negative()
            return 0
        mode_policy = dict(module="GLOBAL", policy="incident_response_mode")

        def set_mode(mode):
            request("set_policy_value", value=mode, **mode_policy)
            gate = request("access_gate_status")
            assert gate["response_mode"] == mode and gate["ordinary_login_allowed"], gate

        if scenario in ("active-first", "followup-stock"):
            set_mode("ACTIVE")
            assert admin("status")["lifecycle"] == "Released"
            print("DEB ACTIVE bridge ready before MFA PASS", flush=True)
        if scenario == "followup-stock":
            check_incident_exit_with_gate_drift(False)
            return 0
        enabled = subprocess.run([backend.CLI, "mfa", "enable"], env=dict(os.environ, LC_ALL="C.UTF-8"),
                                 capture_output=True, text=True, timeout=130)
        assert not enabled.returncode, enabled.stderr[:800]
        generation = admin("status")["generation"]
        if scenario in ("active-after", "recovery", "receipt-fault", "followup-mfa"):
            set_mode("ACTIVE")
            assert admin("status")["generation"] == generation
            print("DEB ACTIVE bridge retained existing MFA generation PASS", flush=True)
        if scenario == "followup-mfa":
            check_incident_startup(generation)
            check_incident_periodic(generation)
            STATE.write_text(json.dumps(dict(nss=nss, wtmpdb=wtmpdb, keyring=stock_keyring(),
                                            boot=BOOT_ID.read_text(), generation=generation,
                                            password=password, seed=seed, incident_followup=True,
                                            registrations=admin("list")["entries"])))
            STATE.chmod(0o600)
            return 42
        if scenario in ("recovery", "receipt-fault"):
            check_incident_ssh_recovery(password, seed, generation, scenario == "receipt-fault")
            request("disable_policy", **mode_policy)
            gate = request("access_gate_status")
            assert gate["response_mode"] == "OFF" and gate["ordinary_login_allowed"], gate
            state = admin("status")
            assert state["lifecycle"] == "Applied" and state["generation"] == generation, state
            cli("enable")
            assert admin("status")["generation"] == generation
            print("DEB ACTIVE to OFF and repeated MFA apply retained generation PASS", flush=True)
            return 0
        check_incident_enrollment(password, subjects, scenario)
        if scenario in ("active-first", "active-after"):
            ssh_session(password, fresh(seed, 1))
            ssh_session(password, fresh(seed, 2), key=True)
            accepted = {otp(seed, counter) for counter in range(32)}
            wrong = next(f"{code:06d}" for code in range(33) if f"{code:06d}" not in accepted)
            ssh_session(password, wrong, key=True, denied=True)
            print("DEB ACTIVE ordinary MFA password and Ed25519 PASS", flush=True)
            await_ssh_runtime_cleanup()
            set_mode("PASSIVE")
            assert admin("status")["lifecycle"] == "Applied"
            set_mode("ACTIVE")
            assert admin("status")["generation"] == generation
            if scenario == "active-after":
                run("systemctl", "restart", "fic.service")
                status = admin("status")
                assert status["lifecycle"] == "Applied" and status["generation"] == generation, status
                assert request("access_gate_status")["ordinary_login_allowed"]
                ssh_session(password, fresh(seed, 3), key=True)
                print("DEB ACTIVE daemon restart restored MFA generation and SSH PASS", flush=True)
                STATE.write_text(json.dumps(dict(nss=nss, wtmpdb=wtmpdb, keyring=stock_keyring(),
                                                boot=BOOT_ID.read_text(), generation=generation,
                                                password=password, seed=seed, incident_active=True)))
                STATE.chmod(0o600)
                return 42
        else:
            ssh_session(password, fresh(seed, 1), key=True)
            print("DEB ordinary MFA SSH after incident enrollment PASS", flush=True)
        await_ssh_runtime_cleanup()
        cli("disable")
        if scenario in ("active-first", "active-after"):
            assert admin("status")["lifecycle"] == "Released"
            gate = request("access_gate_status")
            assert gate["response_mode"] == "ACTIVE" and gate["ordinary_login_allowed"], gate
            print("DEB DISABLE MFA retained ACTIVE Incident Access Gate PASS", flush=True)
        return 0

    if (ASSETS / "related").exists():
        await_state(lambda: not (Path("/run/user") / str(account.pw_uid)).exists(), "TTY runtime still mounted")
        prepare_independent_routes()
        if PROVIDER == "TOTP":
            with Path("/etc/lightdm/lightdm.conf").open("a") as out:
                out.write("\n[Seat:*]\nautologin-user=fic-native\n")
            policy_apply("OSS", "controlled_display_managers", "LIGHTDM")
            policy_apply("OSS", "disable_autologin")
            policy_apply("IDENTITY_ACCESS", "enable_password_quality")
    else:
        request("set_policy_value", module="OSS", policy="controlled_display_managers", value="LIGHTDM")
        for policy in RESTRICTIONS:
            for operation in ("enable_policy", "apply_policy"):
                request(operation, **policy)
    if (ASSETS / "ssh-race").exists():
        # Do not race verified activation with logind unmounting the TTY runtime.
        await_state(lambda: not (Path("/run/user") / str(account.pw_uid)).exists(), "TTY runtime still mounted")
        check_ssh_publication_race(password, seed)
        return 0
    if (ASSETS / "related").exists():
        invalid = "invalid" if PROVIDER == "TOTP" else None
        path, parameter = set_grace_fixture(invalid)
        cli("enable")
        configured = [line.partition("=")[2].strip() for line in path.read_text().splitlines()
                      if line.partition("=")[0].strip() == parameter]
        assert configured == ([] if invalid is None else [invalid])
        check_grace_fallback()
    else:
        for pty in (True, False):
            ssh_session(password, None, key=True, accounting=True, pty=pty)
        await_ssh_runtime_cleanup()
        check_blocked_apply()
        unlock_xfce(dict(seed=seed, password=password, registered_step=registered_step), before_enable=True)
    assert stock_nss() == nss and stock_wtmpdb() == wtmpdb
    state = admin("status")
    assert state["lifecycle"] == "Applied" and state["ssh"] is True
    print("DEB System/SSH/LightDM activation Applied PASS", flush=True)

    if (ASSETS / "related").exists():
        check_related_policies(state["generation"])
    else:
        assert stock_keyring() == keyring
        if keyring_installed():
            password = change_password(password)
    hotp_offset = int(PROVIDER == "HOTP" and not (ASSETS / "related").exists())
    good = fresh(seed, 1 + hotp_offset)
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
        ssh_session(password, fresh(seed, 2 + hotp_offset), accounting=True)
        print(f"DEB SSH password + {PROVIDER} PASS", flush=True)
        ssh_session(password, fresh(seed, 3 + hotp_offset), key=True, accounting=True)
        print(f"DEB SSH Ed25519 + {PROVIDER} PASS", flush=True)
        if PROVIDER == "TOTP":
            ssh_session(password, fresh(seed, 0), accounting=True, pty=False)
            ssh_session(password, fresh(seed, 0), key=True, accounting=True, pty=False)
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
    STATE.write_text(json.dumps(dict(nss=nss, wtmpdb=wtmpdb, keyring=stock_keyring(),
                                    boot=BOOT_ID.read_text(), generation=state["generation"],
                                    password=password, seed=seed, rp=rp, ssh_error=ssh_error, hotp_offset=hotp_offset)))
    STATE.chmod(0o600)
    return 42


if __name__ == "__main__":
    sys.exit(main())
