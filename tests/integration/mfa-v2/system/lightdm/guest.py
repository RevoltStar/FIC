"""Exercise the native LightDM and SDDM greeters in loopback-only QEMU."""
import base64
from contextlib import contextmanager
import errno
import grp
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import signal
import socket
import subprocess as sp
import termios
import time
import tty

from pexpect import EOF, ExceptionPexpect, spawn
from pexpect.fdpexpect import fdspawn

from stock_fixture import ADMIN_ROOT, ADMIN_SOCKET, admin, demand, otp, run

MANAGER = Path(__file__).with_name("manager").read_text().strip()
demand(MANAGER in ("lightdm", "sddm", "gdm", "xrdp", "tigervnc"), "unsupported display manager fixture")
ROUTE = Path("/etc/pam.d") / ("gdm-password" if MANAGER == "gdm" else MANAGER)
LOG = Path("/var/log/lightdm/lightdm.log")
DAEMON = "/usr/local/sbin/fic-stage10-admin"
USER = "ficgui"
CONFIG = Path("/etc/lightdm/lightdm.conf.d/99-fic-guest-gui.conf")
REBOOT_STATE = Path(__file__).with_name("reboot-state.json")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
GDM_MANAGER = ("org.gnome.DisplayManager", "/org/gnome/DisplayManager/Manager",
               "org.gnome.DisplayManager.Manager")
SCENARIO = Path(__file__).with_name("factor").read_text().strip()
DESKTOP_PROCESS = ("gnome-shell" if MANAGER == "gdm" else
                   "plasmashell" if SCENARIO.startswith("LOCK_KDE_") else "xfce4-session")
DESKTOP_SESSION_TYPE = (b"Type=wayland" if "WAYLAND" in SCENARIO or
                        (MANAGER == "gdm" and SCENARIO != "GDM_XORG_HOTP") else b"Type=x11")


PACKAGED = Path(__file__).with_name("offline.sources.list").is_file()
if PACKAGED:
    import backend_fixture
    import stock_fixture
    ADMIN_ROOT = Path("/opt/fic/db/mfa-v2")
    ADMIN_SOCKET = Path(backend_fixture.SOCKET)
    stock_fixture.ADMIN_SOCKET = ADMIN_SOCKET
    admin = backend_fixture.admin


class PackagedDaemon:
    def poll(self):
        result = sp.run(("systemctl", "is-active", "--quiet", "fic.service"), timeout=10)
        return None if result.returncode == 0 else result.returncode

    def terminate(self):
        run("systemctl", "stop", "fic.service", timeout=60)

    def wait(self, timeout):
        wait_for(lambda: self.poll() is not None, "fic.service did not stop", timeout=timeout)
        return 0


def prepare_experimental_pam():
    if not PACKAGED:
        run("pam-auth-update", "--package", "--disable", "sss", "pwquality", "--enable", "systemd")


def start_daemon():
    if PACKAGED:
        run("systemctl", "start", "fic.service", timeout=120)
        return PackagedDaemon()
    return sp.Popen([DAEMON, "serve", str(ADMIN_ROOT)])


def initialize_daemon():
    if not PACKAGED:
        run(DAEMON, "init", str(ADMIN_ROOT))
        return
    start_daemon()
    backend_fixture.request("set_policy_value", module="GLOBAL", policy="lang", value="en")
    if MANAGER in ("lightdm", "gdm", "sddm"):
        scope = "GDM,LIGHTDM" if SCENARIO == "GDM_SAME_UID_HOTP" else MANAGER.upper()
        backend_fixture.request("set_policy_value", module="OSS", policy="controlled_display_managers",
                                value=scope)
        for module, policy in (("IDENTITY_ACCESS", "disable_nopasswdlogin"),
                               ("OSS", "controlled_display_managers"), ("OSS", "disable_autologin")):
            backend_fixture.request("enable_policy", module=module, policy=policy)
            backend_fixture.request("apply_policy", module=module, policy=policy)


def wait_for(check, label, timeout=40):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.2)
    raise RuntimeError(label)


def journal():
    return LOG.read_text(errors="replace") if LOG.is_file() else ""


def wait_for_log(marker, offset=0):
    wait_for(lambda: marker in journal()[offset:], f"missing LightDM event {marker}")


def graphical_session_properties(user):
    for row in run("loginctl", "list-sessions", "--no-legend").decode().splitlines():
        fields = row.split()
        if len(fields) < 3 or fields[2] != user:
            continue
        props = run("loginctl", "show-session", fields[0], "-p", "Id", "-p", "Service", "-p", "Class",
                    "-p", "Active", "-p", "Type", "-p", "Remote", "-p", "Seat")
        yield props


def session(user=USER, require_active=True):
    for props in graphical_session_properties(user):
        required = {f"Service={ROUTE.name}".encode(), b"Class=user", DESKTOP_SESSION_TYPE,
                    b"Remote=no", b"Seat=seat0"}
        if require_active:
            required.add(b"Active=yes")
        if required <= set(props.splitlines()) and sp.run(
                ["pgrep", "-u", user, "-x", DESKTOP_PROCESS], stdout=sp.DEVNULL).returncode == 0:
            return props
    return None


def start_greeter(display=":0"):
    run("systemctl", "start", "lightdm.service")
    os.environ.update(DISPLAY=display, XAUTHORITY=f"/run/lightdm/root/{display}")
    wait_for_log("Greeter connected")
    wait_for(lambda: sp.run(
        ["xdotool", "search", "--onlyvisible", "--class", "lightdm-gtk-greeter"],
        stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0, "missing greeter window")
    wait_for_log("Prompt greeter")


def enter(value):
    run("xdotool", "key", "ctrl+a")
    run("xdotool", "type", value)
    run("xdotool", "key", "Return")


def password_prompt(user):
    enter(user)
    marker = f"username '{user}'"
    wait_for_log(marker)
    wait_for_log("Prompt greeter", journal().rfind(marker))


def begin(password, user=USER):
    start_greeter()
    password_prompt(user)
    offset = len(journal())
    enter(password)
    return offset


def sddm_console():
    result = sp.run(["pgrep", "-x", "Xorg"], capture_output=True, text=True)
    for pid in result.stdout.split():
        try:
            fields = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            index = fields.index(b"-auth")
            return fields[index + 1].decode()
        except (FileNotFoundError, ValueError, IndexError):
            continue
    return None


def sddm_input(value, user=None):
    run("systemctl", "start", "sddm.service")
    auth = wait_for(sddm_console, "SDDM Xorg authority")
    os.environ.update(DISPLAY=":0", XAUTHORITY=auth)
    wait_for(lambda: sp.run(
        ["xdotool", "search", "--onlyvisible", "--class", "sddm"],
        stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0, "missing SDDM greeter window")
    time.sleep(2)
    if user:
        # Select the stock Breeze action labelled "Other…".
        # These coordinates use the guest's 1280×800 virtio display.
        demand(run("xdotool", "getdisplaygeometry").split() == [b"1280", b"800"],
               "unexpected Breeze virtual display geometry")
        run("xdotool", "mousemove", "832", "672", "click", "1")
        time.sleep(2)
        enter(user)
        time.sleep(1)
    enter(value)


def sddm_foreground_session(user=USER):
    props = session(user,require_active=False)
    if props and b"Active=no" in props.splitlines():
        # The headless Xorg dummy setup can leave the console on the greeter VT.
        identifier = next(line.partition(b"=")[2] for line in props.splitlines() if line.startswith(b"Id="))
        run("loginctl", "activate", identifier.decode())
    return session(user)


def sddm_log():
    return run("journalctl", "-b", "-u", "sddm", "--no-pager", "-o", "cat")


def wait_for_sddm_denial(before):
    wait_for(lambda: b"Authentication error" in sddm_log()[len(before):],
             "SDDM did not report a denial for the wrong factor", timeout=90)
    demand(not session(require_active=False), "wrong SDDM factor opened a session")


def verify_sddm(password, seed, factor, registered_step, managed=False):
    hotp = factor == "HOTP"
    step = 1 if hotp else int(time.time()) // 60
    valid_codes = {otp(seed, counter) for counter in range(max(0, step - 2), step + 12)}
    bad_code = next(f"{code:06d}" for code in range(len(valid_codes) + 1) if f"{code:06d}" not in valid_codes)
    before = sddm_log()
    sddm_input(password + bad_code)
    wait_for_sddm_denial(before)
    print(f"SDDM WRONG_{factor} DENIED", flush=True)
    run("systemctl", "stop", "sddm.service")
    if managed:
        demand(faillock_tally() == 0, "wrong SDDM factor changed the primary tally")
        before = sddm_log()
        sddm_input("wrong" + password + otp(seed,1))
        wait_for_sddm_denial(before)
        demand(faillock_tally() == 1, "wrong SDDM primary did not change tally")
        run("systemctl", "stop", "sddm.service")
    if not hotp:
        wait_for(lambda: int(time.time()) // 60 > registered_step, "fresh TOTP step", timeout=65)
    accepted_code = otp(seed, 1 if hotp else int(time.time()) // 60)
    sddm_input(password + accepted_code)
    try:
        print(wait_for(sddm_foreground_session, "no SDDM MFA graphical session", timeout=60).decode(), flush=True)
    except RuntimeError:
        for properties in graphical_session_properties(USER):
            print(properties.decode(), flush=True)
        process = sp.run(["pgrep", "-u", USER, "-x", "xfce4-session"], stdout=sp.DEVNULL)
        print(f"SDDM XFCE_PROCESS={process.returncode == 0}", flush=True)
        raise
    print(f"SDDM {factor} SESSION PASS", flush=True)
    if managed:
        demand(faillock_tally() == 0, "SDDM success did not reset the primary tally")
    run("systemctl", "stop", "sddm.service")


def faillock_tally():
    return len(re.findall(rb"\sV\s*$",run("faillock","--user",USER),re.M))


def verify_lightdm_cancel(password, seed):
    offset = begin(password)
    wait_for_log("Prompt greeter", offset)
    offset = len(journal())
    demand(run("xdotool","getdisplaygeometry").split() == [b"1024",b"768"],
           "unexpected LightDM virtual display geometry")
    # Stock GTK greeter's Cancel button at the OTP prompt.
    run("xdotool","mousemove","442","447","click","1")
    wait_for_log("Cancel authentication", offset)
    demand(not session(require_active=False), "cancelled LightDM attempt opened a session")
    run("systemctl", "stop", "lightdm.service")
    offset = begin(password)
    wait_for_log("Prompt greeter", offset)
    enter(otp(seed,1))
    wait_for(session, "LightDM retry rejected the unused HOTP after cancellation")
    print("LIGHTDM CANCEL_AND_HOTP_RETRY PASS", flush=True)
    run("systemctl", "stop", "lightdm.service")


def verify_otp(password, factor, seed, registered_step, managed=False):
    hotp = factor == "HOTP"
    offset = begin(password)
    wait_for_log("Prompt greeter", offset)
    demand(not session(), "primary opened an unverified session")
    step = 1 if hotp else int(time.time()) // 60
    accepted = {otp(seed, counter) for counter in range(max(0, step - 2), step + 12)}
    wrong = next(f"{code:06d}" for code in range(len(accepted) + 1) if f"{code:06d}" not in accepted)
    offset = len(journal())
    enter(wrong)
    wait_for_log("Authentication complete with return value", offset)
    demand(not session(), "wrong factor opened a session")
    print(f"LIGHTDM WRONG_{factor} PASS", flush=True)
    run("systemctl", "stop", f"{MANAGER}.service")
    if managed:
        demand(faillock_tally() == 0, "wrong LightDM factor changed the primary tally")
        offset = begin("wrong"+password)
        wait_for(lambda: re.search(r"Authentication complete with return value [1-9]\d*",journal()[offset:]),
                 "LightDM did not report the wrong primary")
        demand(not session() and faillock_tally() == 1, "wrong LightDM primary reached a session or missed tally")
        run("systemctl", "stop", "lightdm.service")
    offset = begin(password)
    wait_for_log("Prompt greeter", offset)
    # A changed authority must invalidate the already displayed challenge.
    original_config = CONFIG.read_bytes()
    CONFIG.write_bytes(original_config + b"\n# changed during verification\n")
    try:
        demand(admin("status")["lifecycle"] == "RecoveryRequired", "LightDM drift not observed")
        offset = len(journal())
        enter(otp(seed, 1 if hotp else int(time.time()) // 60))
        wait_for_log("Authentication complete with return value", offset)
        demand(not session(), "stale LightDM conversation opened a session")
    finally:
        CONFIG.write_bytes(original_config)
    print("LIGHTDM STALE AUTHORITY DENIED", flush=True)
    run("systemctl", "stop", "lightdm.service")
    offset = begin(password)
    wait_for_log("Prompt greeter", offset)
    if not hotp:
        wait_for(lambda: int(time.time()) // 60 > registered_step, "fresh TOTP step", timeout=65)
    accepted_code = otp(seed, 1 if hotp else int(time.time()) // 60)
    enter(accepted_code)
    print(wait_for(session, "no confirmed MFA graphical session").decode(), flush=True)
    print(f"LIGHTDM {factor} SESSION PASS", flush=True)
    if managed:
        demand(faillock_tally() == 0, "LightDM success did not reset the primary tally")
    run("systemctl", "stop", "lightdm.service")
    offset = begin(password)
    wait_for_log("Prompt greeter", offset)
    offset = len(journal())
    enter(accepted_code)
    wait_for_log("Authentication complete with return value", offset)
    demand(not session(), "reused factor opened a session")
    print(f"LIGHTDM {factor} REPLAY DENIED", flush=True)
    run("systemctl", "stop", "lightdm.service")


def verify_otp_console_enrollment(password):
    manager = MANAGER.upper()
    user = USER if MANAGER == "sddm" else "ficenroll"
    if user != USER:
        run("useradd", "-m", "-s", "/bin/bash", user)
        run("chpasswd", data=f"{user}:{password}\n".encode())
    uid = pwd.getpwnam(user).pw_uid
    grant = admin("token-issue", user=user, uid=uid, ttl=300, uses=1)
    print(f"{manager} OTP GRANT ISSUED", flush=True)
    if MANAGER == "sddm":
        before = sddm_log()
        sddm_input(password + "000000")
        wait_for_sddm_denial(before)
    else:
        offset = begin(password,user)
        wait_for_log("Authentication complete with return value", offset)
    demand(not session(user,require_active=False), "OTP grant opened a graphical session without a confirmed factor")
    demand(admin("token-status",user=user,uid=uid)["remaining"] == 1, "GUI consumed an unused OTP grant")
    print(f"{manager} OTP GRANT PRESERVED", flush=True)
    run("systemctl", "stop", f"{MANAGER}.service")

    seed = enroll_otp_on_console(user,password,grant,manager)
    if MANAGER == "sddm":
        sddm_input(password + otp(seed,1))
        read_session = sddm_foreground_session
    else:
        offset = begin(password,user)
        wait_for_log("Prompt greeter", offset)
        enter(otp(seed,1))
        read_session = lambda: session(user)
    print(wait_for(read_session, "console-enrolled user failed graphical login").decode(), flush=True)
    print(f"{manager} TTY_ENROLLMENT_AND_GUI_LOGIN PASS", flush=True)
    run("systemctl", "stop", f"{MANAGER}.service")


def enroll_otp_on_console(user,password,grant,manager):
    # The existing System login route enrolls on a controlling terminal. A
    # shell marker after login confirms that authentication and session open.
    shell = Path("/usr/local/bin/fic-stage10-tty-marker")
    shell.write_text('#!/bin/sh\nprintf "\\nFIC_STAGE10_TTY_USER=%s\\n" "$(id -un)"\n')
    shell.chmod(0o755)
    run("usermod", "-s", str(shell), user)
    run("systemctl", "stop", "serial-getty@ttyS1.service", "serial-getty@ttyS2.service")
    with open("/dev/ttyS2","r+b",buffering=0) as peer, open("/dev/ttyS1","r+b",buffering=0) as line:
        tty.setraw(peer.fileno())
        for stream in (peer,line):
            termios.tcflush(stream.fileno(),termios.TCIOFLUSH)
        process = sp.Popen(["/bin/setsid","-c","/usr/bin/login",user],stdin=line,stdout=line,stderr=line,
                           env={"LANG":"C","TERM":"vt100","PATH":"/usr/bin:/bin"})
        console = fdspawn(os.dup(peer.fileno()),encoding="utf-8",timeout=140)
        stage = "password prompt"
        try:
            console.expect(r"(?i)password:")
            console.sendline(password)
            stage = "enrollment token prompt"
            console.expect("Enrollment Token:")
            print(f"{manager} TTY TOKEN PROMPT", flush=True)
            console.sendline(grant["token"])
            stage = "provisioning key"
            console.expect(r"Setup key: ([A-Z2-7]{32})\r?\n")
            key = console.match[1]
            seed = base64.b32decode(key + "=" * (-len(key) % 8)).hex()
            stage = "confirmation code prompt"
            console.expect("Enrollment confirmation code:")
            console.sendline(otp(seed,0))
            stage = "authenticated console session"
            console.expect(fr"(?m)^FIC_STAGE10_TTY_USER={user}\r?$")
            demand(process.wait(timeout=10) == 0, "console session did not exit cleanly")
            print(f"{manager} TTY ENROLLMENT SESSION PASS", flush=True)
        except ExceptionPexpect:
            raise RuntimeError(f"console enrollment failed at {stage}") from None
        finally:
            console.close()
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)
    run("usermod", "-s", "/bin/bash", user)
    return seed


def attach_virtual_key(port):
    run("usbip", "--tcp-port", port, "attach", "-r", "127.0.0.1", "-b", "2-2")
    wait_for(lambda: any(Path("/dev").glob("hidraw*")), "virtual FIDO HID device")
    # libfido2 also needs the udev metadata, which may appear after hidraw.
    run("udevadm", "settle", "--timeout=10")


def probe_qr():
    # Exercise stock PAM_TEXT_INFO with a public dummy value and the actual
    # greeter, without enrolling a subject or passing actual provisioning data.
    raw = run("qrencode", "-t", "UTF8", "-m", "4", "-o", "-", "fic-greeter-qr-probe")
    rows = re.sub(rb"\x1b\[[0-9;]*m", b"", raw).splitlines()
    demand(bool(rows), "missing dummy QR")
    original = ROUTE.read_bytes()
    messages = []
    for index in range(0,len(rows),3):
        path = Path(f"/run/fic-stage10-dummy-qr-{index}")
        path.write_bytes(b"\n".join(rows[index:index+3]) + b"\n")
        messages.append(f"auth optional pam_echo.so file={path}\n".encode())
    include = b"@include common-auth\n"
    demand(original.count(include) == 1, "QR probe requires stock LightDM route")
    ROUTE.write_bytes(original.replace(include,b"".join(messages) + include))
    try:
        start_greeter()
        enter(USER)
        wait_for_log("username 'ficgui'")
        wait_for(lambda: journal()[journal().rfind("username 'ficgui'"):].count("Prompt greeter") >=
                 len(messages) + 1, "missing native QR info and password conversation")
        time.sleep(2)
        image = Path("/run/fic-stage10-dummy-qr.png")
        image.write_bytes(run("pnmtopng", data=run("xwdtopnm", data=run("xwd", "-root", "-silent"))))
        result = sp.run(["zbarimg","--quiet","--raw",str(image)],capture_output=True)
        demand(result.returncode in (0,4), "QR decoder failed")
        print("LIGHTDM DUMMY_QR " +
              ("DECODED" if result.stdout.strip() == b"fic-greeter-qr-probe" else "NOT_DECODED"),
              flush=True)
    finally:
        run("systemctl", "stop", "lightdm.service")
        ROUTE.write_bytes(original)


@contextmanager
def virtual_key(mode):
    port = "3241" if mode == "U2F" else "3240"
    for module in ("vhci_hcd", "hid_generic", "usbhid"):
        run("modprobe", module)
    demand(not any(Path("/dev").glob("hidraw*")), "unexpected USB device on isolated guest")
    emulator = sp.Popen(["/usr/local/libexec/fic-stage10-virtual-fido",
                         "/run/fic-stage10-fido-vault", "y"],
                        stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    try:
        time.sleep(2)
        demand(emulator.poll() is None, "virtual FIDO emulator failed")
        attach_virtual_key(port)
        yield emulator
    finally:
        if emulator.poll() is None:
            emulator.terminate()
        emulator.wait(timeout=10)


def enroll_virtual_key(uid, user=USER):
    admin("profile", profile={"provider": "FIDO"})
    ticket = admin("create", user=user, uid=uid)["ticket"]
    wait_for(lambda: admin("poll", ticket=ticket)["state"] == "Pending", "virtual FIDO enrollment")
    admin("confirm", ticket=ticket)
    wait_for(lambda: admin("poll", ticket=ticket)["state"] == "Confirmed", "virtual FIDO confirmation")


def verify_sddm_stop(password, uid):
    with virtual_key("FIDO") as emulator:
        enroll_virtual_key(uid)
        enable()
        # A stopped virtual authenticator keeps the real PAM request open.
        # The display manager and its worker run normally throughout.
        emulator.send_signal(signal.SIGSTOP)
        try:
            baseline = len(sddm_log())
            sddm_input(password)
            wait_for(lambda: b"Touch your registered security key." in sddm_log()[baseline:],
                     "SDDM worker did not reach the pending FIDO operation")

            def subject_worker():
                for pid in sp.run(("pgrep", "-x", "sddm-helper"), capture_output=True).stdout.split():
                    proc = Path("/proc") / pid.decode()
                    try:
                        if b"--user\0" + USER.encode() + b"\0" in (proc / "cmdline").read_bytes():
                            return proc
                    except FileNotFoundError:
                        continue
                return None

            worker = wait_for(subject_worker, "SDDM lost the pending authentication worker")
            stopping = len(sddm_log())
            run("systemctl", "stop", "--no-block", "sddm.service")
            # SDDM stops the authentication worker before its socket server.
            # Let the emulated transport drain after that termination request.
            wait_for(lambda: b"Socket server stopping" in sddm_log()[stopping:],
                     "SDDM did not request worker termination", timeout=25)
        finally:
            emulator.send_signal(signal.SIGCONT)
        wait_for(lambda: run("systemctl", "show", "sddm.service", "-p", "ActiveState", "--value").strip() ==
                 b"inactive", "SDDM did not finish stopping")
        wait_for(lambda: not worker.exists(), "stopped SDDM left the authentication worker")
        demand(not session(require_active=False), "interrupted SDDM request created a session")
        print("SDDM PENDING_AUTH_SERVICE_STOP PASS", flush=True)
        sddm_input(password)
        wait_for(sddm_foreground_session, "fresh SDDM login failed after stopping the pending request", timeout=60)
        print("SDDM FRESH_LOGIN_AFTER_STOP PASS", flush=True)
        run("systemctl", "stop", "sddm.service")


def verify_sddm_same_uid(password, seed, uid):
    def sessions():
        return {props.split(b"Id=", 1)[1].splitlines()[0].decode(): props
                for props in graphical_session_properties(USER)
                if {b"Service=sddm", b"Class=user", b"Type=x11", b"Seat=seat0", b"Remote=no"} <=
                set(props.splitlines())}

    def greeter_environment():
        for pid in sp.run(("pgrep", "-u", "sddm", "-f", r"/sddm-greeter"), capture_output=True).stdout.split():
            try:
                values = dict(item.decode().split("=", 1) for item in
                              (Path("/proc") / pid.decode() / "environ").read_bytes().split(b"\0")
                              if b"=" in item)
            except FileNotFoundError:
                continue
            if values.get("DISPLAY") and values.get("XAUTHORITY") and values["DISPLAY"] != ":0":
                return values
        return None

    sddm_input(password + otp(seed, 1))
    wait_for(sddm_foreground_session, "first SDDM session did not start", timeout=60)
    first, = sessions()
    trust_dir = Path("/run/fic/mfa-v2-unlock-grace")
    first_trust = trust_dir / f"{uid}-{first}"
    wait_for(first_trust.is_file, "first SDDM login did not record trust")
    first_original = first_trust.read_bytes()
    print("SDDM SAME_UID FIRST_SESSION PASS", flush=True)

    def greeter_sessions():
        return [props for props in graphical_session_properties("sddm")
                if b"Service=sddm-greeter" in props.splitlines()]

    for greeter_session in greeter_sessions():
        # A stale greeter in logind makes SDDM activate its old VT instead of
        # creating a new display. Terminate only that greeter's logind session.
        greeter_sid = greeter_session.split(b"Id=", 1)[1].splitlines()[0].decode()
        demand(b"Class=greeter" in greeter_session.splitlines(), "unexpected SDDM greeter class")
        wait_for(lambda: b"Greeter stopped." in sddm_log(), "first SDDM greeter process did not exit")
        run("loginctl", "terminate-session", greeter_sid)
    wait_for(lambda: not greeter_sessions(), "logind held the first SDDM greeter session open")
    demand(first in sessions(), "greeter cleanup ended the first user session")
    run("busctl", "call", "org.freedesktop.DisplayManager", "/org/freedesktop/DisplayManager/Seat0",
        "org.freedesktop.DisplayManager.Seat", "SwitchToGreeter")
    greeter = wait_for(greeter_environment, "SDDM did not start a second greeter display")
    os.environ.update(DISPLAY=greeter["DISPLAY"], XAUTHORITY=greeter["XAUTHORITY"])
    wait_for(lambda: sp.run(("xdotool", "search", "--onlyvisible", "--class", "sddm"),
                            stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0,
             "second SDDM greeter window did not appear")
    enter(password + otp(seed, 2))
    wait_for(lambda: len(sessions()) == 2, "SDDM did not create a second same-UID X11 session", timeout=65)
    second, = sessions().keys() - {first}
    second_trust = trust_dir / f"{uid}-{second}"
    wait_for(second_trust.is_file, "second SDDM login did not record its own trust")
    demand(first_trust.read_bytes() == first_original, "second login changed the first session's trust")
    print("SDDM SAME_UID TWO_SESSIONS PASS", flush=True)
    run("systemctl", "stop", "sddm.service")


def verify_fido(password, mode, uid, enrollment_only=False, unlock_only=False, grace=False):
    with virtual_key(mode):
        enroll_virtual_key(uid)
        enable()
        if unlock_only:
            if grace:
                admin("unlock-grace-period", minutes=1)
            verify_xfce_unlock(password, None, grace=grace)
            return
        if not enrollment_only:
            if MANAGER == "sddm":
                sddm_input(password)
                read_session = sddm_foreground_session
            else:
                begin(password)
                read_session = session
            print(wait_for(read_session, "no virtual FIDO graphical session").decode(), flush=True)
            print(f"{MANAGER.upper()} {mode} SESSION PASS", flush=True)
            run("systemctl", "stop", f"{MANAGER}.service")
            run("usbip", "detach", "-p", "0")
            wait_for(lambda: not any(Path("/dev").glob("hidraw*")), "virtual FIDO detach")
            if MANAGER == "sddm":
                before = sddm_log()
                sddm_input(password)
                wait_for_sddm_denial(before)
            else:
                offset = begin(password)
                wait_for_log("Authentication complete with return value", offset)
                demand(not session(), "absent FIDO opened a session")
            print(f"{MANAGER.upper()} ABSENT_{mode} DENIED", flush=True)
            run("systemctl", "stop", f"{MANAGER}.service")
            return
        user = "ficenroll"
        run("useradd", "-m", "-s", "/bin/bash", user)
        run("chpasswd", data=f"{user}:{password}\n".encode())
        enrollment = admin("token-issue", user=user, uid=pwd.getpwnam(user).pw_uid, ttl=300, uses=1)
        print(f"LIGHTDM {mode} GRANT ISSUED", flush=True)
        offset = begin(password,user)
        wait_for(lambda: journal()[offset:].count("Prompt greeter") >= 2,
                 "missing FIDO enrollment token prompt", timeout=150)
        demand(not session(user), "FIDO enrollment opened a session before confirmation")
        enter(enrollment["token"])
        print(wait_for(lambda: session(user), "FIDO self-enrollment did not create a session",
                       timeout=120).decode(), flush=True)
        print(f"LIGHTDM {mode} SELF_ENROLLMENT PASS", flush=True)
        run("systemctl", "stop", "lightdm.service")
def enable():
    admin("enable")
    applied = admin("status")
    demand(applied["lifecycle"] == "Applied" and applied["generation"] > 0, "graphical System authority")
    print(f"{MANAGER.upper()} ENABLE PASS", flush=True)
    admin("enable")
    demand(admin("status")["generation"] == applied["generation"], "reapply changed generation")
    return applied["generation"]


def require_release(baseline):
    admin("disable")
    demand(ROUTE.read_bytes() == baseline and admin("status")["lifecycle"] == "Released",
           "release did not restore the PAM predecessor")


def expect_enable_refusal(code):
    if PACKAGED:
        journal = run("journalctl", "-b", "-u", "fic.service", "-n", "1", "--show-cursor", "-o", "cat")
        cursor = journal.rsplit(b"-- cursor: ", 1)[1].strip().decode()
        admin("enable", expected=False)
        messages = run("journalctl", "-b", "-u", "fic.service", "--after-cursor", cursor, "-o", "cat")
        demand(f"code={code} ".encode() in messages, f"production ENABLE refusal missing {code}")
        return
    try:
        admin("enable")
    except RuntimeError as error:
        demand(str(error) == f"enable: {code}", str(error))
    else:
        raise RuntimeError(f"ENABLE unexpectedly admitted {code} scenario")


KDE_FINGERPRINT = Path("/etc/pam.d/kde-fingerprint")
KDE_VENDOR_FINGERPRINT = Path("/usr/lib/pam.d/kde-fingerprint")
KDE_DENY = b"auth requisite pam_deny.so\n"


def check_kde_fingerprint_admission(baseline):
    with KDE_FINGERPRINT.open("xb") as local:
        local.write(b"# Administrative profile\n" + KDE_DENY)
    original = KDE_FINGERPRINT.read_bytes()
    try:
        expect_enable_refusal("MfaKdeFingerprintProfile")
        demand(KDE_FINGERPRINT.read_bytes() == original and ROUTE.read_bytes() == baseline,
               "failed admission changed an administrative or greeter profile")

        KDE_FINGERPRINT.write_bytes(KDE_DENY)
        inode = KDE_FINGERPRINT.stat().st_ino
        enable()
        require_release(baseline)
        demand(KDE_FINGERPRINT.read_bytes() == KDE_DENY and KDE_FINGERPRINT.stat().st_ino == inode,
               "activation or release replaced the administrative deny profile")
        print("KDE FINGERPRINT ADMIN_PROFILE PASS", flush=True)
    finally:
        KDE_FINGERPRINT.unlink()


def check_kde_fingerprint_blocked():
    demand(KDE_FINGERPRINT.read_bytes() == KDE_DENY, "KDE fingerprint deny rule missing")
    demand(admin("status").get("kde_fingerprint_restricted") is True, "missing KDE fingerprint notice")
    attempt = sp.run(("pamtester", "kde-fingerprint", USER, "authenticate"),
                     input=b"", capture_output=True, timeout=5)
    demand(attempt.returncode == 1 and b"Authentication failure" in attempt.stderr,
           "the effective KDE fingerprint PAM service did not return PAM_AUTH_ERR")
    installed = sp.run(("dpkg-query", "-W", "-f=${db:Status-Status}", "libpam-fprintd"),
                       capture_output=True).stdout == b"installed"
    if PACKAGED:
        demand(installed, "KDE production acceptance requires stock libpam-fprintd")
    print(f"KDE FINGERPRINT DENIED PASS libpam-fprintd installed={installed}", flush=True)


def checkpoint_reboot(password, seed, generation, baseline):
    descriptor = os.open(REBOOT_STATE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(dict(boot=BOOT_ID.read_text(), password=password, seed=seed,
                       generation=generation, baseline=baseline.hex()), stream)
        stream.flush()
        os.fsync(stream.fileno())
    run("sync")
    print(f"{MANAGER.upper()} FIRST_BOOT DURABLE_AUTHORITY PASS", flush=True)
    return 42


def read_reboot_checkpoint():
    metadata = REBOOT_STATE.lstat()
    demand(REBOOT_STATE.is_file() and not REBOOT_STATE.is_symlink() and
           metadata.st_uid == 0 and metadata.st_nlink == 1 and metadata.st_mode & 0o777 == 0o600,
           "unsafe reboot checkpoint")
    prior = json.loads(REBOOT_STATE.read_text())
    demand(prior["boot"] != BOOT_ID.read_text(), "guest did not reboot")
    return prior


def verify_after_reboot():
    prior = read_reboot_checkpoint()
    Path("/run/fic").mkdir(mode=0o755, exist_ok=True)
    ADMIN_SOCKET.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    process = start_daemon()
    try:
        wait_for(ADMIN_SOCKET.is_socket, "admin socket after reboot")
        applied = admin("status")
        demand(applied["lifecycle"] == "Applied" and applied["generation"] == prior["generation"],
               "guest reboot changed LightDM authority")
        baseline = bytes.fromhex(prior["baseline"])
        for counter in (2, 3):
            offset = begin(prior["password"])
            wait_for_log("Prompt greeter", offset)
            enter(otp(prior["seed"], counter))
            print(wait_for(session, "no registered session after lifecycle transition").decode(), flush=True)
            run("systemctl", "stop", "lightdm.service")
            require_release(baseline)
            if counter == 2:
                begin(prior["password"])
                wait_for(session, "no password session after release")
                run("systemctl", "stop", "lightdm.service")
                demand(enable() > prior["generation"], "new activation retained the earlier generation")
        REBOOT_STATE.unlink()
        print("LIGHTDM REBOOT_AND_NEW_ACTIVATION PASS", flush=True)
        print("FIC_STAGE10_LIGHTDM_PASS", flush=True)
    finally:
        process.terminate()
        process.wait(timeout=10)


def locker_input():
    # Reuse the production locker fixture. Some lockers filter synthetic X11
    # events even though the same XTest events work at the display manager.
    run("modprobe", "uinput")
    os.environ.update(FIC_UNLOCK_DISPOSABLE_VM="1", FIC_UNLOCK_EVIDENCE="/run/fic-stage10-locker")
    from unlock_gui_fixture import input_keys, type_text

    def submit(value):
        type_text(value)
        input_keys([28])

    return input_keys, submit


def verify_xfce_unlock(password, seed, registered_step=None, grace=False, joint=None, release_in_flight=False,
                       managed=False, domain=None, keep_activation=False, clock_check=False, suspend_check=False):
    keys, type_credential = locker_input()
    factor = "FIDO" if seed is None else "TOTP" if registered_step is not None else "HOTP"

    def fresh_step(previous):
        wait_for(lambda: int(time.time()) // 60 > previous and int(time.time()) % 60 < 48,
                 "fresh TOTP interval", timeout=80)
        return int(time.time()) // 60

    user = domain[0] if domain else USER
    read_session = lambda: session(user)
    offset = begin(password, user)
    if seed is not None:
        wait_for_log("Prompt greeter", offset)
        signed_in_step = fresh_step(registered_step) if factor == "TOTP" else 1
        enter(otp(seed,signed_in_step))
    initial_session = wait_for(read_session, "initial LightDM authentication did not create an XFCE session")
    pid = run("pgrep", "-n", "-u", user, "-x", "xfce4-session").decode().strip()
    session_env = dict(item.decode().split("=",1) for item in
                       Path(f"/proc/{pid}/environ").read_bytes().split(b"\0") if b"=" in item)
    demand(session_env.get("DISPLAY") == ":0" and "DBUS_SESSION_BUS_ADDRESS" in session_env,
           "missing XFCE display or session bus")
    client = ("runuser", "-u", user, "--", "env", "LC_ALL=C", *(
        f"{key}={session_env[key]}" for key in ("DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR",
                                               "DBUS_SESSION_BUS_ADDRESS") if key in session_env))
    locker = (*client, "xfce4-screensaver-command")
    daemon = None

    def query():
        return sp.run((*locker, "--query"), capture_output=True)

    def locked():
        return b"is active" in run(*locker, "--query")

    def dialog_pid():
        dialog = sp.run(("pgrep", "-n", "-u", user, "-f",
                         "(^|/)xfce4-screensaver-dialog([[:space:]]|$)"), capture_output=True, timeout=2)
        return int(dialog.stdout) if dialog.returncode == 0 else None

    def dialog():
        return dialog_pid() is not None

    from xfce_prompt import XfcePrompt
    prompts = XfcePrompt(client, dialog_pid)

    def wake_dialog():
        if dialog():
            return True
        keys([42])
        return False

    def wait_for_unlock_step(previous):
        if dialog():
            keys([1])
            wait_for(lambda: not dialog(), "XFCE dialog did not close before waiting for TOTP")
        step = fresh_step(previous)
        demand(not dialog() and locked(), "XFCE dialog reopened while waiting for a new TOTP step")
        print("XFCE TOTP step advanced with no open dialog PASS", flush=True)
        return step

    def lock():
        nonlocal daemon
        try:
            wait_for(lambda: query().returncode == 0, "waiting for XFCE screensaver autostart", timeout=5)
        except RuntimeError:
            daemon = sp.Popen((*client, "xfce4-screensaver"), stdout=sp.DEVNULL, stderr=sp.DEVNULL)
            wait_for(lambda: query().returncode == 0, "XFCE screensaver service did not start")
        run(*locker, "--lock")
        wait_for(locked, "XFCE locker did not activate")
        try:
            wait_for(wake_dialog, "XFCE password dialog did not open", timeout=12)
        except RuntimeError:
            print(run("ps", "-u", user, "-o", "comm").decode(), flush=True)
            print(run("xdotool", "getwindowfocus", "getwindowname").decode(), flush=True)
            raise

    def submit(value):
        demand(locked() and dialog() and read_session() == initial_session, "XFCE prompt lost its active session")
        type_credential(value)

    def open_otp_prompt(value):
        pid = prompts.wait("primary")
        submit(value)
        prompts.wait("otp", pid)
        return pid

    def submit_otp(pid, code):
        prompts.wait("otp", pid, timeout=2)
        submit(code)

    def current_step():
        phase = time.time() % 60
        if phase >= 55:
            time.sleep(60 - phase + .2)
        return int(time.time()) // 60

    def suspend_guest():
        kernel_log = run("dmesg", "--notime")
        boot_before = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        monotonic_before = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        print("XFCE GRACE SUSPEND START", flush=True)
        run("rtcwake", "--mode", "mem", "--seconds", "8")
        boot_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME) - boot_before
        monotonic_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC) - monotonic_before
        resume_log = run("dmesg", "--notime")[len(kernel_log):]
        demand(b"PM: suspend entry (deep)" in resume_log and b"PM: suspend exit" in resume_log,
               "guest kernel did not report both suspend and resume")
        print(f"XFCE GRACE SUSPEND CLOCKS boot_ns={boot_ns} monotonic_ns={monotonic_ns}", flush=True)
        return boot_before, boot_ns, monotonic_ns

    if domain:
        lock()
        before = len(unlock_records())
        submit(password + "wrong")
        wait_for(lambda: b"denied DOMAIN" in unlock_records()[before:], "XFCE did not deny wrong domain primary")
        demand(locked(), "wrong domain primary opened the locker")
        time.sleep(2)
        keys([42])
        before = len(unlock_records())
        submit(password)
        wait_for(lambda: b"verified DOMAIN" in unlock_records()[before:] and not locked() and
                 read_session() == initial_session, "domain password did not unlock the original XFCE session")
        print("XFCE MIXED DOMAIN_UNLOCK PASS", flush=True)
        lock()
        domain[1].terminate()
        domain[1].wait(timeout=10)
        before = len(unlock_records())
        submit(password)
        wait_for(lambda: b"denied DOMAIN" in unlock_records()[before:], "missing XFCE verdict with LDAP offline")
        demand(locked() and read_session() == initial_session, "offline LDAP changed the locker session")
        print("XFCE MIXED LDAP_OFFLINE_DENIED PASS", flush=True)
        run("systemctl", "stop", "lightdm.service")
        if daemon and daemon.poll() is None:
            daemon.terminate()
            daemon.wait(timeout=10)
        return

    if grace:
        uid = pwd.getpwnam(USER).pw_uid
        sid = next(line.partition(b"=")[2].decode() for line in initial_session.splitlines()
                   if line.startswith(b"Id="))
        trust = Path(f"/run/fic/mfa-v2-unlock-grace/{uid}-{sid}")
        login_trust = trust.read_bytes()
        lock()
        before = len(unlock_records())
        submit(password)
        wait_for(lambda: b"verified PASSWORD" in unlock_records()[before:] and not locked(),
                 "initial LightDM FULL did not authorize the first PASSWORD unlock")
        demand(trust.read_bytes() == login_trust, "first PASSWORD rewrote initial login trust")
        print("XFCE GRACE INITIAL_LOGIN_TRUST PASS", flush=True)
        if suspend_check:
            sleep_state = Path("/sys/power/mem_sleep")
            supported = sleep_state.read_text().replace("[", "").replace("]", "").split()
            demand("deep" in supported, f"guest has no ACPI deep sleep: {supported}")
            sleep_state.write_text("deep\n")
            admin("unlock-grace-period", minutes=2)
            suspend_guest()
            lock()
            before = len(unlock_records())
            submit(password)
            wait_for(lambda: b"verified PASSWORD" in unlock_records()[before:] and not locked(),
                     "Grace PASSWORD failed after guest suspend")
            demand(read_session() == initial_session and trust.read_bytes() == login_trust,
                   "suspend and PASSWORD changed the session or Grace trust")
            print("XFCE GRACE SUSPEND_PASSWORD PASS", flush=True)
        if clock_check:
            lock()
            keys([1])
            wait_for(lambda: not dialog(), "XFCE Cancel did not close the active password prompt")
            demand(locked() and read_session() == initial_session and trust.read_bytes() == login_trust,
                   "cancelled XFCE authentication changed locker state or Grace trust")
            print("XFCE GRACE CANCEL PASS", flush=True)
            wall_before = time.time()
            boot_before = time.clock_gettime(time.CLOCK_BOOTTIME)
            try:
                time.clock_settime(time.CLOCK_REALTIME, wall_before + 3600)
                demand(time.time() - wall_before >= 3599, "guest wall clock did not jump")
                wait_for(wake_dialog, "XFCE prompt did not return after cancel")
                before = len(unlock_records())
                submit(password)
                wait_for(lambda: b"verified PASSWORD" in unlock_records()[before:] and not locked(),
                         "forward wall clock jump interrupted Grace PASSWORD")
                demand(read_session() == initial_session and trust.read_bytes() == login_trust,
                       "wall clock jump changed session or Grace trust")
                print("XFCE GRACE WALL_CLOCK PASS", flush=True)
            finally:
                time.clock_settime(time.CLOCK_REALTIME,
                                   wall_before + time.clock_gettime(time.CLOCK_BOOTTIME) - boot_before)
        admin("unlock-grace-period", minutes=0)
        demand(trust.read_bytes() == login_trust, "Grace policy change rewrote initial login trust")

    lock()
    before = len(unlock_records())
    submit(password + "wrong")
    wait_for(lambda: b"denied" in unlock_records()[before:], "locker did not reject wrong primary")
    demand(locked(), "wrong primary opened the locker")
    if managed:
        demand(faillock_tally() == 1, "wrong XFCE primary did not increment tally once")
    print("XFCE WRONG_PRIMARY DENIED", flush=True)
    time.sleep(2)
    if seed is not None:
        before = len(unlock_records())
        keys([42])
        prompt_pid = open_otp_prompt(password)
        step = int(time.time()) // 60 if factor == "TOTP" else 2
        used = {otp(seed,counter) for counter in range(step-2,step+12)}
        wrong = next(f"{code:06d}" for code in range(len(used) + 1) if f"{code:06d}" not in used)
        submit_otp(prompt_pid, wrong)
        wait_for(lambda: b"denied" in unlock_records()[before:], f"locker did not reject wrong {factor}")
        demand(locked(), f"wrong {factor} opened the locker")
        if managed:
            demand(faillock_tally() == 1, "wrong XFCE factor changed primary tally")
        print(f"XFCE WRONG_{factor} DENIED", flush=True)
        time.sleep(2)
    if seed is not None:
        step = wait_for_unlock_step(signed_in_step) if factor == "TOTP" else 2
    if release_in_flight:
        before = len(unlock_records())
        wait_for(wake_dialog, "missing XFCE dialog before authority withdrawal")
        prompt_pid = open_otp_prompt(password)
        original_config = CONFIG.read_bytes()
        try:
            drift = original_config.replace(b"allow-guest=false",b"allow-guest=true")
            demand(drift != original_config,"missing protected LightDM fixture setting")
            CONFIG.write_bytes(drift)
            demand(admin("status")["lifecycle"] == "RecoveryRequired", "configuration drift did not withdraw authority")
            submit_otp(prompt_pid, otp(seed, current_step() if factor == "TOTP" else step))
            wait_for(lambda: b"denied FULL" in unlock_records()[before:], "old XFCE attempt survived authority withdrawal")
            demand(locked() and session() == initial_session, "old attempt opened the locker without authority")
        finally:
            CONFIG.write_bytes(original_config)
        demand(admin("status")["lifecycle"] == "Applied", "restored LightDM configuration did not reprove authority")
        print("XFCE WITHDRAWN_AUTHORITY_DENIED PASS", flush=True)
        admin("disable")
        demand(admin("status")["lifecycle"] == "Released", "XFCE release did not finish")
        keys([1])
        time.sleep(1)
        wait_for(wake_dialog, "XFCE password-only prompt did not return after release")
        submit(password)
        wait_for(lambda: not locked() and session() == initial_session, "released XFCE route did not allow password")
        print("XFCE PASSWORD_ONLY_UNLOCK_AFTER_RELEASE PASS", flush=True)
        run("systemctl", "stop", "lightdm.service")
        return
    before = len(unlock_records())
    keys([42])
    wait_for(wake_dialog, "XFCE prompt did not return after a denied attempt")
    if seed is None:
        submit(password)
    else:
        prompt_pid = open_otp_prompt(password)
        if factor == "TOTP":
            step = current_step()
        submit_otp(prompt_pid, otp(seed,step))
    wait_for(lambda: b"unlock xfce4-screensaver: verified" in unlock_records()[before:] and
             not locked() and not dialog() and session() == initial_session, "XFCE full MFA did not unlock")
    print(f"XFCE {factor} UNLOCK PASS", flush=True)
    if managed:
        # The outer XFCE conversation still runs the stock account phase.
        # Its reset must follow success of the complete private transaction.
        after_full = faillock_tally()
        demand(after_full == 0, f"XFCE stock account phase did not reset tally after full MFA ({after_full})")
        lock()
        for expected in (1,2,3):
            submit(password + "wrong")
            wait_for(lambda: faillock_tally() == expected, "XFCE tally did not reach the lockout threshold")
            demand(locked(), "wrong password opened managed XFCE locker")
            if expected < 3:
                time.sleep(2)
                keys([42])
                wait_for(wake_dialog, "missing XFCE retry before lockout")
        before = len(unlock_records())
        time.sleep(2)
        keys([1])
        wait_for(wake_dialog, "missing XFCE dialog during lockout")
        wait_for(lambda: b"denied FULL" in unlock_records()[before:], "native preauth did not deny XFCE at threshold")
        demand(locked() and faillock_tally() == 3, "XFCE lockout changed the lock or tally")
        run("faillock", "--user", USER, "--reset")
        if factor == "TOTP":
            wait_for_unlock_step(step)
        else:
            keys([1])
            time.sleep(1)
        wait_for(wake_dialog, "missing XFCE dialog after administrative reset")
        before = len(unlock_records())
        prompt_pid = open_otp_prompt(password)
        submit_otp(prompt_pid, otp(seed, current_step() if factor == "TOTP" else step + 1))
        wait_for(lambda: b"verified FULL" in unlock_records()[before:] and not locked() and
                 read_session() == initial_session, "full MFA did not unlock after administrative reset")
        demand(faillock_tally() == 0, "XFCE tally changed after administrative reset and full MFA")
        print("XFCE MANAGED FAILLOCK LOCKOUT_AND_RESET PASS", flush=True)
    if joint:
        uid = pwd.getpwnam(USER).pw_uid
        sid = next(line.partition(b"=")[2].decode() for line in initial_session.splitlines()
                   if line.startswith(b"Id="))
        trust = Path(f"/run/fic/mfa-v2-unlock-grace/{uid}-{sid}")
        full = trust.read_bytes()
        admin("unlock-grace-period", minutes=5)
        joint(trust)
        demand(trust.read_bytes() == full, "System, SSH or XRDP changed the local graphical trust")
        lock()
        before = len(unlock_records())
        submit(password)
        wait_for(lambda: b"verified PASSWORD" in unlock_records()[before:] and not locked(),
                 "joint Grace PASSWORD did not unlock the original XFCE session")
        demand(session() == initial_session and trust.read_bytes() == full,
               "joint Grace PASSWORD changed the session or timestamp")
        print("JOINT GRACE PASSWORD_NO_REFRESH PASS", flush=True)
    if grace and seed is not None:
        original = trust.read_bytes()
        demand(original != login_trust, "locker FULL did not refresh initial trust")
        admin("unlock-grace-period", minutes=1)
        demand(trust.read_bytes() == original, "applying a Grace window changed its starting point")
        full = int(next(line.partition(b"=")[2] for line in original.splitlines()
                        if line.startswith(b"full=")))
        generation = admin("status")["generation"]
        admin("enable")
        demand(admin("status")["generation"] == generation, "Grace reapply changed generation")

        def unlock_attempt(value, expected, code=None):
            lock()
            before = len(unlock_records())
            if code is None:
                submit(value)
            else:
                prompt_pid = open_otp_prompt(value)
                submit_otp(prompt_pid, code())
            wait_for(lambda: expected in unlock_records()[before:], "missing Grace unlock outcome")

        unlock_attempt(password + "wrong", b"denied PASSWORD")
        demand(locked() and trust.read_bytes() == original, "wrong primary changed Grace trust")
        keys([1])
        time.sleep(1)
        wait_for(wake_dialog, "password dialog did not return after Grace denial")
        before = len(unlock_records())
        submit(password)
        wait_for(lambda: b"verified PASSWORD" in unlock_records()[before:] and not locked(),
                 "Grace password did not unlock the original XFCE session")
        demand(session() == initial_session and trust.read_bytes() == original, "PASSWORD refreshed Grace trust")
        print("XFCE GRACE PASSWORD_NO_REFRESH PASS", flush=True)

        if factor == "HOTP":
            row = next(entry for entry in admin("list")["entries"] if entry["uid"] == uid)
            replacement = admin("replace", user=USER, uid=uid, revision=row["revision"], instance=row["instance"])
            seed = replacement["seed_hex"]
            admin("confirm", ticket=replacement["ticket"], answer=otp(seed,0))
            demand(trust.read_bytes() == original, "registration replacement rewrote Grace trust")
            unlock_attempt(password,b"verified PASSWORD")
            wait_for(lambda: not locked() and session() == initial_session, "replacement lost existing Grace window")
            demand(trust.read_bytes() == original, "replacement PASSWORD refreshed Grace trust")
            print("XFCE GRACE REPLACEMENT PASS", flush=True)

        expires = full + 60_000_000_000
        if suspend_check:
            wait_for(lambda: time.clock_gettime_ns(time.CLOCK_BOOTTIME) >= expires - 4_000_000_000,
                     "could not suspend shortly before Grace expiry", timeout=65)
            boot_before, boot_ns, monotonic_ns = suspend_guest()
            demand(monotonic_ns < expires - boot_before <= boot_ns,
                   "the grace threshold did not fall between the two clock deltas")
            demand(trust.read_bytes() == original, "suspend rewrote the timestamp of the previous FULL")
            print("XFCE GRACE EXPIRY_DURING_SUSPEND PASS", flush=True)
        if clock_check:
            wait_for(lambda: time.clock_gettime_ns(time.CLOCK_BOOTTIME) >= expires - 6_000_000_000,
                     "could not start a PASSWORD attempt near expiry", timeout=65)
            lock()
            demand(time.clock_gettime_ns(time.CLOCK_BOOTTIME) < expires,
                   "PASSWORD prompt opened after Grace had expired")
            before = len(unlock_records())
        wait_for(lambda: time.clock_gettime_ns(time.CLOCK_BOOTTIME) >= expires,
                 "BOOTTIME Grace window did not expire", timeout=65)
        if clock_check:
            submit(password)
            wait_for(lambda: b"denied PASSWORD" in unlock_records()[before:],
                     "an in-flight PASSWORD attempt was not denied after expiry")
            demand(locked() and read_session() == initial_session and trust.read_bytes() == original,
                   "the expired attempt changed locker state or Grace trust")
            keys([1])
            wait_for(lambda: not dialog(), "expired PASSWORD prompt did not close")
            print("XFCE GRACE EXPIRY_IN_FLIGHT_DENIED PASS", flush=True)
        next_step = fresh_step(step) if factor == "TOTP" else 1
        unlock_attempt(password, b"verified FULL",
                       lambda: otp(seed, current_step() if factor == "TOTP" else next_step))
        wait_for(lambda: not locked() and session() == initial_session, "FULL did not unlock after expiry")
        demand(trust.read_bytes() != original, "FULL did not refresh Grace trust")
        print("XFCE GRACE EXPIRY_FULL_REFRESH PASS", flush=True)
    if seed is None:
        run("usbip", "detach", "-p", "0")
        wait_for(lambda: not any(Path("/dev").glob("hidraw*")), "XFCE virtual FIDO detach")
        if grace:
            refreshed = trust.read_bytes()
            demand(refreshed != login_trust, "XFCE FIDO FULL did not refresh the original trust")
            admin("unlock-grace-period", minutes=1)
            lock()
            before = len(unlock_records())
            submit(password)
            wait_for(lambda: b"verified PASSWORD" in unlock_records()[before:] and not locked(),
                     "Grace password unlock required a detached FIDO key")
            demand(session() == initial_session and trust.read_bytes() == refreshed,
                   "FIDO PASSWORD changed the session or trust")
            print("XFCE GRACE PASSWORD_WITHOUT_FIDO PASS", flush=True)
            admin("unlock-grace-period", minutes=0)
        lock()
        before = len(unlock_records())
        submit(password)
        wait_for(lambda: b"denied" in unlock_records()[before:], "locker did not reject the absent FIDO key")
        demand(locked(), "absent FIDO key opened the locker")
        print("XFCE ABSENT_FIDO DENIED", flush=True)
    if not keep_activation and (factor in ("TOTP", "FIDO") or grace or joint):
        admin("disable")
        demand(admin("status")["lifecycle"] == "Released", "XFCE release did not finish")
        demand(b"pam_fic_unlock_v2.so" not in Path("/etc/pam.d/xfce4-screensaver").read_bytes(),
               "XFCE bridge survived release")
        if locked():
            keys([1])
            time.sleep(1)
            wait_for(wake_dialog, "XFCE password-only prompt did not appear after release")
        else:
            lock()
        submit(password)
        wait_for(lambda: not locked() and not dialog() and session() == initial_session,
                 "XFCE password-only unlock after release failed")
        print("XFCE PASSWORD_ONLY_UNLOCK_AFTER_RELEASE PASS", flush=True)
    if grace:
        run(*client,"xfce4-session-logout","--logout","--fast")
        wait_for(lambda: not trust.exists(), "LightDM logout did not remove the session's Grace trust")
        print("XFCE GRACE LOGOUT_CLEANUP PASS", flush=True)
    run("systemctl", "stop", "lightdm.service")
    if daemon and daemon.poll() is None:
        daemon.terminate()
        daemon.wait(timeout=10)


def unlock_records():
    return sp.run(("journalctl", "-b", "--grep", "FIC MFA v2 unlock", "-o", "cat"),
                  stdout=sp.PIPE).stdout


def desktop_bus(process, user=USER):
    pid = run("pgrep", "-n", "-u", user, "-x", process).decode().strip()
    env = dict(item.decode().split("=",1) for item in
               Path(f"/proc/{pid}/environ").read_bytes().split(b"\0") if b"=" in item)
    demand("DBUS_SESSION_BUS_ADDRESS" in env, f"{process} has no session bus address")
    return env


def verify_kde_unlock(password, seed, grace=False, managed=False, domain=None, keep_activation=False,
                      registered_step=None):
    keys, submit = locker_input()
    user = domain[0] if domain else USER
    device = seed is None and not domain
    sign_in_step = 1
    if MANAGER == "sddm":
        sddm_input(password if device else password + otp(seed,1))
        read_session = sddm_foreground_session
    else:
        offset = begin(password,user)
        if not domain and not device:
            wait_for_log("Prompt greeter", offset)
            if registered_step is not None:
                wait_for(lambda: int(time.time()) // 60 > registered_step and int(time.time()) % 60 < 25,
                         "fresh KDE login TOTP interval", timeout=85)
                sign_in_step = int(time.time()) // 60
            enter(otp(seed,sign_in_step))
        read_session = lambda: session(user)
    properties = wait_for(read_session, "initial DM MFA did not create a Plasma session", timeout=90)
    address = desktop_bus("plasmashell",user)["DBUS_SESSION_BUS_ADDRESS"]
    bus = ("runuser", "-u", user, "--", "busctl", f"--address={address}", "call",
           "org.freedesktop.ScreenSaver", "/ScreenSaver", "org.freedesktop.ScreenSaver")

    def call(method):
        return sp.run((*bus, method), capture_output=True)

    def lock_state(expected):
        result = call("GetActive")
        return result.returncode == 0 and result.stdout.strip() == expected

    def locker():
        return sp.run(("pgrep", "-u", user, "-f", "(^|/)kscreenlocker_greet([[:space:]]|$)"),
                      stdout=sp.DEVNULL).returncode == 0

    def lock():
        demand(call("Lock").returncode == 0, "KDE screensaver refused Lock")
        wait_for(lambda: locker() and lock_state(b"b true"), "KDE screen locker did not appear")
        keys([42])
        time.sleep(2)

    def password_unlock(expected):
        lock()
        before = len(unlock_records())
        submit(password)
        wait_for(lambda: expected in unlock_records()[before:] and lock_state(b"b false") and
                 not locker() and session() == properties, "KDE password-only unlock failed")

    try:
        wait_for(lambda: lock_state(b"b false"), "KDE screensaver bus is unavailable", timeout=20)
    except RuntimeError:
        result = call("GetActive")
        print(f"KDE GetActive exit={result.returncode} "
              f"stdout={result.stdout.decode(errors='replace')} stderr={result.stderr.decode(errors='replace')}",
              flush=True)
        print(run("ps", "-u", user, "-o", "comm").decode(), flush=True)
        raise
    if domain:
        lock()
        before = len(unlock_records())
        submit(password + "wrong")
        wait_for(lambda: b"denied DOMAIN" in unlock_records()[before:], "KDE did not deny wrong domain primary")
        demand(locker() and lock_state(b"b true"), "wrong domain primary opened the KDE locker")
        time.sleep(2)
        keys([42])
        before = len(unlock_records())
        submit(password)
        wait_for(lambda: b"verified DOMAIN" in unlock_records()[before:] and lock_state(b"b false") and
                 not locker() and read_session() == properties, "domain password did not unlock the original KDE session")
        print("KDE MIXED DOMAIN_UNLOCK PASS", flush=True)
        lock()
        domain[1].terminate()
        domain[1].wait(timeout=10)
        before = len(unlock_records())
        submit(password)
        wait_for(lambda: b"denied DOMAIN" in unlock_records()[before:], "missing KDE verdict with LDAP offline")
        demand(lock_state(b"b true") and read_session() == properties, "offline LDAP changed the KDE locker session")
        print("KDE MIXED LDAP_OFFLINE_DENIED PASS", flush=True)
        run("systemctl", "stop", f"{MANAGER}.service")
        return
    if device:
        lock()
        before = len(unlock_records())
        submit(password + "wrong")
        wait_for(lambda: b"denied FULL" in unlock_records()[before:], "KDE accepted wrong FIDO primary")
        demand(locker() and lock_state(b"b true"), "wrong FIDO primary opened the KDE locker")
        time.sleep(3)
        keys([42])
        before = len(unlock_records())
        submit(password)
        wait_for(lambda: b"verified FULL" in unlock_records()[before:] and not locker() and
                 lock_state(b"b false") and read_session() == properties, "virtual FIDO did not unlock KDE")
        print("KDE CTAP2 FULL_UNLOCK PASS", flush=True)
        uid = pwd.getpwnam(user).pw_uid
        sid = next(line.partition(b"=")[2].decode() for line in properties.splitlines() if line.startswith(b"Id="))
        trust = Path(f"/run/fic/mfa-v2-unlock-grace/{uid}-{sid}")
        full = trust.read_bytes()
        admin("unlock-grace-period",minutes=1)
        run("usbip","detach","-p","0")
        wait_for(lambda: not any(Path("/dev").glob("hidraw*")), "KDE virtual FIDO key did not detach")
        password_unlock(b"verified PASSWORD")
        demand(trust.read_bytes() == full, "KDE device Grace PASSWORD renewed the timestamp")
        admin("unlock-grace-period",minutes=0)
        lock()
        before = len(unlock_records())
        submit(password)
        wait_for(lambda: b"denied FULL" in unlock_records()[before:], "KDE did not deny missing FIDO key")
        demand(locker() and lock_state(b"b true"), "KDE unlocked without the required FIDO key")
        # Return through the existing Grace window so DISABLE is followed by
        # a new stock locker conversation instead of the pending FIDO one.
        admin("unlock-grace-period",minutes=1)
        keys([1])
        time.sleep(4)
        keys([42])
        time.sleep(1)
        before = len(unlock_records())
        submit(password)
        wait_for(lambda: b"verified PASSWORD" in unlock_records()[before:] and not locker() and
                 lock_state(b"b false") and read_session() == properties, "KDE Grace did not reopen the locked session")
        demand(trust.read_bytes() == full, "KDE device Grace retry renewed the timestamp")
        admin("disable")
        demand(admin("status")["lifecycle"] == "Released" and not Path("/etc/pam.d/kde").exists(),
               "KDE override survived release with disconnected FIDO")
        lock()
        submit(password)
        wait_for(lambda: not locker() and lock_state(b"b false") and read_session() == properties,
                 "KDE did not restore native password unlock after FIDO release")
        print("KDE CTAP2 GRACE_ABSENT_KEY_AND_RELEASE PASS", flush=True)
        run("systemctl","stop",f"{MANAGER}.service")
        return
    if grace:
        uid = pwd.getpwnam(USER).pw_uid
        sid = next(line.partition(b"=")[2].decode() for line in properties.splitlines() if line.startswith(b"Id="))
        trust = Path(f"/run/fic/mfa-v2-unlock-grace/{uid}-{sid}")
        login_trust = trust.read_bytes()
        password_unlock(b"verified PASSWORD")
        demand(trust.read_bytes() == login_trust, "KDE PASSWORD renewed initial trust")
        print("KDE GRACE INITIAL_PASSWORD_NO_REFRESH PASS", flush=True)
        admin("unlock-grace-period", minutes=0)
        demand(trust.read_bytes() == login_trust, "KDE Grace policy update changed trust")
    if registered_step is not None:
        wait_for(lambda: int(time.time()) // 60 > sign_in_step and int(time.time()) % 60 < 15,
                 "fresh KDE unlock TOTP interval", timeout=85)
    lock()
    unlock_step = 2 if registered_step is None else int(time.time()) // 60
    otp_provider = "HOTP" if registered_step is None else "TOTP"
    valid = {otp(seed,counter) for counter in range(unlock_step - 2, unlock_step + 12)}
    wrong_code = next(f"{code:06d}" for code in range(len(valid) + 1) if f"{code:06d}" not in valid)
    for label, credential in (("WRONG_PRIMARY", password + "wrong" + otp(seed,unlock_step)),
                              (f"WRONG_{otp_provider}", password + wrong_code)):
        before = len(unlock_records())
        keys([42])
        submit(credential)
        wait_for(lambda: b"unlock kde: denied" in unlock_records()[before:], f"KDE did not deny {label}")
        demand(locker() and lock_state(b"b true"), f"KDE unlocked on {label}")
        if managed:
            demand(faillock_tally() == 1, f"incorrect KDE primary tally after {label}")
        print(f"KDE {label} DENIED", flush=True)
        time.sleep(2)
    before = len(unlock_records())
    keys([42])
    if registered_step is not None:
        unlock_step = int(time.time()) // 60
    submit(password + otp(seed,unlock_step))
    wait_for(lambda: b"unlock kde: verified" in unlock_records()[before:] and lock_state(b"b false") and
             not locker() and session() == properties,
             "KDE full MFA did not unlock")
    print(f"KDE {otp_provider} UNLOCK PASS", flush=True)
    if managed:
        demand(faillock_tally() == 1, "KDE auth-only FULL changed the tally after valid primary and factor")
        lock()
        for expected in (2,3):
            submit(password + "wrong" + otp(seed,3))
            wait_for(lambda: faillock_tally() == expected, "KDE tally did not reach the lockout threshold")
            demand(lock_state(b"b true"), "wrong password opened managed KDE locker")
            time.sleep(2)
            keys([42])
        before = len(unlock_records())
        keys([1])
        time.sleep(4)
        keys([42])
        wait_for(lambda: b"denied FULL" in unlock_records()[before:],
                 "native preauth did not deny a fresh KDE attempt at threshold")
        demand(lock_state(b"b true") and faillock_tally() == 3,
               "KDE lockout changed the lock or tally")
        run("faillock", "--user", USER, "--reset")
        # A retry started before reset can still carry the previous denial.
        # Let the stock greeter replace its pending authentication first.
        for retry in (False,True):
            keys([1])
            time.sleep(4)
            keys([42])
            time.sleep(1)
            before = len(unlock_records())
            submit(password + otp(seed,3))
            wait_for(lambda: b" FULL" in unlock_records()[before:],
                     "missing KDE authentication outcome after reset")
            if b"verified FULL" in unlock_records()[before:]:
                break
            demand(not retry and lock_state(b"b true") and faillock_tally() == 0,
                   "fresh KDE authentication was denied after administrative reset")
        wait_for(lambda: lock_state(b"b false") and not locker() and read_session() == properties,
                 "KDE still locked after reset and full MFA")
        demand(faillock_tally() == 0, "KDE tally changed after administrative reset and full MFA")
        print("KDE MANAGED FAILLOCK LOCKOUT_AND_RESET PASS", flush=True)
    if grace:
        refreshed = trust.read_bytes()
        demand(refreshed != login_trust, "KDE FULL did not refresh prior trust")
        admin("unlock-grace-period", minutes=1)
        password_unlock(b"verified PASSWORD")
        demand(trust.read_bytes() == refreshed, "KDE PASSWORD renewed refreshed trust")
        print("KDE GRACE FULL_REFRESH PASS", flush=True)
    if keep_activation:
        run("systemctl", "stop", f"{MANAGER}.service")
        return
    admin("disable")
    demand(admin("status")["lifecycle"] == "Released" and not Path("/etc/pam.d/kde").exists(),
           "KDE override survived release")
    demand(call("Lock").returncode == 0, "KDE screensaver refused Lock after release")
    wait_for(lambda: locker() and lock_state(b"b true"), "KDE locker did not appear after release")
    keys([42])
    time.sleep(2)
    submit(password)
    wait_for(lambda: lock_state(b"b false") and not locker() and session() == properties,
             "KDE password-only unlock after release failed")
    print("KDE PASSWORD_ONLY_UNLOCK_AFTER_RELEASE PASS", flush=True)
    run("systemctl", "stop", f"{MANAGER}.service")
    if grace:
        wait_for(lambda: not trust.exists(), "KDE logout did not remove the session's Grace trust")
        print("KDE GRACE LOGOUT_CLEANUP PASS", flush=True)


def verify_gdm_boundary():
    run("useradd", "-m", "-s", "/bin/bash", USER)
    password = secrets.token_hex(20)
    run("chpasswd", data=f"{USER}:{password}\n".encode())
    run("systemctl", "start", "gdm.service")
    open_session = ("busctl", "--system", "call", *GDM_MANAGER, "OpenSession")
    reauthenticate = ("busctl", "--system", "call", *GDM_MANAGER,
                      "OpenReauthenticationChannel", "s", USER)
    wait_for(lambda: any(b"Class=greeter" in props.splitlines()
                         for props in graphical_session_properties("Debian-gdm")) and
             sp.run(("pgrep", "-u", "Debian-gdm", "-x", "gnome-shell"),
                    stdout=sp.DEVNULL).returncode == 0,
             "no stock GDM greeter session", timeout=60)
    print("GDM STOCK_GREETER PASS", flush=True)
    print(run("gdm-config", "show").decode(), flush=True)
    for label, command in (("OPEN_SESSION", open_session), ("REAUTH", reauthenticate)):
        refused = sp.run(("runuser", "-u", USER, "--", *command), capture_output=True, timeout=10)
        if refused.returncode != 0:
            print(f"GDM {label} diagnostic: {refused.stderr.decode(errors='replace').strip()}", flush=True)
        demand(refused.returncode != 0 and any(message in refused.stderr for message in
               (b"No session available", b"Access denied", b"AccessDenied", b"Rejected send message")),
               f"GDM did not deny an unbound caller for {label}")
        print(f"GDM NO_SESSION_{label} DENIED", flush=True)

    shell = Path("/usr/local/bin/fic-stage10-gdm-tty")
    commands = ["#!/bin/sh", "printf '\\nFIC_GDM_TTY_READY\\n'"]
    for label, command in (("OPEN_SESSION", open_session), ("REAUTH", reauthenticate)):
        # The peer address is ephemeral and stays on the guest.
        commands.append("if " + " ".join(command) + " >/dev/null 2>&1; then "
                        f"printf '\\nFIC_{label}_OK\\n'; else printf '\\nFIC_{label}_DENIED\\n'; fi")
    shell.write_text("\n".join(commands) + "\n")
    shell.chmod(0o755)
    run("usermod", "-s", str(shell), USER)
    run("systemctl", "stop", "serial-getty@ttyS1.service", "serial-getty@ttyS2.service")
    with open("/dev/ttyS2", "r+b", buffering=0) as peer, open("/dev/ttyS1", "r+b", buffering=0) as line:
        tty.setraw(peer.fileno())
        for stream in (peer, line):
            termios.tcflush(stream.fileno(), termios.TCIOFLUSH)
        process = sp.Popen(("/bin/setsid", "-c", "/usr/bin/login", USER), stdin=line, stdout=line,
                           stderr=line, env={"LANG":"C", "TERM":"vt100", "PATH":"/usr/bin:/bin"})
        console = fdspawn(os.dup(peer.fileno()), encoding="utf-8", timeout=45)
        stage = "password prompt"
        try:
            console.expect(r"(?i)password:")
            console.sendline(password)
            stage = "authenticated TTY shell"
            console.expect(r"(?m)^FIC_GDM_TTY_READY\r?$")
            for label in ("OPEN_SESSION", "REAUTH"):
                stage = label
                marker = console.expect([fr"(?m)^FIC_{label}_OK\r?$", fr"(?m)^FIC_{label}_DENIED\r?$"])
                demand(marker == int(label == "OPEN_SESSION"), f"unexpected GDM TTY boundary for {label}")
                print(f"GDM TTY_{label} " + ("DENIED" if marker else "ALLOWED"), flush=True)
            demand(process.wait(timeout=10) == 0, "could not close GDM probe TTY")
        except ExceptionPexpect:
            raise RuntimeError(f"native GDM TTY probe failed at {stage}") from None
        finally:
            console.close()
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)
    print("FIC_STAGE10_GDM_PASS", flush=True)


def configure_xrdp(managed):
    run("systemctl", "stop", "xrdp.service", "xrdp-sesman.service")
    config = Path("/etc/xrdp/xrdp.ini")
    globals_, separator, rest = config.read_text().partition("[Logging]")
    demand(separator and globals_.startswith("[Globals]"), "unsupported XRDP fixture config")
    for key, value in (("port", "tcp://127.0.0.1:3389"), ("autorun", "Xorg"),
                       ("require_credentials", "true")):
        globals_ = re.sub(rf"(?m)^{key}=.*\n", "", globals_) + f"{key}={value}\n"
    if managed:
        rest, xorg_end, _ = rest.partition("[Xvnc]")
        demand(xorg_end and "[Xorg]" in rest, "stock XRDP Xorg entry unavailable")
    config.write_text(globals_ + separator + rest)


def rdp_session(user=USER, exclude=None):
    for props in graphical_session_properties(user):
        fields = set(props.splitlines())
        if exclude in fields:
            continue
        if b"Service=xrdp-sesman" in fields and b"Class=user" in fields and sp.run(
                ["pgrep", "-u", user, "-x", "xfce4-session"], stdout=sp.DEVNULL).returncode == 0:
            return next(line for line in fields if line.startswith(b"Id="))
    return None


def stop_sssd_responders():
    sockets = run("systemctl", "list-units", "--type=socket", "--state=active",
                  "--plain", "--no-legend", "sssd-*.socket").decode().splitlines()
    if sockets:
        run("systemctl", "stop", *(row.split()[0] for row in sockets))
    run("systemctl", "stop", "sssd.service")
    for responder in ("pam", "nss"):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            error = probe.connect_ex(f"/var/lib/sss/pipes/{responder}")
        demand(error in (errno.ENOENT, errno.ECONNREFUSED),
               f"SSSD {responder} endpoint is not proven stopped: errno={error}")


def ssh_client_fixture():
    from stock_fixture import D, provision_ssh_keys

    provision_ssh_keys((USER,))
    hostkey = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_bytes().split()[:2]
    known = D/"known"
    known.write_bytes(b"127.0.0.1 " + b" ".join(hostkey) + b"\n")
    return known


def verify_packaged_mixed_ssh(password, seed, domain, domain_password, ldap, known, generation, baseline):
    from runner import login, ssh_files, start_sssd

    def registration():
        entry, = admin("list")["entries"]
        demand(entry["user"] == USER and entry["state"] == "Confirmed", "expected a confirmed local registration")
        # HOTP transactions advance the record revision to commit replay state.
        return {key: value for key, value in entry.items() if key != "revision"}

    original = registration()
    for state, counter in (("ONLINE", 1), ("LDAP_UNAVAILABLE", 3), ("SSSD_UNAVAILABLE", 5)):
        if state == "LDAP_UNAVAILABLE":
            ldap.terminate()
            ldap.wait(timeout=10)
        if state == "SSSD_UNAVAILABLE":
            stop_sssd_responders()
        print(f"DEB MIXED SSH {state}", flush=True)
        login(USER, "password", password, known, otp(seed, counter))
        login(USER, "publickey", password, known, otp(seed, counter + 1))
        domain_password_works = state == "ONLINE"
        domain_key_works = state != "SSSD_UNAVAILABLE"
        login(domain, "password", domain_password, known, success=domain_password_works,
              auth_refusal=not domain_password_works)
        login(domain, "publickey", domain_password, known, success=domain_key_works,
              auth_refusal=not domain_key_works)
        demand(admin("status")["generation"] == generation, "mixed outage changed generation")
        demand(registration() == original, "mixed outage changed the confirmed registration")
    start_sssd()
    status = admin("status")
    demand(status["lifecycle"] == "Applied" and status["generation"] == generation,
           "SSSD restart changed mixed SSH authority")
    uid = str(original["uid"])
    paths = [Path("/etc/security")/directory/uid for directory in ("fic-mfa-v2", "fic-mfa-v2-confirmed")]
    before_release = [path.read_bytes() for path in paths]
    admin("disable")
    demand(admin("status")["lifecycle"] == "Released" and ssh_files() == baseline,
           "mixed SSH release did not restore the PAM and SSH predecessor")
    demand(registration() == original and [path.read_bytes() for path in paths] == before_release,
           "mixed release changed registration state")
    login(USER, "password", password, known)
    login(USER, "publickey", password, known)
    print("DEB MIXED SSH RELEASE AND REGISTRATION PASS", flush=True)


@contextmanager
def rdp_client(user, credential):
    home = Path("/run/fic-stage10-rdp-home")
    home.mkdir(mode=0o700,exist_ok=True)
    with open("/run/fic-stage10-rdp-client.log", "w+b") as output:
        process = sp.Popen(("xvfb-run", "-a", "xfreerdp3", "/args-from:stdin"),
                           stdin=sp.PIPE, stdout=output, stderr=sp.STDOUT, start_new_session=True,
                           env=dict(os.environ, HOME=str(home)))
        try:
            options = ("/v:127.0.0.1", f"/u:{user}", f"/p:{credential}", "/cert:ignore",
                       "/size:1024x768", "/bpp:24")
            process.stdin.write(("\n".join(options) + "\n").encode())
            process.stdin.close()
            yield process
        except Exception:
            output.seek(0)
            diagnostic = output.read(8192).replace(credential.encode(), b"[redacted]")
            print(diagnostic.decode(errors="replace"), flush=True)
            raise
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=10)


def verify_xrdp(scenario):
    mfa = scenario != "XRDP_BOUNDARY"
    ssh_mixed = scenario == "XRDP_MIXED_SSH"
    mixed = scenario == "XRDP_MIXED" or ssh_mixed
    fido = scenario == "XRDP_FIDO"
    totp = scenario == "XRDP_TOTP"
    run("useradd", "-m", "-s", "/bin/bash", USER)
    password = secrets.token_hex(20)
    unregistered = "ficrdpunregistered"
    seed = None
    ldap = None
    run("chpasswd", data=f"{USER}:{password}\n".encode())
    if scenario == "XRDP_HOTP":
        run("useradd", "-m", "-s", "/bin/bash", unregistered)
        run("chpasswd", data=f"{unregistered}:{password}\n".encode())
    run("runuser", "-u", USER, "--", "sh", "-c", 'printf "%s\n" "exec startxfce4" > "$HOME/.xsession"')
    configure_xrdp(mfa)
    pam_route = Path("/etc/pam.d/xrdp-sesman")
    baseline = pam_route.read_bytes()
    if mfa:
        prepare_experimental_pam()
        if mixed:
            from runner import setup_domain, ssh_files

            # The current experimental locker scope admits files-only primary.
            # Keep the native XRDP/SSSD test on a fixture without that package.
            run("dpkg", "--purge", "xfce4-screensaver")
            os.environ["FIC_SSH_MIXED_PAM_SYSTEMD"] = "1"
            if ssh_mixed:
                demand(PACKAGED, "mixed SSH acceptance requires installed DEB")
                known = ssh_client_fixture()
            domain, remote_password, ldap, _ = setup_domain(
                Path("/run/fic-stage10-rdp-ldap"), provision_ssh_key=ssh_mixed,
                preserve_quality=PACKAGED, combined_ssh=PACKAGED)
            if ssh_mixed:
                ssh_baseline = ssh_files()
            run("runuser", "-u", domain, "--", "sh", "-c", 'printf "%s\n" "exec startxfce4" > "$HOME/.xsession"')
        try:
            grp.getgrnam("fic")
        except KeyError:
            run("groupadd", "--system", "fic")
        Path("/run/fic").mkdir(mode=0o755, exist_ok=True)
        if not PACKAGED:
            (ADMIN_ROOT / "ipc").mkdir(parents=True, mode=0o755)
        initialize_daemon()
        daemon = start_daemon()
        wait_for(lambda: ADMIN_SOCKET.is_socket() or daemon.poll() is not None, "admin socket")
        demand(daemon.poll() is None, "XRDP fixture daemon refused startup")
        if fido:
            enroll_virtual_key(pwd.getpwnam(USER).pw_uid)
        else:
            profile = {"provider": "TOTP", "period": 60} if totp else {"provider": "HOTP", "limit": 10}
            admin("profile", profile=profile)
            enrollment = admin("create", user=USER, uid=pwd.getpwnam(USER).pw_uid)
            seed = enrollment["seed_hex"]
            registered = int(time.time()) // 60 if totp else 0
            admin("confirm", ticket=enrollment["ticket"], answer=otp(seed,registered))
        generation = enable()
        demand(b"pam_fic_factor.so collect-combined" in pam_route.read_bytes(), "XRDP PAM slot absent")
        if ssh_mixed:
            verify_packaged_mixed_ssh(password, seed, domain, remote_password, ldap, known, generation, ssh_baseline)
            print("FIC_STAGE10_XRDP_PASS", flush=True)
            return
    run("systemctl", "start", "xrdp.service")
    listeners = run("ss", "-ltnH", "sport = :3389").splitlines()
    demand(len(listeners) == 1 and listeners[0].split()[3] == b"127.0.0.1:3389",
           "XRDP fixture listener is not confined to IPv4 loopback")
    socket_path = Path("/run/xrdp/sockdir/sesman.socket")
    wait_for(socket_path.is_socket, "missing stock sesman socket")
    metadata = socket_path.stat()
    demand(metadata.st_uid == 0, "stock sesman socket is not root-owned")
    print(f"XRDP STOCK_SESMAN_SOCKET mode={metadata.st_mode & 0o777:o}", flush=True)
    run("runuser", "-u", USER, "--", "xrdp-sesadmin", "-c=list")
    print("XRDP OWN_UID_SESSION_LIST PASS", flush=True)

    log = Path("/var/log/xrdp-sesman.log")
    previous_id = None
    if mixed:
        attempts = (("DOMAIN_WRONG_PRIMARY",remote_password + "wrong"), ("DOMAIN_LOGIN",remote_password))
        if PACKAGED:
            attempts += (("DOMAIN_LDAP_UNAVAILABLE", remote_password),
                         ("LOCAL_LOGIN_WITH_LDAP_UNAVAILABLE", password + otp(seed, 1)),
                         ("DOMAIN_SSSD_UNAVAILABLE", remote_password),
                         ("LOCAL_LOGIN_WITH_SSSD_UNAVAILABLE", password + otp(seed, 2)),
                         ("AFTER_RELEASE", password))
    elif fido:
        attempts = (("FIDO_LOCAL_UNSUPPORTED",password),("AFTER_RELEASE",password))
    elif mfa:
        first = 1
        if totp:
            wait_for(lambda: int(time.time()) // 60 > registered and int(time.time()) % 60 < 25,
                     "fresh XRDP TOTP interval",timeout=85)
            first = int(time.time()) // 60
        valid = {otp(seed,counter) for counter in range(max(first-2,0),first+12)}
        wrong = next(f"{code:06d}" for code in range(len(valid) + 1) if f"{code:06d}" not in valid)
        wrong_label = "WRONG_TOTP" if totp else "WRONG_HOTP"
        attempts = (("WRONG_PRIMARY",password + "wrong" + otp(seed,first)), (wrong_label,password + wrong),
                    ("LOGIN",password + otp(seed,first)), ("REPLAY",password + otp(seed,first)),
                    ("RECONNECT",password + otp(seed,first+1)), ("AFTER_RELEASE",password))
        if not totp:
            attempts = (("UNREGISTERED",password + otp(seed,first)),) + attempts
    else:
        attempts = (("LOGIN",password),("RECONNECT",password))
    for label, credential in attempts:
        user = domain if label.startswith("DOMAIN_") else unregistered if label == "UNREGISTERED" else USER
        reconnect = label == "RECONNECT"
        denied = label in ("UNREGISTERED","WRONG_PRIMARY","WRONG_HOTP","WRONG_TOTP","REPLAY",
                           "DOMAIN_WRONG_PRIMARY","DOMAIN_LDAP_UNAVAILABLE","DOMAIN_SSSD_UNAVAILABLE",
                           "FIDO_LOCAL_UNSUPPORTED")
        if label in ("DOMAIN_LDAP_UNAVAILABLE", "DOMAIN_SSSD_UNAVAILABLE"):
            session_id = previous_id.partition(b"=")[2]
            run("loginctl", "terminate-session", session_id.decode())
            wait_for(lambda: all(row.split()[:1] != [session_id] for row in
                                 run("loginctl", "list-sessions", "--no-legend").splitlines()),
                     "mixed XRDP session did not terminate")
            previous_id = None
        if label == "DOMAIN_LDAP_UNAVAILABLE":
            ldap.terminate()
            ldap.wait(timeout=10)
        if label == "DOMAIN_SSSD_UNAVAILABLE":
            stop_sssd_responders()
        if reconnect and totp:
            wait_for(lambda: int(time.time()) // 60 > first and int(time.time()) % 60 < 45,
                     "fresh XRDP reconnect TOTP interval",timeout=80)
            credential = password + otp(seed,int(time.time()) // 60)
        if label == "AFTER_RELEASE":
            if previous_id and rdp_session() == previous_id:
                run("loginctl", "terminate-session", previous_id.partition(b"=")[2].decode())
            run("systemctl", "stop", "xrdp.service", "xrdp-sesman.service")
            if mixed:
                from runner import start_sssd

                start_sssd()
            admin("disable")
            demand(pam_route.read_bytes() == baseline and admin("status")["lifecycle"] == "Released",
                   "XRDP release did not restore the PAM predecessor")
            print("XRDP RELEASE PASS", flush=True)
            run("systemctl", "start", "xrdp.service")
        excluded = previous_id if label == "AFTER_RELEASE" else None
        offset = log.stat().st_size
        with rdp_client(user,credential) as process:
            if denied:
                wait_for(lambda: b"pam_authenticate failed" in log.read_bytes()[offset:].lower(),
                         f"XRDP authentication did not deny {label}")
                demand(rdp_session(user) == previous_id and b"reconnect" not in log.read_bytes()[offset:].lower(),
                       f"XRDP session admitted {label}")
                if label == "UNREGISTERED":
                    demand(b"denied (registration)" in run("journalctl", "-b", "-o", "cat", "--grep",
                               r"FIC System MFA v2 verification: denied \(registration\)"),
                           "unregistered XRDP subject did not reach the registration gate")
                print(f"XRDP {label} DENIED", flush=True)
                continue
            if reconnect:
                wait_for(lambda: b"reconnect" in log.read_bytes()[offset:].lower(), "missing XRDP reconnect event")
            current_id = wait_for(lambda: rdp_session(user,excluded) or process.poll() is not None,
                                  "missing native XRDP XFCE session")
            demand(process.poll() is None, "FreeRDP client exited before completing the session")
            demand(not reconnect or current_id == previous_id, "XRDP allocated a different session")
            previous_id = current_id
            if label == "AFTER_RELEASE":
                print("XRDP PASSWORD_LOGIN_AFTER_RELEASE PASS", flush=True)
            else:
                print(f"XRDP {'TOTP' if totp else 'MFA' if mfa else 'STOCK'} {label} PASS", flush=True)
        time.sleep(2)
    if mfa:
        daemon.terminate()
        daemon.wait(timeout=10)
    if ldap and ldap.poll() is None:
        ldap.terminate()
        ldap.wait(timeout=10)
    print("FIC_STAGE10_XRDP_PASS", flush=True)


def joint_tty_login(password, code, user=USER, security_key=False, denied=False, acknowledge=False):
    run("systemctl", "stop", "serial-getty@ttyS1.service", "serial-getty@ttyS2.service")
    with open("/dev/ttyS2", "r+b", buffering=0) as peer, open("/dev/ttyS1", "r+b", buffering=0) as line:
        tty.setraw(peer.fileno())
        for stream in (peer,line):
            termios.tcflush(stream.fileno(),termios.TCIOFLUSH)
        process = sp.Popen(("/bin/setsid", "-c", "/usr/bin/login", user), stdin=line, stdout=line,
                           stderr=line, env={"LANG":"C", "TERM":"vt100", "PATH":"/usr/bin:/bin"})
        console = fdspawn(os.dup(peer.fileno()),encoding="utf-8",timeout=55 if security_key else 40)
        stage = "password"
        try:
            console.expect(r"(?i)password:")
            console.sendline(password)
            if code is not None:
                stage = "verification code"
                console.expect(r"(?i)verification code:")
                console.sendline(code)
            if security_key and not denied:
                stage = "security key prompt"
                console.expect(r"(?i)touch your registered security key")
            stage = "authenticated shell"
            result = console.expect([fr"(?m)^FIC_JOINT_TTY_USER={re.escape(user)} SERVICE=login\r?$",
                                     r"(?i)login incorrect"])
            demand((result == 1) == denied, "TTY authentication had the wrong outcome")
            if denied:
                return
            if acknowledge:
                console.sendline("fic-tty-done")
            demand(process.wait(timeout=10) == 0, "joint TTY login did not exit cleanly")
            if not security_key and not acknowledge:
                print(f"JOINT TTY {'HOTP' if code else 'DOMAIN'} SESSION PASS", flush=True)
        except ExceptionPexpect:
            transcript = (console.before or "")[-2048:].replace(password,"[redacted]")
            if code is not None:
                transcript = transcript.replace(code,"[redacted]")
            print(transcript,flush=True)
            raise RuntimeError(f"joint TTY login failed at {stage}") from None
        finally:
            console.close()
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def joint_privilege(label, actor, command, password, target_uid, code=None):
    child = spawn("/usr/sbin/runuser", ["-u", actor, "--", *command],
                  env=dict(os.environ, LC_ALL="C"), echo=False, encoding="utf-8", timeout=35)
    try:
        child.expect(r"(?i)password(?: for [^:\r\n]+)?:")
        child.sendline(password)
        otp_prompt = r"(?i)verification code:"
        if code is not None:
            child.expect(otp_prompt)
            child.sendline(code)
        # pkexec's textual agent can reset terminal colors on the same line
        # that receives the command's first output.
        style = r"(?:\x1b\[[0-9;]*m)*"
        if child.expect([fr"(?m)^{style}{target_uid}{style}\r?$", otp_prompt, EOF]) != 0:
            raise RuntimeError(f"{label} did not run under the expected UID")
        child.expect(EOF)
        child.close()
        demand(child.exitstatus == 0, f"{label} exited unsuccessfully")
        print(f"JOINT {label} PASS", flush=True)
    except (ExceptionPexpect, RuntimeError):
        transcript = (child.before or "")[-2048:].replace(password, "[redacted]")
        if code is not None:
            transcript = transcript.replace(code, "[redacted]")
        print(f"{label} diagnostic: {transcript.strip()}", flush=True)
        raise RuntimeError(f"{label} did not complete the expected PAM conversation") from None
    finally:
        child.close(force=True)


def install_tty_marker(acknowledge=False):
    # SSH authority fingerprints the local passwd source. Install the shell
    # marker before ENABLE and retain the normal shell on all other routes.
    shell = Path("/usr/local/sbin/fic-stage10-joint-tty-shell")
    finished = '  IFS= read -r ack && [ "$ack" = fic-tty-done ]\n  exit $?\n' if acknowledge else '  exit 0\n'
    shell.write_text('#!/bin/sh\n'
                     'if [ "$(tty 2>/dev/null)" = /dev/ttyS1 ]; then\n'
                     '  service=$(loginctl show-session "${XDG_SESSION_ID:?}" -p Service --value) || exit 1\n'
                     '  printf "\\nFIC_JOINT_TTY_USER=%s SERVICE=%s\\n" "$(id -un)" "$service"\n'
                     + finished +
                     'fi\n'
                     'exec /bin/sh "$@"\n')
    shell.chmod(0o755)
    run("usermod", "-s", str(shell), USER)
    return shell


def verify_packaged_fido_tty(mode):
    from runner import login, ssh_files

    run("systemctl", "stop", "lightdm.service")
    run("useradd", "-m", "-s", "/bin/sh", USER)
    password = secrets.token_hex(20)
    run("chpasswd", data=f"{USER}:{password}\n".encode())
    install_tty_marker(acknowledge=True)
    known = ssh_client_fixture() if mode == "FIDO" else None
    initialize_daemon()
    baseline = ssh_files()
    with virtual_key(mode):
        enroll_virtual_key(pwd.getpwnam(USER).pw_uid)
        generation = enable()
        joint_tty_login(password, None, security_key=True, acknowledge=True)
        print(f"DEB {mode} TTY SESSION PASS", flush=True)
        if known:
            for method in ("password", "publickey"):
                login(USER, method, password, known, success=False, auth_refusal=True)
            print("DEB FIDO LOCAL SSH PASSWORD AND ED25519 DENIED PASS", flush=True)
        run("usbip", "detach", "-p", "0")
        wait_for(lambda: not any(Path("/dev").glob("hidraw*")), "virtual FIDO key did not detach")
        joint_tty_login(password, None, security_key=True, denied=True)
        demand(admin("status")["generation"] == generation, "FIDO refusal changed generation")
        print(f"DEB {mode} TTY WITHOUT KEY DENIED PASS", flush=True)
    admin("disable")
    demand(admin("status")["lifecycle"] == "Released" and ssh_files() == baseline,
           "FIDO release did not restore PAM and SSH predecessors")
    joint_tty_login(password, None, acknowledge=True)
    if known:
        for method in ("password", "publickey"):
            login(USER, method, password, known)
        print("DEB FIDO SSH RELEASE PASS", flush=True)
    print(f"DEB {mode} TTY RELEASE PASS", flush=True)
    print("FIC_STAGE10_LIGHTDM_PASS", flush=True)


def verify_joint(managed_vnc=False, faults=False, mixed=False):
    from runner import login, setup_domain, start_ldap, start_sssd, subject_store_snapshot
    from stock_fixture import D, install_fixture, start_real_ssh

    run("systemctl", "stop", "lightdm.service")
    configure_xrdp(True)
    prepare_experimental_pam()
    run("/usr/local/libexec/fic-stage9-fixture-trust")
    start_real_ssh()
    install_fixture((USER,))
    password = secrets.token_hex(20)
    run("chpasswd", data=f"{USER}:{password}\n".encode())
    shell = install_tty_marker()
    ldap = None
    if mixed:
        os.environ["FIC_SSH_MIXED_PAM_SYSTEMD"] = "1"
        domain, domain_password, ldap, ldap_directory = setup_domain(Path("/run/fic-stage11-joint-ldap"))
        # Give the directory account the same terminal-only session marker.
        # Keep its login shell canonical for SSH and its desktop profile for XRDP.
        account = pwd.getpwnam(domain)
        profile = Path(account.pw_dir) / ".profile"
        profile.write_text(f'if [ "$(tty)" = /dev/ttyS1 ]; then exec {shell}; fi\n')
        os.chown(profile, account.pw_uid, account.pw_gid)
        run("runuser", "-u", domain, "--", "sh", "-c", 'printf "%s\n" "exec startxfce4" > "$HOME/.xsession"')
        sudoers = Path("/etc/sudoers.d/fic-stage11-fixture")
        sudoers.write_text("Defaults passwd_tries=1\n"
                           f"{USER} ALL=(root) /usr/bin/id -u\n"
                           f"{domain} ALL=(root) /usr/bin/id -u\n")
        sudoers.chmod(0o440)
        run("/usr/sbin/visudo", "-c", "-q")
        polkit_rule = Path("/etc/polkit-1/rules.d/10-fic-stage11-fixture.rules")
        polkit_rule.write_text('polkit.addAdminRule(function(action, subject) {\n'
                               '  if (action.id === "org.freedesktop.policykit.exec" &&\n'
                               '      action.lookup("program") === "/usr/bin/id" &&\n'
                               f'      [ "{USER}", "{domain}" ].indexOf(subject.user) !== -1)\n'
                               '    return ["unix-user:" + subject.user];\n'
                               '});\n')
        services = ["sudo", "su"]
    else:
        services = []
    known = D/"known"
    host_key = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_bytes().split()[:2]
    known.write_bytes(b"127.0.0.1 " + b" ".join(host_key) + b"\n")
    run("runuser", "-u", USER, "--", "sh", "-c", 'printf "%s\n" "exec startxfce4" > "$HOME/.xsession"')
    services += ["login", "sshd", "lightdm", "xfce4-screensaver", "xrdp-sesman"]
    owner = "ficvncowner"
    if managed_vnc:
        run("useradd", "-m", "-s", "/bin/bash", owner)
        run("chpasswd", data=f"{owner}:{secrets.token_hex(20)}\n".encode())
        configure_tigervnc(owner,(owner,USER))
        services.append("tigervnc")
    routes = [Path("/etc/pam.d")/service for service in services]
    polkit_override = Path("/etc/pam.d/polkit-1")
    if mixed:
        routes.append(Path("/usr/lib/pam.d/polkit-1"))

    def pam_predecessors():
        snapshot = {path: path.read_bytes() for path in routes}
        if mixed:
            snapshot[polkit_override] = polkit_override.read_bytes() if polkit_override.exists() else None
        return snapshot

    baseline = pam_predecessors()
    Path("/run/fic").mkdir(mode=0o755,exist_ok=True)
    initialize_daemon()
    daemon = start_daemon()
    try:
        wait_for(ADMIN_SOCKET.is_socket, "joint admin socket")
        admin("profile", profile={"provider": "HOTP", "limit": 10})
        entry = admin("create", user=USER, uid=pwd.getpwnam(USER).pw_uid)
        seed = entry["seed_hex"]
        admin("confirm", ticket=entry["ticket"], answer=otp(seed,0))
        if faults:
            verify_joint_faults(password,seed,known,baseline)
            print("FIC_STAGE10_LIGHTDM_PASS", flush=True)
            return
        generation = enable()
        demand(admin("status")["ssh"], "joint authority did not own SSH publication")
        if mixed:
            before = subject_store_snapshot()
            joint_privilege("POLKIT DOMAIN", domain, ("/usr/bin/pkexec", "/usr/bin/id", "-u"),
                            domain_password, 0)
            verify_xfce_unlock(domain_password, None, domain=(domain, ldap))
            demand(subject_store_snapshot() == before,
                   "domain LightDM, unlock or polkit changed local records or receipts")
            ldap = start_ldap(ldap_directory / "slapd.conf")
            status = admin("status")
            demand(status["lifecycle"] == "Applied" and status["generation"] == generation,
                   "domain LightDM and unlock changed the joint authority")

        def verify_other_routes(trust):
            nonlocal ldap
            prior_factor_attempts = time.monotonic()
            original = trust.read_bytes()
            joint_tty_login(password,otp(seed,3))
            demand(trust.read_bytes() == original, "TTY login changed graphical trust")
            login(USER,"password",password,known,otp(seed,4))
            demand(trust.read_bytes() == original, "SSH changed graphical trust")
            run("systemctl", "start", "xrdp.service")
            log = Path("/var/log/xrdp-sesman.log")
            wait_for(log.is_file, "missing joint XRDP log")
            offset = log.stat().st_size
            with rdp_client(USER,password + otp(seed,4)):
                wait_for(lambda: b"pam_authenticate failed" in log.read_bytes()[offset:].lower(),
                         "XRDP did not reject the code already consumed by SSH")
            demand(not rdp_session(), "XRDP admitted an SSH replay")
            print("JOINT SSH_TO_XRDP_REPLAY DENIED", flush=True)
            with rdp_client(USER,password + otp(seed,5)) as process:
                remote = wait_for(rdp_session, "joint XRDP MFA session")
                demand(process.poll() is None, "joint FreeRDP exited early")
                print("JOINT XRDP HOTP SESSION PASS", flush=True)
            run("loginctl", "terminate-session", remote.partition(b"=")[2].decode())
            if mixed:
                before = subject_store_snapshot()
                sudo = ("/usr/bin/sudo", "-k", "--", "/usr/bin/id", "-u")
                polkit = ("/usr/bin/pkexec", "/usr/bin/id", "-u")
                joint_tty_login(domain_password, None, domain)
                login(domain, "password", domain_password, known)
                login(domain, "publickey", domain_password, known)
                login(domain, "password", "wrong" + domain_password, known, success=False)
                with rdp_client(domain, domain_password) as process:
                    remote = wait_for(lambda: rdp_session(domain), "joint XRDP domain session")
                    demand(process.poll() is None, "mixed joint FreeRDP exited early")
                    print("JOINT XRDP DOMAIN SESSION PASS", flush=True)
                run("loginctl", "terminate-session", remote.partition(b"=")[2].decode())
                joint_privilege("SUDO DOMAIN", domain, sudo, domain_password, 0)
                joint_privilege("SU DOMAIN", USER, ("/usr/bin/su", domain, "-c", "/usr/bin/id -u"),
                                domain_password, account.pw_uid)
                ldap.terminate()
                ldap.wait(timeout=10)
                login(domain, "password", domain_password, known, success=False)
                demand(subject_store_snapshot() == before and trust.read_bytes() == original,
                       "mixed domain routes changed local records, receipts or Grace trust")
                print("JOINT DOMAIN OUTAGE_AND_STORE_ISOLATION PASS", flush=True)
                login(USER, "password", password, known, otp(seed, 6))
                ldap = start_ldap(ldap_directory / "slapd.conf")
                run("systemctl", "stop", "sssd.service")
                login(USER, "publickey", password, known, otp(seed, 7))
                start_sssd()
                login(domain, "password", domain_password, known)
                print("JOINT DOMAIN SSSD_RESTART PASS", flush=True)
                joint_privilege("SUDO LOCAL MFA", USER, sudo, password, 0, otp(seed, 8))
                joint_privilege("SU LOCAL MFA", domain, ("/usr/bin/su", USER, "-c", "/usr/bin/id -u"),
                                password, pwd.getpwnam(USER).pw_uid, otp(seed, 9))
                # The joint route matrix also submits wrong and replayed codes.
                # Let the earlier locker attempts age out of the shared budget.
                interval = admin("status")["profile"]["interval"]
                time.sleep(max(0, prior_factor_attempts + interval + 1 - time.monotonic()))
                joint_privilege("POLKIT LOCAL MFA", USER, polkit, password, 0, otp(seed, 10))
            run("systemctl", "stop", "xrdp.service", "xrdp-sesman.service")
            if managed_vnc:
                unit = "tigervncserver@:7.service"
                run("systemctl", "start", unit)
                try:
                    wait_for(lambda: run("ss", "-ltnH", "sport = :5907").splitlines(), "joint TigerVNC listener")
                    with vnc_display() as environment:
                        probe_vnc(environment,owner,USER,password+otp(seed,5),"JOINT XRDP_TO_VNC_REPLAY",False)
                    with vnc_display() as environment:
                        probe_vnc(environment,owner,USER,password+otp(seed,6),"JOINT VNC CROSS_UID_HOTP",True)
                finally:
                    run("systemctl", "stop", unit)
            status = admin("status")
            demand(status["lifecycle"] == "Applied" and status["generation"] == generation,
                   "joint authority changed during route verification")

        verify_xfce_unlock(password,seed,joint=verify_other_routes)
        demand(pam_predecessors() == baseline, "joint DISABLE left a modified PAM predecessor")
        status = admin("status")
        demand(status["lifecycle"] == "Released" and not status["ssh"], "joint release not finalized")
        print("JOINT RELEASE PASS", flush=True)
    finally:
        daemon.terminate()
        daemon.wait(timeout=10)
        if ldap is not None and ldap.poll() is None:
            ldap.terminate()
            ldap.wait(timeout=10)
    print("FIC_STAGE10_LIGHTDM_PASS", flush=True)


def verify_joint_faults(password,seed,known,baseline):
    from runner import login

    protected = Path("/etc/pam.d/tigervnc")
    journal = Path("/var/lib/fic-mfa-v2-system/journal")

    def record_status(generation):
        records = json.loads(journal.read_text())["records"]
        return next(record["status"] for record in records if record["id"] == generation)

    def fail_publication(operation, outcome):
        # A real ext4 rename must fail on an immutable target. Scope, data and
        # PAM topology otherwise stay the same as in the admitted fixture.
        run("chattr", "+i", str(protected))
        try:
            try:
                admin(operation)
            except RuntimeError as error:
                demand(str(error) == f"{operation}: {outcome}", "unexpected journal transition failure")
            else:
                raise RuntimeError(f"joint {operation} ignored ext4 publication failure")
        finally:
            run("chattr", "-i", str(protected))

    fail_publication("enable","Partial")
    partial = admin("status")
    generation = partial["generation"]
    demand(partial["lifecycle"] == "Partial" and generation > 0 and partial["ssh"] and
           record_status(generation) == "prepared" and protected.read_bytes() == baseline[protected],
           "joint publication failure did not preserve the prepared journal intent")
    print("JOINT PARTIAL VNC PUBLICATION_FAILURE PASS", flush=True)
    demand(enable() == generation and record_status(generation) == "applied",
           "joint ENABLE recovery lost the prepared generation")
    login(USER,"password",password,known,otp(seed,1))
    print("JOINT PARTIAL RETRY PASS", flush=True)

    fail_publication("disable","RecoveryRequired")
    releasing = admin("status")
    demand(releasing["lifecycle"] == "Releasing" and releasing["generation"] == generation and
           protected.read_bytes() != baseline[protected],
           "joint release failure did not preserve the published resource")
    print("JOINT PARTIAL RELEASE_FAILURE PASS", flush=True)
    admin("disable")
    status = admin("status")
    demand(status["lifecycle"] == "Released" and not status["ssh"] and record_status(generation) == "rolled_back" and
           all(path.read_bytes() == data for path,data in baseline.items()),
           "joint DISABLE retry did not reconcile journal and PAM")
    print("JOINT PARTIAL DISABLE_RETRY PASS", flush=True)

    demand(enable() != generation, "joint reactivation reused the released generation")
    login(USER,"password",password,known,otp(seed,2))
    admin("disable")
    demand(all(path.read_bytes() == data for path,data in baseline.items()),
           "joint final release changed the baseline PAM files")
    print("JOINT PARTIAL PRESERVED_REGISTRATION PASS", flush=True)


def verify_mixed_dm():
    from runner import setup_domain

    manager = MANAGER.upper()
    unit = f"{MANAGER}.service"
    run("systemctl", "stop", unit)
    if MANAGER == "sddm":
        run("systemctl", "set-environment", "QT_QUICK_BACKEND=software")
    run("dpkg", "--purge", "xfce4-screensaver")
    run("useradd", "-m", "-s", "/bin/bash", USER)
    password = secrets.token_hex(20)
    run("chpasswd", data=f"{USER}:{password}\n".encode())
    try:
        grp.getgrnam("fic")
    except KeyError:
        run("groupadd", "--system", "fic")
    os.environ["FIC_SSH_MIXED_PAM_SYSTEMD"] = "1"
    domain, domain_password, ldap, _ = setup_domain(
        Path("/run/fic-stage10-lightdm-ldap"), provision_ssh_key=False,
        preserve_quality=PACKAGED, combined_ssh=PACKAGED)
    Path("/run/fic").mkdir(mode=0o755,exist_ok=True)
    if not PACKAGED:
        (ADMIN_ROOT / "ipc").mkdir(parents=True, mode=0o755)
    predecessor = ROUTE.read_bytes()
    initialize_daemon()
    daemon = start_daemon()
    try:
        wait_for(ADMIN_SOCKET.is_socket,f"{manager} mixed admin socket")
        admin("profile",profile={"provider":"HOTP","limit":10})
        registration = admin("create",user=USER,uid=pwd.getpwnam(USER).pw_uid)
        admin("confirm",ticket=registration["ticket"],answer=otp(registration["seed_hex"],0))
        generation = enable()
        def verify_denial(credential):
            if MANAGER == "sddm":
                before = sddm_log()
                sddm_input(credential,domain)
                rejected = re.compile(rb'pam_sss\(sddm:auth\): received for user ' +
                                      re.escape(domain.encode()) + rb': [1-9]\d*\s+\(')
                wait_for(lambda: rejected.search(sddm_log()[len(before):]),
                         "SDDM did not report a denial for the supplied domain identity")
            else:
                offset = begin(credential,domain)
                wait_for(lambda: re.search(r"Authentication complete with return value [1-9]\d*",journal()[offset:]),
                         "LightDM did not report the domain authentication denial")
            demand(not session(domain,require_active=False),f"failed domain auth opened {manager} session")
            run("systemctl","stop",unit)

        verify_denial("wrong"+domain_password)
        print(f"{manager} MIXED WRONG_PRIMARY DENIED",flush=True)
        if MANAGER == "sddm":
            sddm_input(domain_password,domain)
            read_session = lambda: sddm_foreground_session(domain)
        else:
            begin(domain_password,domain)
            read_session = lambda: session(domain)
        print(wait_for(read_session,f"{manager} domain primary did not open a session",timeout=70).decode(),flush=True)
        demand(admin("status")["generation"] == generation,f"{manager} mixed login changed generation")
        print(f"{manager} MIXED DOMAIN SESSION PASS",flush=True)
        run("systemctl","stop",unit)
        ldap.terminate()
        ldap.wait(timeout=10)

        verify_denial(domain_password)
        print(f"{manager} MIXED LDAP_UNAVAILABLE DENIED",flush=True)
        require_release(predecessor)
        print(f"FIC_STAGE10_{manager}_PASS",flush=True)
    finally:
        daemon.terminate()
        daemon.wait(timeout=10)
        if ldap.poll() is None:
            ldap.terminate()
            ldap.wait(timeout=10)


def configure_tigervnc(owner,users):
    hostname = run("hostname").decode().strip()
    with open("/etc/hosts", "a") as hosts:
        hosts.write(f"\n127.0.1.1 {hostname}.test {hostname}\n")
    demand(run("hostname", "-f").strip() == f"{hostname}.test".encode(), "VM hostname has no local FQDN")
    with open("/etc/tigervnc/vncserver.users", "a") as mapping:
        mapping.write(f"\n:7={owner}\n")
    allowed = ",".join(users)
    with open("/etc/tigervnc/vncserver-config-mandatory", "a") as config:
        config.write(f'\n$localhost = "yes";\n$SecurityTypes = "TLSPlain";\n'
                     f'$PAMService = "tigervnc";\n$PlainUsers = "{allowed}";\n$session = "xfce";\n')


@contextmanager
def vnc_display():
    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd, "rb") as ready:
        try:
            screen = sp.Popen(("Xvfb", "-displayfd", str(write_fd), "-screen", "0", "1024x768x24",
                               "-nolisten", "tcp", "-noreset"), pass_fds=(write_fd,))
        finally:
            os.close(write_fd)
        try:
            number = ready.readline().strip()
            demand(number.isdigit(), "missing TigerVNC viewer display")
            yield dict(os.environ, DISPLAY=":" + number.decode(), LC_ALL="C", HOME="/root")
        finally:
            screen.terminate()
            screen.wait(timeout=10)


def probe_vnc(environment,owner,user,credential,label,expected):
    wait_for(lambda: sp.run(("xdotool", "getdisplaygeometry"), capture_output=True,
                            env=environment).returncode == 0, "TigerVNC viewer display is unavailable")
    path = Path("/run/fic-stage10-vnc-client.log")
    with path.open("wb") as output:
        client = sp.Popen(("xtigervncviewer", "-SecurityTypes", "TLSPlain", "-ViewOnly",
                           "-ReconnectOnError=0", "-Log", "*:stderr:100", "127.0.0.1::5907"),
                          stdout=output, stderr=sp.STDOUT,
                          env=dict(environment,VNC_USERNAME=user,VNC_PASSWORD=credential))

    def framebuffer():
        result = sp.run(("xdotool", "search", "--onlyvisible", "--name", f":7 .*{owner}"),
                        capture_output=True, env=environment)
        return result.returncode == 0

    def positive_result():
        if framebuffer():
            return True
        demand(client.poll() is None, f"TigerVNC {label} exited before opening a framebuffer")
        return False

    try:
        if expected:
            wait_for(positive_result, f"TigerVNC {label} did not open a framebuffer")
            print(f"TIGERVNC {label} PASS", flush=True)
        else:
            wait_for(lambda: b"authentication failed" in path.read_bytes().lower() or framebuffer(),
                     f"TigerVNC {label} returned no conclusive result")
            demand(not framebuffer(), f"TigerVNC {label} reached a framebuffer")
            print(f"TIGERVNC {label} DENIED", flush=True)
    except Exception:
        diagnostic = path.read_bytes()[-8192:].replace(credential.encode(),b"[redacted]")
        print(diagnostic.decode(errors="replace"), flush=True)
        raise
    finally:
        if client.poll() is None:
            client.terminate()
            client.wait(timeout=10)


def verify_tigervnc_boundary(scenario):
    activate = scenario != "VNC_BOUNDARY"
    fido = scenario == "VNC_FIDO"
    totp = scenario == "VNC_TOTP"
    owner = "ficvncowner"
    outsider = "ficvncother"
    check_boundary = scenario == "VNC_HOTP"
    unit = "tigervncserver@:7.service"
    prepare_experimental_pam()
    if Path("/usr/sbin/xrdp-sesman").is_file():
        configure_xrdp(True)
    configure_tigervnc(owner,(owner,USER))
    users = (owner, USER, outsider) if check_boundary else (owner, USER)
    passwords = {name: secrets.token_hex(20) for name in users}
    seeds = {}
    for name in passwords:
        run("useradd", "-m", "-s", "/bin/bash", name)
        run("chpasswd", data=f"{name}:{passwords[name]}\n".encode())
    try:
        grp.getgrnam("fic")
    except KeyError:
        run("groupadd", "--system", "fic")
    Path("/run/fic").mkdir(mode=0o755, exist_ok=True)
    if not PACKAGED:
        (ADMIN_ROOT / "ipc").mkdir(parents=True, mode=0o755)
    baseline = Path("/etc/pam.d/tigervnc").read_bytes()
    initialize_daemon()
    daemon = start_daemon()
    try:
        wait_for(lambda: ADMIN_SOCKET.is_socket() or daemon.poll() is not None, "admin socket")
        demand(daemon.poll() is None, "TigerVNC fixture daemon refused startup")
        if fido:
            enroll_virtual_key(pwd.getpwnam(owner).pw_uid, owner)
        else:
            profile = {"provider": "TOTP", "period": 60} if totp else {"provider": "HOTP", "limit": 10}
            admin("profile", profile=profile)
            if totp:
                wait_for(lambda: int(time.time()) % 60 < 50, "fresh TigerVNC registration interval",timeout=65)
            registered = int(time.time()) // 60 if totp else 0
            for name in users if activate else (owner,):
                enrollment = admin("create", user=name, uid=pwd.getpwnam(name).pw_uid)
                seeds[name] = enrollment["seed_hex"]
                admin("confirm", ticket=enrollment["ticket"], answer=otp(seeds[name],registered))
        if activate:
            enable()
            demand(b"pam_fic_unlock_v2.so" in Path("/etc/pam.d/tigervnc").read_bytes(),
                   "TigerVNC MFA policy did not publish")
        else:
            expect_enable_refusal("MfaVnc")
            demand(b"managed TigerVNC authentication is unproven" in run("journalctl", "-b", "-o", "cat", "--grep",
                       "managed TigerVNC authentication is unproven") and Path("/etc/pam.d/tigervnc").read_bytes() == baseline,
                   "managed TigerVNC admission did not refuse before publication")
            print("TIGERVNC UNPROVEN_ROUTE_ADMISSION DENIED", flush=True)
    finally:
        if not activate and daemon.poll() is None:
            daemon.terminate()
            daemon.wait(timeout=10)
    run("systemctl", "start", unit)
    try:
        pid = int(wait_for(lambda: sp.run(("pgrep", "-u", owner, "-x", "Xtigervnc"),
                                          stdout=sp.PIPE).stdout, "managed Xtigervnc process",timeout=12))
    except RuntimeError:
        home = Path(pwd.getpwnam(owner).pw_dir)
        for folder in (home/".local/state/tigervnc",home/".config/tigervnc",home/".vnc"):
            for path in folder.glob("*.log"):
                print(path.read_text(errors="replace")[-6000:], flush=True)
        raise
    status = Path(f"/proc/{pid}/status").read_text()
    uids = next(line.split()[1:] for line in status.splitlines() if line.startswith("Uid:"))
    demand(uids == [str(pwd.getpwnam(owner).pw_uid)] * 4, "managed VNC server did not drop UIDs")
    arguments = Path(f"/proc/{pid}/cmdline").read_bytes().lower().split(b"\0")
    demand(b"tlsplain" in arguments and b"tigervnc" in arguments and f"{owner},{USER}".encode() in arguments,
           "managed server did not enforce the fixture PAM configuration")
    listeners = wait_for(lambda: run("ss", "-ltnH", "sport = :5907").splitlines(), "missing VNC listener")
    addresses = {row.split()[3] for row in listeners}
    demand(addresses <= {b"127.0.0.1:5907",b"[::1]:5907"}, f"unexpected VNC listener {addresses}")
    primary = wait_for(lambda: next((props for props in graphical_session_properties(owner)
                                    if b"Service=tigervnc" in props.splitlines()), None),
                       "managed TigerVNC session missing from logind")
    sid = next(line.partition(b"=")[2].decode() for line in primary.splitlines() if line.startswith(b"Id="))
    leader = int(run("loginctl", "show-session", sid, "-p", "Leader", "--value"))
    launcher = Path(f"/proc/{leader}/exe").readlink()
    print(f"TIGERVNC SESSION_LEADER {launcher}", flush=True)
    print("TIGERVNC MANAGED_UNPRIVILEGED_WORKER PASS", flush=True)

    if check_boundary and not PACKAGED:
        print(run("/usr/local/libexec/fic-stage11-vnc-peer-tests", str(pid),
                  str(pwd.getpwnam(owner).pw_uid), str(pwd.getpwnam(USER).pw_uid),
                  owner, USER, outsider).decode().strip(), flush=True)
    with vnc_display() as environment:
        if check_boundary:
            generation = admin("status")["generation"]
            credential = passwords[USER] + otp(seeds[USER], 1)
            mandatory = Path("/etc/tigervnc/vncserver-config-mandatory")
            original = mandatory.read_bytes()
            # The running unit and its accepted configuration are unchanged.
            # The protected source bytes no longer match the applied proof.
            try:
                mandatory.write_bytes(original + b"\n# Integration fixture authority drift\n")
                status = admin("status")
                demand(status["lifecycle"] == "RecoveryRequired" and status["generation"] == generation,
                       "TigerVNC source drift did not invalidate the applied authority")
                probe_vnc(environment, owner, USER, credential, "STALE_AUTHORITY", False)
            finally:
                mandatory.write_bytes(original)
            status = admin("status")
            demand(status["lifecycle"] == "Applied" and status["generation"] == generation,
                   "restoring the proof source did not restore the original authority")
            outsider_credential = passwords[outsider] + otp(seeds[outsider], 1)
            probe_vnc(environment, owner, outsider, outsider_credential, "REGISTERED_OUTSIDE_PLAINUSERS", False)
        if fido:
            attempts = ((owner,passwords[owner],"FIDO_LOCAL_UNSUPPORTED",False),
                        (owner,passwords[owner],"AFTER_RELEASE",True))
        elif activate:
            first = 1
            provider = "TOTP" if totp else "HOTP"
            if totp:
                wait_for(lambda: int(time.time()) // 60 > registered and int(time.time()) % 60 < 20,
                         "fresh TigerVNC TOTP interval",timeout=80)
                first = int(time.time()) // 60
            accepted = passwords[USER] + otp(seeds[USER],first)
            valid = {otp(seeds[USER], counter) for counter in range(max(first-2,0),first+12)}
            wrong_code = next(f"{code:06d}" for code in range(len(valid)+1) if f"{code:06d}" not in valid)
            attempts = ((USER,passwords[USER] + "wrong" + otp(seeds[USER],first),"WRONG_PRIMARY",False),
                        (USER,passwords[USER] + wrong_code,f"WRONG_{provider}",False),
                        (USER,accepted,f"CROSS_UID_{provider}",True),(USER,accepted,"REPLAY",False),
                        (owner,passwords[owner] + otp(seeds[owner],first),f"SAME_UID_{provider}",True),
                        (owner,passwords[owner],"AFTER_RELEASE",True))
        else:
            attempts = ((USER,passwords[USER],"CROSS_UID_PASSWORD",False),
                        (owner,passwords[owner],"SAME_UID_PASSWORD",True))
        for name, credential, label, expected in attempts:
            if label == "AFTER_RELEASE":
                run("systemctl", "stop", unit)
                admin("disable")
                demand(Path("/etc/pam.d/tigervnc").read_bytes() == baseline and
                       admin("status")["lifecycle"] == "Released", "TigerVNC did not restore its predecessor")
                run("systemctl", "start", unit)
                wait_for(lambda: run("ss", "-ltnH", "sport = :5907").splitlines(), "TigerVNC after release")
            probe_vnc(environment,owner,name,credential,label,expected)
    run("systemctl", "stop", unit)
    if activate and daemon.poll() is None:
        daemon.terminate()
        daemon.wait(timeout=10)
    print("FIC_STAGE10_TIGERVNC_PASS", flush=True)


def prepare_managed_graphical_faillock(strategy, keep_locker=False):
    if PACKAGED:
        start_daemon()
        for policy, value in (("enable_authentication_lockout", strategy),
                              ("failed_authentication_attempts", "3")):
            ref = dict(module="IDENTITY_ACCESS", policy=policy)
            backend_fixture.request("set_policy_value", value=value, **ref)
            backend_fixture.request("enable_policy", **ref)
            backend_fixture.request("apply_policy", **ref)
        return
    from runner import setup_managed_faillock

    if not keep_locker:
        run("dpkg","--purge","xfce4-screensaver")
    for path in ("/opt/fic","/opt/fic/config"):
        run("install","-d","-m","2750","-o","root","-g","fic",path)
    Path("/run/fic").mkdir(mode=0o755,exist_ok=True)
    setup_managed_faillock(strategy)


def gdm_greet(user, credential, keys, submit):
    run("systemctl", "start", "gdm3.service")
    wait_for(lambda: sp.run(("pgrep", "-u", "Debian-gdm", "-x", "gnome-shell"),
                            stdout=sp.DEVNULL).returncode == 0, "no native GDM greeter", timeout=60)
    time.sleep(5)
    keys([103])
    time.sleep(2)
    for value in (user, credential):
        submit(value)
        time.sleep(4)


def verify_gdm_after_reboot():
    prior = read_reboot_checkpoint()
    demand(not Path("/run/fic/mfa-v2-unlock-grace").exists(),
           "GDM Grace trust survived reboot")
    Path("/run/fic").mkdir(mode=0o755, exist_ok=True)
    ADMIN_SOCKET.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    daemon = start_daemon()
    keys, submit = locker_input()

    def login(counter=None):
        gdm_greet(USER, prior["password"], keys, submit)
        if counter is not None:
            submit(otp(prior["seed"], counter))
        wait_for(session, "GDM did not create an active graphical session",timeout=75)
        run("systemctl", "stop", "gdm3.service")
        wait_for(lambda: not session(require_active=False), "GDM did not close the graphical session")

    try:
        wait_for(ADMIN_SOCKET.is_socket, "GDM admin socket after reboot")
        status = admin("status")
        demand(status["lifecycle"] == "Applied" and status["generation"] == prior["generation"],
               "reboot changed GDM activation")
        baseline = bytes.fromhex(prior["baseline"])
        login(2)
        require_release(baseline)
        login()
        demand(enable() > prior["generation"], "new GDM activation reused the previous generation")
        login(3)
        require_release(baseline)
        REBOOT_STATE.unlink()
        print("GDM REBOOT_AND_NEW_ACTIVATION PASS",flush=True)
        print("FIC_STAGE10_GDM_PASS",flush=True)
    finally:
        daemon.terminate()
        daemon.wait(timeout=10)


def verify_gdm(factor, enrollment=False, mixed=False, managed=None, lifecycle=False, reboot=False,
               peer_session=False):
    keys, submit = locker_input()
    run("systemctl", "stop", "gdm3.service")
    boot = sp.run(("systemctl", "is-system-running", "--wait"), capture_output=True, timeout=30)
    demand(boot.stdout.strip() in (b"running",b"degraded"), "systemd startup is still unsettled")
    prepare_experimental_pam()
    run("useradd", "-m", "-s", "/bin/bash", USER)
    uid = pwd.getpwnam(USER).pw_uid
    password = secrets.token_hex(20)
    run("chpasswd", data=f"{USER}:{password}\n".encode())
    actor = USER
    login_password = password
    ldap = None
    if mixed:
        from runner import setup_domain

        # Isolate the GDM domain route from the unadmitted mixed XFCE locker.
        run("dpkg", "--purge", "xfce4-screensaver")
        os.environ["FIC_SSH_MIXED_PAM_SYSTEMD"] = "1"
        actor, login_password, ldap, ldap_dir = setup_domain(
            Path("/run/fic-stage10-gdm-ldap"), provision_ssh_key=False,
            preserve_quality=PACKAGED, combined_ssh=PACKAGED)
    actor_uid = pwd.getpwnam(actor).pw_uid
    try:
        grp.getgrnam("fic")
    except KeyError:
        run("groupadd", "--system", "fic")
    if managed:
        prepare_managed_graphical_faillock(managed)
    if managed == "preauth_required":
        config = Path("/etc/gdm3/daemon.conf")
        # faillock preauth can reject silently before the password conversation.
        # Observe the stock worker's authentication result in this guest only.
        contents = config.read_text()
        demand(contents.count("[debug]") == 1, "unexpected GDM fixture debug section")
        config.write_text(contents.replace("[debug]", "[debug]\nEnable=true", 1))

    route = ROUTE
    predecessor = route.read_bytes()
    peer_route = Path("/etc/pam.d/lightdm")
    peer_predecessor = peer_route.read_bytes() if peer_session else None
    Path("/run/fic").mkdir(mode=0o755, exist_ok=True)
    if not PACKAGED:
        (ADMIN_ROOT / "ipc").mkdir(parents=True, mode=0o755)
    initialize_daemon()
    daemon = start_daemon()

    def screensaver(method):
        runtime = f"/run/user/{actor_uid}"
        return sp.run(("runuser", "-u", actor, "--", "env", f"XDG_RUNTIME_DIR={runtime}",
                       f"DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus", "gdbus", "call",
                       "--session", "--dest", "org.gnome.ScreenSaver",
                       "--object-path", "/org/gnome/ScreenSaver", "--method",
                       f"org.gnome.ScreenSaver.{method}"), capture_output=True, timeout=10)

    def state(expected):
        try:
            result = screensaver("GetActive")
        except sp.TimeoutExpired:
            return False
        return result.returncode == 0 and result.stdout.strip() == expected

    def lock():
        # Send only the lock request through logind on Xorg. The unlock below
        # still has to complete through the stock GNOME authentication UI.
        if DESKTOP_SESSION_TYPE == b"Type=x11":
            run("loginctl", "lock-session", sid)
        else:
            demand(screensaver("Lock").returncode == 0, "GNOME locker refused Lock")
        wait_for(lambda: state(b"(true,)"), "GNOME screen shield did not activate")
        keys([103])
        time.sleep(2)

    def login_input(value):
        submit(value)
        time.sleep(4)

    def greet(user, credential):
        gdm_greet(user, credential, keys, submit)

    def gdm_records():
        # Reauthentication workers can log from the user's session scope.
        result = sp.run(("journalctl", "-b", "--no-pager", "-o", "cat", "--grep",
                         r"pam_(sss|unix|faillock)\(gdm-password:auth\)|FIC System MFA v2 verification:"
                         r"|GdmSessionWorker: authentication (returned|service had too many retries)"),
                        capture_output=True,text=True,timeout=10)
        demand(result.returncode == 0 or (result.returncode == 1 and not result.stderr),
               "cannot read native GDM PAM verdicts")
        return result.stdout

    def submit_factor(counter):
        nonlocal last_step
        if factor == "HOTP":
            submit(otp(seed,counter))
        elif factor == "TOTP":
            last_step = int(time.time()) // 60
            submit(otp(seed,last_step))

    def fresh_step():
        if factor == "TOTP":
            wait_for(lambda: int(time.time()) // 60 > last_step, "GDM fresh TOTP step", timeout=65)

    def ctap1_transport(label):
        if factor != "U2F":
            return
        devices = sorted(Path("/dev").glob("hidraw*"))
        for path in devices:
            info = path.stat()
            print(f"GDM CTAP1 {label} {path.name} mode={info.st_mode & 0o777:o} "
                  f"uid={info.st_uid} gid={info.st_gid}", flush=True)
        listed = sp.run(("fido2-token","-L"), capture_output=True, timeout=10)
        print(f"GDM CTAP1 {label} devnodes={len(devices)} "
              f"manifest_exit={listed.returncode} manifest_devices={len(listed.stdout.splitlines())}",flush=True)

    last_step = 0
    seed = None
    try:
        wait_for(ADMIN_SOCKET.is_socket, "GDM admin socket")
        if factor in ("FIDO","U2F"):
            if factor == "U2F":
                print(run("dpkg-query","-W","libfido2-1","fido2-tools","usbip").decode().strip(),flush=True)
            ctap1_transport("ADMIN_ENROLL")
            enroll_virtual_key(uid)
        else:
            profile = {"provider":factor,"limit":10} if factor == "HOTP" else {"provider":factor,"period":60}
            admin("profile", profile=profile)
            registration = admin("create", user=USER, uid=uid)
            seed = registration["seed_hex"]
            if factor == "TOTP":
                last_step = int(time.time()) // 60
            admin("confirm", ticket=registration["ticket"], answer=otp(seed,last_step))
        generation = enable()
        demand(route.read_bytes() != predecessor, "gdm-password publication missing")
        if enrollment:
            user = "ficenroll"
            run("useradd", "-m", "-s", "/bin/bash", user)
            run("chpasswd", data=f"{user}:{password}\n".encode())
            enrolled_uid = pwd.getpwnam(user).pw_uid
            grant = admin("token-issue", user=user, uid=enrolled_uid, ttl=300, uses=1)
            if factor == "FIDO":
                greet(user,password)
                keys([1])
                time.sleep(2)
                demand(not session(user,require_active=False) and
                       admin("token-status",user=user,uid=enrolled_uid)["remaining"] == 1,
                       "GDM cancelled FIDO enrollment opened a session or consumed its token")
                run("systemctl", "stop", "gdm3.service")
                greet(user,password)
                submit(grant["token"])
                wait_for(lambda: session(user), "GDM did not create an enrolled FIDO session",timeout=100)
                run("systemctl", "stop", "gdm3.service")
                wait_for(lambda: not session(user,require_active=False), "enrolled GDM session did not end")
                greet(user,password)
                wait_for(lambda: session(user), "GDM did not accept the newly registered FIDO key",timeout=80)
                require_release(predecessor)
                print("GDM CTAP2 GUI_ENROLLMENT_AND_RELOGIN PASS", flush=True)
                print("FIC_STAGE10_GDM_PASS", flush=True)
                return
            marker = "FIC System MFA v2 verification: denied (registration)"
            before = gdm_records().count(marker)
            greet(user,password)
            wait_for(lambda: gdm_records().count(marker) > before,
                     "GDM did not reject an unconfirmed enrollment")
            demand(not session(user,require_active=False) and
                   admin("token-status",user=user,uid=enrolled_uid)["remaining"] == 1,
                   "GDM opened a session or consumed an unconfirmed Grant")
            print("GDM OTP GRANT PRESERVED", flush=True)
            run("systemctl", "stop", "gdm3.service")
            seed = enroll_otp_on_console(user,password,grant,"GDM")
            greet(user,password)
            submit(otp(seed,1))
            wait_for(lambda: session(user), "console-enrolled user failed GDM login", timeout=80)
            print("GDM TTY_ENROLLMENT_AND_GUI_LOGIN PASS", flush=True)
            admin("disable")
            demand(route.read_bytes() == predecessor and admin("status")["lifecycle"] == "Released",
                   "GDM enrollment release did not restore PAM predecessor")
            print("FIC_STAGE10_GDM_PASS", flush=True)
            return
        fresh_step()
        local_factor_calls = gdm_records().count("FIC System MFA v2 verification:")
        ctap1_transport("INITIAL_LOGIN")
        greet(actor,login_password)
        if mixed:
            original = wait_for(lambda: session(actor), "GDM did not create an SSSD session", timeout=80)
            sid = next(line.partition(b"=")[2].decode() for line in original.splitlines() if line.startswith(b"Id="))
            print("GDM MIXED DOMAIN SESSION PASS", flush=True)
            wait_for(lambda: state(b"(false,)"), "GNOME domain ScreenSaver is not ready")
            lock()
            submit(login_password)
            wait_for(lambda: state(b"(false,)") and session(actor) == original,
                     "GDM domain password did not unlock the original SSSD session", timeout=55)
            demand(gdm_records().count("FIC System MFA v2 verification:") == local_factor_calls,
                   "GDM domain branch called the local factor worker")
            print("GDM MIXED DOMAIN UNLOCK PASS", flush=True)

            def domain_failure(credential):
                marker = "pam_sss(gdm-password:auth): authentication failure"
                before = gdm_records().count(marker)
                submit(credential)
                wait_for(lambda: gdm_records().count(marker) > before,
                         "missing GDM SSSD denial verdict",timeout=55)
                demand(state(b"(true,)") and session(actor) == original,
                       "GDM SSSD denial changed the session lock")

            lock()
            domain_failure("wrong" + login_password)
            print("GDM MIXED WRONG_PRIMARY DENIED", flush=True)
            keys([1])
            time.sleep(2)
            keys([103])
            time.sleep(2)
            submit(login_password)
            wait_for(lambda: state(b"(false,)") and session(actor) == original,
                     "GDM domain retry did not unlock",timeout=55)
            lock()
            ldap.terminate()
            ldap.wait(timeout=10)
            domain_failure(login_password)
            print("GDM MIXED LDAP_UNAVAILABLE DENIED", flush=True)
            from runner import start_ldap
            ldap = start_ldap(ldap_dir/"slapd.conf")
            admin("disable")
            demand(route.read_bytes() == predecessor and admin("status")["lifecycle"] == "Released",
                   "GDM mixed release did not restore PAM predecessor")
            print("FIC_STAGE10_GDM_PASS", flush=True)
            return
        submit_factor(1)
        original = wait_for(session, f"GDM {factor} did not create an active graphical session", timeout=80)
        print(original.decode(), flush=True)
        print(f"GDM {factor} SESSION PASS", flush=True)
        if reboot:
            prefix = Path("/run/fic/mfa-v2-unlock-grace")
            wait_for(lambda: any(prefix.glob(f"{uid}-*")), "GDM did not record pre-reboot Grace trust")
            return checkpoint_reboot(password,seed,generation,predecessor)
        sid = next(line.partition(b"=")[2].decode() for line in original.splitlines() if line.startswith(b"Id="))
        trust = Path(f"/run/fic/mfa-v2-unlock-grace/{uid}-{sid}")
        initial_trust = trust.read_bytes() if trust.exists() else None
        if not peer_session or factor != "HOTP":
            try:
                wait_for(lambda: state(b"(false,)"), "GNOME screensaver bus is unavailable")
            except RuntimeError:
                result = screensaver("GetActive")
                print(f"GDM GetActive: exit={result.returncode} "
                      f"{(result.stdout + result.stderr).decode(errors='replace').strip()}", flush=True)
                raise
        if peer_session:
            demand(initial_trust is not None, "initial GDM trust is missing before the second login")
            account = pwd.getpwnam(USER)
            home = Path(account.pw_dir)
            dmrc = home / ".dmrc"
            dmrc.write_text("[Desktop]\nSession=xfce\n")
            os.chown(dmrc, uid, account.pw_gid)
            print("GDM/LIGHTDM SAME_UID CONFIGURE_XFCE", flush=True)
            for setting in ("SetSession", "SetXSession"):
                run("busctl", "call", "org.freedesktop.Accounts", f"/org/freedesktop/Accounts/User{uid}",
                    "org.freedesktop.Accounts.User", setting, "s", "xfce")
            print("GDM/LIGHTDM SAME_UID START_LIGHTDM", flush=True)
            start_greeter(":1")
            print("GDM/LIGHTDM SAME_UID LIGHTDM_GREETER_READY", flush=True)
            password_prompt(USER)
            before_primary = len(journal())
            enter(password)
            if factor == "HOTP":
                wait_for_log("Prompt greeter", before_primary)
                enter(otp(seed, 2))
            print("GDM/LIGHTDM SAME_UID LIGHTDM_PRIMARY_SUBMITTED", flush=True)
            peer_properties = wait_for(lambda: next((
                props for props in graphical_session_properties(USER)
                if {b"Service=lightdm", b"Class=user", b"Type=x11", b"Remote=no", b"Active=yes", b"Seat=seat0"} <=
                set(props.splitlines())), None), "missing second graphical session for the same UID")
            peer_sid = next(line.partition(b"=")[2].decode() for line in peer_properties.splitlines()
                            if line.startswith(b"Id="))
            demand(peer_sid != sid and session(require_active=False) and trust.read_bytes() == initial_trust,
                   "second login replaced the first session or its Grace trust")
            peer_trust = trust.with_name(f"{uid}-{peer_sid}")
            wait_for(peer_trust.is_file, "second session did not establish its own trust")
            peer_initial = peer_trust.read_bytes()
            print("GDM/LIGHTDM SAME_UID_TWO_SESSIONS PASS", flush=True)

            run("loginctl", "activate", sid)
            wait_for(lambda: session() == original, "could not reactivate the original GNOME session")
            wait_for(lambda: state(b"(false,)"), "GNOME screensaver bus is unavailable after reactivation")
            lock()
            login_input(password)
            submit_factor(3)
            wait_for(lambda: state(b"(false,)") and session() == original,
                     "FULL did not unlock the original same-UID session")
            first_refreshed = trust.read_bytes()
            demand(first_refreshed != initial_trust and peer_trust.read_bytes() == peer_initial,
                   "refresh of the first session changed the peer trust")
            admin("unlock-grace-period", minutes=5)
            lock()
            submit(password)
            wait_for(lambda: state(b"(false,)") and session() == original,
                     "PASSWORD did not unlock the original same-UID session")
            demand(trust.read_bytes() == first_refreshed and peer_trust.read_bytes() == peer_initial,
                   "PASSWORD changed Grace trust across the two sessions")
            run("loginctl", "activate", peer_sid)
            run("runuser", "-u", USER, "--", "env", f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus",
                "gdbus", "call", "--session", "--dest", "org.xfce.SessionManager",
                "--object-path", "/org/xfce/SessionManager", "--method", "org.xfce.Session.Manager.Logout",
                "false", "false")
            wait_for(lambda: not peer_trust.exists(), "XFCE logout did not remove the peer trust")
            demand(trust.read_bytes() == first_refreshed, "XFCE logout removed or changed the GNOME trust")
            require_release(predecessor)
            demand(peer_route.read_bytes() == peer_predecessor, "DISABLE did not restore the LightDM predecessor")
            print("GDM/LIGHTDM SAME_UID_REFRESH_AND_LOGOUT PASS", flush=True)
            print("FIC_STAGE10_GDM_PASS", flush=True)
            return
        if DESKTOP_SESSION_TYPE == b"Type=x11":
            # The dummy head waits for GDM to finish shutting down the greeter.
            time.sleep(8)
        fresh_step()
        lock()
        ctap1_transport("REAUTH")
        login_input(password)
        submit_factor(2)
        wait_for(lambda: state(b"(false,)") and session() == original,
                 f"GDM {factor} reauthentication did not unlock the original session", timeout=55)
        demand(admin("status")["generation"] == generation, "GDM reauthentication changed generation")
        print(f"GDM {factor} UNLOCK PASS", flush=True)
        if managed:
            def retry_prompt():
                keys([1])
                time.sleep(2)
                keys([103])
                time.sleep(2)

            demand(faillock_tally() == 0, "valid GDM MFA left a nonempty primary tally")
            valid = {otp(seed,index) for index in range(13)}
            wrong_code = next(f"{index:06d}" for index in range(len(valid)+1) if f"{index:06d}" not in valid)
            marker = "FIC System MFA v2 verification: denied (factor)"
            before = gdm_records().count(marker)
            lock()
            login_input(password)
            submit(wrong_code)
            wait_for(lambda: gdm_records().count(marker) > before, "GDM did not deny wrong HOTP")
            demand(state(b"(true,)") and faillock_tally() == 0, "wrong HOTP unlocked or changed the primary tally")
            retry_prompt()
            submit("wrong"+password)
            wait_for(lambda: faillock_tally() == 1, "wrong GDM primary did not increment faillock")
            demand(state(b"(true,)"), "wrong GDM primary unlocked the session")
            retry_prompt()
            login_input(password)
            submit(otp(seed,3))
            wait_for(lambda: state(b"(false,)") and session() == original,
                     "GDM managed faillock blocked a correct retry")
            demand(faillock_tally() == 0, "correct MFA did not reset the native GDM primary tally")
            print(f"GDM MANAGED FAILLOCK {managed} TALLY_AND_RETRY PASS", flush=True)
            if managed == "preauth_required":
                lock()
                for count in (1,2,3):
                    if count > 1:
                        retry_prompt()
                    submit("wrong"+password)
                    wait_for(lambda: faillock_tally() == count, "native GDM tally did not reach deny threshold")
                rejection = re.compile(r"GdmSessionWorker: authentication returned [1-9]\d*:"
                                       r"|GdmSessionWorker: authentication service had too many retries")
                count_before = len(rejection.findall(gdm_records()))
                retry_prompt()
                wait_for(lambda: len(rejection.findall(gdm_records())) > count_before,
                         "missing native GDM rejection at the faillock threshold")
                demand(state(b"(true,)") and faillock_tally() == 3,
                       "GNOME locker or the tally changed at the faillock threshold")
                run("faillock","--user",USER,"--reset")
                demand(faillock_tally() == 0, "administrative faillock reset failed")
                retry_prompt()
                login_input(password)
                submit(otp(seed,4))
                wait_for(lambda: state(b"(false,)") and session() == original,
                         "GNOME session did not unlock after administrative faillock reset")
                print("GDM MANAGED FAILLOCK LOCKOUT_AND_RESET PASS", flush=True)
        if factor in ("FIDO","U2F"):
            marker = "FIC System MFA v2 verification: denied (factor)"
            before = gdm_records().count(marker)
            run("usbip", "detach", "-p", "0")
            wait_for(lambda: not any(Path("/dev").glob("hidraw*")), "GDM virtual FIDO detach")
            lock()
            submit(password)
            wait_for(lambda: gdm_records().count(marker) > before,
                     f"GNOME did not deny unlock without {factor}", timeout=45)
            demand(state(b"(true,)") and session() == original, "GNOME unlocked without the registered device")
            print(f"GDM ABSENT_{factor} DENIED", flush=True)
            keys([1])
            time.sleep(2)
        refreshed = trust.read_bytes() if trust.exists() else None
        grace_refresh = initial_trust is not None and refreshed is not None and refreshed != initial_trust
        if grace_refresh:
            admin("unlock-grace-period", minutes=1)
            if factor in ("FIDO","U2F"):
                keys([103])
                time.sleep(2)
            else:
                lock()
            submit(password)
            wait_for(lambda: state(b"(false,)") and session() == original,
                     "GNOME Grace PASSWORD did not unlock the original session")
            demand(trust.read_bytes() == refreshed, "GNOME Grace PASSWORD refreshed trust")
            print("GDM GRACE FULL_REFRESH AND PASSWORD_NO_REFRESH PASS", flush=True)
        if factor in ("FIDO","U2F"):
            locks = Path("/etc/dconf/db/local.d/locks/00-fixture-login")
            original_locks = locks.read_bytes()
            without_smartcard_lock = original_locks.replace(
                b"/org/gnome/login-screen/enable-smartcard-authentication\n", b"")
            demand(without_smartcard_lock != original_locks, "missing GDM dconf lock fixture")
            try:
                locks.write_bytes(without_smartcard_lock)
                run("dconf", "update")
                demand(admin("status")["lifecycle"] == "RecoveryRequired", "GDM ignored dconf lock drift")
                print("GDM DCONF DRIFT DETECTED", flush=True)
            finally:
                locks.write_bytes(original_locks)
                run("dconf", "update")
            recovered = admin("status")
            demand(recovered["lifecycle"] == "Applied" and recovered["generation"] == generation,
                   "GDM dconf restoration changed activation generation")
            print("GDM DCONF RESTORATION PASS", flush=True)
        if lifecycle:
            daemon.terminate()
            daemon.wait(timeout=10)
            daemon = start_daemon()
            def same_generation():
                try:
                    status = admin("status")
                except (OSError, RuntimeError):
                    return False
                return status["lifecycle"] == "Applied" and status["generation"] == generation

            wait_for(same_generation, "GDM authority changed across daemon restart")
            run("systemctl", "stop", "gdm3.service")
            wait_for(lambda: not session(require_active=False),
                     "stopped GDM kept the previous graphical session")
            replay = "FIC System MFA v2 verification: denied (factor)"
            before = gdm_records().count(replay)
            greet(USER,password)
            submit(otp(seed,2))
            wait_for(lambda: gdm_records().count(replay) > before,
                     "GDM did not deny replay after daemon and display manager restart")
            demand(not session(require_active=False), "replayed HOTP opened a GDM session")
            run("systemctl", "stop", "gdm3.service")
            greet(USER,password)
            submit(otp(seed,3))
            fresh = wait_for(session, "fresh HOTP did not open a new GDM session",timeout=80)
            demand(fresh != original and admin("status")["generation"] == generation,
                   "GDM restart did not preserve the activation across different sessions")
            original = fresh
            sid = next(line.partition(b"=")[2].decode() for line in original.splitlines() if line.startswith(b"Id="))
            wait_for(lambda: state(b"(false,)"), "restarted GNOME ScreenSaver is not ready")
            print("GDM DAEMON_RESTART GREETER_RESTART REPLAY_AND_NEW_SESSION PASS",flush=True)
        admin("disable")
        demand(route.read_bytes() == predecessor and admin("status")["lifecycle"] == "Released",
               "GDM release did not restore PAM predecessor")
        lock()
        submit(password)
        wait_for(lambda: state(b"(false,)") and session() == original,
                 "GNOME stock password unlock after DISABLE failed")
        print("GDM RELEASE PASS", flush=True)
        demand(grace_refresh, f"GNOME FULL trust was unproven: initial={bool(initial_trust)} "
                             f"refreshed={bool(refreshed)}")
    finally:
        daemon.terminate()
        daemon.wait(timeout=10)
        if ldap and ldap.poll() is None:
            ldap.terminate()
            ldap.wait(timeout=10)
    print("FIC_STAGE10_GDM_PASS", flush=True)


def main():
    factor = Path(__file__).with_name("factor").read_text().strip()
    if MANAGER == "gdm" and factor == "GDM_BOUNDARY":
        return verify_gdm_boundary()
    if MANAGER == "gdm" and factor in ("GDM_HOTP","GDM_XORG_HOTP","GDM_TOTP"):
        return verify_gdm(factor.rsplit("_",1)[1], lifecycle=factor == "GDM_HOTP")
    if MANAGER == "gdm" and factor == "GDM_SAME_UID":
        with virtual_key("FIDO"):
            return verify_gdm("FIDO", peer_session=True)
    if MANAGER == "gdm" and factor == "GDM_SAME_UID_HOTP":
        return verify_gdm("HOTP", peer_session=True)
    if MANAGER == "gdm" and factor == "GDM_HOTP_REBOOT":
        return verify_gdm_after_reboot() if REBOOT_STATE.exists() else verify_gdm("HOTP", reboot=True)
    if MANAGER == "gdm" and factor == "GDM_HOTP_ENROLL":
        return verify_gdm("HOTP",enrollment=True)
    if MANAGER == "gdm" and factor == "GDM_FIDO_ENROLL":
        with virtual_key("FIDO"):
            return verify_gdm("FIDO",enrollment=True)
    if MANAGER == "gdm" and factor == "GDM_MIXED":
        return verify_gdm("HOTP",mixed=True)
    if MANAGER == "gdm" and factor in ("GDM_FAILLOCK_REQUIRED","GDM_FAILLOCK_REQUISITE"):
        return verify_gdm("HOTP",managed="preauth_"+factor.rsplit("_",1)[1].lower())
    if MANAGER == "gdm" and factor in ("GDM_FIDO","GDM_U2F"):
        device = factor.rsplit("_",1)[1]
        with virtual_key(device):
            return verify_gdm(device)
    if MANAGER == "xrdp" and factor in ("XRDP_BOUNDARY","XRDP_HOTP","XRDP_TOTP","XRDP_MIXED",
                                       "XRDP_MIXED_SSH","XRDP_FIDO"):
        if factor == "XRDP_FIDO":
            with virtual_key("FIDO"):
                return verify_xrdp(factor)
        return verify_xrdp(factor)
    if MANAGER == "tigervnc" and factor in ("VNC_BOUNDARY","VNC_HOTP","VNC_TOTP","VNC_FIDO"):
        if factor == "VNC_FIDO":
            with virtual_key("FIDO"):
                return verify_tigervnc_boundary(factor)
        return verify_tigervnc_boundary(factor)
    if MANAGER == "lightdm" and factor in ("TTY_FIDO", "TTY_U2F"):
        demand(PACKAGED, "TTY FIDO acceptance requires installed DEB")
        return verify_packaged_fido_tty(factor.rsplit("_", 1)[1])
    if MANAGER == "lightdm" and factor in ("LOCK_JOINT","LOCK_JOINT_VNC","LOCK_JOINT_VNC_PARTIAL"):
        return verify_joint(factor != "LOCK_JOINT",faults=factor == "LOCK_JOINT_VNC_PARTIAL")
    if MANAGER == "lightdm" and factor == "LOCK_JOINT_MIXED":
        return verify_joint(mixed=True)
    if (MANAGER,factor) in (("lightdm","LIGHTDM_MIXED"),("sddm","SDDM_MIXED")):
        return verify_mixed_dm()
    managed_locker = factor.startswith(("LOCK_XFCE_FAILLOCK_","LOCK_KDE_FAILLOCK_"))
    mixed_locker = factor in ("LOCK_XFCE_MIXED","LOCK_KDE_MIXED") or managed_locker
    lock_strategy = "preauth_" + factor.rsplit("_",1)[1].lower() if managed_locker else None
    if mixed_locker:
        if factor.startswith("LOCK_KDE_"):
            factor = "LOCK_KDE_GRACE" if managed_locker else "LOCK_KDE_HOTP"
        else:
            factor = "LOCK_GRACE" if managed_locker else "LOCK_HOTP"
    managed_dm = factor in ("LIGHTDM_FAILLOCK","SDDM_FAILLOCK")
    cancel_dm = factor == "LIGHTDM_CANCEL"
    sddm_same_uid = factor == "SDDM_SAME_UID"
    if managed_dm or cancel_dm or sddm_same_uid:
        factor = "HOTP"
    clock_check = factor == "LOCK_GRACE_CLOCK"
    suspend_check = factor == "LOCK_GRACE_SUSPEND"
    if clock_check or suspend_check:
        factor = "LOCK_GRACE"
    demand(factor in ("HOTP", "HOTP_ENROLL", "HOTP_REBOOT", "SDDM_STOP", "LOCK_HOTP", "LOCK_KDE_HOTP", "LOCK_KDE_TOTP", "LOCK_KDE_GRACE", "LOCK_KDE_FIDO",
                      "LOCK_KDE_WAYLAND_GRACE",
                      "LOCK_TOTP", "LOCK_TOTP_GRACE", "LOCK_FIDO", "LOCK_U2F", "LOCK_FIDO_GRACE", "LOCK_GRACE", "LOCK_WITHDRAW",
                      "TOTP", "FIDO", "FIDO_ENROLL", "U2F", "QR_PROBE"),
           "unsupported fixture factor")
    otp_console = factor == "HOTP_ENROLL"
    reboot = factor == "HOTP_REBOOT"
    kde = factor.startswith("LOCK_KDE_")
    unlock = kde or factor in ("LOCK_HOTP", "LOCK_TOTP", "LOCK_TOTP_GRACE", "LOCK_GRACE", "LOCK_WITHDRAW")
    grace = factor.endswith("_GRACE")
    release_in_flight = factor == "LOCK_WITHDRAW"
    if reboot and REBOOT_STATE.exists():
        return verify_after_reboot()
    if factor.startswith("LOCK_TOTP") or factor == "LOCK_KDE_TOTP":
        factor = "TOTP"
    elif otp_console or reboot or (unlock and factor != "LOCK_KDE_FIDO"):
        factor = "HOTP"
    hotp = factor == "HOTP"
    run("systemctl", "stop", f"{MANAGER}.service")
    prepare_experimental_pam()
    run("useradd", "-m", "-s", "/bin/bash", USER)
    uid = pwd.getpwnam(USER).pw_uid
    try:
        grp.getgrnam("fic")
    except KeyError:
        run("groupadd", "--system", "fic")
    password = secrets.token_hex(20)
    run("chpasswd", data=f"{USER}:{password}\n".encode())
    domain = None
    if mixed_locker:
        from runner import setup_domain

        os.environ["FIC_SSH_MIXED_PAM_SYSTEMD"] = "1"
        name, credential, ldap, _ = setup_domain(
            Path("/run/fic-stage10-unlock-ldap"), provision_ssh_key=False,
            preserve_quality=PACKAGED, combined_ssh=PACKAGED)
        domain = (name, credential, ldap)
        if kde:
            # A password-only KDE deployment can disable its separate stock
            # smartcard PAM route without removing the SSSD password provider.
            smartcard = Path("/etc/pam.d/kde-smartcard")
            with smartcard.open("x") as stream:
                stream.write("auth requisite pam_deny.so\n")
    if lock_strategy:
        prepare_managed_graphical_faillock(lock_strategy,keep_locker=True)
    if managed_dm:
        prepare_managed_graphical_faillock("preauth_requisite")
    if factor == "QR_PROBE":
        probe_qr()
        print("FIC_STAGE10_LIGHTDM_PASS", flush=True)
        return
    Path("/run/fic").mkdir(mode=0o755, exist_ok=True)
    if not PACKAGED:
        (ADMIN_ROOT / "ipc").mkdir(parents=True, mode=0o755)
    baseline = ROUTE.read_bytes()
    fingerprint_vendor = KDE_VENDOR_FINGERPRINT.read_bytes() if kde else None
    initialize_daemon()
    process = start_daemon()
    try:
        wait_for(ADMIN_SOCKET.is_socket, "admin socket")
        if factor == "SDDM_STOP":
            verify_sddm_stop(password, uid)
        elif factor == "LOCK_KDE_FIDO":
            with virtual_key("FIDO"):
                enroll_virtual_key(uid)
                enable()
                check_kde_fingerprint_blocked()
                verify_kde_unlock(password,None)
        elif factor in ("FIDO", "FIDO_ENROLL", "U2F", "LOCK_FIDO", "LOCK_U2F", "LOCK_FIDO_GRACE"):
            verify_fido(password, "U2F" if factor in ("U2F", "LOCK_U2F") else "FIDO", uid,
                        factor == "FIDO_ENROLL", factor.startswith("LOCK_"), grace)
        else:
            profile = {"provider": factor, "limit": 10} if hotp else {"provider": factor, "period": 60}
            admin("profile", profile=profile)
            registered_step = 0 if hotp else int(time.time()) // 60
            enrolled_user = USER
            if otp_console and MANAGER == "sddm":
                # ENABLE requires one confirmed registration. Keep the
                # greeter subject unregistered until the TTY flow completes.
                enrolled_user = "ficbootstrap"
                run("useradd", "-m", "-s", "/bin/bash", enrolled_user)
            enrollment = admin("create", user=enrolled_user, uid=pwd.getpwnam(enrolled_user).pw_uid)
            seed = enrollment["seed_hex"]
            admin("confirm", ticket=enrollment["ticket"], answer=otp(seed, registered_step))
            if kde:
                check_kde_fingerprint_admission(baseline)
            generation = enable()
            if grace:
                admin("unlock-grace-period", minutes=1)
            demand(ROUTE.read_bytes() != baseline, "graphical PAM publication absent")
            if MANAGER == "lightdm" and not otp_console and hotp:
                process.terminate()
                demand(process.wait(timeout=10) in (0, -signal.SIGTERM), "daemon did not stop cleanly")
                if not PACKAGED:
                    ADMIN_SOCKET.unlink(missing_ok=True)
                process = start_daemon()
                wait_for(ADMIN_SOCKET.is_socket, "admin socket after restart")
                current = admin("status")
                demand(current["lifecycle"] == "Applied" and current["generation"] == generation,
                       "daemon restart changed LightDM authority")
                print("LIGHTDM DAEMON_RESTART PASS", flush=True)
            if kde:
                check_kde_fingerprint_blocked()
                demand(b"pam_fic_unlock_v2.so" in Path("/etc/pam.d/kde").read_bytes(),
                       "KDE bridge was not published")
                verify_kde_unlock(password, seed, grace, managed=managed_locker, keep_activation=bool(domain),
                                  registered_step=None if hotp else registered_step)
            elif unlock:
                locker = Path("/etc/pam.d/xfce4-screensaver")
                demand(b"pam_fic_unlock_v2.so" in locker.read_bytes(), "XFCE bridge was not published")
                verify_xfce_unlock(password,seed,None if hotp else registered_step,
                                   grace, release_in_flight=release_in_flight,
                                   managed=managed_locker, keep_activation=bool(domain),
                                   clock_check=clock_check, suspend_check=suspend_check)
            elif otp_console:
                verify_otp_console_enrollment(password)
            elif cancel_dm:
                verify_lightdm_cancel(password,seed)
            elif sddm_same_uid:
                verify_sddm_same_uid(password, seed, uid)
            elif MANAGER == "sddm":
                verify_sddm(password, seed, factor, registered_step,managed=managed_dm)
            else:
                verify_otp(password, factor, seed, registered_step,managed=managed_dm)
            if domain:
                from runner import subject_store_snapshot

                before_domain = subject_store_snapshot()
                verify_domain_unlock = verify_kde_unlock if kde else verify_xfce_unlock
                verify_domain_unlock(domain[1],None,domain=(domain[0],domain[2]))
                demand(subject_store_snapshot() == before_domain, "domain unlock modified local MFA records")
            if reboot:
                return checkpoint_reboot(password, seed, generation, baseline)
        require_release(baseline)
        if kde:
            demand(not Path("/etc/pam.d/kde").exists(), "KDE vendor override survived release")
            demand(not KDE_FINGERPRINT.exists() and KDE_VENDOR_FINGERPRINT.read_bytes() == fingerprint_vendor,
                   "release did not restore the vendor fingerprint service")
            demand(not admin("status").get("kde_fingerprint_restricted"), "KDE restriction notice survived release")
        if MANAGER == "sddm":
            sddm_input(password)
        else:
            begin(password)
        wait_for(sddm_foreground_session if MANAGER == "sddm" else session,
                 "no password-only session after release")
        print(f"{MANAGER.upper()} RELEASE PASS", flush=True)
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        if domain and domain[2].poll() is None:
            domain[2].terminate()
            domain[2].wait(timeout=10)
    print(f"FIC_STAGE10_{MANAGER.upper()}_PASS", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
