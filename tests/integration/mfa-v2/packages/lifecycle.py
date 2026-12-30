"""Real APT/dpkg lifecycle scenarios, entered only through the guarded VM runner."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess
import tempfile
import time

import guest as vm

REPO = Path("/var/lib/fic-stage114-repo")
PACKAGE_STATE = Path("/var/lib/fic-lifecycle/status")
JOURNAL = Path("/opt/fic/db/mutation-journal.json")
WITNESS = JOURNAL.with_suffix(".json.initialized")
CONFIG = Path("/opt/fic/config")
MODE = (vm.ASSETS / "lifecycle").read_text().strip()
CURRENT = (vm.ASSETS / "current-version").read_text().strip()
PREVIOUS = ((vm.ASSETS / "previous-version").read_text().strip()
            if (vm.ASSETS / "previous-version").exists() else None)
CORE = ("fic-dick", "fic", "fic-cli", "fic-session-agent")
OPTIONS = ("-o", f"Dir::Etc::sourcelist={vm.ASSETS / 'sources.list'}", "-o", "Dir::Etc::sourceparts=-")
FOREIGN = {
    Path("/etc/pam.d/fic-test-administrator"): b"# Unrelated administrator PAM profile\nauth requisite pam_deny.so\n",
    Path("/etc/ssh/sshd_config.d/90-administrator.conf"): b"# Unrelated administrator include\n",
    Path("/etc/lightdm/lightdm.conf.d/90-administrator.conf"): b"# Unrelated administrator include\n",
}


def package_command(*command, fails_with=None):
    print("DEB 11.6 package command " + " ".join(command), flush=True)
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=190)
    print(result.stdout, end="", flush=True)
    if fails_with is None:
        assert result.returncode == 0, (command[0], result.returncode)
    else:
        assert result.returncode != 0 and fails_with.casefold() in result.stdout.casefold(), (
            command[0], fails_with, result.returncode)


def archive(package, version):
    return str(next(REPO.glob(f"{package}_{version}_*.deb")))


def install(version):
    package_command("apt-get", *OPTIONS, "-y", "--no-install-recommends", "install",
                    *(f"{package}={version}" for package in CORE))
    installed(version)


def installed(version):
    assert PACKAGE_STATE.read_text().strip() == "INSTALLED"
    for package in CORE:
        output = vm.run("dpkg-query", "-W", "-f", "${db:Status-Status} ${Version}",
                        package, capture_output=True).stdout.decode()
        assert output == f"installed {version}", (package, output)
    assert not vm.run("dpkg", "--audit", capture_output=True).stdout
    vm.run("systemctl", "is-active", "--quiet", "fic.service")


def snapshot(paths):
    return {str(path): path.read_bytes() for path in paths if path.is_file()}


def require_preserved(before):
    after = snapshot(map(Path, before))
    assert after == before, sorted(path for path, data in before.items() if after.get(path) != data)


def persistent():
    return snapshot([*CONFIG.glob("*.conf"), JOURNAL, WITNESS,
                     *vm.PRODUCT_STATE.iterdir(), *vm.RECORDS.iterdir(), *vm.RECEIPTS.iterdir()])


def pam_state():
    return snapshot([*Path("/etc/pam.d").iterdir(), Path("/etc/ssh/sshd_config"),
                     *Path("/etc/ssh/sshd_config.d").iterdir(),
                     *Path("/etc/lightdm/lightdm.conf.d").iterdir()])


def account():
    password = vm.password_candidate()
    vm.run("systemctl", "stop", "lightdm.service", "serial-getty@ttyS1.service", "serial-getty@ttyS2.service")
    vm.run("ssh-keygen", "-A")
    vm.run("systemctl", "start", "ssh.service")
    vm.run("useradd", "-m", "-s", "/bin/bash", vm.USER)
    vm.run("chpasswd", input=f"{vm.USER}:{password}\n".encode())
    subject = pwd.getpwnam(vm.USER)
    home = Path(subject.pw_dir)
    (home / ".bash_profile").write_text(
        'if [ "$(tty)" = /dev/ttyS1 ]; then\n'
        '    printf "FIC_PACKAGE_SESSION=%s:%s\\n" "$(id -u)" "$(tty)"\n'
        '    IFS= read -r ack && [ "$ack" = fic-tty-done ]\n'
        '    exit $?\n'
        'fi\n'
        '. "$HOME/.profile"\n')
    os.chown(home / ".bash_profile", subject.pw_uid, subject.pw_gid)
    vm.run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(vm.ASSETS / "id"))
    folder = home / ".ssh"
    folder.mkdir(mode=0o700)
    key = folder / "authorized_keys"
    key.write_bytes((vm.ASSETS / "id.pub").read_bytes())
    for path in (folder, key):
        os.chown(path, subject.pw_uid, subject.pw_gid)
    vm.configure_display()
    for path, data in FOREIGN.items():
        path.write_bytes(data)
    return password


def enroll(user=vm.USER):
    vm.request("set_policy_value", module="GLOBAL", policy="lang", value="en")
    profile = {"provider": vm.PROVIDER, "limit": 10}
    if vm.PROVIDER == "TOTP":
        profile["period"] = 60
    vm.admin("profile", profile=profile)
    enrollment = vm.admin("create", user=user, uid=pwd.getpwnam(user).pw_uid)
    seed = enrollment["seed_hex"]
    initial = int(time.time()) // 60 if vm.PROVIDER == "TOTP" else 0
    vm.admin("confirm", ticket=enrollment["ticket"], answer=vm.otp(seed, initial))
    assert any(entry["user"] == user and entry["state"] == "Confirmed" for entry in vm.admin("list")["entries"])
    return seed, initial


def factor(seed, previous):
    if vm.PROVIDER == "TOTP":
        vm.await_state(lambda: int(time.time()) // 60 > previous, "fresh lifecycle TOTP step", timeout=65)
        counter = int(time.time()) // 60
    else:
        counter = previous + 1
    return vm.otp(seed, counter), counter


def release():
    vm.await_ssh_runtime_cleanup()
    vm.cli("disable")
    assert vm.admin("status")["lifecycle"] == "Released"


def stock_sessions(password, graphic=False):
    vm.login_tty(password, acknowledge=True)
    vm.ssh_session(password, None)
    if graphic:
        vm.unlock_xfce({"password": password}, before_enable=True, session_only=True)
        vm.run("systemctl", "stop", "lightdm.service")
        vm.await_ssh_runtime_cleanup()
    print("DEB 11.6 stock TTY, SSH and requested display sessions PASS", flush=True)


def remove(*, purge=False):
    package_command("apt-get", *OPTIONS, "-y", "purge" if purge else "remove", "fic-dick")
    assert PACKAGE_STATE.read_text().strip() == "REMOVED"
    assert not Path("/opt/fic/bin/fic").exists()
    for path in Path("/etc/pam.d").iterdir():
        assert b"pam_fic_" not in path.read_bytes(), path
    ssh = vm.run("sshd", "-T", capture_output=True).stdout
    assert b"pamservicename sshd\n" in ssh
    assert snapshot(FOREIGN) == {str(path): data for path, data in FOREIGN.items()}


def purge_case(password):
    enroll()
    vm.cli("enable")
    release()
    before_remove = snapshot([*vm.RECORDS.iterdir(), *vm.RECEIPTS.iterdir(), *CONFIG.glob("*.conf"),
                              WITNESS])
    remove()
    require_preserved(before_remove)
    assert JOURNAL.is_file() and WITNESS.is_file()
    stock_sessions(password, graphic=True)
    install(CURRENT)
    assert vm.admin("list")["entries"][0]["state"] == "Confirmed"
    foreign = vm.RECORDS / "65000"
    foreign.write_bytes(b"Administrator data without an FIC receipt\n")
    foreign.chmod(0o600)
    remove(purge=True)
    assert not CONFIG.exists() and not JOURNAL.exists() and not vm.PRODUCT_STATE.exists()
    assert foreign.read_bytes() == b"Administrator data without an FIC receipt\n"
    foreign.unlink()
    assert not any(directory.is_dir() and list(directory.iterdir()) for directory in (vm.RECORDS, vm.RECEIPTS)), (
        "PURGE retained v2 registration objects or receipts")
    stock_sessions(password)
    install(CURRENT)
    assert vm.admin("status")["lifecycle"] == "Released" and not vm.admin("list")["entries"]


def matrix(password):
    seed = None
    code = None
    counter = 0
    state = vm.admin("status")
    baseline = pam_state()
    if MODE != "empty":
        seed, counter = enroll()
        if MODE in ("active", "disabled"):
            vm.await_ssh_runtime_cleanup()
            vm.cli("enable")
            state = vm.admin("status")
            code, counter = factor(seed, counter)
            vm.login_tty(password, code, acknowledge=True)
            vm.ssh_session(password, code, key=True, denied=True)
            if MODE == "disabled":
                release()
    before = persistent()
    status = vm.admin("status")
    if MODE == "active":
        vm.await_ssh_runtime_cleanup()
        for version in (PREVIOUS, CURRENT):
            package_command("dpkg", "--unpack", archive("fic", version), fails_with="release")
            installed(PREVIOUS)
            assert persistent() == before
        package_command("dpkg", "--remove", "fic", fails_with="dependency problems")
        package_command("apt-get", *OPTIONS, "-y", "remove", "fic-dick", fails_with="release")
        # APT can remove reverse dependencies before the main prerm refuses.
        # Reinstall the client packages alone while FIC remains Applied.
        main = vm.run("dpkg-query", "-W", "-f", "${Version}", "fic", capture_output=True)
        assert main.stdout.decode() == PREVIOUS
        assert PACKAGE_STATE.read_text().strip() == "INSTALLED"
        require_preserved(before)
        install(PREVIOUS)
        assert persistent() == before and vm.admin("status")["generation"] == state["generation"]
        vm.ssh_session(password, code, key=True, denied=True)
        code, counter = factor(seed, counter)
        vm.ssh_session(password, code, key=True)
        release()
        assert pam_state() == baseline
        return
    package_command("dpkg", "-i", archive("fic", PREVIOUS))
    installed(PREVIOUS)
    assert persistent() == before
    install(CURRENT)
    assert persistent() == before
    after = vm.admin("status")
    assert after["generation"] == status["generation"] and after["profile"] == status["profile"]
    assert after["lifecycle"] == "Released"
    stock_sessions(password, graphic=MODE == "disabled")
    if seed:
        vm.await_ssh_runtime_cleanup()
        vm.cli("enable")
        if code and vm.PROVIDER == "HOTP":
            vm.login_tty(password, code, denied=True)
        code, counter = factor(seed, counter)
        vm.login_tty(password, code, acknowledge=True)
        release()


def checkpoint(phase, **data):
    descriptor = os.open(vm.STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(dict(data, phase=phase, boot=vm.BOOT_ID.read_text()), stream)
        stream.flush()
        os.fsync(stream.fileno())
    vm.run("sync")
    return 42


def check_fence(expected):
    assert PACKAGE_STATE.read_text().strip() == expected
    if expected == "INSTALLING":
        result = subprocess.run(["systemctl", "start", "fic.service"], capture_output=True, timeout=20)
        assert result.returncode != 0
        assert not Path(vm.backend.SOCKET).exists()
    elif expected == "UNINSTALLING":
        vm.run("systemctl", "start", "fic.service")
        assert vm.request("status")["lifecycle_state"] == expected
        refused = vm.request("apply_all", expected=False)
        assert refused["error_code"] == "UNINSTALL_IN_PROGRESS"


def record_hashes():
    return {path: hashlib.sha256(data).hexdigest() for path, data in
            snapshot([*vm.RECORDS.glob("*"), *vm.RECEIPTS.glob("*")]).items()}


def install_interrupted():
    if not vm.STATE.exists():
        password = account()
        dependencies = set()
        for package in CORE:
            output = vm.run("dpkg-deb", "-f", archive(package, CURRENT), "Depends", capture_output=True)
            for dependency in output.stdout.decode().split(","):
                clause = dependency.strip()
                if clause and clause.split()[0] not in CORE:
                    dependencies.add(clause)
        package_command("apt-get", *OPTIONS, "-y", "--no-install-recommends", "satisfy", *sorted(dependencies))
        package_command("dpkg", "--unpack", *(archive(package, CURRENT) for package in CORE))
        check_fence("INSTALLING")
        return checkpoint("install", password=password)
    state = json.loads(vm.STATE.read_text())
    assert state["boot"] != vm.BOOT_ID.read_text()
    check_fence("INSTALLING")
    stock_sessions(state["password"])

    def start_limit_hit():
        result = vm.run("journalctl", "-b", "-u", "fic.service", "--no-pager", "-o", "cat",
                        capture_output=True)
        return b"Start request repeated too quickly." in result.stdout

    vm.await_state(start_limit_hit, "INSTALLING restart policy did not reach systemd start-limit", timeout=25)
    print("DEB 11.6 interrupted INSTALL reached systemd start-limit", flush=True)
    package_command("dpkg", "--configure", "-a")
    installed(CURRENT)
    assert vm.admin("status")["lifecycle"] == "Released" and not vm.admin("list")["entries"]
    stock_sessions(state["password"])
    print("DEB 11.6 interrupted INSTALL recovered PASS", flush=True)
    return 0


def interrupt():
    if not vm.STATE.exists():
        password = account()
        install(PREVIOUS)
        enroll()
        records = record_hashes()
        package_command("dpkg", "--unpack", *(archive(package, CURRENT) for package in CORE))
        check_fence("INSTALLING")
        assert record_hashes() == records
        return checkpoint("upgrade", password=password, records=records)
    state = json.loads(vm.STATE.read_text())
    assert state["boot"] != vm.BOOT_ID.read_text()
    password = state["password"]
    phase = state["phase"]
    if phase == "upgrade":
        check_fence("INSTALLING")
        package_command("dpkg", "--configure", "-a")
        installed(CURRENT)
        assert record_hashes() == state["records"]
        assert vm.admin("status")["lifecycle"] == "Released"
        stock_sessions(password)
        print("DEB 11.6 interrupted UPGRADE recovered PASS", flush=True)
        dropin = Path("/etc/systemd/system/fic.service.d/61-fixture-detach.conf")
        dropin.parent.mkdir(exist_ok=True)
        dropin.write_text("[Service]\nExecStopPost=/usr/bin/mkdir -p /var/lib/pam/auth.new\n")
        vm.run("systemctl", "daemon-reload")
        package_command("apt-get", *OPTIONS, "-y", "remove", "fic-dick", fails_with="error")
        assert PACKAGE_STATE.read_text().strip() == "UNINSTALLING"
        assert Path("/opt/fic/bin/fic").is_file()
        assert record_hashes() == state["records"]
        check_fence("UNINSTALLING")
        stock_sessions(password)
        return checkpoint("remove", password=password, records=state["records"])
    if phase == "remove":
        check_fence("UNINSTALLING")
        vm.run("systemctl", "stop", "fic.service")
        Path("/etc/systemd/system/fic.service.d/61-fixture-detach.conf").unlink()
        Path("/var/lib/pam/auth.new").rmdir()
        vm.run("systemctl", "daemon-reload")
        check_fence("UNINSTALLING")
        remove()
        assert record_hashes() == state["records"]
        stock_sessions(password)
        print("DEB 11.6 interrupted REMOVE recovered PASS", flush=True)
        return block_late_purge(password, state["records"])
    return finish_late_purge(state)


def block_late_purge(password, records):
    with Path("/run/fic/daemon.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        package_command("dpkg", "--purge", "fic", fails_with="holds daemon.lock")
        assert record_hashes() == records
        assert JOURNAL.is_file() and WITNESS.is_file()
    return checkpoint("purge", password=password, records=records)


def finish_late_purge(state):
    phase = state["phase"]
    assert phase == "purge"
    assert state["boot"] != vm.BOOT_ID.read_text()
    assert PACKAGE_STATE.read_text().strip() == "REMOVED"
    assert record_hashes() == state["records"]
    package_command("dpkg", "--purge", "fic")
    assert not JOURNAL.exists() and not WITNESS.exists() and not CONFIG.exists()
    assert not record_hashes()
    stock_sessions(state["password"])
    print("DEB 11.6 interrupted PURGE recovered PASS", flush=True)
    return 0


def purge_interrupted():
    if vm.STATE.exists():
        return finish_late_purge(json.loads(vm.STATE.read_text()))
    password = account()
    install(CURRENT)
    enroll()
    records = record_hashes()
    remove()
    return block_late_purge(password, records)


def purge_partial():
    if vm.STATE.exists():
        state = json.loads(vm.STATE.read_text())
        assert state["phase"] == "partial-purge" and state["boot"] != vm.BOOT_ID.read_text()
        assert PACKAGE_STATE.read_text().strip() == "REMOVED"
        assert record_hashes() == state["partial"]
        vm.run("chattr", "-i", vm.RECEIPTS / state["uid"])
        package_command("dpkg", "--purge", "fic")
        remaining = record_hashes()
        assert str(vm.RECEIPTS / "64999") not in remaining, "PURGE retained a valid 243-byte FICR1 receipt"
        assert remaining == state["foreign"]
        assert not any(path.exists() for path in (JOURNAL, WITNESS, CONFIG))
        require_preserved({str(path): data for path, data in FOREIGN.items()})
        stock_sessions(state["password"])
        print("DEB 11.6 partial PURGE resumed and removed the 243-byte receipt PASS", flush=True)
        return 0

    password = account()
    install(CURRENT)
    enroll()
    second = "fic-purge-second"
    vm.run("useradd", "-M", second)
    enroll(second)
    uid = str(pwd.getpwnam(vm.USER).pw_uid)
    assert uid < str(pwd.getpwnam(second).pw_uid) < "64999"
    assert len(record_hashes()) == 4
    remove()

    # Represent the maximum valid receipt left by an earlier object deletion.
    # Real ext4 inodes in this VM do not reach 20 decimal digits.
    body = f"FICR1\n{2**64 - 1}:{'a' * 64}\n{2**64 - 2}:{'b' * 64}\n".encode()
    maximum = hashlib.sha256(body).hexdigest().encode() + b"\n" + body
    assert len(maximum) == 65 + 6 + 2 * (20 + 1 + 64 + 1) == 243
    extreme = vm.RECEIPTS / "64999"
    extreme.write_bytes(maximum)
    extreme.chmod(0o600)
    malformed = vm.RECEIPTS / "65001"
    padded = body.replace(b"FICR1\n", b"FICR1\n\0", 1)
    malformed.write_bytes(hashlib.sha256(padded).hexdigest().encode() + b"\n" + padded)
    malformed.chmod(0o600)
    foreign = vm.RECORDS / "65000"
    foreign.write_bytes(b"Unowned administrator data\n")
    foreign.chmod(0o600)
    before = record_hashes()
    receipt = vm.RECEIPTS / uid
    vm.run("chattr", "+i", receipt)
    package_command("dpkg", "--purge", "fic", fails_with="Operation not permitted")
    # Native postrm has removed the first real object and hit a filesystem
    # refusal on its receipt. The second real pair has not been visited yet.
    del before[str(vm.RECORDS / uid)]
    assert record_hashes() == before
    assert JOURNAL.is_file() and WITNESS.is_file()
    print("DEB 11.6 partial PURGE stopped after deleting the first object PASS", flush=True)
    return checkpoint("partial-purge", password=password, uid=uid, partial=before,
                      foreign={str(path): before[str(path)] for path in (foreign, malformed)})


def provision():
    if not vm.STATE.exists():
        password = account()
        vm.RECORDS.mkdir(mode=0o755)
        package_command("apt-get", *OPTIONS, "-y", "--no-install-recommends", "install",
                        *(f"{package}={CURRENT}" for package in CORE), fails_with="error")
        assert vm.PRODUCT_STATE.is_dir()
        assert not (vm.PRODUCT_STATE / "desired").exists()
        assert not Path(vm.backend.SOCKET).exists()
        stock_sessions(password)
        vm.RECORDS.rmdir()
        return checkpoint("provision", password=password)
    state = json.loads(vm.STATE.read_text())
    assert state["boot"] != vm.BOOT_ID.read_text()
    vm.await_state(lambda: Path(vm.backend.SOCKET).is_socket(),
                   "FIC did not recover the partial provisioning on boot", timeout=65)
    package_command("dpkg", "--configure", "-a")
    installed(CURRENT)
    assert vm.admin("status")["lifecycle"] == "Released"
    assert not vm.admin("list")["entries"]
    stock_sessions(state["password"])
    enrolment = enroll()
    assert enrolment[0] and vm.admin("list")["entries"][0]["state"] == "Confirmed"
    before = persistent()
    vm.run("systemctl", "restart", "fic.service")
    require_preserved(before)
    assert vm.admin("status")["lifecycle"] == "Released"
    return 0


def provision_partial():
    password = account()
    install(CURRENT)
    root = vm.PRODUCT_STATE
    rp, profile, desired = (root / name for name in ("rp", "profile", "desired"))
    initial = snapshot((rp, profile, desired))
    assert initial[str(desired)] == b"DISABLE" and not record_hashes()

    def start_released():
        vm.run("systemctl", "start", "fic.service")
        assert vm.admin("status")["lifecycle"] == "Released"

    def expect_start_refusal(reason):
        result = subprocess.run(["systemctl", "start", "fic.service"], capture_output=True, timeout=60)
        assert result.returncode != 0
        vm.run("systemctl", "stop", "fic.service")
        journal = vm.run("journalctl", "-b", "-u", "fic.service", "--no-pager", "-o", "cat",
                         capture_output=True).stdout
        assert f"MFA backend initialization failed: {reason}".encode() in journal
        vm.run("systemctl", "reset-failed", "fic.service")

    for name, preserve_profile in (("RP", False), ("RP_AND_PROFILE", True)):
        vm.run("systemctl", "stop", "fic.service")
        preserved = (rp, profile) if preserve_profile else (rp,)
        inode = {path: path.stat().st_ino for path in preserved}
        desired.unlink()
        if not preserve_profile:
            profile.unlink()
        start_released()
        require_preserved(initial)
        assert all(path.stat().st_ino == number for path, number in inode.items())
        assert not record_hashes()
        print(f"DEB 11.6 provisioning resumed from {name} PASS", flush=True)

    vm.run("systemctl", "stop", "fic.service")
    desired.unlink()
    invalid = b"Fixture profile without a valid RP binding\n"
    profile.write_bytes(invalid)
    expect_start_refusal("ProvisioningProfile")
    assert profile.read_bytes() == invalid and not desired.exists()
    require_preserved({str(rp): initial[str(rp)]})
    profile.write_bytes(initial[str(profile)])
    start_released()
    print("DEB 11.6 provisioning preserved and rejected an invalid published profile PASS", flush=True)

    # A protected runtime directory with an unpublished AtomicFileWriter
    # temporary file represents interruption before publishing store.lock.
    vm.run("systemctl", "stop", "fic.service")
    with tempfile.TemporaryDirectory(dir=vm.RUNTIME.parent) as staging:
        vm.RUNTIME.rename(Path(staging) / "original-runtime")
        vm.RUNTIME.mkdir(mode=0o700)
        pending = vm.RUNTIME / ".store.lock.tmp.FIC116"
        pending.touch(mode=0o600)
        start_released()
        vm.protected(vm.RUNTIME / "store.lock", 0o600)
        assert pending.is_file()
    require_preserved(initial)
    print("DEB 11.6 provisioning resumed unfinished runtime lock PASS", flush=True)

    vm.run("systemctl", "stop", "fic.service")
    with tempfile.TemporaryDirectory(dir=vm.RUNTIME.parent) as staging:
        original = Path(staging) / "original-runtime"
        vm.RUNTIME.rename(original)
        vm.RUNTIME.mkdir(mode=0o700)
        foreign = vm.RUNTIME / "unrelated"
        foreign.touch(mode=0o600)
        expect_start_refusal("StoreLock")
        assert list(vm.RUNTIME.iterdir()) == [foreign]
        foreign.unlink()
        vm.RUNTIME.rmdir()
        original.rename(vm.RUNTIME)
    start_released()
    print("DEB 11.6 provisioning rejected a noninitial runtime directory PASS", flush=True)

    enroll()
    registered = record_hashes()
    assert len(registered) == 2
    vm.run("systemctl", "stop", "fic.service")
    before = snapshot((rp, profile, desired))
    desired.unlink()
    vm.run("systemctl", "start", "fic.service")
    assert not desired.exists() and record_hashes() == registered
    require_preserved({key: value for key, value in before.items() if key != str(desired)})
    vm.run("systemctl", "stop", "fic.service")
    desired.write_bytes(before[str(desired)])
    desired.chmod(0o600)
    start_released()
    assert record_hashes() == registered
    stock_sessions(password)
    print("DEB 11.6 provisioning did not reinitialize an existing registration store PASS", flush=True)


def v1(password):
    before = pam_state()
    package_command("dpkg", "--unpack", archive("fic", CURRENT), fails_with="previous MFA v1 package")
    installed_version = vm.run("dpkg-query", "-W", "-f", "${Version}", "fic", capture_output=True)
    assert installed_version.stdout.decode() == PREVIOUS
    assert pam_state() == before
    # dpkg may call the outgoing prerm first. The package's own reinstall
    # completes a retained INSTALLING fence without migrating v1 data.
    package_command("dpkg", "-i", archive("fic", PREVIOUS))
    installed(PREVIOUS)
    stock_sessions(password)
    remove()
    install(CURRENT)
    assert vm.admin("status")["lifecycle"] == "Released" and not vm.admin("list")["entries"]
    stock_sessions(password)


def fido():
    for module in ("vhci_hcd", "hid_generic", "usbhid"):
        vm.run("modprobe", module)
    assert not list(Path("/dev").glob("hidraw*"))
    emulator = subprocess.Popen([str(vm.ASSETS / "virtual-fido"), "/run/fic-116-fido-vault", "y"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        def ready():
            assert emulator.poll() is None
            try:
                with socket.create_connection(("127.0.0.1", 3240), timeout=1):
                    return True
            except ConnectionRefusedError:
                return False

        vm.await_state(ready, "FIDO emulator listener")
        vm.run("usbip", "attach", "-r", "127.0.0.1", "-b", "2-2")
        vm.await_state(lambda: list(Path("/dev").glob("hidraw*")), "FIDO emulator HID")
        vm.run("udevadm", "settle", "--timeout=10")
        vm.admin("profile", profile={"provider": "FIDO"})
        ticket = vm.admin("create", user=vm.USER, uid=pwd.getpwnam(vm.USER).pw_uid)["ticket"]
        vm.await_state(lambda: vm.admin("poll", ticket=ticket)["state"] == "Pending", "FIDO registration begin")
        vm.admin("confirm", ticket=ticket)
        vm.await_state(lambda: vm.admin("poll", ticket=ticket)["state"] == "Confirmed", "FIDO registration confirmation")
    finally:
        emulator.terminate()
        emulator.wait(timeout=10)
    entries = vm.admin("list")["entries"]
    records = record_hashes()
    assert len(entries) == 1 and len(entries[0]["keys"]) == 1 and len(records) == 2
    install(CURRENT)
    package_command("dpkg", "-i", archive("fic", CURRENT))
    installed(CURRENT)
    assert vm.admin("list")["entries"] == entries and record_hashes() == records
    remove()
    assert record_hashes() == records
    install(CURRENT)
    assert vm.admin("list")["entries"] == entries and record_hashes() == records


def main():
    package_command("apt-get", *OPTIONS, "update")
    recovery = {"install-interrupt": install_interrupted, "interrupt": interrupt,
                "purge-interrupt": purge_interrupted, "purge-partial": purge_partial,
                "provision": provision, "provision-partial": provision_partial}
    if MODE in recovery:
        result = recovery[MODE]()
        if result:
            return result
    else:
        password = account()
        install(PREVIOUS or CURRENT)
        if MODE == "purge":
            purge_case(password)
        elif MODE == "v1":
            v1(password)
        elif MODE == "fido":
            fido()
        else:
            matrix(password)
    print(f"DEB 11.6 {MODE} PASS", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
