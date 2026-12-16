"""Exercise real privilege operations after experimental System publication."""
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

import enrollment as test
import vm
from vm import require


def register(guest, name, uid):
    row = guest.admin("create", user=name, uid=uid)
    seed = row["seed_hex"]
    guest.admin("confirm", ticket=row["ticket"], answer=guest.code(seed, 0))
    return seed


def wrong_code(guest, seed):
    valid = {guest.code(seed, n) for n in range(100)}
    return next(f"{n:06d}" for n in range(101) if f"{n:06d}" not in valid)


def operation(guest, route, expected, *, caller="bob", password=False, otp=None, fido=False):
    start = time.monotonic()
    guest.pending = b""
    guest.call("privilege", route=route, caller=caller)
    transcript = b""
    if password:
        try:
            transcript, _ = guest.expect_one(b"Password:", f"password for {caller}:".encode())
        except TimeoutError:
            markers = (b"error getting authority", b"not authorized", b"no authentication agent",
                       b"authentication is needed", b"authenticating as", b"choose identity",
                       b"permission denied", b"password")
            observed = [marker.decode() for marker in markers if marker in guest.pending.lower()]
            if route == "polkit":
                print(next((line.decode(errors="replace") for line in guest.pending.splitlines()
                            if line.startswith(b"Error getting authority:")), ""), file=sys.stderr)
            raise RuntimeError(f"{route} did not reach the password prompt. Markers {observed}") from None
        test.send(guest, vm.password)
    if otp is not None:
        transcript += guest.expect(b"Verification code:")
        test.send(guest, otp)
    if fido:
        transcript += guest.expect(b"Touch your registered security key.")
    status = guest.call("login-result")
    if status["exit"] == 0 and expected is not None and route not in {"sudo-cache", "sudo-nopasswd"}:
        transcript += guest.expect(f"FIC_OP uid={expected}\r\n".encode())
    output = transcript + test.drain(guest)
    require(test.TOKEN not in output and test.KEY not in output, route + " exposed enrollment")
    if expected is None:
        require(status["exit"] != 0 and b"FIC_OP" not in output, route + " authorized an operation")
    elif route == "sudo-nopasswd":
        require(status["exit"] == 0 and b"0" in output.splitlines() and
                b"password for" not in output.lower(), "NOPASSWD operation failed")
    elif route == "sudo-cache":
        require(status["exit"] == 0 and output.count(b"FIC_OP uid=0") == 2 and
                b"password for" not in output.lower(), "sudo's timestamp did not survive within the tty session")
    else:
        require(status["exit"] == 0,
                f"{route} did not execute as expected (exit {status['exit']})")
    print(f"{route} uid={expected} PASS wall_ms={round(1000*(time.monotonic()-start))}", flush=True)


def run(directory, disk, polkit=False):
    with vm.boot(directory, disk, enrollment=True) as guest:
        guest.call("privilege-setup", hash=vm.password_hash)
        if polkit:
            guest.call("polkit-setup")
        alice = guest.enroll("HOTP")
        root = register(guest, "root", 0)
        baseline = guest.call("login-digest")
        guest.call("privilege-drift", enable=True, incompatible=True)
        guest.admin("enable", ok=False)
        require(vm.status(guest, "Released") == 0 and guest.call("login-digest") == baseline,
                "incompatible preflight published a PAM object")
        guest.call("privilege-drift", enable=False)
        guest.call("privilege-rename-fault", enable=True)
        guest.admin("enable", ok=False)
        prepared = vm.status(guest, "Partial")
        guest.call("privilege-rename-fault", enable=False)
        try:
            guest.admin("enable")
        except RuntimeError:
            for line in guest.console.read_text(errors="replace").splitlines():
                if "FIC System MFA v2 preflight" in line:
                    print(line, file=sys.stderr)
            raise
        generation = vm.status(guest, "Applied")
        require(prepared == generation and generation > 0, "partial publication replaced generation")
        print(f"partial publication retry PASS generation={generation}", flush=True)
        operation(guest, "sudo", None, password=True)
        grant = test.issue(guest)
        operation(guest, "sudo", None, password=True)
        operation(guest, "su-bob", None, password=True)
        test.unused(guest, 3)
        guest.admin("token-revoke", grant=grant["grant"], **test.BOB)
        bob = register(guest, "bob", 1002)
        operation(guest, "sudo", 0, password=True, otp=guest.code(bob, 1))
        operation(guest, "su-bob", None, password=True, otp=guest.code(bob, 1))
        operation(guest, "sudo-i", 0, password=True, otp=guest.code(bob, 2))
        operation(guest, "sudo-alice", 1001, password=True, otp=guest.code(bob, 3))
        operation(guest, "sudo", None, password=True, otp=wrong_code(guest, bob))
        operation(guest, "sudo-alice", 1001, caller="root")
        operation(guest, "sudo-nopasswd", 0)
        operation(guest, "sudo-cache", 0, password=True, otp=guest.code(bob, 4))
        operation(guest, "su", 0, password=True, otp=guest.code(root, 1))
        operation(guest, "su-alice", 1001, password=True, otp=guest.code(alice, 1))
        operation(guest, "su-l", 0, password=True, otp=guest.code(root, 2))
        operation(guest, "su-bob", 1002, caller="root")
        operation(guest, "su", None, password=True, otp=wrong_code(guest, root))
        if polkit:
            operation(guest, "polkit", 0, password=True, otp=guest.code(alice, 2))
            operation(guest, "polkit", None, password=True, otp=guest.code(alice, 2))
            operation(guest, "polkit", None, password=True, otp=wrong_code(guest, alice))
            guest.remove()
            guest.admin("token-issue", user="alice", uid=1001)
            operation(guest,"polkit",None,password=True)
            require(guest.admin("token-status", user="alice", uid=1001)["remaining"] == 3,
                    "polkit consumed Grant")
        guest.admin("enable")
        require(vm.status(guest, "Applied") == generation, "reapply changed generation")
        guest.call("restart")
        require(vm.status(guest, "Applied") == generation, "daemon restart changed generation")
        foreign = guest.call("privilege-drift", enable=True)
        guest.admin("disable", ok=False)
        vm.status(guest, "Releasing")
        require(guest.call("privilege-drift-digest") == foreign, "release changed foreign sudo-i bytes")
        guest.call("privilege-drift", enable=False)
        guest.admin("disable")
        vm.status(guest, "Released")
        require(guest.call("login-digest") == baseline, "release did not restore login")
        operation(guest, "sudo", 0, password=True)
        operation(guest, "su", 0, password=True)
        if polkit:
            operation(guest, "polkit", 0, password=True)
        print("sudo, sudo-i, su, su-l: native identity, denial, rootok, "
              "NOPASSWD, Grant isolation, cross-route replay, reapply and release PASS", flush=True)


def run_fido(directory, disk, kind, polkit):
    with vm.boot(directory,disk,enrollment=True) as guest:
        guest.call("privilege-setup", hash=vm.password_hash)
        if polkit:
            guest.call("polkit-setup")
        guest.call("attach", kind=kind)
        guest.enroll("FIDO")
        guest.admin("enable")
        operation(guest, "sudo", 0, caller="alice", password=True, fido=True)
        operation(guest, "sudo-i", 0, caller="alice", password=True, fido=True)
        operation(guest, "su-alice", 1001, password=True, fido=True)
        operation(guest, "su-l-alice", 1001, password=True, fido=True)
        if polkit:
            operation(guest,"polkit",0,password=True,fido=True)
        guest.call("detach")
        operation(guest, "sudo", None, caller="alice", password=True, fido=True)
        guest.admin("disable")
        vm.status(guest,"Released")
        print(f"{kind}: native privilege FIDO and release without device PASS",flush=True)


def run_polkit(directory, disk):
    with vm.boot(directory,disk,enrollment=True) as guest:
        guest.call("privilege-setup", hash=vm.password_hash)
        guest.call("polkit-setup")
        alice = guest.enroll("HOTP")
        guest.admin("enable")
        operation(guest,"polkit",0,password=True,otp=guest.code(alice,1))
        operation(guest,"polkit",None,password=True,otp=guest.code(alice,1))
        guest.admin("disable")
        vm.status(guest, "Released")
        operation(guest,"polkit",0,password=True)


if __name__ == "__main__":
    vm.make_credentials()
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="fic83-privilege-") as temp:
        directory = Path(temp)
        disk = directory / "root.ext4"
        with disk.open("wb") as image:
            image.truncate(96*1024*1024)
        sp.run(["mkfs.ext4", "-q", "-F", str(disk)], check=True)
        kind = next((flag for flag in sys.argv[1:] if flag in {"dual", "legacy"}), None)
        if "--polkit-only" in sys.argv:
            run_polkit(directory, disk)
        elif kind:
            run_fido(directory, disk, kind, "--polkit" in sys.argv)
        else:
            run(directory, disk, "--polkit" in sys.argv)
