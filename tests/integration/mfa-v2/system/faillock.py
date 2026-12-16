"""Native faillock accounting through System MFA and util-linux login."""
from pathlib import Path
import subprocess
import sys
import tempfile

import enrollment as test
import managed
import vm
from vm import require


def count(guest, user, expected):
    require(guest.call("tally", user=user)["count"] == expected,
            f"unexpected password tally for {user}, expected {expected}")


def prepare(guest, strategy, use_managed):
    if use_managed:
        managed.apply(guest,"managed-pam-setup")
        writer_names = {"preauth-required":"preauth_required","notify":"preauth_requisite","authsucc":"authsucc"}
        managed.apply(guest,"managed-lockout",strategy=writer_names[strategy])
        managed.apply(guest,"managed-empty-password")
        return guest.call("managed-policy-digest")
    guest.call("faillock-baseline", strategy=strategy)
    return None


def run(directory, disk, strategy, use_managed=False):
    with vm.boot(directory, disk, enrollment=True) as guest:
        baseline = guest.call("login-digest")
        managed_files = prepare(guest,strategy,use_managed)
        seed = guest.enroll("HOTP")
        guest.admin("enable")
        generation = vm.status(guest, "Applied")
        guest.login(password_ok=False)
        count(guest, "alice", 1)
        vm_code = guest.code(seed, 1)
        valid = {guest.code(seed, n) for n in range(1, 5)}
        wrong = next(f"{n:06d}" for n in range(5) if f"{n:06d}" not in valid)
        guest.login(answer=wrong)
        count(guest, "alice", 1)
        guest.login(answer=vm_code, success=True)
        count(guest, "alice", 0)
        guest.login(answer=vm_code)
        count(guest, "alice", 0)
        guest.login(user="bob")
        count(guest, "bob", 0)

        grant = test.issue(guest)
        test.reject_wrong_token(guest, grant)
        count(guest, "bob", 0)
        test.begin(guest, grant)
        key = test.read_key(guest)
        options = {test.code(key, n) for n in range(4)}
        test.send(guest, next(f"{n:06d}" for n in range(5) if f"{n:06d}" not in options))
        test.finish(guest)
        count(guest, "bob", 0)
        test.begin(guest, grant)
        test.read_key(guest)
        test.send(guest, "")
        test.finish(guest)
        count(guest, "bob", 0)
        test.unused(guest, 1)

        original_time = guest.call("clock")["time"]
        guest.call("clock-set", time=grant["expires"] + 1)
        test.primary(guest)
        denied = test.finish(guest)
        require(test.TOKEN not in denied and test.KEY not in denied and
                test.status(guest)["state"] == "Expired", "expired Grant reached enrollment")
        count(guest, "bob", 0)
        guest.call("clock-set", time=original_time + 2)
        grant = test.issue(guest, uses=1)

        for _ in range(3):
            test.primary(guest, valid=False)
            test.finish(guest)
        count(guest, "bob", 3)
        guest.pending = b""
        guest.call("login", user="bob")
        denied = test.finish(guest)
        require(b"Password:" not in denied and test.TOKEN not in denied,
                "locked account reached interactive auth")
        count(guest, "bob", 3)
        test.unused(guest, 1)
        guest.call("reset-tally", user="bob")

        test.primary(guest, valid=False)
        test.finish(guest)
        count(guest, "bob", 1)
        test.begin(guest, grant)
        key = test.read_key(guest)
        test.verify_confirmation(guest, key)
        count(guest, "bob", 0)

        test.primary(guest, valid=False)
        test.finish(guest)
        count(guest, "bob", 1)
        guest.call("session-limit", enable=True)
        test.primary(guest)
        guest.expect(b"Verification code:")
        test.send(guest, test.code(key, 1))
        outcome = guest.call("login-result")
        denied = test.drain(guest)
        require(outcome["exit"] != 0 and test.SESSION not in denied and b"too many" in denied.lower(),
                "late session denial failed")
        count(guest, "bob", 0)
        guest.call("session-limit", enable=False)

        guest.login(password_ok=False)
        count(guest, "alice", 1)
        guest.call("drift", enable=True)
        guest.login()
        count(guest, "alice", 1)
        guest.call("drift", enable=False)
        guest.call("hide-registration", enable=True)
        guest.login()
        count(guest, "alice", 1)
        guest.call("hide-registration", enable=False)

        guest.admin("enable")
        require(vm.status(guest, "Applied") == generation, "reapply changed generation")
        if use_managed:
            managed.transition(guest,"disable")
            require(guest.call("login-digest") == baseline, "release lost original login")
            require(guest.call("managed-policy-digest") == managed_files, "release changed independent PAM slots")
            test.committed(guest)
            print(f"{strategy} managed writer: tally, locked Grant, reset, cancellation and release PASS",flush=True)
            return
        # A privileged external edit is not silently adopted into the old
        # activation. Release still authenticates the owned login bytes.
        guest.call("faillock-baseline", strategy="none")
        vm.status(guest, "RecoveryRequired")
        guest.admin("disable")
        require(guest.call("login-digest") == baseline, "release lost original login")
        test.committed(guest)
        guest.admin("enable")
        require(vm.status(guest, "Applied") > generation, "new strategy reused generation")
        guest.admin("disable")
        print(f"{strategy} PASS: password tally, OTP/replay, Token/expiry, confirmation, cancellation, "
              "reset, lockout, late session denial, authority/storage errors, reapply and release", flush=True)


def guarded_login(directory, disk):
    with vm.boot(directory, disk, enrollment=True) as guest:
        guest.call("faillock-baseline", strategy="guard")
        original = guest.call("guard-digest")
        guest.enroll("HOTP")
        guest.admin("enable")
        guest.call("empty-shadow")
        guest.pending = b""
        guest.call("login", user="alice")
        _, prompt = guest.expect_one(b"Password:", b"Login incorrect", b"Verification code:")
        if prompt == b"Password:":
            test.send(guest, "")
            _, prompt = guest.expect_one(b"Login incorrect", b"Verification code:")
        require(prompt == b"Login incorrect", "empty password reached MFA")
        guest.call("login-result")
        require(guest.call("guard-digest") == original, "System changed independent guard")
        guest.admin("disable")
        require(guest.call("guard-digest") == original, "release changed independent guard")
        print("independent empty-password guard: native refusal and unchanged slot PASS",flush=True)


def fido_accounting(directory, disk, strategy, use_managed=False):
    with vm.boot(directory, disk, enrollment=True) as guest:
        managed_files = prepare(guest,strategy,use_managed)
        guest.call("attach",kind="dual")
        guest.enroll("FIDO")
        guest.admin("enable")
        guest.login(password_ok=False)
        count(guest,"alice",1)
        guest.login(fido=True,success=True)
        count(guest,"alice",0)
        guest.login(password_ok=False)
        guest.call("detach")
        guest.login(fido=True)
        count(guest,"alice",1)
        guest.call("profile-damage",enable=True)
        guest.admin("disable")
        guest.call("profile-damage",enable=False)
        vm.status(guest,"Released")
        if use_managed:
            require(guest.call("managed-policy-digest") == managed_files, "FIDO release changed independent PAM slots")
        print(f"{strategy} PASS: virtual FIDO reset, no tally without device, independent release",flush=True)


if __name__ == "__main__":
    vm.make_credentials()
    strategies = [arg for arg in sys.argv[1:] if arg not in {"--fido","--managed"}]
    use_managed = "--managed" in sys.argv
    for strategy in strategies or ("preauth-required", "notify", "authsucc"):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="fic83-lockout-") as work:
            directory = Path(work)
            disk = directory / "root.ext4"
            with disk.open("wb") as image:
                image.truncate(96*1024*1024)
            subprocess.run(["mkfs.ext4", "-q", "-F", str(disk)], check=True)
            if "--fido" in sys.argv:
                fido_accounting(directory, disk, strategy, use_managed)
            elif strategy == "guard":
                guarded_login(directory, disk)
            else:
                run(directory, disk, strategy, use_managed)
