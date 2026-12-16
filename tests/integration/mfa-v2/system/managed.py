"""Use the existing native C2 gate driver inside the Debian System MFA VM."""
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import enrollment
import vm
from vm import require


def apply(guest, operation, **parameters):
    response = guest.call(operation, **parameters)
    require(response["exit"] == 0, f"{operation} writer failed. {response.get('error', '')}")


def transition(guest, operation):
    until = time.monotonic() + 10
    while True:
        result = guest.call("ipc",operation=operation)
        if result.get("ok"):
            return
        reason = result.get("message","")
        require(reason == "Busy" and time.monotonic() < until, f"{operation}: {reason}")
        time.sleep(.2)


def reject_password(guest, current, candidate, *, weak):
    guest.pending = b""
    guest.call("privilege",route="passwd",caller="bob")
    guest.expect(b"Current password:")
    enrollment.send(guest,current)
    guest.expect(b"New password:")
    enrollment.send(guest,candidate)
    _, prompt = guest.expect_one(b"BAD PASSWORD",b"Retype new password:")
    if weak:
        require(prompt == b"BAD PASSWORD","Quality accepted a weak password")
    else:
        require(prompt == b"Retype new password:","Quality prevented the History case")
        enrollment.send(guest,candidate)
        _, result = guest.expect_one(b"already used",b"password updated successfully")
        require(result == b"already used","History accepted a previous password")
    guest.call("kill-login")
    enrollment.drain(guest)


def run(directory, disk, strategy, history, quality):
    with vm.boot(directory, disk, enrollment=True) as guest:
        try:
            apply(guest, "managed-pam-setup")
            if strategy != "none":
                apply(guest, "managed-lockout", strategy=strategy)
            apply(guest, "managed-password", history=history, quality=quality)
            apply(guest, "managed-empty-password")
            baseline = guest.call("managed-policy-digest")
            seed = guest.enroll("HOTP")
            if strategy == "preauth_requisite":
                guest.call("login-rename-fault",enable=True)
                guest.admin("enable",ok=False)
                pending = vm.status(guest,"Partial")
                pinned = guest.call("managed-transition-digest")
                require(guest.call("managed-lockout",strategy="authsucc")["exit"] != 0,
                        "a Prepared System owner did not prevent a lockout transition")
                require(guest.call("managed-transition-digest") == pinned and
                        guest.call("managed-policy-digest") == baseline,"the rejected transition changed protected files")
                guest.call("login-rename-fault",enable=False)
            else:
                pending = 0
            transition(guest,"enable")
            generation = vm.status(guest, "Applied")
            require(not pending or generation == pending,"managed retry changed generation")
            if strategy != "none":
                apply(guest, "managed-lockout", strategy=strategy)
            pinned = guest.call("managed-transition-digest")
            alternatives = {
                "managed-lockout": {"strategy": "authsucc" if strategy != "authsucc" else "preauth_required"},
                "managed-lockout-disable": {},
                "managed-password": {"history": not history, "quality": quality},
            }
            for operation, request in alternatives.items():
                if operation == "managed-lockout-disable" and strategy == "none":
                    continue
                require(guest.call(operation, **request)["exit"] != 0, f"{operation} was not prevented")
                require(guest.call("managed-transition-digest") == pinned and
                        guest.call("managed-policy-digest") == baseline, f"{operation} changed a protected resource")
            if strategy != "none":
                apply(guest, "managed-lockout", strategy=strategy)
                for name,value in (("deny",4),("fail-interval",120),("unlock-time",45)):
                    apply(guest, "managed-lockout-option",name=name,value=value)
                require(vm.status(guest, "Applied") == generation, "managed option changed generation")
            guest.login(answer=guest.code(seed, 1), success=True)
            grant = enrollment.issue(guest, uses=1)
            enrollment.begin(guest, grant)
            key = enrollment.read_key(guest)
            enrollment.verify_confirmation(guest, key)
            if strategy != "none":
                guest.login(password_ok=False)
                require(guest.call("tally", user="alice")["count"] == 1, "wrong managed faillock tally")
                guest.login(answer=guest.code(seed, 2), success=True)
                require(guest.call("tally", user="alice")["count"] == 0, "managed faillock did not reset")
            if history and quality:
                replacement = enrollment.password_change(guest, key)
                reject_password(guest,replacement,"x",weak=True)
                reject_password(guest,replacement,vm.password,weak=False)
            transition(guest,"enable")
            guest.call("restart")
            require(vm.status(guest, "Applied") == generation, "managed reapply changed generation")
            guest.call("account-drift",enable=True)
            vm.status(guest,"RecoveryRequired")
            guest.call("account-drift",enable=False)
            require(vm.status(guest,"Applied") == generation,"external drift changed generation")
            transition(guest,"disable")
            vm.status(guest, "Released")
            enrollment.committed(guest)
            if history and quality:
                reject_password(guest,replacement,vm.password,weak=False)
            require(guest.call("managed-policy-digest") == baseline, "System MFA changed other PAM owners' files")
            if strategy == "preauth_requisite":
                apply(guest,"managed-lockout",strategy="preauth_required")
                transition(guest,"enable")
                require(vm.status(guest,"Applied") > generation,"new managed strategy reused generation")
                guest.login(answer=guest.code(seed,3),success=True)
                transition(guest,"disable")
                vm.status(guest,"Released")
        except (RuntimeError, TimeoutError):
            if b"Login incorrect" in guest.pending:
                print("native login denied",file=sys.stderr)
            for line in guest.console.read_text(errors="replace").splitlines():
                if any(word in line for word in ("[ERROR]", "Can't locate", "not found", "empty-password",
                                                "System PAM policy writer", "journal unavailable",
                                                "FIC System MFA v2 preflight")):
                    print(line, file=sys.stderr)
            raise
        print(f"{strategy} history={history} quality={quality} native composition PASS", flush=True)


if __name__ == "__main__":
    vm.make_credentials()
    matrix = {
        "neutral": ("none", False, False),
        "required": ("preauth_required", False, False),
        "requisite": ("preauth_requisite", True, True),
        "authsucc": ("authsucc", False, False),
        "history": ("none", True, False),
        "quality": ("none", False, True),
    }
    for case in sys.argv[1:] or matrix:
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="fic831-pam-") as tmp:
            directory = Path(tmp)
            disk = directory/"root.ext4"
            with disk.open("wb") as image:
                image.truncate(128*1024*1024)
            subprocess.run(["mkfs.ext4", "-q", "-F", str(disk)], check=True)
            run(directory, disk, *matrix[case])
