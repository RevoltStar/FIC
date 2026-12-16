"""Actual local and LDAP/SSSD login on the same System MFA publication."""
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

import enrollment as test
import vm
from vm import require


def domain(guest, *, valid=True, expected=True, user="research@test"):
    guest.pending = b""
    guest.call("login", user=user)
    guest.expect(b"Password:")
    test.send(guest, vm.password if valid else "fixture-wrong-password")
    session = b"FIC_SESSION uid=160001 loginuid=160001"
    local_prompts = (test.TOKEN, test.KEY, b"Verification code:", b"Touch your")
    prefix, outcome = guest.expect_one(session, b"Login incorrect", *local_prompts)
    require(outcome not in local_prompts and not any(prompt in prefix for prompt in local_prompts),
            "SSSD path reached FIC conversation")
    guest.call("login-result")
    test.drain(guest)
    success = outcome == session
    require(expected is None or success == expected, "unexpected domain login outcome")
    return success


def run(directory, disk, cache, strategy):
    with vm.boot(directory, disk, enrollment=True) as guest:
        try:
            guest.call("sssd-setup", password=vm.password, strategy=strategy, cache=cache)
        except RuntimeError:
            for line in guest.console.read_text(errors="replace").splitlines():
                if any(word in line for word in ("not found", "Permission denied", "config.ldb",
                                                  "Failed to", "error while loading")):
                    print(line, file=sys.stderr)
            raise
        seed = guest.enroll("HOTP")
        baseline = guest.call("login-digest")
        guest.admin("enable")
        generation = vm.status(guest,"Applied")
        guest.login(answer=guest.code(seed,1),success=True)
        domain(guest)
        domain(guest, valid=False, expected=False)
        domain(guest, user="unknown@test", expected=False)
        guest.call("ldap-offline")
        domain(guest, expected=cache)
        guest.login(answer=guest.code(seed,2),success=True)
        if strategy == "mixed-lockout":
            require(guest.call("tally",user="research@test")["count"] == 0, "domain populated local tally")
        grant = test.issue(guest, uses=1)
        test.begin(guest,grant)
        test.verify_confirmation(guest,test.read_key(guest))
        guest.call("ldap-online")
        deadline = time.monotonic() + 75
        while not domain(guest, expected=None):
            require(time.monotonic() < deadline, "SSSD did not resume online authentication")
        guest.admin("enable")
        require(vm.status(guest,"Applied") == generation, "LDAP state altered generation")
        guest.call("ldap-offline")
        guest.admin("disable")
        require(guest.call("login-digest") == baseline, "release altered SSSD baseline")
        test.committed(guest)
        print(f"SSSD native {strategy}, cache={cache}: mixed login, errors, outage, "
              "local enrollment, recovery, reapply and release PASS", flush=True)


if __name__ == "__main__":
    vm.make_credentials()
    for mode in sys.argv[1:] or ("cached", "uncached"):
        with tempfile.TemporaryDirectory(dir="/tmp",prefix="fic83-sssd-") as temp:
            directory = Path(temp)
            disk = directory / "root.ext4"
            with disk.open("wb") as image:
                image.truncate(96*1024*1024)
            sp.run(["mkfs.ext4","-q","-F",str(disk)],check=True)
            run(directory,disk, mode=="cached", "mixed-lockout" if mode=="cached" else "mixed")
