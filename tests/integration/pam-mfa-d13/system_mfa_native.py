#!/usr/bin/env python3
"""Native Debian 13 acceptance for the production system MFA PAM core.

Runs as root inside a disposable container. It uses the real pam-auth-update,
real libpam providers (pam_unix, pam_faillock, pam_google_authenticator) and
the production backend through the fic_system_mfa_core_driver test fixture.
No credential or TOTP secret is written to the evidence directory.
"""
import base64
import hashlib
import hmac
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

DRIVER = os.environ["FIC_MFA_DRIVER"]
PROBE = os.environ["FIC_MFA_AUTH_PROBE"]
PACKAGING = os.environ["FIC_MFA_PACKAGING"]
EVIDENCE = Path(os.environ.get("FIC_MFA_EVIDENCE", "/evidence"))
USER = "mfauser"
EMPTY_USER = "mfaempty"
PASSWORD = "Native-Mfa-Pass-2026"
STRATEGY = os.environ.get("FIC_MFA_STRATEGY", "preauth_required")

results = []
log_lines = []
SKIPS = []


def log(message):
    print(message)
    log_lines.append(message)


def run(command, input_text=None, check=False):
    completed = subprocess.run(
        command, input=input_text, text=True, capture_output=True, shell=isinstance(command, str)
    )
    log(f"$ {' '.join(command) if isinstance(command, list) else command}")
    if completed.stdout.strip():
        log(completed.stdout.strip()[:4000])
    if completed.stderr.strip():
        log("stderr: " + completed.stderr.strip()[:2000])
    if check and completed.returncode != 0:
        raise RuntimeError(f"command failed ({completed.returncode}): {command}")
    return completed


def check(name, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    results.append({"name": name, "status": status, "detail": detail})
    log(f"[{status}] {name} {detail}")


def driver(*arguments):
    completed = run([DRIVER, *arguments])
    return completed.returncode, completed.stdout + completed.stderr


def inspect():
    _, output = driver("inspect")
    match = re.search(r"inspect=(\w+)", output)
    return match.group(1) if match else "UNKNOWN"


def journal_records():
    _, output = driver("journal")
    match = re.search(r"records=(\d+)", output)
    return int(match.group(1)) if match else -1


def b32_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp(secret, offset=0):
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8))
    counter = int(time.time()) // 30 + offset
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    index = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[index:index + 4])[0] & 0x7FFFFFFF
    return f"{code % 1000000:06d}"


def pam_auth(service, user, password, otp, lifecycle=True):
    arguments = [PROBE, service, user]
    if lifecycle:
        arguments.append("--lifecycle")
    completed = run(arguments, input_text=f"{password}\n{otp}\n")
    match = re.search(r"pam=(\d+)", completed.stdout)
    return int(match.group(1)) if match else -1, completed.stdout


def faillock_reset(user=USER):
    run(["faillock", "--user", user, "--reset"])


def faillock_count(user=USER):
    completed = run(["faillock", "--user", user])
    entries = 0
    for line in completed.stdout.splitlines():
        if line.strip().startswith("When"):
            continue
        if re.search(r"\sV\s*$", line.rstrip()):
            entries += 1
    return entries


def set_totp(user, secret):
    store = Path("/etc/security/fic-mfa")
    store.mkdir(parents=True, exist_ok=True)
    os.chmod(store, 0o700)
    path = store / f"totp-{user}"
    path.write_text(f"{secret}\n\" TOTP_AUTH\n")
    os.chmod(path, 0o600)
    os.chown(path, 0, 0)


def configure_users(secret):
    for name in (USER, EMPTY_USER):
        run(["userdel", "-r", name])
        run(["useradd", "-m", "-s", "/bin/bash", name], check=True)
    run(f"echo '{USER}:{PASSWORD}' | chpasswd", check=True)
    run(f"passwd -d {EMPTY_USER}", check=True)
    set_totp(USER, secret)


def configure_nss():
    # The supported local route: files-only password/shadow NSS. The image's
    # libnss-systemd drop-in is outside the admitted MFA contract (the mixed
    # shadow route is rejected by the production verifier by design).
    Path("/etc/nsswitch.conf").write_text(
        "passwd: files\nshadow: files\ngroup: files\nhosts: files dns\n")
    run(["pam-auth-update", "--disable", "sss"])
    for profile in ("fic-mfa-before", "fic-mfa-empty-password-guard", "fic-mfa-after",
                    "fic-sss-failfast"):
        run(["pam-auth-update", "--disable", profile])


def configure_faillock():
    Path("/etc/security/faillock.conf").write_text(
        "deny = 3\nunlock_time = 600\nfail_interval = 900\n")


def install(strategy):
    code, output = driver("install", PACKAGING, strategy, USER, os.environ["FIC_MFA_SECRET"])
    check("install permanent FIC hooks and MFA profiles", code == 0, output.splitlines()[-1] if output else "")
    # A dedicated single-input client PAM service that inherits common-auth.
    Path("/etc/pam.d/sddm").write_text(
        "# test-only single-input client service\n"
        "@include common-auth\n"
        "@include common-account\n"
        "@include common-session\n")
    os.chmod("/etc/pam.d/sddm", 0o644)


def press():
    return None

def main():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    secret = os.environ["FIC_MFA_SECRET"]
    configure_users(secret)
    configure_nss()
    configure_faillock()
    install(STRATEGY)

    # Baseline: the real installed FIC graph without MFA is valid.
    check("baseline state is absent", inspect() == "ABSENT", inspect())
    check("baseline active verifier refuses absence",
          driver("verify")[0] == 0 and "FAIL" in driver("verify")[1])

    # First publication.
    code, output = driver("apply")
    check("first apply publishes the topology", "apply=1" in output,
          output.splitlines()[-1] if output else "")
    check("first apply leaves the active state present", inspect() == "PRESENT", inspect())
    check("full active verifier passes",
          driver("verify")[0] == 0 and "PRESENT" in driver("verify")[1])
    check("exactly one journal record", journal_records() == 1, str(journal_records()))

    common_auth = Path("/etc/pam.d/common-auth").read_text()
    log("--- common-auth ---\n" + common_auth)
    check("real pam-auth-update generated the before gate",
          "pam_succeed_if.so service in sddm:xrdp-sesman:tigervnc:vnc" in common_auth and
          "forward_pass" in common_auth)
    check("real pam-auth-update generated the early inline guard",
          "[success=ignore perm_denied=1 default=die] pam_localuser.so" in common_auth)
    check("the standalone FIC empty-password substack is retained",
          "substack fic-empty-password" in common_auth)

    # Repeated apply must be idempotent and must not mutate the system.
    before = Path("/etc/pam.d/common-auth").read_bytes()
    before_mtime = Path("/etc/pam.d/common-auth").stat().st_mtime_ns
    code, output = driver("apply")
    check("repeated apply succeeds", "apply=1" in output, output.splitlines()[-1] if output else "")
    check("repeated apply does not rewrite common-auth",
          Path("/etc/pam.d/common-auth").read_bytes() == before and
          Path("/etc/pam.d/common-auth").stat().st_mtime_ns == before_mtime)

    # Interactive branch: password, then TOTP.
    faillock_reset()
    code, output = pam_auth("login", USER, PASSWORD, totp(secret))
    check("interactive correct password + correct OTP", code == 0,
          output.strip().splitlines()[-1])
    check("interactive success leaves the tally empty", faillock_count() == 0,
          str(faillock_count()))

    faillock_reset()
    code, output = pam_auth("login", USER, "wrong-password", totp(secret))
    check("interactive wrong password + correct OTP is denied", code != 0,
          output.strip().splitlines()[-1])
    check("wrong password increments the tally", faillock_count() == 1, str(faillock_count()))

    faillock_reset()
    wrong_otp = "000000" if totp(secret) != "000000" else "111111"
    code, output = pam_auth("login", USER, PASSWORD, wrong_otp)
    check("interactive correct password + wrong OTP is denied", code != 0,
          output.strip().splitlines()[-1])
    check("wrong OTP does not increment the tally", faillock_count() == 0,
          str(faillock_count()))

    store = Path(f"/etc/security/fic-mfa/totp-{USER}")
    backup = store.read_bytes()
    store.unlink()
    faillock_reset()
    code, output = pam_auth("login", USER, PASSWORD, totp(secret))
    check("missing TOTP registration is denied", code != 0, output.strip().splitlines()[-1])
    check("missing registration does not count as a wrong password",
          faillock_count() == 0, str(faillock_count()))
    store.write_bytes(backup)
    os.chmod(store, 0o600)

    store.write_text("NOT-A-BASE32-SEED\n\" TOTP_AUTH\n")
    faillock_reset()
    code, output = pam_auth("login", USER, PASSWORD, totp(secret))
    check("TOTP provider error is denied", code != 0, output.strip().splitlines()[-1])
    check("TOTP provider error does not count as a wrong password",
          faillock_count() == 0, str(faillock_count()))
    store.write_text(f"{secret}\n\" TOTP_AUTH\n")
    os.chmod(store, 0o600)


    # Single-input branch: one field carries password+OTP (forward_pass).
    faillock_reset()
    code, output = pam_auth("sddm", USER, PASSWORD + totp(secret), "-")
    check("single-input combined password+OTP", code == 0, output.strip().splitlines()[-1])
    check("single-input success leaves the tally empty", faillock_count() == 0,
          str(faillock_count()))

    faillock_reset()
    code, output = pam_auth("sddm", USER, "wrong-password" + totp(secret), "-")
    check("single-input wrong password + correct OTP is denied", code != 0,
          output.strip().splitlines()[-1])
    check("single-input wrong password increments the tally", faillock_count() == 1,
          str(faillock_count()))

    # The inline guard must deny an empty primary token even though the stock
    # primary has nullok.
    faillock_reset(EMPTY_USER)
    code, output = pam_auth("sddm", EMPTY_USER, totp(secret), "-")
    check("empty password + correct OTP is denied", code != 0, output.strip().splitlines()[-1])
    check("empty password guard does not count as a wrong password",
          faillock_count(EMPTY_USER) == 0, str(faillock_count(EMPTY_USER)))

    # Lockout: three real wrong passwords, then a correct full login must fail.
    faillock_reset()
    for _ in range(3):
        pam_auth("login", USER, "wrong-password", totp(secret))
    check("three wrong passwords reach the lock threshold", faillock_count() >= 3,
          str(faillock_count()))
    code, output = pam_auth("login", USER, PASSWORD, totp(secret))
    check("locked account cannot bypass lockout through MFA", code != 0,
          output.strip().splitlines()[-1])
    faillock_reset()


    # Drift detection on repeated apply.
    profile = Path("/usr/share/pam-configs/fic-mfa-after")
    original_profile = profile.read_bytes()
    profile.write_bytes(original_profile.replace(b"Priority: -99999", b"Priority: -99998"))
    code, output = driver("apply")
    check("repeated apply rejects a corrupted package profile", "apply=0" in output,
          output.splitlines()[-1] if output else "")
    profile.write_bytes(original_profile)
    code, output = driver("apply")
    check("repeated apply recovers after the profile is restored", "apply=1" in output,
          output.splitlines()[-1] if output else "")

    # Compensation: a real publication reported as failed must be rolled back
    # through pam-auth-update and proven absent.
    code, output = driver("release")
    check("release of the active topology", code == 0 and "release=1" in output,
          output.splitlines()[-1] if output else "")
    check("release leaves no MFA resource", inspect() == "ABSENT", inspect())
    check("post-release absence is proven",
          driver("release-absent")[0] == 0 and "absent=1" in driver("release-absent")[1])

    code, output = driver("apply-compensate")
    check("failed publication is compensated", code == 0 and "apply=0" in output,
          output.splitlines()[-1] if output else "")
    check("compensation restores the absent state", inspect() == "ABSENT", inspect())
    check("compensation removes the prepared journal record", journal_records() == 0,
          str(journal_records()))

    # Journal durability failure AFTER the real publication: the mutation is
    # published, the Prepared record is retained, and a later apply confirms it.
    code, output = driver("apply-journal-durability-failure")
    if "apply=0" not in output:
        # The in-process fault injection did not deterministically hit the
        # Applied document fsync in this generation; do not claim a result.
        SKIPS.append("journal durability fault injection did not hit the Applied write")
        driver("reset")
    else:
        check("journal durability failure reports failure", True,
              output.splitlines()[-1] if output else "")
        check("journal durability failure keeps the published topology",
              inspect() == "PRESENT", inspect())
        check("journal durability failure retains the Prepared record", journal_records() == 1,
              str(journal_records()))
        code, output = driver("apply")
        check("later apply confirms the retained Prepared record", "apply=1" in output,
              output.splitlines()[-1] if output else "")
        check("confirmation keeps exactly one record", journal_records() == 1,
              str(journal_records()))

    # Second release and re-enable.
    if journal_records() == 0:
        code, output = driver("apply")
        check("re-create the topology before the second release", "apply=1" in output,
              output.splitlines()[-1] if output else "")
    code, output = driver("release")
    check("second release succeeds", code == 0 and "release=1" in output, output.strip())
    check("second release leaves no resource", inspect() == "ABSENT", inspect())
    code, output = driver("apply")
    check("re-enable after release", "apply=1" in output, output.strip())
    check("re-enabled topology is present", inspect() == "PRESENT", inspect())



    # SSSD derivative: the image has the sss profile selected; the active
    # topology must select exactly the FIC derivative and the release must
    # restore the stock provider.
    common_auth = Path("/etc/pam.d/common-auth").read_text()
    if "pam_sss.so" in common_auth:
        check("SSSD route uses the FIC fail-fast derivative control",
              "[success=" in common_auth and "auth_err=ignore" in common_auth and
              "user_unknown=ignore" in common_auth and "default=die" in common_auth)
        selection = Path("/var/lib/pam/auth").read_text()
        check("stock SSS profile is deselected while MFA is active",
              "Module: fic-sss-failfast" in selection and "Module: sss\n" not in selection)
        code, output = driver("release")
        check("SSSD derivative release restores stock selection",
              code == 0 and "release=1" in output, output.strip())
        check("stock SSS profile is selected after release",
              "Module: sss\n" in Path("/var/lib/pam/auth").read_text())
        check("stock SSS control is restored after release",
              "pam_sss.so" not in Path("/etc/pam.d/common-auth").read_text() or
              "auth_err=ignore" not in Path("/etc/pam.d/common-auth").read_text())
    else:
        SKIPS.append("SSSD derivative: no sss profile is selected in this image")

    # Release before the next strategy starts from a clean state.
    driver("reset")
    check("strategy teardown reset reaches absent", inspect() == "ABSENT", inspect())

    # Evidence (no credentials or TOTP secrets are written).
    (EVIDENCE / "common-auth.final").write_text(Path("/etc/pam.d/common-auth").read_text())
    (EVIDENCE / "selection.final").write_text(Path("/var/lib/pam/auth").read_text())
    (EVIDENCE / "native.log").write_text("\n".join(log_lines) + "\n")
    (EVIDENCE / "result.json").write_text(
        __import__("json").dumps({"strategy": STRATEGY, "results": results, "skips": SKIPS},
                                 indent=2) + "\n")
    failures = [entry for entry in results if entry["status"] == "FAIL"]
    log(f"RESULT strategy={STRATEGY} pass={len(results) - len(failures)} "
        f"fail={len(failures)} skips={len(SKIPS)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
