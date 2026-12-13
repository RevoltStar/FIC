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
PASSWORD = secrets.token_urlsafe(24)
STRATEGY = os.environ.get("FIC_MFA_STRATEGY", "preauth_required")

results = []
log_lines = []
SKIPS = []


def log(message):
    for credential in (PASSWORD, os.environ.get("FIC_MFA_SECRET", "")):
        if credential:
            message = message.replace(credential, "<redacted>")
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
        raise RuntimeError(f"command failed ({completed.returncode}); see sanitized log")
    return completed


def check(name, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    results.append({"name": name, "status": status, "detail": detail})
    log(f"[{status}] {name} {detail}")


def driver(*arguments, input_text=None):
    completed = run([DRIVER, *arguments], input_text=input_text)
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
    # EMPTY_USER keeps a known password + TOTP registration for the
    # empty-password guard differential test; the password is removed only
    # after a successful password+OTP login has been proven.
    run(f"echo '{EMPTY_USER}:{PASSWORD}' | chpasswd", check=True)
    set_totp(USER, secret)
    set_totp(EMPTY_USER, secret)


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


def empty_password_guard_test(secret):
    """Differential proof: the second factor is valid, and the inline guard is
    the reason an empty primary token is denied."""
    faillock_reset(EMPTY_USER)
    code, output = pam_auth("sddm", EMPTY_USER, PASSWORD + totp(secret), "-")
    check("empty-password fixture: password+OTP succeeds before removal", code == 0,
          output.strip().splitlines()[-1])
    run(f"passwd -d {EMPTY_USER}", check=True)

    faillock_reset(EMPTY_USER)
    code, output = pam_auth("sddm", EMPTY_USER, totp(secret), "-")
    check("empty password + correct OTP is denied with the guard active", code != 0,
          output.strip().splitlines()[-1])
    check("empty password guard does not count as a wrong password",
          faillock_count(EMPTY_USER) == 0, str(faillock_count(EMPTY_USER)))

    # Control: with the inline guard disabled, the SAME OTP-only login
    # succeeds. That proves the OTP was verified successfully and that the
    # guard (not a missing/broken factor) caused the denial above.
    run(["pam-auth-update", "--disable", "fic-mfa-empty-password-guard"], check=True)
    faillock_reset(EMPTY_USER)
    code, output = pam_auth("sddm", EMPTY_USER, totp(secret), "-")
    check("without the guard the same OTP-only login succeeds (factor is valid)",
          code == 0, output.strip().splitlines()[-1])
    check("guard-disabled OTP-only success does not count a password failure",
          faillock_count(EMPTY_USER) == 0, str(faillock_count(EMPTY_USER)))
    run(["pam-auth-update", "--enable", "fic-mfa-empty-password-guard"], check=True)
    code, output = driver("apply")
    check("guard re-enabled and the active state is restored", "apply=1" in output,
          output.splitlines()[-1] if output else "")
    faillock_reset(EMPTY_USER)
    code, output = pam_auth("sddm", EMPTY_USER, totp(secret), "-")
    check("empty password + correct OTP is denied after guard restoration",
          code != 0, output.strip().splitlines()[-1])


def configure_sssd_native():
    # Minimal but contract-valid SSSD configuration: the PAM topology and the
    # stock/derivative selection are tested, not a real LDAP authentication.
    Path("/etc/sssd").mkdir(parents=True, exist_ok=True)
    conf = Path("/etc/sssd/sssd.conf")
    conf.write_text("""[sssd]
domains = native.test
default_domain_suffix =
full_name_format =
re_expression =

[nss]
pwfield = *

[pam]
pam_app_services =
pam_cert_auth = false
pam_passkey_auth = false

[domain/native.test]
id_provider = ldap
auth_provider = ldap
subdomains_provider = none
use_fully_qualified_names = true
pwfield = *
full_name_format =
re_expression =
cache_credentials = false
cached_auth_timeout = 0
ldap_id_use_start_tls = true
ldap_tls_reqcert = demand
ldap_auth_disable_tls_never_use_in_production =
ldap_uri = ldap://127.0.0.1
""")
    os.chmod(conf, 0o600)
    os.chown(conf, 0, 0)
    Path("/etc/nsswitch.conf").write_text(
        "passwd: files sss\nshadow: files\ngroup: files sss\nhosts: files dns\n")
    run(["pam-auth-update", "--disable", "fic-sss-failfast"])
    run(["pam-auth-update", "--enable", "sss"], check=True)


def write_marker_profile():
    marker = Path("/usr/share/pam-configs/zzz-native-marker")
    marker.write_text(
        "Name: Native third-party marker\nDefault: no\nPriority: 1\n\n"
        "Session-Type: Additional\nSession:\n    optional pam_motd.so\n")
    os.chmod(marker, 0o644)
    os.chown(marker, 0, 0)


def run_sssd(secret):
    configure_users(secret)
    configure_faillock()
    configure_sssd_native()
    write_marker_profile()
    run(["pam-auth-update", "--enable", "zzz-native-marker"], check=True)
    marker_bytes = Path("/usr/share/pam-configs/zzz-native-marker").read_bytes()
    stock_profile_bytes = Path("/usr/share/pam-configs/sss").read_bytes()
    install("preauth_required")

    def selection():
        return Path("/var/lib/pam/auth").read_text()

    def marker_selected():
        # The marker is a Session-Type profile: pam-auth-update records it in
        # the session state file, not in the auth state file.
        return any("Module: zzz-native-marker\n" in path.read_text(errors="ignore")
                   for path in Path("/var/lib/pam").glob("*"))

    code, output = driver("apply")
    check("SSSD apply publishes the derivative topology", "apply=1" in output,
          output.splitlines()[-1] if output else "")
    check("SSSD active state is present", inspect() == "PRESENT", inspect())
    check("SSSD full active verifier passes",
          driver("verify")[0] == 0 and "PRESENT" in driver("verify")[1])
    common_active = Path("/etc/pam.d/common-auth").read_text()
    check("derivative selected and stock sss deselected",
          "Module: fic-sss-failfast\n" in selection() and "Module: sss\n" not in selection(),
          selection().strip())
    check("effective common-auth carries the fail-fast derivative",
          "auth_err=ignore" in common_active and "user_unknown=ignore" in common_active and
          "default=die" in common_active)
    check("third-party profile stays selected", marker_selected(),
          str([p.name for p in Path("/var/lib/pam").glob("*")]))
    check("third-party profile content is unchanged",
          Path("/usr/share/pam-configs/zzz-native-marker").read_bytes() == marker_bytes)
    (EVIDENCE / "common-auth.active").write_text(common_active)
    (EVIDENCE / "selection.active").write_text(selection())

    before = Path("/etc/pam.d/common-auth").read_bytes()
    code, output = driver("apply")
    check("SSSD repeated apply is idempotent", "apply=1" in output and
          Path("/etc/pam.d/common-auth").read_bytes() == before,
          output.splitlines()[-1] if output else "")

    # Exercise the actual libpam failure semantics without an LDAP dependency.
    # pam_deny/default=ignore models a failed stock SSSD provider.
    probe_path = Path("/etc/pam.d/fic-native-sssd-failure")
    probe_original = probe_path.read_bytes() if probe_path.exists() else None
    try:
        for control, expected_success in (("sufficient", True), ("required", False)):
            probe_path.write_text(
                "auth [success=2 default=ignore] pam_deny.so\n"
                f"auth {control} pam_faillock.so authsucc\n"
                "auth requisite pam_deny.so\nauth required pam_permit.so\n")
            completed = run([PROBE, probe_path.name, USER], input_text="wrong\n-\n")
            check(f"native authsucc {control} failure-path semantics",
                  (completed.returncode == 0) == expected_success)
        for hook in (False, True):
            probe_path.write_text(
                f"auth [success={2 if hook else 1} default=ignore] pam_deny.so\n" +
                ("auth include fic-faillock-authfail\n" if hook else "") +
                "auth requisite pam_deny.so\nauth required pam_permit.so\n")
            completed = run([PROBE, probe_path.name, USER], input_text="wrong\n-\n")
            check(f"native admitted failure path rejects password (authfail hook={hook})",
                  completed.returncode != 0 and
                  f"pam={6 if hook else 7} " in completed.stdout)
    finally:
        if probe_original is None:
            probe_path.unlink(missing_ok=True)
        else:
            probe_path.write_bytes(probe_original)

    # Keep MFA selection active: these negatives must reach the shared SSSD
    # route verifier, not fail at the earlier profile-selection gate.
    common_path = Path("/etc/pam.d/common-auth")
    active_bytes = common_path.read_bytes()
    active_selection = selection()
    active_mutations = [
        ("sufficient authsucc", re.sub(
            r"(?m)^auth\s+include\s+fic-faillock-authfail\s*$",
            "auth sufficient pam_faillock.so authsucc", common_active)),
        ("optional deny", re.sub(
            r"(?m)^auth\s+requisite\s+pam_deny\.so\s*$",
            "auth optional pam_deny.so", common_active)),
    ]
    for name, mutated in active_mutations:
        try:
            check(f"active mutation changes common-auth: {name}", mutated != common_active)
            common_path.write_text(mutated)
            verify_code, verify_output = driver("verify")
            check(f"active verifier detects SSSD topology conflict: {name}",
                  "verify=FAIL" in verify_output and "SSSD topology conflict" in verify_output and
                  "MFA profile is not selected exactly once" not in verify_output,
                  verify_output.strip())
            _, absent_output = driver("release-absent")
            check(f"corrupted active topology is not safe for absence: {name}",
                  "absent=0" in absent_output and
                  "SSSD topology conflict" in absent_output, absent_output.strip())
            check(f"negative keeps active MFA selection: {name}",
                  selection() == active_selection)
        finally:
            common_path.write_bytes(active_bytes)
        check(f"exact active common-auth bytes restored: {name}",
              common_path.read_bytes() == active_bytes)
        check(f"restored active topology accepted: {name}",
              "verify=PRESENT" in driver("verify")[1])

    code, output = driver("release")
    check("SSSD release succeeds", "release=1" in output,
          output.splitlines()[-1] if output else "")
    check("SSSD release leaves no MFA resource", inspect() == "ABSENT", inspect())
    common_released = Path("/etc/pam.d/common-auth").read_text()
    sssd_selection = selection()
    check("stock sss is selected exactly once after release",
          sssd_selection.count("Module: sss\n") == 1 and
          "Module: fic-sss-failfast\n" not in sssd_selection, sssd_selection.strip())
    stock_lines = [" ".join(line.split()) for line in common_released.splitlines()
                   if "pam_sss.so" in line and not line.lstrip().startswith("#")]
    check("stock pam_sss.so control is the Debian 13 stock semantics",
          len(stock_lines) == 1 and re.fullmatch(
              r"auth \[success=(?:end|\d+) default=ignore\] pam_sss\.so use_first_pass",
              stock_lines[0]) is not None,
          str(stock_lines))
    check("stock sss profile bytes are unchanged after release",
          Path("/usr/share/pam-configs/sss").read_bytes() == stock_profile_bytes)
    check("third-party profile survives release",
          marker_selected() and
          Path("/usr/share/pam-configs/zzz-native-marker").read_bytes() == marker_bytes)
    (EVIDENCE / "common-auth.released").write_text(common_released)
    (EVIDENCE / "selection.released").write_text(sssd_selection)

    # Stock-control contract negatives: the selection/profile stay stock, but
    # the effective rule is corrupted exactly as a third-party edit could.
    released_bytes = Path("/etc/pam.d/common-auth").read_bytes()

    def replaced_stock(control, arguments):
        lines = common_released.splitlines()
        for index, line in enumerate(lines):
            if "pam_sss.so" in line and not line.lstrip().startswith("#"):
                lines[index] = f"auth\t{control}\tpam_sss.so {arguments}".rstrip()
                return "\n".join(lines) + "\n"
        raise RuntimeError("stock pam_sss.so line not found")

    def optional_deny(text):
        lines = text.splitlines()
        replaced = 0
        for index, line in enumerate(lines):
            if "pam_deny.so" in line and "requisite" in line:
                lines[index] = line.replace("requisite", "optional")
                replaced += 1
        if replaced != 1:
            raise RuntimeError("primary requisite pam_deny.so line not found")
        return "\n".join(lines) + "\n"

    mutations = [
        ("success=ignore", replaced_stock("[success=ignore default=ignore]",
                                          "use_first_pass")),
        ("missing use_first_pass", replaced_stock("[success=end default=ignore]", "")),
        ("duplicated pam_sss.so", common_released +
         "auth\t[success=end default=ignore]\tpam_sss.so use_first_pass\n"),
        # The failure path must still hit a real fail-closed barrier before the
        # priming permit; optional pam_deny.so would let a wrong password in.
        ("optional pam_deny.so", optional_deny(common_released)),
    ]
    for name, mutated in mutations:
        try:
            Path("/etc/pam.d/common-auth").write_text(mutated)
            check(f"verifier rejects stock SSSD control: {name}", inspect() != "ABSENT",
                  inspect())
            absent_code, absent_output = driver("release-absent")
            check(f"release absence is not proven with stock control: {name}",
                  "absent=0" in absent_output,
                  absent_output.strip())
        finally:
            Path("/etc/pam.d/common-auth").write_bytes(released_bytes)
        check(f"exact released common-auth bytes restored: {name}",
              Path("/etc/pam.d/common-auth").read_bytes() == released_bytes)
    check("exact stock control is accepted again", inspect() == "ABSENT", inspect())
    check("post-release absence is proven with the exact stock control",
          "absent=1" in driver("release-absent")[1])

    # Partial release: all MFA profiles (including the derivative) are gone but
    # the stock provider was not restored. A repeated release must complete it.
    code, output = driver("apply")
    check("SSSD re-apply before the partial release", "apply=1" in output,
          output.splitlines()[-1] if output else "")
    run(["pam-auth-update", "--disable", "fic-mfa-before",
         "fic-mfa-empty-password-guard", "fic-mfa-after", "fic-sss-failfast"], check=True)
    check("partial release leaves no stock sss selected",
          "Module: sss\n" not in selection(), selection().strip())
    code, output = driver("release")
    check("repeated release restores stock sss after a partial release",
          "release=1" in output and "changed=1" in output,
          output.splitlines()[-1] if output else "")
    check("stock sss is selected after the partial release",
          selection().count("Module: sss\n") == 1 and
          "Module: fic-sss-failfast\n" not in selection())
    check("no MFA resource remains after the partial release",
          inspect() == "ABSENT", inspect())
    check("stock sss profile bytes are unchanged after the partial release",
          Path("/usr/share/pam-configs/sss").read_bytes() == stock_profile_bytes)

    # Real mutation followed by a reported error: the release proof must come
    # from the observed state, not from the command exit code.
    code, output = driver("apply")
    check("SSSD re-apply before the error-after-mutation release", "apply=1" in output,
          output.splitlines()[-1] if output else "")
    code, output = driver("release-error-after-mutation")
    check("release after a mutation-then-error is proven from disk",
          "release=1" in output and "changed=1" in output,
          output.splitlines()[-1] if output else "")
    check("stock sss is restored after the mutation-then-error release",
          selection().count("Module: sss\n") == 1 and
          "Module: fic-sss-failfast\n" not in selection())
    check("no journal record remains after the mutation-then-error release",
          journal_records() == 0, str(journal_records()))
    check("stock sss profile bytes are unchanged after the mutation-then-error release",
          Path("/usr/share/pam-configs/sss").read_bytes() == stock_profile_bytes)
    driver("reset")


def configure_faillock():
    Path("/etc/security/faillock.conf").write_text(
        "deny = 3\nunlock_time = 600\nfail_interval = 900\n")


def install(strategy):
    code, output = driver("install", PACKAGING, strategy, USER,
                          input_text=os.environ["FIC_MFA_SECRET"] + "\n")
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

def finalize(scenario):
    (EVIDENCE / "native.log").write_text("\n".join(log_lines) + "\n")
    (EVIDENCE / "result.json").write_text(
        __import__("json").dumps({"scenario": scenario, "results": results, "skips": SKIPS},
                                 indent=2) + "\n")
    failures = [entry for entry in results if entry["status"] == "FAIL"]
    log(f"RESULT scenario={scenario} pass={len(results) - len(failures)} "
        f"fail={len(failures)} skips={len(SKIPS)}")
    return 1 if failures else 0


def run_empty_password_compatibility(secret):
    configure_users(secret)
    configure_nss()
    configure_faillock()
    install("preauth_required")
    # The single-field route delivers the valid OTP before the Unix guard.
    # SDDM's real envelope is separately exercised by apply/reapply/release.
    single_input_service = "xrdp-sesman"
    Path(f"/etc/pam.d/{single_input_service}").write_text(
        "@include common-auth\n@include common-account\n@include common-session\n")
    common = Path("/etc/pam.d/common-auth")
    slot = Path("/etc/pam.d/fic-empty-password")
    neutral = slot.read_bytes()
    baseline = common.read_bytes()
    selection = Path("/var/lib/pam/auth").read_bytes()
    outer = Path("/etc/pam.d/sddm").read_bytes()

    def step(command, expected=None):
        code, output = driver(command)
        if code != 0 or (expected and expected not in output):
            raise RuntimeError(f"{command} failed; see sanitized output")
        check(command, True)

    def total_records():
        _, output = driver("journal-empty")
        return int(re.search(r"\btotal=(\d+)", output).group(1))

    def verify_single_input(password):
        return pam_auth(single_input_service, EMPTY_USER, password + totp(secret), "-")

    for order in ("standalone first", "MFA first", "standalone release first"):
        log(f"Compatibility order: {order}")
        run(["chpasswd"], f"{EMPTY_USER}:{PASSWORD}\n", check=True)
        if order == "standalone first":
            step("apply-empty")
            check("standalone slot active", slot.read_bytes() != neutral)
            check("nonempty password with standalone policy", pam_auth("login", USER, PASSWORD, "-")[0] == 0)
            run(["passwd", "-d", EMPTY_USER], check=True)
            check("standalone policy denies empty password",
                  pam_auth("login", EMPTY_USER, "", "-")[0] > 0)
            run(["chpasswd"], f"{EMPTY_USER}:{PASSWORD}\n", check=True)
            faillock_reset(EMPTY_USER)
        step("apply-unlock", "apply=1")
        check("SDDM service envelope is installed",
              b"pam_fic_mfa_session.so role=begin" in Path("/etc/pam.d/sddm").read_bytes())
        if order == "MFA first":
            check("valid password and TOTP with MFA alone",
                  verify_single_input(PASSWORD)[0] == 0)
            run(["passwd", "-d", EMPTY_USER], check=True)
            code, output = verify_single_input("")
            check("MFA alone denies empty password with a correct TOTP",
                  code > 0 and "password_prompts=1" in output)
            run(["chpasswd"], f"{EMPTY_USER}:{PASSWORD}\n", check=True)
            faillock_reset(EMPTY_USER)
        count = total_records()
        step("apply-empty")
        check("standalone guard has independent ownership", slot.read_bytes() != neutral)
        check("standalone adds at most one journal record",
              total_records() == count + (order != "standalone first"))
        count = total_records()
        step("apply-empty")
        check("standalone changes preserve Grace proof", "apply=1" in driver("revise-unlock-grace", "1")[1])
        step("apply-unlock", "apply=1")
        check("reapply does not accumulate journal records", total_records() == count)

        check("valid password and TOTP with both policies",
              verify_single_input(PASSWORD)[0] == 0)
        run(["passwd", "-d", EMPTY_USER], check=True)
        code, output = verify_single_input("")
        check("empty password denied with a correct TOTP",
              code > 0 and "password_prompts=1" in output)
        if order == "standalone release first":
            step("release-empty")
            code, output = verify_single_input("")
            check("MFA still denies empty password with a correct TOTP",
                  code > 0 and "password_prompts=1" in output)
            check("standalone release preserves Grace proof", "apply=1" in driver("revise-unlock-grace", "1")[1])
            step("release-unlock", "release=1")
        else:
            step("release-unlock", "release=1")
            check("standalone still denies empty password after MFA release",
                  pam_auth("login", EMPTY_USER, "", "-")[0] > 0)
            step("release-empty")

        check("no active owners after both releases",
              journal_records() == 0 and "records=0" in driver("journal-empty")[1])
        check("neutral slot and original PAM configuration restored",
              slot.read_bytes() == neutral and common.read_bytes() == baseline and
              Path("/etc/pam.d/sddm").read_bytes() == outer and
              Path("/var/lib/pam/auth").read_bytes() == selection)
        faillock_reset(EMPTY_USER)
        check("stock nullok route allows the empty fixture password after both releases",
              pam_auth("login", EMPTY_USER, "", "-")[0] == 0)
    Path(f"/etc/pam.d/{single_input_service}").unlink()


def main():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    secret = os.environ["FIC_MFA_SECRET"]
    if os.environ.get("FIC_MFA_SCENARIO") == "empty-password":
        run_empty_password_compatibility(secret)
        return finalize("empty-password")
    if os.environ.get("FIC_MFA_SCENARIO") == "sssd":
        run_sssd(secret)
        return finalize("sssd")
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
    (EVIDENCE / "common-auth.active").write_text(Path("/etc/pam.d/common-auth").read_text())
    (EVIDENCE / "selection.active").write_text(Path("/var/lib/pam/auth").read_text())

    common_auth = Path("/etc/pam.d/common-auth").read_text()
    log("--- common-auth ---\n" + common_auth)
    check("real pam-auth-update generated the before gate",
          "pam_succeed_if.so service in kde:sddm:xrdp-sesman:tigervnc:vnc" in common_auth and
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

    # A non-files credential source is not safe behind a files classifier.
    nss = Path("/etc/nsswitch.conf")
    original_nss = nss.read_bytes()
    try:
        nss.write_bytes(original_nss.replace(b"passwd: files\n", b"passwd: files systemd\n"))
        _, proof = driver("verify")
        check("System MFA refuses an additional passwd credential source",
              "verify=FAIL" in proof and "unsupported NSS passwd route" in proof)
    finally:
        nss.write_bytes(original_nss)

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
    # primary has nullok. The differential test proves the OTP itself is valid.
    empty_password_guard_test(secret)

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

    # With no selected SSSD route, an optional absent stock profile
    # must not prevent release of the local System owner.
    stock = Path("/usr/share/pam-configs/sss")
    held_stock = Path("/usr/share/fic-native-test-sss")
    assert not held_stock.exists()
    has_stock = stock.exists()
    if has_stock:
        stock.rename(held_stock)
    try:
        code, output = driver("release")
        check("release of the active topology without libpam-sss",
              code == 0 and "release=1" in output,
              output.splitlines()[-1] if output else "")
        check("release leaves no MFA resource", inspect() == "ABSENT", inspect())
        check("post-release absence without stock SSSD is proven",
              "absent=1" in driver("release-absent")[1])
    finally:
        if has_stock:
            held_stock.rename(stock)
            run(["pam-auth-update", "--disable", "sss"], check=True)
    (EVIDENCE / "common-auth.released").write_text(Path("/etc/pam.d/common-auth").read_text())
    (EVIDENCE / "selection.released").write_text(Path("/var/lib/pam/auth").read_text())

    # Compensation: a real publication reported as failed must be rolled back
    # through pam-auth-update and proven absent.
    code, output = driver("apply-compensate")
    check("failed publication is compensated", code == 0 and "apply=0" in output,
          output.splitlines()[-1] if output else "")
    check("compensation restores the absent state", inspect() == "ABSENT", inspect())
    check("compensation removes the prepared journal record", journal_records() == 0,
          str(journal_records()))

    # Third-party change during compensation: the bytes must be preserved and
    # the compensation must not be reported as successful.
    code, output = driver("apply-compensate-external")
    check("external change makes compensation fail closed", "apply=0" in output,
          output.splitlines()[-1] if output else "")
    check("third-party common-auth bytes are preserved",
          "# FIC-NATIVE-EXTERNAL-CHANGE" in Path("/etc/pam.d/common-auth").read_text())
    check("external-change conflict keeps the Prepared record", journal_records() == 1,
          str(journal_records()))
    driver("reset")
    check("reset releases the conflicted record", journal_records() == 0,
          str(journal_records()))

    # Journal durability failure AFTER the real publication: the mutation is
    # published, the Prepared record is retained, and a later apply confirms it.
    code, output = driver("apply-journal-durability-failure")
    check("journal durability failure reports failure", "apply=0" in output,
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
    return finalize(STRATEGY)


if __name__ == "__main__":
    sys.exit(main())
