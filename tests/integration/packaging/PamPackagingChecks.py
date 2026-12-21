#!/usr/bin/env python3
"""Static PAM profile contracts; physical hook proofs live in PackagePamHooksTests/native gates."""
from pathlib import Path
import re
import sys

def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def field(profile: str, name: str) -> str:
    match = re.search(rf"^{re.escape(name)}:\s*(.+)$", profile, re.MULTILINE)
    require(match is not None, f"PAM profile has no {name} field")
    return match.group(1).strip()


def optional_field(profile: str, name: str) -> str:
    match = re.search(rf"^{re.escape(name)}:\s*(.+)$", profile, re.MULTILINE)
    return "" if match is None else match.group(1).strip()


def function_body(script: str, name: str) -> str:
    match = re.search(
        rf"^{re.escape(name)}\(\) \{{\n(?P<body>.*?)^\}}$",
        script,
        re.MULTILINE | re.DOTALL,
    )
    require(match is not None, f"packaging builder has no function {name}")
    return match.group("body")


FAILLOCK_HOOKS = (
    "fic-faillock-hook-preauth",
    "fic-faillock-hook-authfail",
    "fic-faillock-hook-authsucc",
    "fic-faillock-hook-account",
)
PERMANENT_HOOKS = (*FAILLOCK_HOOKS, "fic-incident-access")
LEGACY_POLICY_PROFILES = (
    "fic-faillock-notify",
    "fic-faillock-preauth-required",
    "fic-faillock-authsucc",
    "fic-pwquality",
    "fic-pwhistory",
)

# C2 managed password hook profiles: package payload, attached only
# through an explicit administrator pam-auth-update selection, never by the
# package itself. Three distinct activation identities: the quality
# producer, the history consumer (use_authtok) and the history initial
# producer — each with ONE semantic include target.
PASSWORD_HOOKS = ("fic-password-quality-hook", "fic-password-history-hook",
                  "fic-password-history-initial-hook")
MFA_V1_PROFILES = ("fic-mfa-before", "fic-mfa-empty-password-guard",
                   "fic-mfa-after", "fic-sss-failfast")


def main() -> int:
    root = Path(sys.argv[1])
    profile_dir = root / "packaging/deb/pam-configs"
    expected = {
        "fic-faillock-notify": {
            "Name": "FIC PAM faillock pre-authentication and account check",
            "Priority": "1025",
            "rules": (
                "pam_faillock.so preauth",
                "required\t\t\tpam_faillock.so",
            ),
        },
        "fic-faillock-authfail": {
            "Name": "FIC PAM faillock failed authentication counter",
            "Priority": "1",
            "rules": ("[default=die]\t\t\tpam_faillock.so authfail",),
        },
        "fic-faillock-preauth-required": {
            "Name": "FIC PAM faillock pre-authentication and account check (required)",
            "Priority": "1025",
            "rules": (
                "pam_faillock.so preauth",
                "required\t\t\tpam_faillock.so",
            ),
        },
        "fic-faillock-authsucc": {
            "Name": "FIC PAM faillock success accounting and lock denial",
            "Priority": "1025",
            "rules": ("required\t\t\tpam_faillock.so authsucc",),
        },
        "fic-faillock-hook-preauth": {
            "Name": "FIC permanent pam_faillock preauth hook",
            "Priority": "100000",
            "rules": ("include                     fic-faillock-preauth",),
        },
        "fic-faillock-hook-authfail": {
            "Name": "FIC permanent pam_faillock authfail hook",
            "Priority": "-100000",
            "rules": ("include                     fic-faillock-authfail",),
        },
        "fic-faillock-hook-authsucc": {
            "Name": "FIC permanent pam_faillock authsucc hook",
            "Priority": "-100000",
            "rules": ("include                     fic-faillock-authsucc",),
        },
        "fic-faillock-hook-account": {
            "Name": "FIC permanent pam_faillock account hook",
            "Priority": "100000",
            "rules": ("include                     fic-faillock-account",),
        },
        "fic-incident-access": {
            "Name": "FIC permanent incident access account gate",
            "Priority": "100001",
            "rules": ("required                    pam_fic_access.so",),
        },
        "fic-pwquality": {
            "Name": "FIC PAM password quality checking",
            "Priority": "1024",
            "rules": ("requisite\t\t\tpam_pwquality.so retry=3",),
        },
        "fic-pwhistory": {
            "Name": "FIC PAM password history checking",
            "Priority": "1023",
            "rules": (
                "pam_pwhistory.so use_authtok",
                "requisite\t\t\tpam_pwhistory.so",
            ),
        },
        "fic-password-quality-hook": {
            "Name": "FIC password quality hook",
            "Priority": "1024",
            "rules": (
                "include                     fic-password-quality",
            ),
        },
        "fic-password-history-hook": {
            "Name": "FIC password history hook",
            "Priority": "1023",
            "rules": (
                "include                     fic-password-history",
            ),
        },
        "fic-password-history-initial-hook": {
            "Name": "FIC password history initial hook",
            "Priority": "1022",
            "rules": (
                "include                     fic-password-history-initial",
            ),
        },
    }
    prohibited_arguments = (
        "deny=",
        "fail_interval=",
        "unlock_time=",
        "remember=",
        "enforce_for_root",
        "try_first_pass",
    )

    for name, contract in expected.items():
        path = profile_dir / name
        require(path.is_file() and not path.is_symlink(), f"missing physical PAM profile: {name}")
        profile = path.read_text(encoding="utf-8")
        require(field(profile, "Name") == contract["Name"], f"wrong Name in {name}")
        require(field(profile, "Default") == "no", f"{name} must default to disabled")
        require(field(profile, "Priority") == contract["Priority"], f"wrong Priority in {name}")
        for rule in contract["rules"]:
            require(rule in profile, f"{name} is missing rule: {rule}")
        for argument in prohibited_arguments:
            require(argument not in profile, f"{name} embeds policy argument: {argument}")

    # C2: three distinct activation identities for the FIC-owned password
    # hooks. They are immutable package infrastructure: Primary password
    # type, exact priorities, Default: no, and the exact include targets
    # into the package-owned managed slots. They are never enabled by the
    # package (activation-time attach is a later, explicitly separate
    # step), and the initial producer and the consumer are two separate
    # explicit identities — no Password-Initial switching of a single
    # history profile.
    quality_hook = (profile_dir / "fic-password-quality-hook").read_text(encoding="utf-8")
    history_hook = (profile_dir / "fic-password-history-hook").read_text(encoding="utf-8")
    history_initial_hook = (profile_dir / "fic-password-history-initial-hook").read_text(encoding="utf-8")
    for hook_name, hook in (("fic-password-quality-hook", quality_hook),
                            ("fic-password-history-hook", history_hook),
                            ("fic-password-history-initial-hook",
                             history_initial_hook)):
        require(field(hook, "Password-Type") == "Primary",
                f"{hook_name} Password-Type is not Primary")
        require(optional_field(hook, "Auth-Type") == "" and
                optional_field(hook, "Account-Type") == "",
                f"{hook_name} must only register password facility rules")
    local_history_gate = "[success=ignore perm_denied=1 default=die] pam_localuser.so"
    hook_rules = (
        ("quality", quality_hook, ("include fic-password-quality",)),
        ("history consumer", history_hook, (
            local_history_gate,
            "include fic-password-history",
        )),
        ("history initial", history_initial_hook, (
            local_history_gate,
            "include fic-password-history-initial",
            "[success=1 perm_denied=ignore default=die] pam_localuser.so",
            "requisite pam_pwquality.so retry=3 local_users_only",
        )),
    )
    for name, profile, expected_rules in hook_rules:
        for section in ("Password", "Password-Initial"):
            block = re.search(rf"^{section}:\n((?:[ \t]+[^\n]*\n)+)",
                              profile, re.MULTILINE)
            require(block is not None, f"{name} hook missing {section} section")
            actual_rules = tuple(" ".join(line.split())
                                 for line in block.group(1).splitlines())
            require(actual_rules == expected_rules,
                    f"{name} hook {section} rules are not canonical: {actual_rules}")

    # C2 priority ordering (pam-auth-update sorts Primary password
    # profiles by descending priority; the stock Debian/Ubuntu `unix`
    # profile has priority 256). The v7-verified stack order is
    # quality producer < history consumer < pam_unix ("<" = earlier in
    # the generated stack). The initial producer profile is never
    # co-selected with the consumer profile, so it only has to keep its
    # producer position before pam_unix.
    quality_priority = int(field(quality_hook, "Priority"))
    history_priority = int(field(history_hook, "Priority"))
    history_initial_priority = int(field(history_initial_hook, "Priority"))
    stock_unix_password_priority = 256
    require(quality_priority > history_priority > stock_unix_password_priority,
            "C2 ordering violated: quality producer must sort before the "
            "history consumer, both before stock unix (256)")
    require(stock_unix_password_priority < history_initial_priority,
            "the history initial producer must sort before stock unix "
            "(256) to keep the producer position")
    require(history_initial_priority != history_priority,
            "the history initial and consumer identities must have "
            "distinct deterministic priorities")

    # The three managed password slots ship as canonical-neutral package
    # payload: package owns existence, runtime policy + journal own state.
    slot_payload_dir = root / "packaging/deb/pam-slots"
    neutral_slot_body = "# FIC managed password slot: state=neutral\n"
    for slot in ("fic-password-quality", "fic-password-history",
                 "fic-password-history-initial"):
        slot_path = slot_payload_dir / slot
        require(slot_path.is_file() and not slot_path.is_symlink(),
                f"missing managed password slot payload: {slot}")
        require(slot_path.read_text(encoding="utf-8") == neutral_slot_body,
                f"managed password slot {slot} payload is not canonical neutral")

    notify = (profile_dir / "fic-faillock-notify").read_text(encoding="utf-8")
    require(field(notify, "Auth-Type") == "Primary", "notify profile Auth-Type is not Primary")
    require(field(notify, "Account-Type") == "Primary", "notify profile Account-Type is not Primary")
    require("requisite\t\t\tpam_faillock.so preauth local_users_only" in notify,
            "notify profile has wrong preauth control or scope")
    require("required\t\t\tpam_faillock.so local_users_only" in notify,
            "notify profile has wrong account control or scope")

    authfail = (profile_dir / "fic-faillock-authfail").read_text(encoding="utf-8")
    require(field(authfail, "Auth-Type") == "Primary", "authfail profile Auth-Type is not Primary")
    require("[default=die]\t\t\tpam_faillock.so authfail local_users_only" in authfail,
            "authfail profile has wrong control or scope")
    preauth_required = (profile_dir / "fic-faillock-preauth-required").read_text(encoding="utf-8")
    require(field(preauth_required, "Auth-Type") == "Primary",
            "preauth-required profile Auth-Type is not Primary")
    require(field(preauth_required, "Account-Type") == "Primary",
            "preauth-required profile Account-Type is not Primary")
    require("required\t\t\tpam_faillock.so preauth local_users_only" in preauth_required,
            "preauth-required profile has wrong preauth control or scope")
    require("required\t\t\tpam_faillock.so local_users_only" in preauth_required,
            "preauth-required profile has wrong account control or scope")
    authsucc = (profile_dir / "fic-faillock-authsucc").read_text(encoding="utf-8")
    # authsucc must run in the Additional auth block: a Primary authsucc is
    # jumped over by successful primary credential providers (success=N
    # jumps past the whole primary block into pam_permit), which lets a
    # locked user with a correct password authenticate.
    require(field(authsucc, "Auth-Type") == "Additional",
            "authsucc profile Auth-Type is not Additional; Primary authsucc "
            "is bypassed by primary provider success jumps")
    require("required\t\t\tpam_faillock.so authsucc local_users_only" in authsucc,
            "authsucc profile has wrong control; upstream sufficient must not "
            "be copied blindly and the denial must not be skippable")
    require("sufficient" not in authsucc, "authsucc profile must not use sufficient control")
    require("Account-Type" not in authsucc,
            "authsucc profile must not add an account pam_faillock phase")
    # The three strategy-selector profiles conflict with each other so
    # pam-auth-update cannot generate a mixed strategy. The shared authfail
    # profile must not conflict with them because every strategy recipe
    # enables authfail together with one selector.
    selector_profiles = {
        "fic-faillock-notify",
        "fic-faillock-preauth-required",
        "fic-faillock-authsucc",
    }
    for conflicting in selector_profiles:
        profile = (profile_dir / conflicting).read_text(encoding="utf-8")
        conflicts = optional_field(profile, "Conflicts")
        for other in selector_profiles:
            if other == conflicting:
                continue
            require(other in conflicts,
                    f"{conflicting} does not declare a Conflicts entry for {other}")
        require("fic-faillock-authfail" not in conflicts,
                f"{conflicting} conflicts with the shared authfail profile")
    authfail_conflicts = optional_field(authfail, "Conflicts")
    for selector in selector_profiles:
        require(selector not in authfail_conflicts,
                f"authfail conflicts with required selector {selector}")

    quality = (profile_dir / "fic-pwquality").read_text(encoding="utf-8")
    require(field(quality, "Password-Type") == "Primary",
            "pwquality profile Password-Type is not Primary")
    require("pwquality" not in optional_field(quality, "Conflicts").split(),
            "fic-pwquality must not conflict with the distro pwquality profile")

    history = (profile_dir / "fic-pwhistory").read_text(encoding="utf-8")
    require(field(history, "Password-Type") == "Primary", "history profile Password-Type is not Primary")
    require("Password-Initial:" in history, "history profile has no Password-Initial stanza")


    # Historical Debian 13 MFA v1 fixtures still used by native tests.
    # Their contents remain checked independently of production staging.
    before = (profile_dir / "fic-mfa-before").read_text(encoding="utf-8")
    guard = (profile_dir / "fic-mfa-empty-password-guard").read_text(encoding="utf-8")
    after = (profile_dir / "fic-mfa-after").read_text(encoding="utf-8")
    require(field(before, "Auth-Type") == "Primary" and
            field(before, "Priority") == "50000",
            "fic-mfa-before must be the Primary single-input gate at priority 50000")
    require(field(guard, "Auth-Type") == "Additional" and
            field(guard, "Priority") == "-99998",
            "empty-password guard must be Additional at priority -99998")
    require(field(after, "Auth-Type") == "Additional" and
            field(after, "Priority") == "-99999",
            "fic-mfa-after must be Additional at priority -99999")
    selector = "kde:sddm:xrdp-sesman:tigervnc:vnc"
    require(before.count(selector) == 1 and after.count(selector) == 1,
            "both MFA branches must use the same single-input selector")
    require("success=done" not in before and "success=done" not in after,
            "the MFA branches must not use success=done")
    require("forward_pass" in before and "forward_pass" not in after,
            "only the single-input branch forwards the primary password")
    require("[success=4 auth_err=ignore default=die]" in after and
            after.count("[success=1 ignore=ignore default=die] pam_fic_unlock_totp.so") == 1,
            "unlock must fail closed and skip exactly the in-process OTP on success")
    require(all(profile.count("[success=ignore perm_denied=3 default=die] pam_localuser.so") == 1
                for profile in (before, after)),
            "MFA profiles must skip their factor only for non-local subjects")
    fixed_service = (root / "fic/src/resources/pam/fic-unlock-totp").read_text(encoding="utf-8")
    require(fixed_service == "auth [success=ok default=die] pam_google_authenticator.so "
            "user=root secret=/etc/security/fic-mfa/totp-${USER} noskewadj\n",
            "helper must use the existing protected Google TOTP provider only")
    require("[success=ignore perm_denied=1 default=die] pam_localuser.so" in guard and
            "[success=ok default=die] pam_unix.so use_first_pass" in guard,
            "MFA guard must reuse the exact fail-fast local password body")
    sss_derivative = (profile_dir / "fic-sss-failfast").read_text(encoding="utf-8")
    require("[success=end auth_err=ignore user_unknown=ignore default=die]" in sss_derivative,
            "SSSD derivative must fail closed on provider errors only")
    require("Account-Type: Additional" in sss_derivative and
            "Password-Initial:" in sss_derivative,
            "SSSD derivative must preserve the non-auth management groups")
    deb_builder = (root / "packaging/deb/build-fic-debian12-deb.sh").read_text(encoding="utf-8")
    require("umask 022" in deb_builder,
            "privileged authentication package directories need deterministic safe modes")
    profile_staging = function_body(deb_builder, "install_fic_pam_profiles")
    profile_list = re.search(r"for profile in ([^;]+); do", profile_staging)
    require(profile_list is not None, "DEB staging has no shared PAM profile list")
    staged_profiles = profile_list.group(1).split()
    for profile in (*PERMANENT_HOOKS, *LEGACY_POLICY_PROFILES,
                    "fic-faillock-authfail", *PASSWORD_HOOKS):
        require(profile in staged_profiles, f"DEB staging does not install {profile}")
    postinst = (root / "packaging/deb/lifecycle/fic.postinst").read_text(encoding="utf-8")
    for profile in MFA_V1_PROFILES:
        require(profile not in deb_builder and profile not in postinst,
                f"obsolete MFA v1 profile {profile} enters DEB staging or activation")
    require("libpam-google-authenticator" not in deb_builder,
            "production DEB must not depend on the legacy MFA v1 provider")

    empty_hook = (profile_dir / "fic-empty-password-hook").read_text(encoding="utf-8")
    require(field(empty_hook, "Default") == "no" and
            field(empty_hook, "Auth-Type") == "Additional" and
            field(empty_hook, "Priority") == "-100001" and
            re.search(r"^Auth:\n[ \t]+substack fic-empty-password\n\Z", empty_hook, re.MULTILINE),
            "permanent empty-password hook must retain its dedicated substack")
    require((slot_payload_dir / "fic-empty-password").read_text(encoding="utf-8") ==
            "# FIC empty-password slot v1 neutral\nauth optional pam_deny.so\n",
            "empty-password slot payload must be canonical neutral")
    require('pam-configs/fic-empty-password-hook"' in profile_staging and
            'pam-slots/fic-empty-password"' in function_body(deb_builder, "install_fic_pam_slots") and
            "pam-auth-update --enable fic-empty-password-hook" in postinst,
            "Debian 13 package must retain the permanent empty-password hook and slot")

    fic_cmake = (root / "fic/CMakeLists.txt").read_text(encoding="utf-8")
    require('if(FIC_MFA_V2_BACKEND)\n    include("${CMAKE_CURRENT_SOURCE_DIR}/MfaV2Payload.cmake")\nendif()'
            in fic_cmake, "production MFA v2 payload must follow the platform backend selection")
    legacy_install = re.search(r"^if\(TARGET pam_fic_ssh_stage AND NOT FIC_MFA_V2_BACKEND\)\n"
                               r"(.*?)^endif\(\)", fic_cmake, re.MULTILINE | re.DOTALL)
    require(legacy_install is not None and
            "WORLD_READ WORLD_EXECUTE SETUID COMPONENT fic" in legacy_install.group(1) and
            '"${FIC_SHARE_DIR}/unlock-pam" COMPONENT fic' in legacy_install.group(1),
            "legacy helper and fixed PAM service must be confined to the v1 install branch")
    mfa_payload = " ".join((root / "fic/MfaV2Payload.cmake").read_text(encoding="utf-8").split())
    require('install(TARGETS fic-pam-factor fic-pam-ssh-v2 fic-pam-unlock-v2 '
            'LIBRARY DESTINATION "${FIC_ACCESS_PAM_MODULE_DIR}" COMPONENT fic)'
            in mfa_payload,
            "production MFA v2 modules must install into the platform PAM directory")
    require('install(TARGETS fic-unlock-v2 RUNTIME DESTINATION "${FIC_UNLOCK_TOTP_BINDIR}" '
            'PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE '
            'WORLD_READ WORLD_EXECUTE SETUID COMPONENT fic)' in mfa_payload,
            "production unlock helper must install setuid with mode 4755 in the fic component")
    fic_deb = function_body(deb_builder, "build_fic_package")
    require("'*/security/pam_fic_*.so'" in fic_deb and
            'fic_dependency_binaries+=("$package_root/usr/libexec/fic/fic-unlock-mfa-v2")' in fic_deb and
            'detect_binary_depends "${fic_dependency_binaries[@]}"' in fic_deb,
            "DEB dependency scanning must include the installed PAM modules and v2 helper")

    hooks=(root/'fic/src/daemon/PackagePamHooks.cpp').read_text()
    helper=(root/'fic/package/PackageInfrastructureMain.cpp').read_text()
    for profile in FAILLOCK_HOOKS:
        require(profile in hooks,'missing permanent hook '+profile)
    require('proveDetached' in helper and 'proveStopped' in helper,'package detach lacks physical proofs')
    require('rollbackPolicyBeforeDisable' not in helper and 'MutationJournal' not in helper,
            'infrastructure helper must not be an offline rollback engine')
    for kind,file in [('deb','fic.prerm'),('rpm','fic.preun')]:
        text=(root/'packaging'/kind/'lifecycle'/file).read_text()
        require('fic-package-infrastructure remove' in text,'missing closed infrastructure entrypoint')
        require('control ' not in text and 'prerm-prepare' not in text,'obsolete offline policy release')
    print('PASS: PAM profile/static package boundary checks; no native authentication claim')
    return 0

if __name__ == '__main__':
    sys.exit(main())
