#!/bin/bash
set -euo pipefail

daemon_build=$1
platform=$2
cli_build=${3:-$daemon_build}
gui_build=${4:-$daemon_build}
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
export DESTDIR="$stage"
cmake --install "$daemon_build" --component fic >/dev/null
cmake --install "$cli_build" --component fic-cli >/dev/null
cmake --install "$gui_build" --component fic-gui >/dev/null

check_absent() {
    for file; do
        if [[ -n $(find "$stage" -name "$file" -print -quit) ]]; then
            echo "Unexpected installed artifact: $file" >&2
            exit 1
        fi
    done
}

check_absent mfa_system_daemon mfa_admin_tests fic-cli-v2 fic-gui-v2 \
    mfa_ssh_identity_probe mfa_ssh_mixed_fixture_trust pam_fic_ssh_handoff_probe.so

if [[ "$platform" != debian-13 ]]; then
    check_absent pam_fic_factor.so pam_fic_ssh_stage_v2.so pam_fic_unlock_v2.so fic-unlock-mfa-v2
    exit
fi

check_absent pam_fic_ssh_stage.so pam_fic_unlock_totp.so pam_fic_mfa_session.so \
    pam_fic_unlock_stage.so fic-unlock-totp

for module in pam_fic_factor pam_fic_ssh_stage_v2 pam_fic_unlock_v2; do
    file=$(find "$stage" -path "*/security/$module.so")
    [[ $(stat -c '%a' "$file") == 644 ]]
    readelf --dyn-syms --wide "$file" > "$stage/exports"
    grep -w pam_sm_authenticate "$stage/exports" >/dev/null
    grep -w pam_sm_setcred "$stage/exports" >/dev/null
    if [[ "$module" == pam_fic_factor ]]; then
        grep -w pam_sm_open_session "$stage/exports" >/dev/null
        grep -w pam_sm_close_session "$stage/exports" >/dev/null
    elif [[ "$module" == pam_fic_unlock_v2 ]]; then
        grep -w pam_sm_acct_mgmt "$stage/exports" >/dev/null
    fi
done
helper="$stage/usr/libexec/fic/fic-unlock-mfa-v2"
[[ $(stat -c '%a' "$helper") == 4755 ]]
[[ $("$stage/opt/fic/bin/fic-cli" mfa --commands) == *" profile "* ]]
for binary in "$stage"/opt/fic/bin/{fic,fic-cli,fic-gui} "$helper"; do
    strings "$binary" > "$stage/strings"
    if grep -E '/run/fic-mfa-v2-test|/usr/local/libexec/fic-unlock-mfa-v2' "$stage/strings"; then
        echo "Fixture path in $binary" >&2
        exit 1
    fi
done
