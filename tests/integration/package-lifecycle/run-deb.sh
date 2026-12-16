#!/usr/bin/env bash
# No runtime host mounts, ports or host namespaces; actual DEBs are copied in.
set -euo pipefail
[[ $# -ge 2 && $# -le 4 ]] || { echo 'usage: run-deb.sh IMAGE PACKAGE_DIRECTORY [DRIVER [OPTIONAL_OWNER_FIXTURE]]' >&2; exit 2; }
driver=${3:-deb_native.py}
case "$driver" in deb_native.py|purge_failure_native.py|detach_retry_native.py|minimal_runtime_native.py|slow_init_native.py|startup_readiness_native.py|d13_empty_password_native.py|d13_mfa_native.py) ;; *) exit 2 ;; esac
extra=()
if [[ $# == 4 ]]; then
    [[ "$driver" == minimal_runtime_native.py && -f "$4" ]] || exit 2
    extra=(--optional-ownership)
fi
image=$1 packages=$(realpath "$2")
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
name="fic-deb-lifecycle-$$"
out="$repo/build-package-lifecycle/native-$(basename "$image")-$(date -u +%Y%m%dT%H%M%SZ)-$$"
mkdir -p "$out"
echo "Native evidence: $out"
finish() {
    local status=$?
    if [[ $status != 0 ]]; then
        docker exec "$name" journalctl -b --no-pager -u fic.service \
            -u fic-device.service -u systemd-udevd.service >"$out/service-failure.log" 2>&1 || true
    fi
    docker cp "$name:/var/tmp/fic-package-results/." "$out/" >/dev/null 2>&1 || true
    docker rm -f "$name" >/dev/null 2>&1 || true
}
trap finish EXIT
docker run -d --name "$name" --privileged --cgroupns=private --network none \
    --tmpfs /run --tmpfs /tmp -e container=docker -e FIC_PACKAGE_LIFECYCLE_NATIVE=1 \
    -e FIC_HOST_MNT_INODE="$(stat -Lc %i /proc/self/ns/mnt)" "$image" >/dev/null
docker inspect "$name" > "$out/container.json"
python3 - "$out/container.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))[0]; h=c['HostConfig']
assert h['NetworkMode']=='none' and h['CgroupnsMode']=='private'
assert not h['Binds'] and not h['PortBindings'] and h['PidMode'] in ('', 'private') and h['IpcMode']!='host'
assert all(m['Type']=='tmpfs' and m['Destination'] in ('/run','/tmp') for m in c['Mounts'])
PY
docker exec "$name" timeout 60 sh -ec 'until systemctl show-environment >/dev/null 2>&1; do sleep .1; done'
docker exec "$name" timeout 60 sh -c 'systemctl is-system-running --wait >/dev/null 2>&1; exit 0'
docker cp "$repo/tests/integration/package-lifecycle/hardware_inventory.py" "$name:/usr/local/bin/hardware_inventory.py"
docker exec "$name" mkdir -p /var/tmp/fic-packages
docker cp "$packages/." "$name:/var/tmp/fic-packages/"
docker cp "$repo/tests/integration/package-lifecycle/$driver" "$name:/usr/local/bin/deb-native.py"
if [[ $# == 4 ]]; then docker cp "$4" "$name:/usr/local/bin/optional-owner-fixture"; fi
if [[ "$driver" == startup_readiness_native.py ]]; then
    [[ -f "${FIC_STARTUP_TEST_BINARY:-}" ]] || { echo 'FIC_STARTUP_TEST_BINARY required' >&2; exit 2; }
    docker cp "$FIC_STARTUP_TEST_BINARY" "$name:/usr/local/bin/startup-readiness-tests"
    docker cp "$repo/tests/integration/package-lifecycle/slow_init_native.py" "$name:/var/tmp/slow_init_native.py"
fi
if [[ "$driver" == d13_empty_password_native.py ]]; then
    [[ -f "${FIC_D13_OWNERSHIP_TEST_BINARY:-}" ]] || { echo 'FIC_D13_OWNERSHIP_TEST_BINARY required' >&2; exit 2; }
    docker cp "$FIC_D13_OWNERSHIP_TEST_BINARY" "$name:/usr/local/bin/d13-ownership-tests"
    docker cp "$repo/tests/integration/sssd-research/common.py" "$name:/usr/local/bin/common.py"
    docker cp "$repo/tests/integration/sssd-research/r2_auth.py" "$name:/usr/local/bin/r2_auth.py"
    docker cp "$repo/tests/integration/sssd-research/ldap_fixture.py" "$name:/usr/local/bin/ldap_fixture.py"
    docker cp "$repo/tests/integration/sssd-research/pam-probe.py" "$name:/usr/local/bin/pam-probe.py"
fi
if [[ "$driver" == d13_mfa_native.py ]]; then
    if [[ -n "${FIC_D13_MFA_UPGRADE_PACKAGES:-}" ]]; then
        docker exec "$name" mkdir -p /var/tmp/fic-upgrade-packages
        docker cp "$(realpath "$FIC_D13_MFA_UPGRADE_PACKAGES")/." "$name:/var/tmp/fic-upgrade-packages/"
    fi
    [[ -f "${FIC_D13_MFA_PROBE:-}" ]] || { echo 'FIC_D13_MFA_PROBE required' >&2; exit 2; }
    docker cp "$FIC_D13_MFA_PROBE" "$name:/usr/local/bin/d13-mfa-proof"
    docker cp "$repo/tests/integration/package-lifecycle/$driver" "$name:/usr/local/bin/d13-mfa-native.py"
    [[ -f "${FIC_D13_MFA_SSH_MODULE:-}" ]] || { echo 'FIC_D13_MFA_SSH_MODULE required' >&2; exit 2; }
    docker cp "$FIC_D13_MFA_SSH_MODULE" "$name:/var/tmp/pam_fic_ssh_stage.so"
    docker cp "$repo/tests/integration/pam-mfa-d13/ssh_gate.py" "$name:/usr/local/bin/ssh_gate.py"
    docker cp "$repo/tests/integration/pam-mfa-d13/unified_cases.py" "$name:/usr/local/bin/unified_cases.py"
    for fixture in auth.c outcome.c ssh_observer.c; do
        docker cp "$repo/tests/integration/pam-mfa-d13/$fixture" "$name:/var/tmp/$fixture"
    done
    for fixture in common.py r2_auth.py ldap_fixture.py; do
        docker cp "$repo/tests/integration/sssd-research/$fixture" "$name:/usr/local/bin/$fixture"
    done
fi
if [[ -n "${FIC_D13_SSH_CUTOVER_DRIVER:-}" ]]; then
    [[ "$driver" == d13_mfa_native.py && -f "$FIC_D13_SSH_CUTOVER_DRIVER" &&
        -f "${FIC_D13_INCIDENT_PAM_MODULE:-}" ]] || exit 2
    token=$(cat /proc/sys/kernel/random/uuid)
    cutover_scope=${FIC_D13_SSH_CUTOVER_SCOPE:-local}
    [[ "$cutover_scope" == local || "$cutover_scope" == sssd ]] || exit 2
    docker exec -e FIC_OPENSSH_DISPOSABLE="$token" "$name" sh -ec '
        test -e /.dockerenv
        test "$(readlink /proc/self/ns/user)" = "user:[4026531837]"
        mkdir -m 700 /run/fic-openssh-work
        printf %s "$FIC_OPENSSH_DISPOSABLE" > /run/fic-openssh-work/runner-marker
    '
    docker cp "$FIC_D13_SSH_CUTOVER_DRIVER" "$name:/usr/local/bin/fic-openssh-driver"
    docker cp "$FIC_D13_INCIDENT_PAM_MODULE" "$name:/var/tmp/pam_fic_access-cutover.so"
    docker cp "$repo/tests/integration/verified_config_service/openssh_native/mfa_cases.py" "$name:/usr/local/bin/mfa_cases.py"
    docker exec -e FIC_D13_SSH_CUTOVER="$cutover_scope" -e FIC_OPENSSH_DISPOSABLE="$token" \
        -e FIC_D13_MFA_PACKAGE_LIFECYCLE="${FIC_D13_MFA_PACKAGE_LIFECYCLE:-}" \
        -e FIC_MFA_FOLLOWUP_CASE="${FIC_MFA_FOLLOWUP_CASE:-}" \
        -e FIC_MFA_FAILLOCK_STRATEGY="${FIC_MFA_FAILLOCK_STRATEGY:-preauth_required}" \
        -e FIC_OPENSSH_HOST_MNT="$(stat -Lc '%d:%i' /proc/self/ns/mnt)" \
        -e FIC_OPENSSH_HOST_ROOT="$(stat -Lc '%d:%i' /)" \
        "$name" python3 /usr/local/bin/deb-native.py
    exit
fi
docker exec -e FIC_A2_TEST_GROUP="${FIC_STARTUP_TEST_GROUP:-all}" \
    -e FIC_D13_MFA_PACKAGE_LIFECYCLE="${FIC_D13_MFA_PACKAGE_LIFECYCLE:-}" \
        -e FIC_MFA_FOLLOWUP_CASE="${FIC_MFA_FOLLOWUP_CASE:-}" \
        -e FIC_MFA_FAILLOCK_STRATEGY="${FIC_MFA_FAILLOCK_STRATEGY:-preauth_required}" \
    -e FIC_D13_SSH_FAILLOCK="${FIC_D13_SSH_FAILLOCK:-}" "$name" python3 /usr/local/bin/deb-native.py "${extra[@]}"
