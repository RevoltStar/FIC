#!/usr/bin/env bash
# Real production DEB/daemon lifecycle in an isolated Debian 13 systemd guest.
# Arguments: directory of exact DEB artifacts and new evidence directory.
set -euo pipefail

debs=$(realpath "${1:?production DEB directory}")
evidence=$(realpath -m "${2:?new evidence directory}")
image=${FIC_C2_SYSTEMD_IMAGE:-localhost/fic-c2-systemd:debian13}
mkdir "$evidence"
name="fic-c2-lifecycle-$$"
cleanup() {
    local rc=$?
    if podman container exists "$name"; then
        if [[ $rc -ne 0 ]]; then
            timeout 10 podman exec "$name" journalctl -b -u fic.service --no-pager -n 100 \
                > "$evidence/daemon-failure.log" 2>&1 || true
        fi
        podman rm -f -t 10 "$name" >/dev/null
    fi
    if podman container exists "$name"; then
        printf '%s\n' 'cleanup FAIL' > "$evidence/cleanup.txt"
        exit 1
    fi
    printf '%s\n' 'isolated container removed' > "$evidence/cleanup.txt"
    exit "$rc"
}
trap cleanup EXIT
podman run -d --name "$name" --systemd always -v "$debs:/packages:ro" "$image" >/dev/null
for attempt in $(seq 1 30); do
    if podman exec "$name" systemctl show -p SystemState --value > "$evidence/systemd.txt"; then
        break
    fi
    sleep 1
done
podman exec -i "$name" bash -se > "$evidence/lifecycle.txt" 2>&1 <<'GUEST'
test "$(ps -p 1 -o comm=)" = systemd
test -e /run/.containerenv
grep -qx 'VERSION_ID="13"' /etc/os-release
export DEBIAN_FRONTEND=noninteractive
packages=(fic fic-cli fic-dick fic-session-agent)
paths=()
for package in "${packages[@]}"; do
    matches=(/packages/"${package}"_*_debian13_amd64.deb)
    test "${#matches[@]}" -eq 1
    test -f "${matches[0]}"
    paths+=("${matches[0]}")
done
sha256sum "${paths[@]}"
pam-auth-update --disable pwquality
apt-get update -qq
apt-get install -y --no-install-recommends "${paths[@]}"
test "$(cat /var/lib/fic-lifecycle/status)" = INSTALLED
systemctl is-active --quiet fic.service
cli=/opt/fic/bin/fic-cli
history=enable_password_history
quality=enable_password_quality
state=/var/lib/pam/password
stack=/etc/pam.d/common-password
set_policy() { "$cli" policy "$1" IDENTITY_ACCESS "$2"; }
apply_policy() {
    local output
    output=$("$cli" policy apply IDENTITY_ACCESS "$1")
    printf '%s\n' "$output"
    grep -Eq 'applied=1, failed=0' <<<"$output"
}
selected() { grep -Fxq "Module: $1" "$state"; }
active_history_initial() {
    selected fic-password-history-initial-hook
    ! selected fic-password-history-hook || return 1
    grep -Eq '^password\s+requisite\s+pam_pwquality\.so retry=3 local_users_only' "$stack"
}
set_policy enable "$history"
apply_policy "$history"
active_history_initial
cp "$stack" /tmp/fic-c2-initial-stack
apply_policy "$history"
cmp /tmp/fic-c2-initial-stack "$stack"
set_policy enable "$quality"
apply_policy "$quality"
selected fic-password-quality-hook
selected fic-password-history-hook
! selected fic-password-history-initial-hook || exit 1
grep -Fxq 'password requisite pam_pwquality.so retry=3 local_users_only' /etc/pam.d/fic-password-quality
set_policy disable "$quality"
active_history_initial
set_policy disable "$history"
! selected fic-password-history-initial-hook || exit 1
! grep -Eq '^password\s+requisite\s+pam_pwquality\.so' "$stack" || exit 1
echo 'installed daemon HistoryInitial enable/reapply/consumer transition/release PASS'

# A stock Quality selection belongs to the administrator. Release active
# History through ordinary package uninstall and preserve that baseline.
pam-auth-update --enable pwquality
cp "$stack" /tmp/fic-c2-foreign-stack
set_policy enable "$history"
apply_policy "$history"
selected fic-password-history-hook
selected pwquality
test ! -e /etc/fic-uninstall-overload
apt-get remove -y "${packages[@]}"
test "$(cat /var/lib/fic-lifecycle/status)" = REMOVED
test ! -e /opt/fic/bin/fic
test -f /opt/fic/db/mutation-journal.json
test -f /opt/fic/db/mutation-journal.json.initialized
selected pwquality
cmp /tmp/fic-c2-foreign-stack "$stack"
apt-get purge -y "${packages[@]}"
test "$(cat /var/lib/fic-lifecycle/status)" = REMOVED
test ! -e /opt/fic/db/mutation-journal.json
test ! -e /opt/fic/db/mutation-journal.json.initialized
test -z "$(dpkg --audit)"
selected pwquality
cmp /tmp/fic-c2-foreign-stack "$stack"
! grep -Eq '^password.*fic-password-(history|quality)' "$stack" || exit 1
echo 'ordinary active remove/purge PASS; foreign stack preserved byte-for-byte'
GUEST
printf '%s\n' 'production package lifecycle PASS'
