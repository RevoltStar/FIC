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
# The package writer census must read procfs executable links across guest UIDs.
podman run -d --name "$name" --systemd always --cap-add SYS_PTRACE \
    -v "$debs:/packages:ro" "$image" >/dev/null
for attempt in $(seq 1 30); do
    if podman exec "$name" systemctl show -p SystemState --value > "$evidence/systemd.txt"; then
        break
    fi
    sleep 1
done
podman exec -i "$name" bash -s > "$evidence/lifecycle.txt" 2>&1 < "$(dirname "$0")/pam_c2_systemd_lifecycle_guest.sh"
printf '%s\n' 'production package lifecycle PASS'
