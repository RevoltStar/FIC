#!/bin/bash
set -euo pipefail
[[ $# == 3 ]] || { echo "usage: $0 DEBIAN13_BUILD HOTP|TOTP|FIDO|REBOOT|OPERATIONS|RECOVERY|SSSD_POLICY GUEST_LOG" >&2; exit 2; }
here=$(dirname -- "$(realpath -- "$0")")
source=$(realpath -- "$here/../../../../..")
build=$(realpath -- "$1")
factor=$2
faillock=${FIC_SSH_MIXED_FAILLOCK:-none}
systemd_session=${FIC_SSH_MIXED_PAM_SYSTEMD:-0}
output=$(realpath -m -- "$3")
case "$factor" in
    HOTP|TOTP|FIDO|REBOOT|OPERATIONS|RECOVERY|SSSD_POLICY) ;;
    *) exit 2 ;;
esac
[[ "$faillock" == none || "$faillock" == preauth_required || "$faillock" == preauth_requisite ]]
[[ "$systemd_session" == 0 || "$systemd_session" == 1 ]]
base=$(mktemp -d "${FIC_SSH_MIXED_TMPDIR:-/dev/shm}/fic-stage9-mixed.XXXXXXXX")
image=${FIC_SSH_MIXED_GUEST_IMAGE:-localhost/fic-stage9-guest:mixed-ldb}
runner="$here/runner.py"
grep -qx 'FIC_MFA_SSH_TESTS:BOOL=ON' "$build/CMakeCache.txt"
d=$(mktemp -d "$base/v2.XXXXXXXX")
printf 'stage 9 QEMU fixture: %s\n' "$d"
tag=fic-stage9-qemu-$$
trap 'podman rm -f "$tag" > /dev/null 2>&1 || :; podman unshare rm -rf -- "$base"' EXIT
podman create --name "$tag" --pull=never --network=none "$image" true >/dev/null
hostboot=$(cat /proc/sys/kernel/random/boot_id)
token=$(cat /proc/sys/kernel/random/uuid)
podman export "$tag" >"$d/rootfs.tar"
podman unshare bash -s "$d" "$build" "$runner" "$hostboot" "$token" "$build/tests/mfa_ssh_mixed_fixture_trust" "$factor" "$source" "$here" "${FIC_SSH_MIXED_VIRTUAL_FIDO:-}" "$faillock" "$systemd_session" <<'ROOTFS'
set -euo pipefail
d=$1 build=$2 runner=$3 hostboot=$4 token=$5 trust=$6 factor=$7 source=$8 here=$9
faillock=${11}
systemd_session=${12}
mkdir "$d/rootfs"
tar -xf "$d/rootfs.tar" -C "$d/rootfs" >/dev/null
r=$d/rootfs
printf 'fic-stage9-guest\n' >"$r/etc/hostname"
printf '/dev/vda / ext4 defaults 0 1\n' >"$r/etc/fstab"
printf %s "$token" >"$r/etc/fic-stage9-guest-token"
chmod 0600 "$r/etc/fic-stage9-guest-token"
a="$r/var/lib/fic-stage9-v2-artifacts"
install -d -m 0700 "$a"
lang="$source/fic/src/resources/lang"
install -D -m 0644 "$lang/en.lang" "$r/usr/share/fic-mfa-v2-experiment/lang/en.lang"
install -D -m 0644 "$lang/ru.lang" "$r/usr/share/fic-mfa-v2-experiment/lang/ru.lang"
install -m 0644 "$runner" "$a/runner.py"
install -m 0644 "$here/stock_fixture.py" "$here/enrollment.py" "$a/"
install -m 0644 "$source/fic/src/resources/config/GLOBAL.conf" "$a/GLOBAL.conf"
install -m 0644 "$source/tests/integration/sssd-research/ldap_fixture.py" "$a/ldap_fixture.py"
if [[ "$faillock" != none || "$factor" == SSSD_POLICY ]]; then
    install -D -m 0755 "$build/tests/fic-pam-c2-wiring-driver" "$r/usr/local/sbin/fic-test-pam-writer"
    install -D -m 0644 "$build/fic/generated/scripts/config/IDENTITY_ACCESS.conf" "$r/opt/fic/config/IDENTITY_ACCESS.conf"
    install -m 0644 "$source/fic/src/resources/config/AUDIT.conf" "$r/opt/fic/config/AUDIT.conf"
    cp -p "$source"/packaging/deb/pam-configs/fic-faillock-hook-* "$r/usr/share/pam-configs/"
    install -m 0644 "$source"/packaging/deb/pam-slots/fic-faillock-* "$r/etc/pam.d/"
fi
install -D -m 0755 "$trust" "$r/usr/local/libexec/fic-stage9-fixture-trust"
if [[ "$factor" == FIDO ]]; then
    install -D -m 0755 "${10:?pass the virtual CTAP2 emulator with FIC_SSH_MIXED_VIRTUAL_FIDO}" \
        "$r/usr/local/libexec/fic-stage9-virtual-fido"
fi
install -m 0755 "$build/tests/mfa_system_daemon" "$a/admin"
install -m 0755 "$build/tests/mfa_ssh_identity_probe" "$r/usr/local/sbin/fic-ssh-identity-probe"
install -m 0644 "$build/tests/pam_fic_factor.so" "$a/"
install -m 0644 "$build/fic/pam_fic_ssh_stage.so" "$a/"
install -m 0644 "$build/tests/pam_fic_ssh_stage_v2.so" "$build/fic/pam_fic_access.so" "$a/"
install -d "$r/etc/systemd/system/multi-user.target.wants" "$r/usr/local/sbin"
cat > "$r/etc/systemd/system/fic-stage9-native.service" <<'UNIT'
[Unit]
Description=FIC stage 9 native acceptance in isolated QEMU
After=local-fs.target
[Service]
Type=oneshot
StandardOutput=journal+console
ExecStart=/usr/local/sbin/fic-stage9-native-qemu
TimeoutStartSec=630
[Install]
WantedBy=multi-user.target
UNIT
if [[ "$factor" == SSSD_POLICY ]]; then
    sed -i 's/TimeoutStartSec=630/TimeoutStartSec=1230/' "$r/etc/systemd/system/fic-stage9-native.service"
fi
ln -s ../fic-stage9-native.service "$r/etc/systemd/system/multi-user.target.wants/fic-stage9-native.service"
printf 'FIC_LAB_HOST_BOOT=%s\nFIC_LAB_TOKEN=%s\nFIC_LAB_QEMU=1\nFIC_MIXED_FACTOR=%s\nFIC_SSH_MIXED_FAILLOCK=%s\nFIC_SSH_MIXED_PAM_SYSTEMD=%s\n' \
    "$hostboot" "$token" "$factor" "$faillock" "$systemd_session" >"$a/fixture.env"
chmod 0600 "$a/fixture.env"
cat >"$r/usr/local/sbin/fic-stage9-native-qemu" <<'GUEST'
#!/bin/bash
set -euo pipefail
a=/var/lib/fic-stage9-v2-artifacts
# Gate physical effects before any wrapper command and reject host boot.
test "$(systemd-detect-virt --vm)" = qemu
test -b /dev/vda && test "$(ls /sys/class/net)" = lo
test "$(cat /proc/1/comm)" = systemd
set -a
. "$a/fixture.env"
set +a
test "$(cat /proc/sys/kernel/random/boot_id)" != "$FIC_LAB_HOST_BOOT"
test "$(cat /etc/fic-stage9-guest-token)" = "$FIC_LAB_TOKEN"
install -d -m 0700 /run/fic-stage9-v2
cp -p "$a"/{*.py,GLOBAL.conf,admin,pam*.so} /run/fic-stage9-v2/
(umask 077; printf %s "$FIC_LAB_TOKEN" >/run/fic-stage9-v2/runner-marker)
trap 'systemctl --no-block poweroff' EXIT
if LANG=C.UTF-8 LC_ALL=C.UTF-8 python3 /run/fic-stage9-v2/runner.py; then
 printf 'FIC_STAGE9_QEMU_FIXTURE_PASS mode=%s\n' "$FIC_MIXED_FACTOR"
else
 result=$?
 if [[ "$result" == 42 && "$FIC_MIXED_FACTOR" == REBOOT ]]; then
   trap - EXIT
   systemctl --no-block reboot
   exit 0
 fi
 printf 'FIC_STAGE9_QEMU_FIXTURE_FAIL mode=%s\n' "$FIC_MIXED_FACTOR"
 exit 1
fi
GUEST
chmod 0755 "$r/usr/local/sbin/fic-stage9-native-qemu"
mapfile -t vmlinux < <(find "$r/boot" -maxdepth 1 -type f -name 'vmlinuz-*')
mapfile -t initrd < <(find "$r/boot" -maxdepth 1 -type f -name 'initrd.img-*')
test "${#vmlinux[@]}" = 1 && test "${#initrd[@]}" = 1
cp "${vmlinux[0]}" "$d/kernel"
cp "${initrd[0]}" "$d/initrd"
chmod 0644 "$d/kernel" "$d/initrd"
truncate -s 1900M "$d/disk.raw"
mke2fs -q -t ext4 -F -d "$r" "$d/disk.raw"
ROOTFS
serial=()
if [[ "$factor" == FIDO ]]; then
    serial=(-chardev "socket,id=one,path=$d/serial.sock,server=on,wait=off"
            -chardev "socket,id=two,path=$d/serial.sock,server=off"
            -serial chardev:one -serial chardev:two)
fi
guest_timeout=660
[[ "$factor" != SSSD_POLICY ]] || guest_timeout=1260
timeout --kill-after=5 "$guest_timeout" qemu-system-x86_64 -accel tcg -smp 2 -m 1024 -nic none \
 -display none -monitor none -serial stdio -snapshot "${serial[@]}" \
 -kernel "$d/kernel" -initrd "$d/initrd" \
 -drive "file=$d/disk.raw,format=raw,if=virtio" \
 -append 'root=/dev/vda rw rootwait console=ttyS0,115200 quiet panic=1' \
 < /dev/null > "$d/qemu.log" 2>&1 || { cp "$d/qemu.log" "$output"; tail -32 "$output"; exit 1; }
cp "$d/qemu.log" "$output"
grep -aE 'MIXED |FIC_STAGE9_QEMU_FIXTURE' "$output"
grep -aq 'FIC_STAGE9_QEMU_FIXTURE_PASS' "$output"
