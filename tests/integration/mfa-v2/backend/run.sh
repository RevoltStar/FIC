#!/bin/bash
set -euo pipefail
[[ $# == 4 ]] || { echo "usage: $0 DEBIAN13_BACKEND_BUILD PAM_BUILD BASELINE_DEBS GUEST_LOG" >&2; exit 2; }
here=$(dirname "$(realpath "$0")")
backend=$(realpath "$1")
pam=$(realpath "$2")
packages=$(realpath "$3")
output=$(realpath -m "$4")
image=${FIC_MFA_BACKEND_GUEST_IMAGE:-localhost/fic-stage112-backend:debian13}
gui_artifacts=${FIC_MFA_BACKEND_GUI_ARTIFACTS:-}
if [[ -n "$gui_artifacts" ]]; then
    [[ ${FIC_MFA_BACKEND_CLIENTS:-0} == 1 ]] || exit 2
    gui_artifacts=$(realpath -m "$gui_artifacts")
fi
lab=$(mktemp -d "${FIC_MFA_BACKEND_TMPDIR:-/tmp}/fic-stage112.XXXXXXXX")
name=fic-stage112-$$
trap 'podman rm -f "$name" >/dev/null 2>&1 || :; podman unshare rm -rf -- "$lab"' EXIT
grep -qx 'FIC_TARGET_PLATFORM:STRING=debian-13' "$backend/CMakeCache.txt"
grep -qx 'BUILD_TESTING:BOOL=OFF' "$backend/CMakeCache.txt"
grep -qx 'FIC_MFA_SYSTEM_TEST_PRODUCT_PATHS:BOOL=ON' "$pam/CMakeCache.txt"
podman create --pull=never --network=none --name "$name" "$image" true >/dev/null
mkdir "$lab/rootfs"
podman export "$name" | podman unshare tar -xf - -C "$lab/rootfs"
podman unshare bash -s "$lab" "$here" "$backend" "$pam" "$packages" \
    "$(cat /proc/sys/kernel/random/boot_id)" "$(cat /proc/sys/kernel/random/uuid)" \
    "${FIC_MFA_BACKEND_SSH:-0}" "${FIC_MFA_BACKEND_CLIENTS:-0}" "$gui_artifacts" <<'ROOTFS'
set -euo pipefail
lab=$1
root=$lab/rootfs
assets=$root/var/lib/fic-stage112
install -d -m 0755 "$assets"
install -m 0644 "$5"/fic_*.deb "$assets/fic.deb"
install -m 0644 "$5"/fic-dick_*.deb "$assets/fic-dick.deb"
install -m 0755 "$3/fic/fic" "$assets/fic"
install -m 0644 "$4/tests/pam_fic_factor.so" "$assets/pam_fic_factor.so"
if [[ "$8" == 1 ]]; then
    install -m 0644 "$4/tests/pam_fic_ssh_stage_v2.so" "$assets/pam_fic_ssh_stage_v2.so"
    touch "$assets/ssh-mode"
fi
if [[ "$9" == 1 ]]; then
    install -m 0755 "$3/fic-cli/fic-cli" "$3/fic-gui/fic-gui" "$assets/"
    install -m 0644 "$2/../../../../fic/src/resources/lang/"{en,ru}.lang "$assets/"
fi
if [[ -n "${10}" ]]; then
    install -m 0644 "$2/gui_probe.py" "$assets/gui_probe.py"
fi
install -m 0644 "$2/guest.py" "$assets/guest.py"
printf '%s\n' "$6" >"$assets/host-boot"
printf '%s\n' "$7" >"$assets/marker"
printf '%s\n' "$7" >"$lab/marker"
ln -sfn /usr/lib/systemd/system/multi-user.target "$root/etc/systemd/system/default.target"
printf '/dev/vda / ext4 defaults 0 1\n' >"$root/etc/fstab"
install -d "$root/etc/systemd/system/multi-user.target.wants" "$root/usr/local/sbin"
cat >"$root/etc/systemd/system/fic-stage112.service" <<'UNIT'
[Unit]
Description=FIC backend integration in a disposable VM
After=systemd-user-sessions.service
[Service]
Type=simple
ExecStart=/usr/local/sbin/fic-stage112
StandardOutput=journal+console
[Install]
WantedBy=multi-user.target
UNIT
ln -s ../fic-stage112.service "$root/etc/systemd/system/multi-user.target.wants/fic-stage112.service"
cat >"$root/usr/local/sbin/fic-stage112" <<'GUEST'
#!/bin/bash
set -euo pipefail
assets=/var/lib/fic-stage112
test "$(findmnt -no SOURCE /)" = /dev/vda
test "$(ls /sys/class/net)" = lo
test "$(cat /proc/sys/kernel/random/boot_id)" != "$(cat "$assets/host-boot")"
case " $(cat /proc/cmdline) " in *" fic.stage112=$(cat "$assets/marker") "*) ;; *) exit 1;; esac
trap 'rc=$?; printf "FIC_STAGE112_RC=%s\n" "$rc"; if [[ $rc == 42 ]]; then
          systemctl --no-block reboot
      else
          if [[ $rc != 0 ]]; then journalctl -b -u fic -u fic-device --no-pager -n 45 || :; fi
          systemctl --no-block poweroff
      fi' EXIT
export DEBIAN_FRONTEND=noninteractive
python3 -B "$assets/guest.py"
GUEST
chmod 0755 "$root/usr/local/sbin/fic-stage112"
cp "$root"/boot/vmlinuz-* "$lab/kernel"
cp "$root"/boot/initrd.img-* "$lab/initrd"
chmod 0644 "$lab/kernel" "$lab/initrd"
truncate -s 2600M "$lab/disk.raw"
mke2fs -q -t ext4 -F -d "$root" "$lab/disk.raw"
rm -rf -- "$root"
ROOTFS
timeout --kill-after=5 480 qemu-system-x86_64 -accel "${FIC_MFA_BACKEND_ACCEL:-kvm}" \
    -smp 2 -m 1536 -nic none -display none -monitor none -serial stdio \
    -kernel "$lab/kernel" -initrd "$lab/initrd" \
    -drive "file=$lab/disk.raw,format=raw,if=virtio" \
    -append "root=/dev/vda rw rootwait console=ttyS0,115200 quiet panic=1 fic.stage112=$(cat "$lab/marker")" \
    </dev/null 2>&1 | sed -uE 's/[[:xdigit:]]{32,}|[A-Z2-7]{32}/[redacted]/g' >"$output"
grep -aE 'FIC_STAGE112|BACKEND .* PASS' "$output"
grep -aq FIC_STAGE112_REBOOT_PASS "$output"
grep -aq FIC_STAGE112_RC=0 "$output"
if [[ -n "$gui_artifacts" ]]; then
    mkdir -p -- "$gui_artifacts"
    for locale in en ru; do
        (cd "$lab" && podman unshare debugfs -R "dump /var/lib/fic-stage112/gui-$locale.xwd gui-$locale.xwd" disk.raw)
        install -m 0644 "$lab/gui-$locale.xwd" "$gui_artifacts/gui-$locale.xwd"
    done
fi
