#!/bin/bash
set -euo pipefail
[[ $# == 3 ]] || { echo "usage: $0 DEBIAN13_IMAGE DEB_DIR GUEST_LOG" >&2; exit 2; }
here=$(dirname "$(realpath "$0")")
packages=$(realpath "$2")
output=$(realpath -m "$3")
provider=${FIC_MFA_PACKAGE_OTP:-TOTP}
race=${FIC_MFA_PACKAGE_SSH_RACE:-0}
related=${FIC_MFA_PACKAGE_RELATED:-0}
profile=${FIC_MFA_PACKAGE_PROFILE:-0}
enrollment=${FIC_MFA_PACKAGE_ENROLLMENT:-0}
keyring=${FIC_MFA_PACKAGE_KEYRING_CHECK:-0}
delayed_helper=${FIC_MFA_PACKAGE_DELAYED_UNLOCK_HELPER:-}
extra=${FIC_MFA_PACKAGE_EXTRA:-0}
lifecycle=${FIC_MFA_PACKAGE_LIFECYCLE:-}
previous=${FIC_MFA_PACKAGE_PREVIOUS_DEBS:-}
virtual_fido=${FIC_MFA_PACKAGE_VIRTUAL_FIDO:-}
dependency_debs=${FIC_MFA_PACKAGE_DEPENDENCY_DEBS:-}
if [[ "$lifecycle" == fido ]]; then
    virtual_fido=$(realpath -- "${virtual_fido:?missing virtual CTAP2 emulator}")
    [[ -x "$virtual_fido" ]] || exit 2
else
    [[ -z "$virtual_fido" ]] || exit 2
fi
case "$lifecycle" in
    '') [[ -z "$previous" ]] || exit 2 ;;
    empty|registered|disabled|active|purge|install-interrupt|interrupt|purge-interrupt|purge-partial|provision|provision-partial|v1|fido)
        [[ "$race$related$profile$enrollment$keyring$extra" == 000000 && -z "$delayed_helper" ]] || exit 2
        case "$lifecycle" in
            empty|registered|disabled|active|interrupt|v1|fido) previous=$(realpath -- "${previous:?missing previous DEBs}") ;;
            *) [[ -z "$previous" ]] || exit 2 ;;
        esac ;;
    *) exit 2 ;;
esac
if [[ -n "$dependency_debs" ]]; then dependency_debs=$(realpath -- "$dependency_debs"); fi
if [[ -n "$delayed_helper" ]]; then
    delayed_helper=$(realpath -- "$delayed_helper")
    [[ -f "$delayed_helper" && "$race$related$profile$enrollment$keyring$extra" == 000000 ]] || exit 2
fi
case "$enrollment" in
    0) ;;
    1|active-first|active-after|negative|recovery|receipt-fault|expiry|followup-mfa|followup-stock)
        [[ "$profile" == 0 && "$related" == 0 && "$race" == 0 && "$provider" == HOTP ]] || exit 2 ;;
    *) exit 2 ;;
esac
[[ "$profile" == 0 || ( "$profile" == 1 && "$related" == 0 && "$race" == 0 ) ]] || exit 2
[[ "$related" == 0 || ( "$related" == 1 && "$race" == 0 ) ]] || exit 2
[[ "$race" == 0 || "$race" == 1 ]] || exit 2
[[ "$provider" == TOTP || "$provider" == HOTP ]] || exit 2
[[ "$keyring" == 0 || ( "$keyring" == 1 && "$provider" == TOTP && "$race" == 0 &&
    "$related" == 0 && "$profile" == 0 && "$enrollment" == 0 ) ]] || exit 2
[[ "$extra" == 0 || ( ( "$extra" == 1 || "$extra" == priv || "$extra" == minimal || "$extra" == gui || "$extra" == history || "$extra" == lockout-required || "$extra" == lockout-requisite || "$extra" == polkit || "$extra" == dac ) && "$provider" == HOTP && "$race" == 0 &&
    "$related" == 0 && "$profile" == 0 && "$enrollment" == 0 && "$keyring" == 0 ) ]] || exit 2
lab=$(mktemp -d "${FIC_MFA_PACKAGE_TMPDIR:-/tmp}/fic-stage114.XXXXXXXX")
container=fic-stage114-$$
trap 'podman rm -f "$container" >/dev/null 2>&1 || :; podman unshare rm -rf -- "$lab"' EXIT
podman create --pull=never --network=none --name "$container" "$1" true >/dev/null
mkdir "$lab/rootfs"
podman export "$container" | podman unshare tar -xf - -C "$lab/rootfs"
podman unshare bash -s "$lab" "$here" "$packages" "$(cat /proc/sys/kernel/random/boot_id)" \
    "$(cat /proc/sys/kernel/random/uuid)" "$provider" "$race" "$related" "$profile" "$enrollment" "$keyring" "$delayed_helper" "$extra" "$dependency_debs" "$lifecycle" "$previous" "$virtual_fido" <<'ROOTFS'
set -euo pipefail
lab=$1
root=$lab/rootfs
assets=$root/var/lib/fic-stage114
install -d -m 0700 "$assets"
printf '%s\n' "$6" >"$assets/provider"
if [[ $8 == 1 ]]; then touch "$assets/related"; fi
if [[ $7 == 1 ]]; then touch "$assets/ssh-race"; fi
if [[ $9 == 1 ]]; then touch "$assets/profile"; fi
if [[ ${10} != 0 ]]; then printf '%s\n' "${10}" >"$assets/enrollment"; fi
if [[ ${11} == 1 ]]; then touch "$assets/keyring-check"; fi
if [[ -n ${12} ]]; then install -m 0600 "${12}" "$assets/delayed-unlock-helper"; fi
if [[ ${13} != 0 ]]; then printf '%s\n' "${13}" >"$assets/extra"; fi
repo=$root/var/lib/fic-stage114-repo
install -d -m 0755 "$repo"
install -m 0644 "$3"/*.deb "$repo/"
if [[ -n ${15} ]]; then
    printf '%s\n' "${15}" >"$assets/lifecycle"
    dpkg-deb -f "$3"/fic_*.deb Version >"$assets/current-version"
    install -m 0644 "$2/lifecycle.py" "$assets/"
    if [[ -n ${17} ]]; then install -m 0700 "${17}" "$assets/virtual-fido"; fi
    if [[ -n ${16} ]]; then
        dpkg-deb -f "${16}"/fic_*.deb Version >"$assets/previous-version"
        dpkg --compare-versions "$(cat "$assets/previous-version")" lt "$(cat "$assets/current-version")"
        install -m 0644 "${16}"/*.deb "$repo/"
    fi
fi
if [[ -n ${14} ]]; then install -m 0644 "${14}"/*.deb "$repo/"; fi
find "$root/var/cache/apt/archives" -maxdepth 1 -type f -name '*.deb' \
    -exec install -m 0644 -t "$repo" {} +
(cd "$repo" && dpkg-scanpackages --multiversion . /dev/null >Packages)
printf 'deb [trusted=yes] file:/var/lib/fic-stage114-repo ./\n' >"$assets/sources.list"
install -m 0644 "$2/guest.py" "$assets/"
install -m 0644 "$2/../backend/guest.py" "$assets/backend_fixture.py"
install -m 0644 "$2/../backend/gui_probe.py" "$assets/"
if [[ ${10} != 0 ]]; then
    install -m 0644 "$2/../system/ssh-mixed/"{enrollment,stock_fixture}.py "$assets/"
fi
install -m 0644 "$2/../../pam-mfa-d13/unlock_gui_fixture.py" "$assets/"
install -m 0644 "$2/../../pam-mfa-d13/xfce_prompt.py" "$assets/"
printf 'fic-package-smoke\n' >"$root/etc/hostname"
printf '127.0.0.1 localhost fic-package-smoke\n::1 localhost ip6-localhost\n' >"$root/etc/hosts"
printf '%s\n' "$4" >"$assets/host-boot"
printf '%s\n' "$5" >"$assets/marker"
printf '%s\n' "$5" >"$lab/marker"
ln -sfn /usr/lib/systemd/system/multi-user.target "$root/etc/systemd/system/default.target"
printf '/dev/vda / ext4 defaults 0 1\n' >"$root/etc/fstab"
install -d "$root/etc/systemd/system/multi-user.target.wants" "$root/usr/local/sbin"
cat >"$root/etc/systemd/system/fic-stage114.service" <<'UNIT'
[Unit]
Description=FIC DEB smoke test in a disposable VM
After=systemd-user-sessions.service
[Service]
ExecStart=/usr/local/sbin/fic-stage114-smoke
StandardOutput=journal+console
[Install]
WantedBy=multi-user.target
UNIT
ln -s ../fic-stage114.service "$root/etc/systemd/system/multi-user.target.wants/fic-stage114.service"
cat >"$root/usr/local/sbin/fic-stage114-smoke" <<'GUEST'
#!/bin/bash
set -euo pipefail
assets=/var/lib/fic-stage114
test "$(findmnt -no SOURCE /)" = /dev/vda
test "$(ls /sys/class/net)" = lo
test "$(cat /proc/sys/kernel/random/boot_id)" != "$(cat "$assets/host-boot")"
case " $(cat /proc/cmdline) " in *" fic.stage114=$(cat "$assets/marker") "*) ;; *) exit 1;; esac
trap 'rc=$?; printf "FIC_STAGE114_RC=%s\n" "$rc"; if [[ $rc == 42 ]]; then
          systemctl --no-block reboot
      else
          if [[ $rc != 0 ]]; then
              journalctl -b -u fic -u ssh -u lightdm --no-pager -n 60 || :
              journalctl -b -t login -t lightdm -t fic-unlock-mfa-v2 --no-pager -n 45 || :
          fi
          systemctl --no-block poweroff
      fi' EXIT
export LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive
if [[ -f "$assets/lifecycle" ]]; then
    test "$(systemd-detect-virt --vm)" = kvm || test "$(systemd-detect-virt --vm)" = qemu
    python3 -B "$assets/lifecycle.py"
else
    python3 -B "$assets/guest.py"
fi
GUEST
chmod 0755 "$root/usr/local/sbin/fic-stage114-smoke"
cp "$root"/boot/vmlinuz-* "$lab/kernel"
cp "$root"/boot/initrd.img-* "$lab/initrd"
chmod 0644 "$lab/kernel" "$lab/initrd"
truncate -s 3300M "$lab/disk.raw"
mke2fs -q -t ext4 -F -d "$root" "$lab/disk.raw"
rm -rf -- "$root"
ROOTFS
snapshot=()
if [[ -n "$lifecycle" ]]; then snapshot=(-snapshot); fi
timeout --kill-after=5 750 qemu-system-x86_64 -accel "${FIC_MFA_PACKAGE_ACCEL:-kvm}" \
    -smp 2 -m 1792 -nic none -display none -monitor none -serial stdio \
    "${snapshot[@]}" \
    -chardev "socket,id=one,path=$lab/tty.sock,server=on,wait=off" \
    -chardev "socket,id=two,path=$lab/tty.sock,server=off" \
    -serial chardev:one -serial chardev:two \
    -kernel "$lab/kernel" -initrd "$lab/initrd" \
    -drive "file=$lab/disk.raw,format=raw,if=virtio" \
    -append "root=/dev/vda rw rootwait noresume console=ttyS0,115200 quiet panic=1 fic.stage114=$(cat "$lab/marker")" \
    </dev/null 2>&1 | sed -uE 's/[[:xdigit:]]{32,}|[A-Z2-7]{32}/[redacted]/g' >"$output"
grep -aE 'FIC_STAGE114|DEB .* PASS' "$output"
if [[ -n "$lifecycle" ]]; then
    grep -aFq "DEB 11.6 $lifecycle PASS" "$output"
elif [[ "$race" == 1 ]]; then
    grep -aq 'DEB ENABLE with pre-existing SSH authentication PASS' "$output"
    grep -aq 'DEB SSH reapply same generation PASS' "$output"
    grep -aq 'DEB SSH release retry PASS' "$output"
elif [[ "$enrollment" == recovery || "$enrollment" == receipt-fault ]]; then
    fault='start failure'
    if [[ "$enrollment" == receipt-fault ]]; then fault='receipt publication failure'; fi
    grep -aFq "DEB ACTIVE SSH $fault retained containment PASS" "$output"
    grep -aq 'DEB ACTIVE SSH guard recovered new listener and MFA receipt without reapply PASS' "$output"
    grep -aq 'DEB ACTIVE to OFF and repeated MFA apply retained generation PASS' "$output"
elif [[ "$enrollment" == followup-mfa ]]; then
    grep -aFq 'DEB healthy startup with SSH failure reactions enabled PASS' "$output"
    grep -aFq 'DEB periodic apply after owned SSH stop PASS' "$output"
    grep -aFq 'DEB real SSH recovery failure triggered configured STANDARD PASS' "$output"
    grep -aFq 'DEB reboot retained unlocked ACTIVE, generation and registrations PASS' "$output"
    grep -aFq 'DEB exit from Degraded ACTIVE with gate drift mfa=True PASS' "$output"
elif [[ "$enrollment" == followup-stock ]]; then
    grep -aFq 'DEB exit from Degraded ACTIVE with gate drift mfa=False PASS' "$output"
elif [[ "$enrollment" != 0 ]]; then
    grep -aq "DEB incident self-enrollment admission PASS" "$output"
elif [[ "$profile" == 1 ]]; then
    grep -aq 'DEB CLI and GUI profile retirement with re-enrollment PASS' "$output"
elif [[ "$extra" == 1 ]]; then
    grep -aFq 'DEB rate limit accepted fresh HOTP after interval PASS' "$output"
    grep -aFq 'DEB logs and journal contain no sampled MFA secrets PASS' "$output"
    grep -aFq 'DEB repeated ENABLE after DISABLE kept registration PASS' "$output"
elif [[ "$extra" == priv ]]; then
    for command in sudo 'cross-user su'; do
        grep -aFq "DEB $command accepted HOTP PASS" "$output"
        grep -aFq "DEB $command refused wrong HOTP PASS" "$output"
    done
elif [[ "$extra" == minimal ]]; then
    grep -aFq 'DEB minimal System MFA TTY and release PASS' "$output"
elif [[ "$extra" == gui ]]; then
    grep -aFq 'DEB GUI HOTP registration authenticated real TTY PASS' "$output"
elif [[ "$extra" == history || "$extra" == lockout-* || "$extra" == polkit || "$extra" == dac ]]; then
    grep -aFq "DEB local policy $extra with MFA PASS" "$output"
else
    grep -aq FIC_STAGE114_REBOOT_PASS "$output"
fi
if [[ "$keyring" == 1 ]]; then
    grep -aFq 'DEB separately saved ENABLE applied PASS' "$output"
    grep -aFq 'DEB passwd with GNOME Keyring and active MFA PASS' "$output"
    grep -aFq 'DEB wtmpdb MFA password no PTY PASS' "$output"
    grep -aFq 'DEB wtmpdb MFA Ed25519 no PTY PASS' "$output"
fi
if [[ -n "$delayed_helper" ]]; then
    grep -aq 'DEB delayed XFCE OTP prompt observed PASS' "$output"
fi
grep -aEq 'FIC_STAGE114_RC=0[[:space:]]*$' "$output"
