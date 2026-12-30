#!/bin/bash
set -euo pipefail
[[ $# == 3 ]] || { echo "usage: $0 DEBIAN13_BUILD HOTP|HOTP_ENROLL|HOTP_REBOOT|LOCK_HOTP|LOCK_XFCE_MIXED|LOCK_XFCE_FAILLOCK_REQUIRED|LOCK_XFCE_FAILLOCK_REQUISITE|LOCK_KDE_HOTP|LOCK_KDE_TOTP|LOCK_KDE_FIDO|LOCK_KDE_MIXED|LOCK_KDE_FAILLOCK_REQUIRED|LOCK_KDE_FAILLOCK_REQUISITE|LOCK_KDE_GRACE|LOCK_KDE_WAYLAND_GRACE|LOCK_TOTP|LOCK_TOTP_GRACE|LOCK_FIDO|LOCK_U2F|LOCK_FIDO_GRACE|LOCK_GRACE|LOCK_GRACE_CLOCK|LOCK_GRACE_SUSPEND|LOCK_WITHDRAW|LOCK_JOINT|LOCK_JOINT_MIXED|LOCK_JOINT_VNC|LOCK_JOINT_VNC_PARTIAL|LIGHTDM_MIXED|SDDM_MIXED|SDDM_SAME_UID|LIGHTDM_FAILLOCK|LIGHTDM_CANCEL|SDDM_FAILLOCK|SDDM_STOP|TOTP|FIDO|FIDO_ENROLL|U2F|QR_PROBE|GDM_BOUNDARY|GDM_HOTP|GDM_HOTP_REBOOT|GDM_HOTP_ENROLL|GDM_XORG_HOTP|GDM_TOTP|GDM_MIXED|GDM_FAILLOCK_REQUIRED|GDM_FAILLOCK_REQUISITE|GDM_FIDO|GDM_SAME_UID|GDM_SAME_UID_HOTP|GDM_FIDO_ENROLL|GDM_U2F|XRDP_BOUNDARY|XRDP_HOTP|XRDP_TOTP|XRDP_MIXED|XRDP_MIXED_SSH|XRDP_FIDO|VNC_BOUNDARY|VNC_HOTP|VNC_TOTP|VNC_FIDO|TTY_FIDO|TTY_U2F GUEST_LOG" >&2; exit 2; }
build=$(realpath -- "$1")
factor=$2
case "$factor" in
    HOTP|HOTP_ENROLL|HOTP_REBOOT|LOCK_HOTP|LOCK_XFCE_MIXED|LOCK_XFCE_FAILLOCK_REQUIRED|LOCK_XFCE_FAILLOCK_REQUISITE|LOCK_KDE_HOTP|LOCK_KDE_TOTP|LOCK_KDE_MIXED|LOCK_KDE_FAILLOCK_REQUIRED|LOCK_KDE_FAILLOCK_REQUISITE|LOCK_KDE_GRACE|LOCK_KDE_WAYLAND_GRACE|LOCK_TOTP|LOCK_TOTP_GRACE|LOCK_GRACE|LOCK_GRACE_CLOCK|LOCK_GRACE_SUSPEND|LOCK_WITHDRAW|LOCK_JOINT|LOCK_JOINT_MIXED|LOCK_JOINT_VNC|LOCK_JOINT_VNC_PARTIAL|LIGHTDM_MIXED|SDDM_MIXED|SDDM_SAME_UID|LIGHTDM_FAILLOCK|LIGHTDM_CANCEL|SDDM_FAILLOCK|TOTP|QR_PROBE|GDM_BOUNDARY|GDM_HOTP|GDM_HOTP_REBOOT|GDM_HOTP_ENROLL|GDM_XORG_HOTP|GDM_TOTP|GDM_SAME_UID_HOTP|GDM_MIXED|GDM_FAILLOCK_REQUIRED|GDM_FAILLOCK_REQUISITE|XRDP_BOUNDARY|XRDP_HOTP|XRDP_TOTP|XRDP_MIXED|XRDP_MIXED_SSH|VNC_BOUNDARY|VNC_HOTP|VNC_TOTP) emulator= ;;
    FIDO|FIDO_ENROLL|SDDM_STOP|U2F|LOCK_FIDO|LOCK_U2F|LOCK_FIDO_GRACE|LOCK_KDE_FIDO|GDM_FIDO|GDM_SAME_UID|GDM_FIDO_ENROLL|GDM_U2F|XRDP_FIDO|VNC_FIDO|TTY_FIDO|TTY_U2F) emulator=$(realpath -- "${FIC_LIGHTDM_VIRTUAL_FIDO:?missing pinned virtual authenticator}") ;;
    *) exit 2 ;;
esac
output=$(realpath -m -- "$3")
here=$(dirname -- "$(realpath -- "$0")")
manager=${FIC_GRAPHICAL_MANAGER:-lightdm}
case "$manager" in
    lightdm) [[ "$factor" != GDM_* && "$factor" != SDDM_* && "$factor" != XRDP_* && "$factor" != VNC_* && "$factor" != LOCK_KDE_WAYLAND_GRACE ]] ;;
    sddm) case "$factor" in HOTP|HOTP_ENROLL|SDDM_FAILLOCK|SDDM_MIXED|SDDM_SAME_UID|SDDM_STOP|TOTP|FIDO|U2F|LOCK_KDE_HOTP|LOCK_KDE_WAYLAND_GRACE) ;; *) exit 2 ;; esac ;;
    gdm) [[ "$factor" == GDM_* ]] ;;
    xrdp) [[ "$factor" == XRDP_* ]] ;;
    tigervnc) [[ "$factor" == VNC_* ]] ;;
    *) exit 2 ;;
esac
image=${FIC_LIGHTDM_GUEST_IMAGE:-localhost/fic-stage10-lightdm:mfa}
accelerator=${FIC_LIGHTDM_ACCEL:-tcg}
metrics=${FIC_LIGHTDM_METRICS:-0}
[[ "$metrics" == 0 || "$metrics" == 1 ]] || exit 2
case "$accelerator" in tcg|kvm) ;; *) exit 2 ;; esac
packages=${FIC_STAGE10_DEBS:-}
dependency_debs=${FIC_MFA_PACKAGE_DEPENDENCY_DEBS:-}
if [[ -n "$packages" ]]; then
    packages=$(realpath -- "$packages")
    [[ "$factor" != LOCK_JOINT* && "$metrics" == 0 ]] || exit 2
    if [[ -n "$dependency_debs" ]]; then dependency_debs=$(realpath -- "$dependency_debs"); fi
else
    [[ "$factor" != XRDP_MIXED_SSH && "$factor" != TTY_* ]] || exit 2
    grep -qx 'FIC_MFA_DM_TESTS:BOOL=ON' "$build/CMakeCache.txt"
fi
lab=$(mktemp -d "${FIC_LIGHTDM_TMPDIR:-/tmp}/fic-stage10-gui.XXXXXXXX")
tag=fic-stage10-gui-$$
trap 'podman rm -f "$tag" >/dev/null 2>&1 || :; podman unshare rm -rf -- "$lab"' EXIT
podman create --name "$tag" --pull=never --network=none "$image" true >/dev/null
mkdir "$lab/rootfs"
podman export "$tag" | podman unshare tar -xf - -C "$lab/rootfs"
hostboot=$(cat /proc/sys/kernel/random/boot_id)
token=$(cat /proc/sys/kernel/random/uuid)
podman unshare bash -s "$lab" "$hostboot" "$token" "$build" "$here" "$factor" "$emulator" "$manager" "$metrics" "$packages" "$dependency_debs" <<'ROOTFS'
set -euo pipefail
lab=$1
r=$lab/rootfs
if [[ -n ${10} ]]; then
    assets="$r/var/lib/fic-stage10-fixture"
    repo="$assets/repo"
    install -d -m 0755 "$repo"
    install -m 0644 "${10}"/*.deb "$repo/"
    if [[ -n ${11} ]]; then install -m 0644 "${11}"/*.deb "$repo/"; fi
    (cd "$repo" && dpkg-scanpackages --multiversion . /dev/null >Packages)
    printf 'deb [trusted=yes] file:/var/lib/fic-stage10-fixture/repo ./\n' >"$assets/offline.sources.list"
    install -m 0644 "$5/../../backend/guest.py" "$assets/backend_fixture.py"
else
install -D -m 0755 "$4/tests/mfa_system_daemon" "$r/usr/local/sbin/fic-stage10-admin"
install -D -m 0644 "$4/tests/pam_fic_factor.so" "$r/usr/lib/x86_64-linux-gnu/security/pam_fic_factor.so"
if grep -qx 'FIC_MFA_UNLOCK_TESTS:BOOL=ON' "$4/CMakeCache.txt"; then
    install -D -m 4755 "$4/tests/fic-unlock-mfa-v2" "$r/usr/local/libexec/fic-unlock-mfa-v2"
    install -D -m 0644 "$4/tests/pam_fic_unlock_v2.so" "$r/usr/lib/x86_64-linux-gnu/security/pam_fic_unlock_v2.so"
fi
if [[ "$6" == VNC_HOTP ]]; then
    install -D -m 0755 "$4/tests/mfa_managed_vnc_peer_tests" "$r/usr/local/libexec/fic-stage11-vnc-peer-tests"
fi
fi
install -D -m 0644 "$5/guest.py" "$r/var/lib/fic-stage10-fixture/guest.py"
install -m 0644 "$5/../ssh-mixed/stock_fixture.py" "$r/var/lib/fic-stage10-fixture/stock_fixture.py"
if [[ "$6" == TTY_* || "$6" == XRDP_MIXED || "$6" == XRDP_MIXED_SSH || "$6" == LIGHTDM_MIXED || "$6" == SDDM_MIXED || "$6" == GDM_MIXED || ( "$6" == GDM_FAILLOCK_* || "$6" == LIGHTDM_FAILLOCK || "$6" == SDDM_FAILLOCK ) || "$6" == LOCK_JOINT* || "$6" == LOCK_XFCE_MIXED || "$6" == LOCK_XFCE_FAILLOCK_* || "$6" == LOCK_KDE_MIXED || "$6" == LOCK_KDE_FAILLOCK_* ]]; then
    install -m 0644 "$5/../ssh-mixed/runner.py" "$5/../ssh-mixed/enrollment.py" \
        "$5/../../../sssd-research/ldap_fixture.py" "$r/var/lib/fic-stage10-fixture/"
fi
install -m 0644 "$5/../../../pam-mfa-d13/unlock_gui_fixture.py" "$r/var/lib/fic-stage10-fixture/unlock_gui_fixture.py"
install -m 0644 "$5/../../../pam-mfa-d13/xfce_prompt.py" "$r/var/lib/fic-stage10-fixture/"
if [[ -z ${10} && ( "$6" == GDM_FAILLOCK_* || "$6" == LIGHTDM_FAILLOCK || "$6" == SDDM_FAILLOCK || "$6" == LOCK_XFCE_FAILLOCK_* || "$6" == LOCK_KDE_FAILLOCK_* ) ]]; then
    src="$5/../../../../.."
    install -D -m 0755 "$4/tests/fic-pam-c2-wiring-driver" "$r/usr/local/sbin/fic-test-pam-writer"
    install -D -m 0644 "$4/fic/generated/scripts/config/IDENTITY_ACCESS.conf" "$r/opt/fic/config/IDENTITY_ACCESS.conf"
    install -m 0644 "$src/fic/src/resources/config/AUDIT.conf" "$r/opt/fic/config/AUDIT.conf"
    cp -p "$src"/packaging/deb/pam-configs/fic-faillock-hook-* "$r/usr/share/pam-configs/"
    install -m 0644 "$src"/packaging/deb/pam-slots/fic-faillock-* "$r/etc/pam.d/"
fi
if [[ "$6" == LOCK_JOINT* ]]; then
    assets="$r/var/lib/fic-stage9-v2-artifacts"
    install -d -m 0700 "$assets"
    install -m 0644 "$5/../../../../../fic/src/resources/config/GLOBAL.conf" "$assets/"
    install -m 0755 "$4/tests/mfa_system_daemon" "$assets/admin"
    install -m 0644 "$4/tests/pam_fic_factor.so" "$4/tests/pam_fic_ssh_stage_v2.so" \
        "$4/fic/pam_fic_ssh_stage.so" "$4/fic/pam_fic_access.so" "$assets/"
    install -D -m 0755 "$4/tests/mfa_ssh_mixed_fixture_trust" "$r/usr/local/libexec/fic-stage9-fixture-trust"
fi
if [[ "$9" == 1 ]]; then
    install -m 0644 "$5/auth-timing.bt" "$r/var/lib/fic-stage10-fixture/auth-timing.bt"
fi
if [[ -z ${10} ]]; then
    lang="$5/../../../../../fic/src/resources/lang"
    install -D -m 0644 "$lang/en.lang" "$r/usr/share/fic-mfa-v2-experiment/lang/en.lang"
    install -D -m 0644 "$lang/ru.lang" "$r/usr/share/fic-mfa-v2-experiment/lang/ru.lang"
fi
printf '%s\n' "$6" > "$r/var/lib/fic-stage10-fixture/factor"
printf '%s\n' "$8" > "$r/var/lib/fic-stage10-fixture/manager"
if [[ -n "$7" ]]; then
    install -D -m 0755 "$7" "$r/usr/local/libexec/fic-stage10-virtual-fido"
fi
ln -sfn /usr/lib/systemd/system/multi-user.target "$r/etc/systemd/system/default.target"
install -d "$r/etc/X11/xorg.conf.d"
cat > "$r/etc/X11/xorg.conf.d/20-fic-vm-display.conf" <<'XORG'
Section "Device"
    Identifier "FICTestDisplay"
    Driver "dummy"
    VideoRam 16384
EndSection
Section "Monitor"
    Identifier "FICTestMonitor"
    HorizSync 30-90
    VertRefresh 50-75
EndSection
Section "Screen"
    Identifier "FICTestScreen"
    Device "FICTestDisplay"
    Monitor "FICTestMonitor"
    DefaultDepth 24
    SubSection "Display"
        Depth 24
        Modes "1024x768"
    EndSubSection
EndSection
XORG
printf 'fic-stage10-lightdm\n' >"$r/etc/hostname"
printf '/dev/vda / ext4 defaults 0 1\n' >"$r/etc/fstab"
if [[ "$8" == lightdm || "$8" == xrdp || "$8" == tigervnc || ( "$6" == GDM_* && "$6" != GDM_BOUNDARY ) ]]; then
install -d "$r/etc/lightdm/lightdm.conf.d"
cat > "$r/etc/lightdm/lightdm.conf.d/99-fic-guest-gui.conf" <<'CONF'
[LightDM]
logind-check-graphical=false
[Seat:*]
greeter-show-manual-login=true
allow-guest=false
user-session=xfce
CONF
if [[ "$6" == LOCK_KDE_* ]]; then
    sed -i 's/^user-session=xfce$/user-session=plasmax11/' "$r/etc/lightdm/lightdm.conf.d/99-fic-guest-gui.conf"
fi
if [[ "$6" == GDM_SAME_UID* ]]; then
    sed -i '/^\[LightDM\]$/a minimum-display-number=1' "$r/etc/lightdm/lightdm.conf.d/99-fic-guest-gui.conf"
fi
if [[ "$6" == GDM_SAME_UID_HOTP ]]; then
    sed -i '/^\[LightDM\]$/a minimum-vt=8' "$r/etc/lightdm/lightdm.conf.d/99-fic-guest-gui.conf"
fi
elif [[ "$8" == sddm ]]; then
if [[ "$6" == LOCK_KDE_WAYLAND_GRACE ]]; then
    install -d "$r/etc/fic-empty-x11-sessions"
    cat > "$r/etc/sddm.conf" <<'CONF'
[General]
DisplayServer=x11
[Theme]
Current=debian-maui
[X11]
SessionDir=/etc/fic-empty-x11-sessions
[Autologin]
User=
CONF
else
install -d "$r/etc/fic-empty-wayland-sessions"
cat > "$r/etc/sddm.conf" <<'CONF'
[General]
DisplayServer=x11
[Theme]
Current=debian-maui
[Wayland]
SessionDir=/etc/fic-empty-wayland-sessions
[Autologin]
User=
CONF
if [[ "$6" == SDDM_SAME_UID ]]; then
    printf '\n[Users]\nReuseSession=false\n' >> "$r/etc/sddm.conf"
fi
if [[ -n ${10} && "$6" == LOCK_KDE_HOTP ]]; then
    install -d "$r/etc/fic-kde-x11-session"
    test -f "$r/usr/share/xsessions/plasmax11.desktop"
    ln -s /usr/share/xsessions/plasmax11.desktop "$r/etc/fic-kde-x11-session/"
    printf '\n[X11]\nSessionDir=/etc/fic-kde-x11-session\n' >> "$r/etc/sddm.conf"
fi
if [[ "$6" == HOTP_ENROLL ]]; then
    printf '\n[Users]\nHideUsers=ficbootstrap\n' >> "$r/etc/sddm.conf"
fi
if [[ "$6" == SDDM_MIXED ]]; then
    rm "$r/etc/X11/xorg.conf.d/20-fic-vm-display.conf"
    sed -i 's/^Current=debian-maui$/Current=breeze/' "$r/etc/sddm.conf"
    install -d "$r/etc/fic-xfce-x11-session"
    ln -s /usr/share/xsessions/xfce.desktop "$r/etc/fic-xfce-x11-session/xfce.desktop"
    cat >> "$r/etc/sddm.conf" <<'CONF'

[X11]
SessionDir=/etc/fic-xfce-x11-session

[Users]
RememberLastUser=false
CONF
fi
fi
fi
if [[ "$6" == GDM_* && "$6" != GDM_BOUNDARY ]]; then
    ln -sfn /usr/lib/systemd/system/gdm.service "$r/etc/systemd/system/display-manager.service"
    install -d "$r/etc/dconf/profile" "$r/etc/dconf/db/local.d/locks"
    for profile in user gdm Debian-gdm; do
        printf 'user-db:user\nsystem-db:local\n' > "$r/etc/dconf/profile/$profile"
    done
    cat > "$r/etc/dconf/db/local.d/00-fixture-password" <<'DCONF'
[org/gnome/login-screen]
enable-password-authentication=true
enable-fingerprint-authentication=false
enable-smartcard-authentication=false
disable-user-list=true
DCONF
    cat > "$r/etc/dconf/db/local.d/locks/00-fixture-login" <<'LOCKS'
/org/gnome/login-screen/enable-password-authentication
/org/gnome/login-screen/enable-fingerprint-authentication
/org/gnome/login-screen/enable-smartcard-authentication
LOCKS
    if [[ "$6" == GDM_XORG_HOTP ]]; then
        sed -i '/^\[daemon\]/a WaylandEnable=false' "$r/etc/gdm3/daemon.conf"
    fi
fi
printf '%s\n%s\n' "$2" "$3" >"$r/etc/fic-stage10-marker"
chmod 0600 "$r/etc/fic-stage10-marker"
install -d "$r/etc/systemd/system/multi-user.target.wants" "$r/usr/local/sbin"
cat > "$r/etc/systemd/system/fic-stage10-native.service" <<'UNIT'
[Unit]
Description=Native LightDM MFA in an isolated fixture
After=systemd-user-sessions.service
[Service]
Type=simple
StandardOutput=journal+console
ExecStart=/usr/local/sbin/fic-stage10-native
UNIT
ln -s ../fic-stage10-native.service "$r/etc/systemd/system/multi-user.target.wants/fic-stage10-native.service"
cat > "$r/usr/local/sbin/fic-stage10-native" <<'GUEST'
#!/bin/bash
set -euo pipefail
case "$(systemd-detect-virt --vm)" in qemu|kvm) ;; *) exit 1 ;; esac
test "$(findmnt -no SOURCE /)" = /dev/vda
test "$(ls /sys/class/net)" = lo
test "$(cat /proc/1/comm)" = systemd
mapfile -t marker < /etc/fic-stage10-marker
test "$(cat /proc/sys/kernel/random/boot_id)" != "${marker[0]}"
case " $(cat /proc/cmdline) " in *" fic.fixture=${marker[1]} "*) ;; *) exit 1;; esac
if [[ "$(cat /var/lib/fic-stage10-fixture/factor)" == LOCK_JOINT* ]]; then
    install -d -m 0700 /run/fic-stage9-v2
    cp -p /var/lib/fic-stage9-v2-artifacts/{GLOBAL.conf,admin,pam*.so} /run/fic-stage9-v2/
    (umask 077; printf '%s' "${marker[1]}" >/run/fic-stage9-v2/runner-marker)
    (umask 077; printf '%s' "${marker[1]}" >/etc/fic-stage9-guest-token)
    export FIC_LAB_HOST_BOOT="${marker[0]}" FIC_LAB_TOKEN="${marker[1]}"
fi
fixture_exit() {
    rc=$?
    echo FIC_STAGE10_LIGHTDM_RC=$rc
    local scenario
    scenario=$(cat /var/lib/fic-stage10-fixture/factor)
    if [[ "$rc" == 42 && ( "$scenario" == HOTP_REBOOT || "$scenario" == GDM_HOTP_REBOOT ) ]]; then
        systemctl --no-block reboot
        return
    fi
    if [[ "$rc" != 0 ]]; then
        journalctl -b -u fic -u ssh -u sssd -u lightdm -u sddm -u gdm -u xrdp -u xrdp-sesman -u tigervncserver@:7.service --no-pager -n 65 || :
        journalctl -b --grep "FIC .*MFA v2" --no-pager -n 25 || :
        tail -n 35 /var/log/lightdm/lightdm.log /var/log/lightdm/x-*.log /var/log/lightdm/seat0-greeter.log || :
    fi
    systemctl --no-block poweroff
}
trap fixture_exit EXIT
export LC_ALL=C.UTF-8
case "$(cat /var/lib/fic-stage10-fixture/manager)" in
    lightdm) dpkg-query -W lightdm lightdm-gtk-greeter xfce4-session libpam-systemd ;;
    sddm) dpkg-query -W sddm sddm-theme-debian-maui xfce4-session libpam-systemd ;;
    gdm) dpkg-query -W gdm3 gnome-shell libpam-systemd ;;
    xrdp) dpkg-query -W xrdp xorgxrdp freerdp3-x11 libpam-systemd ;;
    tigervnc) dpkg-query -W tigervnc-standalone-server tigervnc-viewer libpam-systemd ;;
    *) exit 1 ;;
esac
fixture=/var/lib/fic-stage10-fixture
if [[ -f "$fixture/offline.sources.list" ]]; then
    test ! -e /usr/local/sbin/fic-stage10-admin
    # Stage10 images can ship OpenSSH with the image-time host keys removed.
    # Use Debian's normal key generation in each new guest.
    if [[ -x /usr/sbin/sshd ]]; then
        ssh-keygen -A
        if systemctl is-failed --quiet ssh.service; then systemctl reset-failed ssh.service; fi
        systemctl start ssh.service
    fi
    apt_options=(-o "Dir::Etc::sourcelist=$fixture/offline.sources.list" -o Dir::Etc::sourceparts=-)
    export DEBIAN_FRONTEND=noninteractive
    apt-get "${apt_options[@]}" update
    apt-get "${apt_options[@]}" install -y --no-install-recommends fic fic-cli
    test "$(dpkg-query -W -f='${db:Status-Status}' fic)" = installed
    echo 'DEB Stage10 scenario uses installed FIC packages and fic.service'
else
    DEBIAN_FRONTEND=noninteractive pam-auth-update --force --disable sss --enable systemd
    sed -i -E '/^(passwd|group|shadow):/s/:.*/: files/' /etc/nsswitch.conf
fi
scenario=$(cat /var/lib/fic-stage10-fixture/factor)
if [[ "$scenario" == GDM_* && "$scenario" != GDM_BOUNDARY ]]; then
    dconf update
fi
grep 'session.*optional.*pam_systemd.so' /etc/pam.d/common-session
fixture=/var/lib/fic-stage10-fixture
if [[ ! -f "$fixture/auth-timing.bt" ]]; then
    python3 -B "$fixture/guest.py"
    exit
fi
bpftrace -q -B line "$fixture/auth-timing.bt" > /run/fic-auth-timing.log 2>&1 &
profiler=$!
for count in {1..120}; do
    grep -q '^TRACE_READY$' /run/fic-auth-timing.log && break
    kill -0 "$profiler" 2>/dev/null || { cat /run/fic-auth-timing.log; exit 1; }
    sleep 0.1
done
if ! grep -q '^TRACE_READY$' /run/fic-auth-timing.log; then
    kill -INT "$profiler" 2>/dev/null || :
    wait "$profiler" || :
    cat /run/fic-auth-timing.log
    exit 1
fi
result=0
python3 -B "$fixture/guest.py" || result=$?
kill -INT "$profiler" || result=1
wait "$profiler" || result=1
while IFS= read -r line; do
    printf '%s\n' "$line"
    sleep 0.02
done < /run/fic-auth-timing.log
sleep 2
exit "$result"
GUEST
chmod 0755 "$r/usr/local/sbin/fic-stage10-native"
cp "$r"/boot/vmlinuz-* "$lab/kernel"
cp "$r"/boot/initrd.img-* "$lab/initrd"
chmod 0644 "$lab/kernel" "$lab/initrd"
disk=2300M
if [[ "$9" == 1 ]]; then disk=3500M; fi
if [[ "$8" == gdm || "$6" == LOCK_KDE_* ]]; then disk=4G; fi
if [[ "$6" == SDDM_MIXED ]]; then disk=5G; fi
truncate -s "$disk" "$lab/disk.raw"
mke2fs -q -t ext4 -F -d "$r" "$lab/disk.raw"
rm -rf "$r"
ROOTFS
console=()
if [[ "$factor" == TTY_* || "$factor" == HOTP_ENROLL || "$factor" == GDM_HOTP_ENROLL || "$factor" == GDM_BOUNDARY || "$factor" == LOCK_JOINT* ]]; then
    console=(-chardev "socket,id=one,path=$lab/tty.sock,server=on,wait=off"
             -chardev "socket,id=two,path=$lab/tty.sock,server=off"
             -serial chardev:one -serial chardev:two)
fi
memory=1536
if [[ "$metrics" == 1 ]]; then memory=2200; fi
video=()
monitor=()
if [[ "$factor" == LOCK_GRACE_SUSPEND || "$factor" == GDM_SAME_UID ]]; then
    monitor=(-qmp "unix:$lab/wakeup.sock,server=on,wait=off")
fi
if [[ "$manager" == gdm || "$factor" == LOCK_KDE_* || "$factor" == SDDM_MIXED ]]; then
    memory=3072
fi
if [[ "$manager" == gdm || "$factor" == LOCK_KDE_WAYLAND_GRACE || "$factor" == SDDM_MIXED ]]; then
    video=(-vga none -device virtio-vga)
fi
timeout --kill-after=5 510 qemu-system-x86_64 -accel "$accelerator" -smp 2 -m "$memory" -nic none \
  -display none -monitor none -serial stdio -snapshot "${console[@]}" "${video[@]}" "${monitor[@]}" \
  -kernel "$lab/kernel" -initrd "$lab/initrd" \
  -drive "file=$lab/disk.raw,format=raw,if=virtio" \
  -append "root=/dev/vda rw rootwait console=ttyS0,115200 quiet panic=1 fic.fixture=$token" \
  < /dev/null 2>&1 | sed -uE 's/[[:xdigit:]]{32,}|[A-Z2-7]{32}/[redacted]/g' > "$output"
grep -aE 'FIC_STAGE10|SDDM |^(Name|Service|Remote|Seat|Type|Class|Active)=' "$output"
grep -aq "FIC_STAGE10_${manager^^}_PASS" "$output"
grep -aEq 'FIC_STAGE10_LIGHTDM_RC=0[[:space:]]*$' "$output"
