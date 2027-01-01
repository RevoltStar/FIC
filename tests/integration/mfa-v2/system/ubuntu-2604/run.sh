#!/bin/bash
set -euo pipefail
[[ $# == 5 ]] || { echo "usage: $0 UBUNTU_IMAGE STAGING_ROOT UBUNTU_DEPENDENCY_DEBS U1|U2|B|B-options|B-password|B-privilege|B17|B17-faults|B17-review|C|C-pam|C-recovery|C-partial|C-fido|C-nss|D-baseline|D-otp|D-outages|D-enrollment|D-pam|D-privilege|D-reboot|D-fido|D-writers|D-boundary GUEST_LOG" >&2; exit 2; }
image=$(realpath "$1")
staging=$(realpath "$2")
deps=$(realpath "$3")
case "$4" in U1|U2|B|B-options|B-password|B-privilege|B17|B17-faults|B17-review|C|C-pam|C-recovery|C-partial|C-fido|C-nss|D-baseline|D-otp|D-outages|D-enrollment|D-pam|D-privilege|D-reboot|D-fido|D-writers|D-boundary) mode=$4 ;; *) exit 2 ;; esac
output=$(realpath -m "$5")
here=$(dirname "$(realpath "$0")")
root=$(git -C "$here" rev-parse --show-toplevel)
lab=$(mktemp -d)
trap 'rm -rf -- "$lab"' EXIT
seed=$lab/seed
mkdir "$seed"
test -x "$staging/opt/fic/bin/fic"
test -x "$staging/opt/fic/bin/fic-cli"
if [[ -n $(find "$staging" -type d -perm /022 -print -quit) ]]; then
    echo "staging contains writable ancestors, run cmake --install with umask 022" >&2
    exit 2
fi
tar --owner=0 --group=0 -C "$staging" -czf "$seed/payload.tar.gz" etc lib opt usr
cp "$here/native-login" "$seed/"
cp "$here/privilege-matrix" "$seed/privilege_matrix.py"
cp "$here/polkit-matrix" "$seed/polkit_matrix.py"
cp "$here/polkit-agent-client" "$seed/"
cp "$here/ssh-matrix" "$seed/ssh_matrix.py"
cp "$here/../ssh-mixed/enrollment.py" "$seed/ssh_enrollment.py"
cp "$here/../ssh-mixed/stock_fixture.py" "$seed/stock_fixture.py"
if [[ $mode == D-* ]]; then
    cp "$here/mixed-matrix" "$seed/mixed_matrix.py"
    cp "$here/../ssh-mixed/runner.py" "$seed/mixed_fixture.py"
    cp "$here/../ssh-mixed/enrollment.py" "$seed/enrollment.py"
    cp "$here/../../../sssd-research/ldap_fixture.py" "$seed/ldap_fixture.py"
fi
if [[ $mode == C-fido || $mode == D-fido ]]; then
    install -m 0755 "${FIC_UBUNTU_TEST_VIRTUAL_FIDO:?}" "$seed/virtual-fido"
    install -m 0755 "${FIC_UBUNTU_TEST_USBIP:?}" "$seed/usbip"
fi
cp "$here/../../backend/guest.py" "$seed/backend_fixture.py"
cp -r "$root/packaging/deb/pam-configs" "$root/packaging/deb/pam-slots" "$seed/"
: > "$seed/debs.tar"
tar -cf "$seed/debs.tar" -C "$deps" .
sed -e 's/@FIC_D13_EMPTY_PASSWORD_HOOK@/no/g' -e 's/@FIC_PACKAGE_MFA_V2@/yes/g' \
    "$root/packaging/deb/lifecycle/fic.postinst" > "$seed/postinst"
cat /proc/sys/kernel/random/boot_id > "$seed/host-boot"
printf '%s\n' "$mode" > "$seed/mode"
printf 'instance-id: fic-121a-%s\nlocal-hostname: fic-121a\n' "$(cat /proc/sys/kernel/random/uuid)" > "$seed/meta-data"
cat > "$seed/network-config" <<'NET'
version: 2
ethernets:
  lab:
    match:
      name: "en*"
    dhcp4: true
    optional: true
NET
cat > "$seed/user-data" <<'GUEST'
#cloud-boothook
#!/bin/sh
set -eu
cat > /etc/systemd/system/fic-121a.service <<'UNIT'
[Unit]
After=multi-user.target
[Service]
Type=oneshot
TimeoutStartSec=720
StandardOutput=journal+console
StandardError=journal+console
ExecStart=/usr/local/sbin/fic-121a
UNIT
cat > /usr/local/sbin/fic-121a <<'RUN'
#!/bin/bash
set -euo pipefail
trap 'rc=$?; echo FIC_121A_RC="$rc"; if ((rc)); then
    journalctl -b -u fic.service -u fic-device.service --no-pager -n 40 || :
    journalctl -b -t login -t login.pam --no-pager -n 40 || :
    journalctl -b -t polkit-agent-helper-1 -t sudo -t su -t pkexec --no-pager -n 40 || :
    journalctl -b -u ssh.service -u ssh.socket --no-pager -n 35 || :
    journalctl -b -u "polkit-agent-helper@*.service" --no-pager -n 25 || :
fi; systemctl --no-block poweroff' EXIT
[[ $(systemd-detect-virt --vm) =~ ^(kvm|qemu)$ ]]
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 26.04 ]]
mount -o ro /dev/disk/by-label/CIDATA /mnt
test "$(cat /mnt/host-boot)" != "$(cat /proc/sys/kernel/random/boot_id)"
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
work=/var/lib/fic-121a
mkdir -p "$work"
mode=$(cat /mnt/mode)
if [[ ! -f "$work/installed" ]]; then
    if [[ $mode == D-writers ]]; then
        # Match the existing Debian I3–I5 fixture. SSSD verified writes
        # require non-shared publication parents in systemd's namespace.
        mount --bind /etc /etc
        mount --make-private /etc
        mount --make-private /run
    fi
    if [[ $mode != C* && $mode != D-* ]]; then
        apt-get -y purge openssh-server
    fi
    mkdir "$work/debs"
    tar -xf /mnt/debs.tar -C "$work/debs"
    packages=(liboath0t64 libfido2-1 libqrencode4 libjansson4 libnftables1 libnftnl11 libmnl0 libxtables12 nftables
              python3-pexpect python3-ptyprocess dmidecode
              libqt6core6t64 libdouble-conversion3 libicu78 libpcre2-16-0 libb2-1 libgomp1 shared-mime-info libxml2-16)
    if [[ $mode != U1 ]]; then
        packages+=(libpam-cap libpam-systemd systemd libsystemd0 libsystemd-shared)
        if [[ $mode != C-nss ]]; then
            packages+=(libnss-systemd)
        fi
    fi
    if [[ $mode == B || $mode == B-password || $mode == B17 || $mode == B17-faults || $mode == B17-review || $mode == C* || $mode == D-* ]]; then
        packages+=(libmagic-mgc libmagic1t64 file libpam-pwquality libpwquality1 libpwquality-common libcrack2 cracklib-runtime)
    fi
    if [[ $mode == B || $mode == C* ]]; then
        packages+=(libwtmpdb0 libpam-wtmpdb)
    fi
    if [[ $mode == C* ]]; then
        packages+=(wtmpdb)
    fi
    if [[ $mode == C || $mode == D-enrollment ]]; then
        packages+=(libzbar0t64 libjpeg8 libjpeg-turbo8 libv4l-0t64 libv4lconvert0t64
                   libx11-6 libx11-data libxcb1 libxau6 libxdmcp6 libbsd0)
    fi
    if [[ $mode == B17 || $mode == B17-faults || $mode == B17-review || $mode == D-privilege || ($mode == C* && $mode != C-fido) ]]; then
        packages+=(sgml-base xml-core libduktape207 libpolkit-agent-1-0 libpolkit-gobject-1-0 polkitd pkexec)
    fi
    args=()
    for package in "${packages[@]}"; do args+=("$work/debs/$package.deb"); done
    dpkg -i "${args[@]}"
    if [[ $mode == D-* ]]; then
        packages=(libbasicobjects0t64 libcollection4t64 libdhash1t64 libpath-utils1t64
                  libref-array1t64 libini-config5t64 libnfsidmap1 libnss-sss libpam-sss
                  libsss-certmap0 libsss-idmap0 libsss-nss-idmap0 python3-sss
                  sssd-common sssd-krb5-common sssd-ldap libldb2 ldb-tools
                  slapd ldap-utils libldap2 libtalloc2 libtevent0t64 libtdb1 liblmdb0
                  libcares2 libltdl7 libodbc2 libwrap0 libpopt0 libnl-3-200 libnl-route-3-200
                  libargon2-1 libgdbm-compat4t64 libgdbm6t64 libperl5.40 perl-base perl-modules-5.40 psmisc)
        if [[ $mode == D-writers ]]; then
            packages+=(sssd-tools python3-systemd)
        fi
        args=()
        for package in "${packages[@]}"; do args+=("$work/debs/$package.deb"); done
        dpkg -i "${args[@]}"
    fi
    dpkg-query -W -f='${Package} ${Version}\n' libpam0g libpam-modules sudo-rs sudo "${packages[@]}"
    if [[ $mode == C* ]]; then
        dpkg-query -W openssh-server openssh-client systemd
        systemctl cat ssh.socket ssh.service
    fi
    getent group fic >/dev/null || groupadd --system fic
    tar --keep-directory-symlink --no-overwrite-dir -xzf /mnt/payload.tar.gz -C /
    install -m 0644 /mnt/pam-configs/{fic-faillock-hook-*,fic-incident-access,fic-pwquality,fic-pwhistory,fic-password-quality-hook,fic-password-history*-hook} /usr/share/pam-configs/
    install -m 0644 /mnt/pam-slots/{fic-faillock-*,fic-password-*} /etc/pam.d/
    /bin/sh /mnt/postinst configure
    touch "$work/installed"
fi
systemctl stop serial-getty@ttyS1.service serial-getty@ttyS2.service
install -m 0644 /mnt/{native-login,backend_fixture.py,privilege_matrix.py,polkit_matrix.py,polkit-agent-client,ssh_matrix.py,ssh_enrollment.py,stock_fixture.py,mode} "$work/"
if [[ $mode == D-* ]]; then
    install -m 0644 /mnt/{mixed_matrix,mixed_fixture,enrollment,ldap_fixture}.py "$work/"
fi
if [[ $mode == C-fido || $mode == D-fido ]]; then
    install -m 0755 /mnt/{virtual-fido,usbip} "$work/"
fi
set +e
/usr/bin/python3 -B "$work/native-login"
rc=$?
set -e
if [[ $rc == 42 ]]; then
    trap - EXIT
    echo FIC_121A_REBOOT
    systemctl --no-block reboot
else
    exit "$rc"
fi
RUN
chmod 0755 /usr/local/sbin/fic-121a
systemctl daemon-reload
systemctl --no-block start fic-121a
GUEST
genisoimage -quiet -output "$lab/seed.iso" -volid CIDATA -joliet -rock "$seed"
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$lab/vars.fd"
qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$lab/snapshot.qcow2"
qemu_cpu=(-machine q35,accel=kvm -cpu host)
if [[ ! -w /dev/kvm ]]; then
    qemu_cpu=(-machine q35,accel=tcg -cpu max)
fi
timeout --kill-after=5 780 qemu-system-x86_64 "${qemu_cpu[@]}" \
    -smp 2 -m 2200 -display none -monitor none -serial stdio \
    -netdev user,id=lab,restrict=on -device virtio-net-pci,netdev=lab \
    -chardev "socket,id=one,path=$lab/tty.sock,server=on,wait=off" \
    -chardev "socket,id=two,path=$lab/tty.sock,server=off" -serial chardev:one -serial chardev:two \
    -smbios 'type=1,serial=ds=nocloud' \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
    -drive if=pflash,format=raw,file="$lab/vars.fd" \
    -drive file="$lab/snapshot.qcow2",format=qcow2,if=virtio \
    -drive file="$lab/seed.iso",if=virtio,format=raw,readonly=on </dev/null >"$output" 2>&1
grep -aE 'FIC_121A|STAGE 12\.1A' "$output"
grep -aFq 'FIC_121A_RC=0' "$output"
