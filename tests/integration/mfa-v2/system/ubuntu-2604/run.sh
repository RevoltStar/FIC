#!/bin/bash
set -euo pipefail
[[ $# == 5 ]] || { echo "usage: $0 UBUNTU_IMAGE STAGING_ROOT UBUNTU_DEPENDENCY_DEBS U1|U2|B|B-options|B-password|B-privilege|B17|B17-faults|B17-review GUEST_LOG" >&2; exit 2; }
image=$(realpath "$1")
staging=$(realpath "$2")
deps=$(realpath "$3")
case "$4" in U1|U2|B|B-options|B-password|B-privilege|B17|B17-faults|B17-review) mode=$4 ;; *) exit 2 ;; esac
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
if [[ ! -f "$work/installed" ]]; then
    apt-get -y purge openssh-server
    mkdir "$work/debs"
    tar -xf /mnt/debs.tar -C "$work/debs"
    packages=(liboath0t64 libfido2-1 libqrencode4 libjansson4 libnftables1 libnftnl11 libmnl0 libxtables12 nftables
              python3-pexpect python3-ptyprocess dmidecode
              libqt6core6t64 libdouble-conversion3 libicu78 libpcre2-16-0 libb2-1 libgomp1 shared-mime-info libxml2-16)
    mode=$(cat /mnt/mode)
    if [[ $mode != U1 ]]; then
        packages+=(libpam-cap libnss-systemd libpam-systemd systemd libsystemd0 libsystemd-shared)
    fi
    if [[ $mode == B || $mode == B-password || $mode == B17 || $mode == B17-faults || $mode == B17-review ]]; then
        packages+=(libmagic-mgc libmagic1t64 file libpam-pwquality libpwquality1 libpwquality-common libcrack2 cracklib-runtime)
    fi
    if [[ $mode == B ]]; then
        packages+=(libwtmpdb0 libpam-wtmpdb)
    fi
    if [[ $mode == B17 || $mode == B17-faults || $mode == B17-review ]]; then
        packages+=(sgml-base xml-core libduktape207 libpolkit-agent-1-0 libpolkit-gobject-1-0 polkitd pkexec)
    fi
    args=()
    for package in "${packages[@]}"; do args+=("$work/debs/$package.deb"); done
    dpkg -i "${args[@]}"
    dpkg-query -W -f='${Package} ${Version}\n' libpam0g libpam-modules sudo-rs sudo "${packages[@]}"
    getent group fic >/dev/null || groupadd --system fic
    tar --keep-directory-symlink --no-overwrite-dir -xzf /mnt/payload.tar.gz -C /
    install -m 0644 /mnt/pam-configs/{fic-faillock-hook-*,fic-incident-access,fic-pwquality,fic-pwhistory,fic-password-quality-hook,fic-password-history*-hook} /usr/share/pam-configs/
    install -m 0644 /mnt/pam-slots/{fic-faillock-*,fic-password-*} /etc/pam.d/
    /bin/sh /mnt/postinst configure
    touch "$work/installed"
fi
systemctl stop serial-getty@ttyS1.service serial-getty@ttyS2.service
install -m 0644 /mnt/{native-login,backend_fixture.py,privilege_matrix.py,polkit_matrix.py,polkit-agent-client,mode} "$work/"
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
timeout --kill-after=5 780 qemu-system-x86_64 -machine q35,accel=kvm -cpu host \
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
