#!/bin/bash
# Run in a disposable Debian 13 build container with busybox-static and kmod.
set -euo pipefail
version=${1:?kernel version}
out=${2:?absolute directory containing dual and legacy}
flow=${3:?path to mfa_flow_tests}
usbip=${4:-/usr/sbin/usbip}
admin=${5:-}
d=$(mktemp -d)
mkdir -p "$d"/{dev,proc,sys,mnt,run,tmp,bin,lib,etc}
cp /bin/busybox "$d/bin"
cp "$flow" "$d/flow"
cp "$usbip" "$d/bin"
cp "$out"/{dual,legacy} "$d/"
cp "$(dirname "$0")/init" "$d/"
if [ -n "$admin" ]; then
    cp "$admin" "$d/admin"
    cp "$(dirname "$0")/../admin/guest.sh" "$d/admin.sh"
fi
chmod +x "$d/init"
touch "$d/guest-fixture"
cp /etc/{os-release,debian_version} "$d/etc/"
ldd "$d/flow" "$d/bin/usbip" ${admin:+"$d/admin"} | awk '/=> \//{print $3} /ld-linux/{print $1}' |
while read -r path; do
    case "$path" in
        */ld-linux*) cp --parents -L "$path" "$d";;
        *) cp -L "$path" "$d/lib/";;
    esac
done
for m in virtio_pci virtio_blk ext4 vhci_hcd hid_generic usbhid; do
    modprobe -S "$version" --show-depends "$m"
done | awk '/^insmod/{if(!a[$2]++)print $2}' |
while read -r ko; do
    name=$(basename "$ko" .xz)
    xz -dc "$ko" >"$d/$name"
    echo "insmod /$name" >>"$d/modules"
done
cp "/boot/vmlinuz-$version" "$out/kernel"
cd "$d"
find . | cpio -o -H newc | gzip -1 >"$out/init.gz"
