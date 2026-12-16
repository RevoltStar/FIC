#!/bin/bash
# Run in the Debian 13 builder, never on the development host.
set -eu -o pipefail
out=${1:?absolute directory with dual and legacy binaries}
build=${2:?absolute CMake build directory}
version=${3:?bootable Debian 13 kernel version}
here=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
mkdir -p "$d"/{dev,proc,sys,mnt,run,tmp,bin,lib,etc,usr/bin,usr/sbin,usr/lib,var/lib,var/log}
cp /bin/busybox "$d/bin/"
cp "$(readlink -f /usr/bin/python3)" "$d/usr/bin/python3"
cp -a /usr/lib/python3.* "$d/usr/lib/"
cp /usr/bin/login "$d/usr/bin/"
if [[ -x /usr/bin/setfont && -f /usr/share/consolefonts/CyrKoi-Terminus16.psf.gz ]]; then
    cp /usr/bin/setfont "$d/usr/bin/"
    zcat /usr/share/consolefonts/CyrKoi-Terminus16.psf.gz >"$d/console.psf"
fi
cp /usr/sbin/{usbip,unix_chkpwd,unix_update,faillock} "$d/usr/sbin/"
cp "$here/init" "$d/init"
cp "$here/guest.py" "$d/system-driver.py"
cp "$here/session" "$d/bin/fic-session"
mkdir -p "$d/usr/share/fic-mfa-v2-experiment/lang"
cp "$here"/../../../../fic/src/resources/lang/{en,ru}.lang "$d/usr/share/fic-mfa-v2-experiment/lang/"
chmod 0755 "$d/init" "$d/bin/fic-session"
cp "$build/tests/mfa_system_daemon" "$d/admin"
cp "$out"/{dual,legacy} "$d/"
touch "$d/guest-fixture"
cp -a /etc/{debian_version,pam.d,security,login.defs,nsswitch.conf,environment} "$d/etc/"
if [[ -n ${FIC_FAILLOCK_FIXTURES:-} ]]; then
    cp -a "$FIC_FAILLOCK_FIXTURES" "$d/faillock-fixtures"
    cp "$d/faillock-fixtures/none"/common-* "$d/etc/pam.d/"
    cp "$d/faillock-fixtures/none/etc/nsswitch.conf" "$d/etc/nsswitch.conf"
fi
if [[ ${FIC_PRIVILEGE_FIXTURE:-0} = 1 ]]; then
    cp -p /usr/bin/{sudo,su,id} "$d/usr/bin/"
    cp -a --parents /usr/libexec/sudo "$d/"
    cp -p /etc/sudoers "$d/etc/"
    mkdir "$d/etc/sudoers.d"
    cat >"$d/bin/fic-op" <<'OP'
#!/bin/sh
printf 'FIC_OP uid=%s\n' "$(id -u)"
OP
    chmod 0755 "$d/bin/fic-op"
fi
if [[ ${FIC_POLKIT_FIXTURE:-0} = 1 ]]; then
    cp -p /usr/bin/{pkexec,pkttyagent,dbus-daemon,dbus-uuidgen} "$d/usr/bin/"
    cp -a --parents /usr/lib/polkit-1 /usr/libexec/polkit-agent-helper-1 \
        /usr/lib/dbus-1.0/dbus-daemon-launch-helper \
        /usr/share/{polkit-1,dbus-1} /etc/{polkit-1,dbus-1} "$d/"
    cp -a --parents /usr/lib/pam.d/polkit-1 "$d/"
    getent passwd messagebus polkitd >"$d/polkit-passwd"
    getent group messagebus polkitd >"$d/polkit-group"
fi
if [[ -n ${FIC_SSSD_FIXTURES:-} ]]; then
    cp -a "$FIC_SSSD_FIXTURES" "$d/sssd-fixtures"
    cp "$here"/../../../../tests/integration/sssd-research/ldap_fixture.py "$d/"
    cp -L /usr/sbin/{slapd,slapadd,sssd} "$d/usr/sbin/"
    cp /usr/bin/{openssl,getent} "$d/usr/bin/"
    cp -a --parents /etc/ldap/schema /usr/lib/ldap/back_mdb* /usr/libexec/sssd \
        /usr/lib/*/sssd /usr/lib/*/samba/ldb /usr/lib/*/libnss_sss.so.2 \
        /etc/ssl/openssl.cnf /usr/share/sssd "$d/"
    getent passwd sssd >"$d/sssd-passwd"
    getent group sssd >"$d/sssd-group"
fi
cp -L /etc/os-release "$d/etc/"
mkdir -p "$d/etc/default"
touch "$d/etc/default/locale"
# Stock common-auth/account/session/password are copied byte for byte.
# Shadow lookup is local and no network identity providers are installed.
multiarch=$(dpkg-architecture -qDEB_HOST_MULTIARCH)
path="/usr/lib/$multiarch/security"
mkdir -p "$d$path"
for file in pam_faildelay pam_faillock pam_nologin pam_group pam_localuser pam_unix pam_deny pam_permit pam_selinux pam_loginuid pam_motd pam_env pam_limits pam_mail pam_keyinit pam_umask; do
    cp -L "$path/$file.so" "$d$path/"
done
if [[ ${FIC_PRIVILEGE_FIXTURE:-0} = 1 ]]; then cp -p "$path/pam_rootok.so" "$d$path/"; fi
cp "$build/tests/pam_fic_factor.so" "$d$path/"
if [[ -n ${FIC_SSSD_FIXTURES:-} ]]; then cp -p "$path/pam_sss.so" "$d$path/"; fi
for so in /usr/lib/"$multiarch"/libnss_files.so.2; do
    test ! -f "$so" || cp -L --parents "$so" "$d/"
done
{
    ldd "$d/admin" "$d/usr/bin/"* "$d/usr/sbin/"* "$d$path/"*.so
    find "$d/usr/lib" -name '*.so' -exec ldd {} +
    if [[ -d "$d/usr/libexec/sudo" ]]; then ldd "$d/usr/libexec/sudo/"*.so; fi
    if [[ -d "$d/usr/lib/polkit-1" ]]; then ldd "$d/usr/lib/polkit-1/"*; fi
    if [[ -d "$d/usr/libexec/sssd" ]]; then ldd "$d/usr/libexec/sssd/"*; fi
} | awk '/=> \/|^[[:space:]]*\/.*ld-linux/ {print ($2 == "=>" ? $3 : $1)}' | sort -u |
while read -r lib; do cp -L --parents "$lib" "$d/"; done
for m in virtio_pci virtio_blk ext4 vhci_hcd hid_generic usbhid; do
    modprobe -S "$version" --show-depends "$m"
done | awk '/^insmod/{if(!a[$2]++)print $2}' |
while read -r ko; do
    name=$(basename "$ko" .xz)
    xz -dc "$ko" >"$d/$name"
    echo "insmod /$name" >>"$d/modules"
done
cp "/boot/vmlinuz-$version" "$out/kernel"
(cd "$d" && find . -mindepth 1 | cpio -R 0:0 -o -H newc | gzip -1) >"$out/init.gz"
