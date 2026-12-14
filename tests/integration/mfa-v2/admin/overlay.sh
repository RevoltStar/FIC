#!/bin/bash
# Add test clients to a disposable enrollment initramfs inside its Debian 13 builder.
set -euo pipefail
out=${1:?directory with init.gz from enrollment/pack.sh}
tests=${2:?absolute build/tests directory}
src=${3:?absolute source directory used by CMake}
d=$(mktemp -d)
clients="$tests/integration/mfa-v2/admin"
cp "$tests/mfa_admin_tests" "$d/admin"
cp "$clients/fic-cli-v2" "$d/cli"
cp "$clients/mfa_client_tests" "$d/gui"
cp "$(dirname "$0")/clients-guest.sh" "$d/admin.sh"
cp "$(dirname "$0")/../enrollment/init" "$d/init"
chmod +x "$d/init"
mkdir -p "$d/plugins/platforms"
plugin="/usr/lib/$(dpkg-architecture -qDEB_HOST_MULTIARCH)/qt6/plugins/platforms/libqoffscreen.so"
cp "$plugin" "$d/plugins/platforms"
cp --parents -rL "$src/fic/src/resources/lang" /usr/share/fonts/truetype/dejavu /etc/fonts "$d/"
ldd "$plugin" "$d"/{gui,cli,admin} | awk '/=> \// {print $3}' | sort -u |
while read -r lib; do cp -L --parents "$lib" "$d/"; done
(cd "$d" && find . -mindepth 1 | cpio -R 0:0 -o -H newc | gzip -1) >>"$out/init.gz"
