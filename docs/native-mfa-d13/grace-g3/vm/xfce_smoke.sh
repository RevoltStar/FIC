#!/bin/sh
set -eu
while systemctl is-active --quiet fic-g3-gnome-x11.service; do sleep 2; done
test -f /root/fic-g3-baseline/baseline.json
test ! -e /root/fic-g3-baseline/emergency-restored
export DEBIAN_FRONTEND=noninteractive
apt-get -q -y --no-install-recommends --no-upgrade -o Dpkg::Options::=--force-confmiss install lightdm lightdm-gtk-greeter
test -f /etc/pam.d/lightdm-greeter
/home/admsys/fic-g3/mfa_coordinator_native_driver apply
exec /usr/bin/python3 /home/admsys/fic-g3/vm/graphical_smoke.py lightdm x11
