#!/bin/sh
set -eu
test "$(hostname)" = debian13m2
test -f /root/fic-g3-baseline/baseline.json
test ! -e /root/fic-g3-baseline/emergency-restored
grep -qx 'mfa_required.status=DISABLE' /opt/fic/config/IDENTITY_ACCESS.conf
test ! -e /etc/pam.d/fic-sshd-mfa
test ! -e /etc/sssd/sssd.conf
printf '%s\n' 'slapd slapd/no_configuration boolean true' | debconf-set-selections
DEBIAN_FRONTEND=noninteractive apt-get -q -y --no-install-recommends --no-upgrade install     sssd-ldap sssd-tools libnss-sss libpam-sss slapd ldap-utils
exec /usr/bin/python3 /home/admsys/fic-g3/vm/ldap_fixture.py
