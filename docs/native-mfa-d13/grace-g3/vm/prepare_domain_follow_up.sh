#!/bin/sh
set -eu
test "$(hostname)" = debian13m2
baseline=/root/fic-g3-baseline
test -f "$baseline/baseline.json"
save="$baseline/sssd-before-fixture"
test ! -e /etc/sssd/sssd.conf
test ! -e /var/lib/AccountsService/users/graceldap@grace.test
test ! -e /home/graceldap
mkdir -m 700 "$save"
for file in /var/lib/sss/db/config.ldb /var/lib/sss/db/cache_grace.test.ldb /var/lib/sss/db/timestamps_grace.test.ldb; do
    if test -f "$file"; then
        cp -a -- "$file" "$save/"
    fi
done
exec /bin/sh /home/admsys/fic-g3/vm/install_ldap.sh
