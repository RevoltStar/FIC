# Overlay as /admin.sh in the disposable enrollment guest, run vm.py --clients.
[ "$$" = 1 ] && [ -f /guest-fixture ] || exit 1
export QT_QPA_PLATFORM=offscreen QT_PLUGIN_PATH=/plugins LANG=C.UTF-8
echo 'fic:x:1234:' >/etc/group
echo 'root:x:0:0::/:/bin/sh' >/etc/passwd
mkdir /run/fic-mfa-v2-test
/admin init /run/fic-mfa-v2-test
/admin serve /run/fic-mfa-v2-test &
pid=$!
sleep 1
/cli mfa profile FIDO
setsid -c /cli mfa create alice </dev/ttyS0
setsid -c /cli mfa add-key alice </dev/ttyS0
key=$(/cli mfa list alice | sed -n 's/.*KEY=\([a-f0-9]*\).*/\1/p')
/cli mfa remove-key alice "$key"
key=$(/cli mfa list alice | sed -n 's/.*KEY=\([a-f0-9]*\).*/\1/p')
if /cli mfa remove-key alice "$key"; then exit 1; fi
/cli mfa revoke alice
echo "CLI passed $action"
/gui fido
echo "GUI passed $action"
kill "$pid"
wait "$pid"
echo "DONE $action"
reboot -f
