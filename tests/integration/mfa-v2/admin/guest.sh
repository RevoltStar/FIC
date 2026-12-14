# Sourced by the existing disposable enrollment init after USB/IP setup.
[ "$$" = 1 ] && [ -f /guest-fixture ] && [ -x /admin ] || exit 1
mkdir -p /mnt/test
chmod 755 /mnt/test
echo 'fic:x:1234:' >/etc/group
echo 'root:x:0:0::/:/bin/sh' >/etc/passwd
if [ "$action" != check ]; then /admin init /mnt/test; fi
/admin serve /mnt/test &
pid=$!
sleep 1
exec 3<>/dev/ttyS1
echo READY
if [ "$action" = check ]; then
    /admin check /mnt/test
    /admin consume /mnt/test <&3
    /admin touch /mnt/test
else
    /admin guest /mnt/test
    /admin issue /mnt/test
    /admin consume /mnt/test <&3
    kill "$pid"
    wait "$pid"
    /admin serve /mnt/test &
    pid=$!
    sleep 1
    /admin check /mnt/test
fi
kill "$pid"
wait "$pid"
sync
echo "DONE $action"
reboot -f
