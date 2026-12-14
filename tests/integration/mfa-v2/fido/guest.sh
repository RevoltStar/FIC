#!/bin/sh
# Run only in the isolated test VM. No network adapters or host USB.
set -eu
test "$(id -u)" = 0
test "$(ls /sys/class/net)" = lo
test -d /sys/devices/platform/vhci_hcd.0
test -x /probe && test -x /dual && test -x /legacy
test ! -e /dev/hidraw0
case "$1" in
    seed) test ! -e /mnt/data ;;
    boot) test -f /mnt/data/1000 ;;
    *) exit 2 ;;
esac
action=$1
umask 077
attach() {
 /"$1" /mnt/"$2" "${3:-y}" >/tmp/vlog 2>&1 &
 pid=$!
 sleep 3
 port=3240; if test "$1" = legacy;then port=3241;fi
 usbip --tcp-port "$port" attach -r 127.0.0.1 -b 2-2
 sleep 3
 fido2-token -L
}
detach() {
 usbip detach -p 0
 kill "$pid" || :
 sleep 1
}
if test "$action" = seed;then /probe /mnt init;fi
attach dual a
if test "$action" = seed;then /probe /mnt modern;fi
/probe /mnt verify
detach
attach legacy b
if test "$action" = seed;then /probe /mnt legacy;fi
/probe /mnt verify
detach
attach dual a
/probe /mnt verify
detach
attach legacy b
first=$pid
attach dual a
/probe /mnt verify
usbip detach -p 1
kill "$pid" || :
pid=$first
detach
attach dual b
/probe /mnt verify
detach
attach dual other
/probe /mnt deny
detach
attach dual a n
/probe /mnt refuse
detach
if test "$action" = boot;then
 attach dual c
 /probe /mnt replace
 /probe /mnt verify
 /probe /mnt remove
 /probe /mnt verify
 detach
 attach dual a
 /probe /mnt deny
 detach
 attach dual c delay
 /probe /mnt cancel
 /probe /mnt timeout
 sleep 4
 /probe /mnt unplug &
 worker=$!
 sleep 1
 usbip detach -p 0
 wait "$worker"
fi
sync
