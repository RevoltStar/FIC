#!/usr/bin/python3
"""Arm one post-boot native check and a delayed recovery on the test guest."""
import json
import os
from pathlib import Path
import subprocess
import sys

assert os.geteuid()==0
assert subprocess.check_output(['hostname'],text=True).strip()=='debian13m2'
base=Path('/home/admsys/fic-g3')
b=Path('/root/fic-g3-baseline')
assert not (b/'emergency-restored').exists()
result=json.loads((base/'public/g3-reboot.json').read_text())
assert result['before_boot']==Path('/proc/sys/kernel/random/boot_id').read_text().strip()
assert result['idempotent_full_reapply'] and 'after_boot' not in result
units=Path('/etc/systemd/system')
files={
 'fic-g3-reboot-check.service':'''[Unit]
Description=FIC G3 native reboot check
After=fic.service systemd-user-sessions.service
ConditionPathExists=/root/fic-g3-baseline/reboot-pending
[Service]
Type=oneshot
Environment=FIC_G3_PROTOCOL=wayland
ExecStart=/usr/bin/python3 /home/admsys/fic-g3/vm/reboot_check.py sddm after
TimeoutStartSec=210
[Install]
WantedBy=multi-user.target
''',
 'fic-g3-reboot-guard.timer':'''[Unit]
Description=FIC G3 delayed recovery after native reboot
[Timer]
OnBootSec=240
AccuracySec=1s
[Install]
WantedBy=timers.target
''',
 'fic-g3-reboot-guard.service':'''[Unit]
Description=FIC G3 reboot emergency recovery
ConditionPathExists=/root/fic-g3-baseline/reboot-pending
[Service]
Type=oneshot
ExecStart=/bin/sh -ec '/usr/bin/python3 /root/fic-g3-baseline/restore_vm.py --emergency; /usr/bin/systemctl restart ssh.service'
''',
}
if '--follow-up' in sys.argv:
    name = 'fic-g3-reboot-check.service'
    files[name] = files[name].replace('sddm after\n', 'sddm after --follow-up\n')
for name, text in files.items():
    fd=os.open(units/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
    with os.fdopen(fd,'w') as stream:
        stream.write(text)
(b/'reboot-pending').touch(exist_ok=False)
subprocess.run(['systemctl','daemon-reload'],check=True)
subprocess.run(['systemctl','enable','fic-g3-reboot-check.service','fic-g3-reboot-guard.timer'],check=True)
subprocess.run(['systemctl','disable','fic-g3-boot-recovery.service'],check=True)
# Arm the reboot with a short local delay; observing transports can close first.
subprocess.run(['systemd-run','--unit=fic-g3-reboot','--on-active=10s',
                '/usr/bin/systemctl','reboot'],check=True)
