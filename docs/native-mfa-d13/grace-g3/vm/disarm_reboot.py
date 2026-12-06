#!/usr/bin/python3
"""Remove only the temporary post-boot harness and re-arm G3 boot recovery."""
import json
import os
from pathlib import Path
import subprocess

assert os.geteuid()==0
assert subprocess.check_output(['hostname'],text=True).strip()=='debian13m2'
b=Path('/root/fic-g3-baseline')
assert (b/'baseline.json').is_file()
active=subprocess.run(['systemctl','is-active','--quiet','fic-g3-reboot-check.service'])
assert active.returncode!=0,'post-boot scenario still running'
out=Path('/home/admsys/fic-g3/public/g3-reboot.json')
result=json.loads(out.read_text())
assert result['before_boot']!=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
units=('fic-g3-reboot-check.service','fic-g3-reboot-guard.timer','fic-g3-reboot-guard.service')
subprocess.run(['systemctl','disable','--now',*units[:2]],check=True)
for name in units:
    (Path('/etc/systemd/system')/name).unlink(missing_ok=True)
(b/'reboot-pending').unlink()
subprocess.run(['systemctl','daemon-reload'],check=True)
subprocess.run(['systemctl','enable','fic-g3-boot-recovery.service'],check=True)
print(json.dumps({'test_units_removed':True,'boot_recovery_rearmed':True,
                  'emergency_marker':(b/'emergency-restored').exists()}))
