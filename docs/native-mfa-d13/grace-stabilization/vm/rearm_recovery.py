#!/usr/bin/python3
"""Rearm the existing private VM baseline after a verified normal restoration."""
import json,os,shutil,subprocess
from pathlib import Path
assert os.geteuid()==0
B=Path('/root/fic-g2-baseline')
proof=json.loads((B/'cleanup-public.json').read_text())
assert proof['mismatch']==[] and proof['recovery_disarmed']
assert (B/'system.tar').is_file() and (B/'baseline.json').is_file()
shutil.copyfile(Path(__file__).with_name('restore_vm.py'),B/'restore_vm.py')
os.chmod(B/'restore_vm.py',0o700)
(B/'emergency-restored').unlink(missing_ok=True)
D=Path('/etc/systemd/system')
(D/'fic-g2-recovery.service').write_text('[Unit]\nDescription=FIC G2 dedicated VM emergency PAM recovery\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 /root/fic-g2-baseline/restore_vm.py --emergency\n')
(D/'fic-g2-recovery.timer').write_text('[Unit]\nDescription=FIC G2 dedicated VM recovery deadline\n[Timer]\nOnActiveSec=60min\nAccuracySec=1s\nUnit=fic-g2-recovery.service\n')
(D/'fic-g2-boot-recovery.service').write_text('[Unit]\nDescription=FIC G2 dedicated VM boot PAM recovery\nDefaultDependencies=no\nAfter=local-fs.target\nBefore=display-manager.service fic.service\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 /root/fic-g2-baseline/restore_vm.py --emergency\n[Install]\nWantedBy=multi-user.target\n')
subprocess.run(['systemctl','daemon-reload'],check=True)
subprocess.run(['systemctl','enable','fic-g2-boot-recovery.service'],check=True)
subprocess.run(['systemctl','restart','fic-g2-recovery.timer'],check=True)
print('Existing private baseline retained; recovery armed for final acceptance')
