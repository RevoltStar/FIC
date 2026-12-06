#!/usr/bin/python3
"""Explicit new acceptance cycle after documented failed-fixture cleanup."""
import json,os,stat,subprocess
from pathlib import Path
BASE=Path('/home/admsys/fic-g2e');B=Path('/root/fic-g2e-baseline')
assert os.geteuid()==0
recovery=json.loads((BASE/'public/cycle1-recovery.json').read_text())
assert recovery['status']=='PASS' and recovery['existing_emergency_override_used']
assert Path('/var/lib/fic-lifecycle/status').read_text()=='REMOVED\n'
assert not Path('/opt/fic/bin/fic').exists() and not Path('/opt/fic/db/mutation-journal.json').exists()
assert not Path('/etc/fic-uninstall-overload').exists()
audit=subprocess.check_output(['dpkg','--audit'],text=True);assert not audit.strip(),audit
archive=B/'failed-cycle1';marker=B/'emergency-restored'
assert marker.read_bytes()==(archive/'emergency-restored').read_bytes()
assert not (archive/'emergency-restored-before-cycle2').exists()
marker.rename(archive/'emergency-restored-before-cycle2') # Preserve, never erase failed-cycle evidence.
fixture=json.loads((B/'fixture.json').read_text());store=Path('/etc/security/fic-mfa')
store.mkdir(mode=0o700,exist_ok=True);st=store.stat();assert st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700
path=store/'totp-ficg2e';body=fixture['seed']+'\n" TOTP_AUTH\n'
if path.exists():assert path.read_text()==body
else:
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'w') as stream:stream.write(body)
subprocess.run(['systemctl','restart','fic-g2e-recovery.timer'],check=True)
value={'status':'PASS','lifecycle_before_fresh_install':'REMOVED','dpkg_audit_empty':True,
       'failed_cycle_marker_preserved':True,'override_absent':True,'fresh_cycle':2}
(BASE/'public/cycle2-admission.json').write_text(json.dumps(value,indent=2)+'\n')
print(json.dumps(value))
