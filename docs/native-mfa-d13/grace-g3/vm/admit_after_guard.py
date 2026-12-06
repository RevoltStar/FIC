#!/usr/bin/python3
"""Start a new G3 fixture after the failed cycle was archived and purged."""
import json
import os
from pathlib import Path
import subprocess

assert os.geteuid()==0
assert subprocess.check_output(['hostname'],text=True).strip()=='debian13m2'
base = Path('/home/admsys/fic-g3')
b = Path('/root/fic-g3-baseline')
archive = b/'failed-cycle1'
recovery = json.loads((base/'public/cycle1-recovery.json').read_text())
assert recovery['status']=='PASS' and recovery['existing_emergency_override_used']
assert Path('/var/lib/fic-lifecycle/status').read_text()=='REMOVED\n'
assert not any(Path(p).exists() for p in (
    '/opt/fic/bin/fic','/opt/fic/db/mutation-journal.json','/etc/fic-uninstall-overload'))
assert not subprocess.check_output(['dpkg','--audit'],text=True).strip()
marker=b/'emergency-restored'
assert marker.read_bytes()==(archive/'emergency-restored').read_bytes()
assert not (archive/'emergency-restored-before-cycle2').exists()
marker.rename(archive/'emergency-restored-before-cycle2')
store = Path('/etc/security/fic-mfa')
store.mkdir(mode=0o700,exist_ok=True)
assert store.stat().st_uid==0 and store.stat().st_mode & 0o777==0o700
for user,name in [('ficg3','fixture.json'),('ficg3peer','peer-fixture.json')]:
    path=store/f'totp-{user}'
    data=json.loads((b/name).read_text())
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as stream:
        stream.write(data['seed']+'\n" TOTP_AUTH\n')
packages=[]
for name in ('fic','fic-cli','fic-dick','fic-session-agent'):
    found=list(base.glob(name+'_*.deb'))
    assert len(found)==1
    packages+=found
with (base/'cycle2-install.log').open('w') as log:
    subprocess.run(['apt-get','-o','Dpkg::Options::=--force-confnew','-y','install',*packages],
                   stdout=log,stderr=subprocess.STDOUT,check=True)
subprocess.run(['systemctl','stop','fic.service'],check=True)
capture=json.loads(subprocess.check_output([base/'mfa_coordinator_native_driver','capture'],text=True))
assert capture['ok'] and capture['desired']=={'enabled':False,'grace':0}
subprocess.run(['systemctl','restart','fic-g3-recovery.timer'],check=True)
out={'status':'PASS','clean_cycle':2,'guard_marker_archived':True,'desired':capture['desired']}
(base/'public/clean-cycle2.json').write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps(out))
