#!/usr/bin/python3
"""Cleanup ONLY a documented failed/recovered fixture via existing package mode.

This never edits ownership/journal or repairs envelopes. It is not acceptance.
"""
import json,os,shutil,subprocess
from pathlib import Path
BASE=Path('/home/admsys/fic-g2e');B=Path('/root/fic-g2e-baseline')
assert os.geteuid()==0 and (B/'emergency-restored').is_file()
assert subprocess.run(['systemctl','is-active','--quiet','fic.service']).returncode!=0
assert json.loads((BASE/'transition-purge.json').read_text())['status']=='FAIL'
archive=B/'failed-cycle1';archive.mkdir(mode=0o700,exist_ok=True)
for path in ('/opt/fic/db/mutation-journal.json','/opt/fic/db/mutation-journal.json.initialized',
             '/opt/fic/config/IDENTITY_ACCESS.conf'):
 p=Path(path);assert p.is_file()
 target=archive/p.name
 if target.exists():assert target.read_bytes()==p.read_bytes(),'failed-cycle snapshot changed'
 else:shutil.copy2(p,target)
shutil.copy2(B/'emergency-restored',archive/'emergency-restored')
override=Path('/etc/fic-uninstall-overload');assert not override.exists()
fd=os.open(override,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,'w') as stream:
 stream.write('ROLLBACK_TYPE=SKIP\nFIC_REQUIRED_UNINSTALL_STATUS=SKIP\nFIC_REQUIRED_STOP=SKIP\n');stream.flush();os.fsync(stream.fileno())
try:
 names=[]
 for name in ('fic','fic-cli','fic-dick','fic-session-agent'):
  q=subprocess.run(['dpkg-query','-W','-f=${db:Status-Status}',name],text=True,capture_output=True)
  if q.returncode==0 and q.stdout in ('installed','config-files'):names.append(name)
 assert 'fic' in names
 p=subprocess.run(['apt-get','-y','purge',*names],text=True,capture_output=True,timeout=180)
 (BASE/'failed-cycle1-recovery.log').write_text(p.stdout+'\n'+p.stderr)
 assert p.returncode==0,(p.returncode,p.stdout[-1800:],p.stderr[-1800:])
 assert Path('/var/lib/fic-lifecycle/status').read_text()=='REMOVED\n'
 assert not Path('/opt/fic/bin/fic').exists() and not Path('/opt/fic/db/mutation-journal.json').exists()
finally:override.unlink()
value={'status':'PASS','purpose':'failed-cycle recovery only, NOT ordinary uninstall acceptance',
       'existing_emergency_override_used':True,'normal_policy_rollback_proven':False,
       'private_old_journal_pair_preserved':True,'package_purge_returncode':p.returncode,
       'override_removed':not override.exists(),'lifecycle':'REMOVED'}
(BASE/'public/cycle1-recovery.json').write_text(json.dumps(value,indent=2)+'\n')
print(json.dumps(value))
