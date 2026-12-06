#!/usr/bin/python3
"""Focused authorized VM check; existing production coordinator, CLI and packages.
Run prepare_baseline/restore_vm/transition_native from grace-g2e/vm with only
fic-g2e replaced by fic-grace-invalid. No graphical auth or credentials fixture.
"""
import hashlib,json,os,subprocess,sys
from pathlib import Path
BASE=Path('/home/admsys/fic-grace-invalid');B=Path('/root/fic-grace-invalid-baseline')
OUT=BASE/'public';DRIVER=BASE/'mfa_coordinator_native_driver';CONFIG=Path('/opt/fic/config/IDENTITY_ACCESS.conf')
assert os.geteuid()==0 and (B/'baseline.json').is_file()
assert not (B/'emergency-restored').exists() or sys.argv[1]=='clean-cycle'
def run(args,label,rc=0):
 p=subprocess.run(list(map(str,args)),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180)
 (BASE/(label+'.log')).write_bytes(p.stdout)
 assert p.returncode==rc,(label,p.returncode,p.stdout[-1000:].decode(errors='replace'))
 return p.stdout.decode()
def driver(command,*args,rc=0):
 return json.loads(run([DRIVER,command,*args],command,rc))
def state():
 p=Path('/opt/fic/db/mfa-activation.state');return p.read_bytes() if p.exists() else None
def physical():
 paths=list(Path('/etc/pam.d').iterdir())+list(Path('/usr/share/pam-configs').iterdir())+[Path('/etc/ssh/sshd_config')]
 for directory in ('unlock-pam','unlock-pam-password'):
  paths+=list((Path('/opt/fic/db')/directory).glob('*'))
 files={str(p):(p.stat().st_ino,hashlib.sha256(p.read_bytes()).hexdigest()) for p in paths if p.is_file() and not p.is_symlink()}
 trust={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in Path('/run/fic-mfa-grace').rglob('*') if p.is_file() and not p.is_symlink()}
 return {'files':files,'trust':trust,'ssh_pid':subprocess.check_output(['systemctl','show','ssh.service','-p','MainPID','--value'],text=True).strip()}
def invalid_preserved():
 assert 'mfa_unlock_grace_period.value=61\n' in CONFIG.read_text()
def ssh_operation(value):
 run(['systemctl','start','fic.service'],'start-daemon')
 for action,args in [('set',[str(value)]),('enable',[]),('apply',[])]:
  run(['/opt/fic/bin/fic-cli','policy',action,'NET','ssh_max_auth_tries',*args],'ssh-'+action)
 assert 'MaxAuthTries '+str(value) in Path('/etc/ssh/sshd_config').read_text()
 invalid_preserved()
 run(['systemctl','stop','fic.service'],'stop-daemon')
 return {'real_cli_operation':'ssh_max_auth_tries','value':value,'status':'PASS','invalid_desired_preserved':True}
phase=sys.argv[1]
result={'phase':phase,'status':'PASS','emergency_used':False}
if phase=='stage':
 # Preserve the pre-existing manual installation privately. Package-owned FIC
 # conffiles may already exist in this baseline; select the new packaged version.
 if subprocess.check_output(['systemctl','show','fic.service','-p','LoadState','--value'],text=True).strip()!='not-found':
  run(['systemctl','stop','fic.service'],'stop-original')
 for proc in Path('/proc').iterdir():
  if not proc.name.isdigit():continue
  try:target=os.readlink(proc/'exe')
  except (FileNotFoundError,PermissionError,ProcessLookupError):continue
  assert not target.startswith(('/opt/fic/','/usr/libexec/fic/')),'live original FIC writer'
 if Path('/opt/fic').exists():
  assert not (B/'manual-optfic').exists();Path('/opt/fic').rename(B/'manual-optfic')
 packages=[]
 for name in ('fic','fic-cli','fic-dick','fic-session-agent'):
  found=list(BASE.glob(name+'_*.deb'));assert len(found)==1;packages+=found
 run(['apt-get','-o','Dpkg::Options::=--force-confnew','-y','install',*packages],'install-production')
 assert Path('/var/lib/fic-lifecycle/status').read_text()=='INSTALLED\n'
 run(['systemctl','stop','fic.service'],'stop-installed')
 result['capture']=driver('capture')
 assert result['capture']['desired']=={'enabled':False,'grace':0}
elif phase=='finish-stage':
 # Actual first run reached an EOF conffile prompt. Resume only dpkg configure,
 # using the new package version; no backend/PAM normalization.
 run(['dpkg','--force-confnew','--configure','-a'],'configure-production')
 run(['systemctl','stop','fic.service'],'stop-installed')
 result['capture']=driver('capture')
 assert result['capture']['desired']=={'enabled':False,'grace':0}
 result['installation_conffile_choice']='new packaged FIC profiles; original baseline preserved'
elif phase=='clean-cycle':
 recovery=json.loads((OUT/'cycle1-recovery.json').read_text())
 assert recovery['status']=='PASS' and recovery['existing_emergency_override_used']
 assert Path('/var/lib/fic-lifecycle/status').read_text()=='REMOVED\n'
 assert not Path('/opt/fic/bin/fic').exists() and not Path('/opt/fic/db/mutation-journal.json').exists()
 assert not Path('/etc/fic-uninstall-overload').exists()
 assert not subprocess.check_output(['dpkg','--audit'],text=True).strip()
 archive=B/'failed-cycle1';assert archive.is_dir()
 marker=B/'emergency-restored';assert marker.is_file()
 marker.rename(archive/'emergency-restored-before-cycle2')
 for name in ['resume-active.json']:
  if (OUT/name).exists():(OUT/name).rename(OUT/('first-cycle-'+name))
 (OUT/'first-disable-failed.json').write_bytes((BASE/'transition-disable.json').read_bytes())
 packages=[]
 for name in ('fic','fic-cli','fic-dick','fic-session-agent'):
  found=list(BASE.glob(name+'_*.deb'));assert len(found)==1;packages+=found
 run(['apt-get','-o','Dpkg::Options::=--force-confnew','-y','install',*packages],'cycle2-install-production')
 run(['systemctl','stop','fic.service'],'stop-installed')
 result['capture']=driver('capture')
 assert result['capture']['desired']=={'enabled':False,'grace':0}
 result.update(failed_cycle_marker_preserved=True,override_absent=True,dpkg_audit_empty=True)
 run(['systemctl','restart','fic-grace-invalid-recovery.timer'],'restart-deadline')
elif phase in ('active-invalid','resume-active'):
 run(['systemctl','stop','fic.service'],'stop-daemon')
 if phase=='active-invalid':
  driver('save-grace',5);result['enable']=driver('enable')
 else:
  result['enable']=json.loads((BASE/'enable.log').read_text())
  assert result['enable']['ok'] and result['enable']['activation']['grace']==5
  invalid_preserved()
 before=state();files=physical()
 result['invalid_apply']=driver('configure-grace',61,rc=1)
 result['invalid_full_apply']=driver('apply',rc=1)
 assert 'invalid internal mfa_unlock_grace_period' in result['invalid_full_apply']['detail']
 assert state()==before and physical()==files,'invalid apply changed applied/PAM/SSH'
 invalid_preserved()
 result.update(applied_bytes_generation_revision_preserved=True,PAM_profile_SSH_bytes_inodes_PID_unchanged=True)
 result['compatible_active_ssh']=ssh_operation(4)
 assert state()==before,'ordinary SSH operation changed applied context'
elif phase=='after-disable':
 transition=json.loads((BASE/'transition-disable.json').read_text())
 if transition['status']!='PASS':
  # The first wrapper used the old guard name after a successful coordinator.
  # Preserve its FAIL; independently check real command and release postconditions.
  assert 'fic-grace-invalid-final-ssh-guard.timer' in transition['detail'] and 'exit status 5' in transition['detail']
  actual=json.loads((BASE/'transition-disable.log').read_text());assert actual['ok'] and actual['saved']
  (OUT/'disable-wrapper-guard-error.json').write_text(json.dumps({'wrapper':transition,'coordinator':actual},indent=2)+'\n')
 invalid_preserved();assert 'applied=0\n' in state().decode()
 result.update(disable=transition,invalid_desired_preserved=True)
 result['off_ssh_operation']=ssh_operation(5)
 result['valid_save']=driver('save-grace',5)
 result['reenable']=driver('enable')
 assert result['reenable']['activation']['grace']==5
 driver('save-grace',61);invalid_preserved()
 result.update(invalid_desired_restored_while_active=True)
elif phase=='after-purge':
 transition=json.loads((BASE/'transition-purge.json').read_text());assert transition['status']=='PASS'
 result['uninstall']=transition
 assert not CONFIG.exists() and not Path('/opt/fic/db/mutation-journal.json').exists()
 assert not subprocess.check_output(['dpkg','--audit'],text=True).strip()
else:raise AssertionError(phase)
assert not (B/'emergency-restored').exists()
(OUT/(phase+'.json')).write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result))
