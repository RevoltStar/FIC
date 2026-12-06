#!/usr/bin/python3
"""Local root transition after administrative SSH children have drained."""
import json,os,subprocess,sys,time
from pathlib import Path
B=Path('/root/fic-g3-baseline');BASE=Path('/home/admsys/fic-g3')
assert os.geteuid()==0 and (B/'baseline.json').exists()
action=sys.argv[1];assert action in ('disable','purge','emergency-ssh')
if action=='emergency-ssh':
 subprocess.run(['python3',str(B/'restore_vm.py'),'--emergency'],check=True)
 subprocess.run(['systemctl','restart','ssh.service'],check=True)
 raise SystemExit(0)
assert not (B/'emergency-restored').exists(),'emergency restoration already fired; no acceptance claim'
out=BASE/('transition-'+action+'.json')
try:
 deadline=time.monotonic()+70
 while True:
  main=int(subprocess.check_output(['systemctl','show','ssh.service','-p','MainPID','--value'],text=True))
  children=[]
  for p in Path('/proc').iterdir():
   if not p.name.isdigit() or int(p.name)==main:continue
   try:
    if (p/'comm').read_text().strip().startswith('sshd'):children.append(p.name)
   except (FileNotFoundError,ProcessLookupError):pass
  if not children:break
  assert time.monotonic()<deadline,'SSH children did not drain'
  time.sleep(.5)
 details={}
 def invoke(command,label):
  p=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180)
  (BASE/('transition-'+label+'.log')).write_bytes(p.stdout)
  assert p.returncode==0,(label,p.returncode,p.stdout[-1800:].decode(errors='replace'))
  return p
 if action=='disable':
  subprocess.run(['systemctl','stop','fic.service'],check=True)
  p=invoke([str(BASE/'mfa_coordinator_native_driver'),'disable'],'disable')
 else:
  subprocess.run(['systemctl','start','fic.service'],check=True)
  names=['fic','fic-cli','fic-dick','fic-session-agent']
  config=Path('/opt/fic/config/IDENTITY_ACCESS.conf');config_before=config.read_bytes()
  assert b'mfa_required.status=ENABLE\n' in config_before
  activation=Path('/opt/fic/db/mfa-activation.state').read_text().splitlines()
  assert 'applied=1' in activation
  p=invoke(['apt-get','-y','remove',*names],'remove')
  assert Path('/var/lib/fic-lifecycle/status').read_text()=='REMOVED\n'
  config=Path('/opt/fic/config/IDENTITY_ACCESS.conf');journal=Path('/opt/fic/db/mutation-journal.json')
  witness=Path(str(journal)+'.initialized')
  assert config.is_file() and journal.is_file() and witness.is_file()
  assert config.read_bytes()==config_before,'remove changed desired configuration bytes'
  assert 'mfa_required.status=ENABLE' in config.read_text(),'uninstall changed desired ENABLE'
  assert not Path('/opt/fic/bin/fic').exists(),'main ELF survived remove'
  details={'remove_returncode':0,'remove_state':'REMOVED','journal_pair_retained':True,
           'desired_ENABLE_retained':True,'configuration_bytes_preserved':True,'main_ELF_absent_before_purge':True}
  remaining=[]
  for name in names:
   q=subprocess.run(['dpkg-query','-W','-f=${db:Status-Status}',name],capture_output=True,text=True)
   if q.returncode==0 and q.stdout in ('installed','config-files'):remaining.append(name)
  assert 'fic' in remaining
  p=invoke(['apt-get','-y','purge',*remaining],'purge')
  assert not config.exists() and not journal.exists() and not witness.exists()
  assert Path('/var/lib/fic-lifecycle/status').read_text()=='REMOVED\n'
  details.update(purge_returncode=0,persistent_pair_purged=True)
 subprocess.run(['systemctl','stop','fic-g3-final-ssh-guard.timer'],check=True)
 assert not (B/'emergency-restored').exists(),'emergency restore fired during test'
 out.write_text(json.dumps({'action':action,'status':'PASS','ssh_children_drained':True,
                           'normal_command_returncode':p.returncode,'emergency_used':False,**details},indent=2)+'\n')
except Exception as error:
 out.write_text(json.dumps({'action':action,'status':'FAIL','detail':str(error)},indent=2)+'\n')
 raise
