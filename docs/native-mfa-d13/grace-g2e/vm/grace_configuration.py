#!/usr/bin/python3
"""E3 focused VM gate: existing trusted configuration/coordinator and native DM.

No applied-state setter, fake timestamp, synthetic session or alternate PAM service.
Uses the same native workers/GUI and evidence discipline as the accepted G2 gates.
"""
import hashlib,importlib.util,json,os,subprocess,sys,time
from pathlib import Path
DM=sys.argv[1];phase=sys.argv[2]
spec=importlib.util.spec_from_file_location('session',Path(__file__).with_name('session_checks.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);d=m.d;g=m.g
BASE=Path('/home/admsys/fic-g2e');OUT=BASE/'public';OUT.mkdir(exist_ok=True)
assert os.geteuid()==0 and not (g.B/'emergency-restored').exists(),'recover/re-establish fixture before acceptance'
results={}
def save(label,data):
 results[label]={'status':'PASS',**data}
 raw=(json.dumps(results,indent=2)+'\n').encode();f=json.loads(g.STORE.read_text())
 assert not any(f[k].encode() in raw for k in ('password','seed'))
 (OUT/('e3-'+DM+'-'+phase+'.json')).write_bytes(raw)
 print(label+': PASS',flush=True)
def command(*args,ok=True):
 p=subprocess.run([str(BASE/'mfa_coordinator_native_driver'),*map(str,args)],text=True,capture_output=True,timeout=75)
 value=json.loads(p.stdout)
 assert value['ok']==ok and (p.returncode==0)==ok,value
 return value
def applied():
 return dict(line.split('=',1) for line in Path('/opt/fic/db/mfa-activation.state').read_text().splitlines())
def physical():
 paths=list(Path('/etc/pam.d').iterdir())+[Path('/etc/ssh/sshd_config')]
 for directory in ('unlock-pam','unlock-pam-password'):
  paths+=list((Path('/opt/fic/db')/directory).iterdir())
 files={str(p):(p.stat().st_ino,hashlib.sha256(p.read_bytes()).hexdigest())
        for p in paths if p.is_file() and not p.is_symlink()}
 pid=subprocess.check_output(['systemctl','show','ssh.service','-p','MainPID','--value'],text=True).strip()
 return {'files':files,'ssh_pid':pid}
def configure(value):
 before=applied();trust=d.state();files=physical()
 output=command('configure-grace',value);after=applied()
 assert after['grace']==str(value) and after['generation']==before['generation'] and after['graph']==before['graph']
 assert int(after['revision'])==int(before['revision'])+(before['grace']!=str(value))
 after_files=physical();after_trust=d.state()
 if trust!=after_trust or files!=after_files:
  changed={p:{'before':files['files'].get(p),'after':after_files['files'].get(p)}
           for p in set(files['files'])|set(after_files['files']) if files['files'].get(p)!=after_files['files'].get(p)}
  diagnostic={'status':'FAIL','before':before,'after':after,'changed_PAM':changed,
              'ssh_pid_before':files['ssh_pid'],'ssh_pid_after':after_files['ssh_pid'],
              'trust_before':trust,'trust_after':after_trust}
  raw=(json.dumps(diagnostic,indent=2)+'\n').encode();f=json.loads(g.STORE.read_text())
  assert not any(f[k].encode() in raw for k in ('password','seed'))
  (OUT/'e3-duration-change-diagnostic.json').write_bytes(raw)
  print(json.dumps(diagnostic),flush=True)
 assert trust==after_trust and files==after_files,'duration-only apply changed timestamp/PAM/SSH'
 save('configure-'+str(value)+'-'+after['revision'],{'before':before,'after':after,'result':output,
      'trust_unchanged':True,'PAM_bytes_inodes_SSH_PID_unchanged':True})
if phase=='diagnose':
 configure(5)
elif phase=='stop':
 m.stop();save('normal-logout-cleanup',{'trust':d.state()})
elif phase=='off':
 initial=command('capture');assert initial['desired']=={'enabled':False,'grace':0},initial
 before=d.state();output=command('configure-grace',5)
 assert not output['applied'] and output['saved'] and output['desired']=={'enabled':False,'grace':5}
 for directory in ('unlock-pam','unlock-pam-password'):
  assert not list((Path('/opt/fic/db')/directory).iterdir())
 for name in ('fic-sshd-mfa','fic-mfa-ssh-auth'):assert not (Path('/etc/pam.d')/name).exists()
 assert d.state()==before
 save('default-and-off-desired',{'capture':initial,'saved':output,'no_MFA_hooks_or_trust':True})
elif phase=='active':
 assert command('capture')['desired']=={'enabled':True,'grace':5}
 assert applied()['grace']=='5','ENABLE did not use latest off-MFA desired value'
 d.prepare(DM);d.select_subject(DM);d.login(DM)
 save('new-login-full-with-positive-grace',m.prove_initial())
 configure(0);save('zero-full',m.unlock(False));stamp=int(m.record()['full'])
 configure(-1);save('minus-one-password',m.unlock(True))
 configure(5);save('positive-from-existing-timestamp',m.unlock(True))
 configure(10);save('increased-from-existing-timestamp',m.unlock(True))
 # Real elapsed boot time; never alter a signed/owned runtime timestamp.
 while time.clock_gettime_ns(time.CLOCK_BOOTTIME)<stamp+62_000_000_000:
  time.sleep(min(5,(stamp+62_000_000_000-time.clock_gettime_ns(time.CLOCK_BOOTTIME))/1e9+.01))
 configure(1);save('decreased-expired-window-full',m.unlock(False))
 files=physical();trust=d.state();before=applied()
 saved=command('save-grace',0);assert saved['saved'] and not saved['applied'] and applied()==before
 refused=command('apply-busy',ok=False)
 assert not refused['applied'] and 'not published' in refused['detail'] and applied()==before
 assert d.state()==trust and files==physical()
 save('publisher-refusal-preserves-old-applied',{'saved':saved,'refused':refused,'applied':applied()})
 output=command('apply-grace');assert output['applied'] and applied()['grace']=='0'
 assert applied()['generation']==before['generation'] and int(applied()['revision'])==int(before['revision'])+1
 assert d.state()==trust and files==physical()
 before=applied();command('apply-grace');assert applied()==before
 save('publisher-retry-and-idempotent',{'applied':before,'timestamp_preserved':d.state()==trust})
 invalid=command('configure-grace','61',ok=False);assert invalid['saved'] and not invalid['applied']
 command('apply-grace',ok=False);assert applied()==before and files==physical() and d.state()==trust
 save('invalid-desired-not-applied',{'result':invalid,'old_applied':before})
 configure(0);save('full-after-invalid-recovery',m.unlock(False))
 if DM=='gdm':
  configure(-1);before=d.state();cutoff=max(int(e['__MONOTONIC_TIMESTAMP']) for e in m.events())
  g.input_keys([1,1]);g.call('Lock');time.sleep(2);g.input_keys([28]);time.sleep(1)
  begins=[e for e in m.events() if int(e['__MONOTONIC_TIMESTAMP'])>cutoff and 'root-dm begin' in e['MESSAGE']]
  assert begins and 'operation=1 mode=0' in begins[-1]['MESSAGE'],begins
  begin=begins[-1];configure(5) # isolate revision change from the one-minute expiry case
  f=json.loads(g.STORE.read_text());g.type_text(f['password']);g.input_keys([28]);time.sleep(8)
  assert g.locked() and d.state()==before,'revision changed in-flight was accepted'
  rows=[e for e in m.events() if e['_PID']==begin['_PID'] and int(e['__MONOTONIC_TIMESTAMP'])>=int(begin['__MONOTONIC_TIMESTAMP'])]
  assert any('completion refused:' in e['MESSAGE'] and 'revision' in e['MESSAGE'] for e in rows),rows
  save('revision-in-flight-refusal',{'worker_events':rows,'trust_unchanged':True})
  g.input_keys([1]);save('revision-next-password',m.unlock(True))
 m.stop();save('normal-logout-cleanup',{'trust':d.state()})
elif phase=='epoch-seed':
 assert DM=='gdm'
 configure(5);d.prepare(DM);d.select_subject(DM);d.login(DM)
 save('seed',{'initial':m.prove_initial(),'password':m.unlock(True),
              'applied':applied(),'trust':d.state(),'sid':g.active()})
elif phase=='epoch-off':
 assert DM=='gdm'
 old=json.loads((OUT/'e3-gdm-epoch-seed.json').read_text())['seed']
 assert applied()['applied']=='0' and d.state()==old['trust'] and g.active()==old['sid']
 output=command('configure-grace',60)
 assert output['saved'] and not output['applied'] and output['desired']=={'enabled':False,'grace':60}
 assert applied()['applied']=='0' and d.state()==old['trust']
 for directory in ('unlock-pam','unlock-pam-password'):
  assert not list((Path('/opt/fic/db')/directory).iterdir())
 ordinary=m.unlock(True)
 save('off-latest-desired',{'result':output,'trust_unchanged':True,'applied':applied(),'ordinary_password_unlock':ordinary})
elif phase=='epoch-on':
 assert DM=='gdm'
 old=json.loads((OUT/'e3-gdm-epoch-seed.json').read_text())['seed'];now=applied()
 assert now['grace']=='60' and int(now['generation'])>int(old['applied']['generation'])
 assert d.state()==old['trust'] and g.active()==old['sid']
 if not g.locked():g.input_keys([1,1]);g.call('Lock')
 time.sleep(2);g.input_keys([28]);time.sleep(1)
 f=json.loads(g.STORE.read_text());g.type_text(f['password']);g.input_keys([28]);time.sleep(2)
 text=d.screen('e3-old-generation-otp-required')
 assert g.locked() and ('verificat' in text or 'code' in text) and d.state()==old['trust']
 g.input_keys([1]);time.sleep(1)
 full=m.unlock(False);password=m.unlock(True)
 assert m.record()['generation']==now['generation']
 m.stop();save('new-generation-latest-desired',{'applied':now,'full':full,'password':password,
       'old_trust_refused':True,'normal_logout_cleanup':d.state()})
else:raise ValueError(phase)
