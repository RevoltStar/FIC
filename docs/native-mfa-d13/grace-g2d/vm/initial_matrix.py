#!/usr/bin/python3
"""Native initial-login acceptance; all evidence comes from real DM and G1 state."""
import importlib.util,json,os,re,subprocess,sys,time
from pathlib import Path
spec=importlib.util.spec_from_file_location('dm',Path(__file__).with_name('dm_native.py'))
d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)
g=d.g
DM=sys.argv[1];assert DM in d.CONFIG
OUT=g.OUT/(DM+'-g2d-initial.json')
results=json.loads(OUT.read_text()) if OUT.exists() else {}
def save(label,data):
 results[label]={'status':'PASS',**data}
 OUT.write_text(json.dumps(results,indent=2)+'\n');os.chmod(OUT,0o644)
 print(label+': PASS',flush=True)
def events():
 p=subprocess.run(['journalctl','--no-pager','-g','root-dm','-o','json'],text=True,capture_output=True,check=True)
 rows=[]
 for line in p.stdout.splitlines():
  row=json.loads(line);message=row.get('MESSAGE','')
  if message.startswith(('pam_fic_mfa_session(','PAM root-dm ')):
   rows.append({k:row.get(k) for k in ('MESSAGE','_PID','_UID','_GID','_EXE','__MONOTONIC_TIMESTAMP')})
 return rows

def record():
 state=d.state();assert len(state)==1,state
 name,body=next(iter(state.items()));r=dict(x.split('=',1) for x in body.splitlines())
 assert r['uid']==str(g.uid()) and r['sid']==g.active()
 assert r['boot']==Path('/proc/sys/kernel/random/boot_id').read_text().strip()
 assert int(r['incarnation'])>0 and int(r['full'])>0
 return r

def prove_initial():
 r=record();rows=events()
 trust=[e for e in rows if f"root-dm trust uid={g.uid()} sid={r['sid']} result=0" in e['MESSAGE']]
 assert trust,'native initial writer not observed'
 pid=trust[0]['_PID'];same=[e for e in rows if e['_PID']==pid]
 assert all(e['_UID']=='0' for e in same)
 assert any('operation=0 mode=1' in e['MESSAGE'] for e in same),'initial route was not FULL'
 assert any('receipt=1 stamp='+r['full']+' accepted=1' in e['MESSAGE'] for e in same),'timestamp not auth-tail candidate'
 assert any('step=0 action=1' in e['MESSAGE'] for e in same),'initial aggregate lifecycle not observed'
 return {'record':r,'worker_events':same}

def stop():
 try:sid=g.active()
 except AssertionError:sid=None
 if sid:
  # Normal desktop logout lets the DM wait for its child and call close/end.
  # Killing the whole logind scope can kill the root PAM handle itself.
  desktop=(g.B/'desktop').read_text()
  prefix=['runuser','-u',g.USER,'--','env',f'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{g.uid()}/bus','gdbus','call','--session']
  if desktop=='xfce':
   args=['--dest','org.xfce.SessionManager','--object-path','/org/xfce/SessionManager','--method','org.xfce.Session.Manager.Logout','false','false']
  elif desktop=='gnome-xorg':
   args=['--dest','org.gnome.SessionManager','--object-path','/org/gnome/SessionManager','--method','org.gnome.SessionManager.Logout','1']
  else:
   args=['--dest','org.kde.Shutdown','--object-path','/Shutdown','--method','org.kde.Shutdown.logout']
  ready=time.monotonic()+45
  while True:
   reply=subprocess.run(prefix+args,text=True,capture_output=True,timeout=20)
   if reply.returncode==0:break
   assert time.monotonic()<ready,'native session manager logout unavailable: '+reply.stderr
   time.sleep(.5)
  deadline=time.monotonic()+35
  while time.monotonic()<deadline:
   rows=subprocess.check_output(['loginctl','list-sessions','--no-legend'],text=True).splitlines()
   active=False
   for row in rows:
    a=row.split()
    if len(a)<=3 or a[1]!=str(g.uid()) or a[3]!='seat0':continue
    q=subprocess.run(['loginctl','show-session',a[0],'-p','State','-p','Active'],text=True,capture_output=True)
    if q.returncode:
     assert 'No session ' in q.stderr,'logind lookup failed: '+q.stderr
     continue # session disappeared between enumeration and lookup
    props=dict(line.split('=',1) for line in q.stdout.splitlines())
    active|=props.get('Active')=='yes' and props.get('State')!='closing'

   if not active and not d.state():break
   time.sleep(.25)
  assert not active and d.state()=={},'normal initial PAM lifecycle cleanup left session/trust'
 for dm in d.CONFIG:subprocess.run(['systemctl','stop',dm],capture_output=True)
 subprocess.run(['loginctl','terminate-user',g.USER],capture_output=True)
 time.sleep(2)
 assert d.state()=={},'initial lifecycle cleanup left trust'

def fresh(grace):
 d.driver('apply-unlock');d.driver('grace',str(grace));d.prepare(DM)
 assert d.state()=={},'previous session trust survived cleanup'
 d.select_subject(DM)

def unlock(only):
 before=d.state();fixture=json.loads(g.STORE.read_text())
 g.active()
 ready=time.monotonic()+45
 while True:
  try:locked=g.locked();break
  except subprocess.CalledProcessError:
   assert time.monotonic()<ready,'native ScreenSaver did not become ready';time.sleep(.5)
 if not locked:
  if DM=='gdm':g.input_keys([1,1]);time.sleep(.5) # dismiss first-run modal/overview grab
  g.call('Lock')
 time.sleep(2)
 g.input_keys([28] if DM=='gdm' else [42]);time.sleep(1)
 text=d.screen(DM+'-initial-seed-unlock')
 assert g.USER in text,'unlock subject not proven'
 if not only and time.time()%30>24:time.sleep(31-time.time()%30)
 value=fixture['password']
 if DM=='sddm' and not only:value+=f'{g.otp_value(fixture):06}'
 g.type_text(value);g.input_keys([28]);time.sleep(2)
 if DM!='sddm' and not only:
  text=d.screen(DM+'-unlock-otp');assert 'verificat' in text or 'code' in text,'FULL OTP prompt absent'
  g.type_text(f'{g.otp_value(fixture):06}');g.input_keys([28])
 deadline=time.monotonic()+15
 while g.locked() and time.monotonic()<deadline:time.sleep(.25)
 assert not g.locked(),'native unlock failed'
 time.sleep(2) # the reauth handle may already have ended; it must not own cleanup
 after=d.state()
 if only:assert after==before,'PASSWORD extended/deleted initial trust'
 else:assert int(record()['full'])>int(dict(line.split('=',1) for line in next(iter(before.values())).splitlines())['full'])
 return dict(before=before,after=after)

def current():
 save('first-current-initial',prove_initial())
 save('first-current-password',unlock(True))

def basic():
 for grace in (-1,0,1):
  label='initial-grace-'+str(grace)
  if all(key in results for key in (label,label+'-unlock',label+'-cleanup')):continue
  fresh(grace);d.login(DM)
  proof=prove_initial();save(label,proof)
  save(label+'-unlock',unlock(grace!=0))
  stop();save(label+'-cleanup',{'state':d.state()})

def negative():
 for label,kwargs in [('wrong-primary',{'wrong':True}),('wrong-otp',{'badotp':True})]:
  if label in results:continue
  fresh(1);d.login(DM,allow=False,**kwargs);assert d.state()=={}
  save(label,{'state':d.state()});stop()
 fresh(1)
 try:
  subprocess.run(['chage','-E','0',g.USER],check=True)
  d.login(DM,allow=False);assert d.state()=={}
  save('auth-without-session-expired-account',{'state':d.state()})
 finally:subprocess.run(['chage','-E','-1',g.USER],check=True);stop()
 # Cache metadata failure is optional: correct FULL must still create a native
 # user session, with no trust. This does not forge a kernel permission failure.
 fresh(1);cache=Path('/run/fic-mfa-grace');cache.chmod(0o755)
 try:
  d.login(DM);assert d.state()=={}
  save('optional-cache-failure',{'sid':g.active(),'state':d.state()})
 finally:cache.chmod(0o700);stop()

def cancel():
 fresh(1)
 cutoff=max((int(e['__MONOTONIC_TIMESTAMP']) for e in events()),default=0)
 if DM=='sddm':
  # The stock one-field greeter has not started authentication before submit.
  # Abandon its partial entry; no claim of an in-flight duplex/PAM cancellation.
  g.type_text('pendinginput');g.input_keys([1])
  stage='single-field-pre-submit'
 else:
  fixture=json.loads(g.STORE.read_text())
  g.type_text(fixture['password']);g.input_keys([28]);time.sleep(2)
  text=d.screen(DM+'-cancel-otp')
  assert 'verificat' in text or 'code' in text,'actual OTP prompt not observed'
  g.input_keys([1]);stage='actual-otp-conversation'
 time.sleep(3)
 assert d.state()=={}
 try:g.active()
 except AssertionError:pass
 else:raise AssertionError('cancelled login created a session')
 rows=[e for e in events() if int(e['__MONOTONIC_TIMESTAMP'])>cutoff]
 assert not any('step=0 action=1' in e['MESSAGE'] or 'root-dm trust' in e['MESSAGE'] for e in rows)
 save('cancel-initial',{'stage':stage,'state':d.state(),'worker_events':rows})
 stop()

def late_session_failure():
 stop();d.driver('release-unlock')
 service='gdm-password' if DM=='gdm' else DM
 path=Path('/etc/pam.d')/service;original=path.read_bytes()
 assert not original.startswith(b'# FIC unlock system=')
 fault=original+b'\nsession required pam_deny.so\n'
 cutoff=max((int(r['__MONOTONIC_TIMESTAMP']) for r in events()),default=0)
 try:
  path.write_bytes(fault)
  fresh(1);d.login(DM,allow=False);assert d.state()=={}
  rows=[r for r in events() if int(r['__MONOTONIC_TIMESTAMP'])>cutoff]
  trust=[r for r in rows if 'root-dm trust uid='+str(g.uid()) in r['MESSAGE']]
  assert trust,'post-systemd publication not observed before late failure'
  pid=trust[-1]['_PID'];same=[r for r in rows if r['_PID']==pid]
  assert any('root-dm cleanup' in r['MESSAGE'] and 'removed=1' in r['MESSAGE'] for r in same),'pam_end cleanup not observed'
  save('late-session-failure',{'state':d.state(),'worker_events':same})
 finally:
  stop();d.driver('release-unlock');assert path.read_bytes()==fault
  path.write_bytes(original);d.driver('apply-unlock')

if __name__=='__main__':
 phase=sys.argv[2] if len(sys.argv)>2 else 'basic'
 {'current':current,'basic':basic,'negative':negative,'cancel':cancel,'late':late_session_failure}[phase]()
