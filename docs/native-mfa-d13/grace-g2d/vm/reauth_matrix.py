#!/usr/bin/python3
"""GDM native reauthentication: actual GUI, root worker, same-handle completion."""
import importlib.util,json,os,subprocess,sys,time
from pathlib import Path
sys.argv=['initial_matrix.py','gdm']
spec=importlib.util.spec_from_file_location('initial',Path(__file__).with_name('initial_matrix.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
d=m.d;g=m.g
OUT=g.OUT/'gdm-reauth-matrix.json';results={}
def save(label,data):
 results[label]={'status':'PASS',**data}
 OUT.write_text(json.dumps(results,indent=2)+'\n');os.chmod(OUT,0o644)
 print(label+': PASS',flush=True)
def wait_ready():
 deadline=time.monotonic()+45
 while True:
  try:return g.locked()
  except subprocess.CalledProcessError:
   assert time.monotonic()<deadline;time.sleep(.5)
def dialog(mode):
 cutoff=max((int(e['__MONOTONIC_TIMESTAMP']) for e in m.events()),default=0)
 if wait_ready():g.input_keys([1]);time.sleep(.5)
 else:g.input_keys([1,1]);time.sleep(.5);g.call('Lock');time.sleep(2)
 g.input_keys([28]);time.sleep(1)
 text=d.screen('gdm-reauth-prompt');assert g.USER in text,'reauth subject not proven'
 deadline=time.monotonic()+5
 while True:
  rows=[e for e in m.events() if int(e['__MONOTONIC_TIMESTAMP'])>cutoff and 'root-dm begin' in e['MESSAGE']]
  if rows:break
  assert time.monotonic()<deadline,'native reauth begin not observed';time.sleep(.2)
 begin=rows[-1]
 assert 'operation=1 mode='+str(mode) in begin['MESSAGE'],begin
 return begin

def password():
 f=json.loads(g.STORE.read_text());g.type_text(f['password']);g.input_keys([28]);time.sleep(2)
def otp(bad=False):
 text=d.screen('gdm-reauth-otp');assert 'verificat' in text or 'code' in text,'actual OTP prompt not proven'
 f=json.loads(g.STORE.read_text())
 if time.time()%30>24:time.sleep(31-time.time()%30)
 g.type_text(f'{(g.otp_value(f)+(17 if bad else 0))%1000000:06}');g.input_keys([28])
def outcome(begin,before,allow,reason=None):
 deadline=time.monotonic()+12
 if allow:
  while g.locked() and time.monotonic()<deadline:time.sleep(.25)
  assert not g.locked(),'native GDM did not unlock'
 else:
  stable=time.monotonic()+8
  while time.monotonic()<stable:assert g.locked(),'unexpected native unlock';time.sleep(.25)
 time.sleep(2)
 after=d.state()
 rows=[e for e in m.events() if e['_PID']==begin['_PID'] and int(e['__MONOTONIC_TIMESTAMP'])>=int(begin['__MONOTONIC_TIMESTAMP'])]
 if not allow:assert after==before,'failed attempt changed trust'
 if reason:assert any('root-dm completion refused:' in e['MESSAGE'] and reason in e['MESSAGE'] for e in rows),rows
 return {'before':before,'after':after,'worker_events':rows}
def full_success(label):
 d.driver('grace','0');before=d.state();begin=dialog(1);password();otp()
 proof=outcome(begin,before,True)
 assert proof['after']!=before
 assert any('step=1 action=2' in e['MESSAGE'] for e in proof['worker_events']),'no GDM REINITIALIZE refresh'
 save(label,proof)

def main():
 m.fresh(1);d.login('gdm');save('initial',m.prove_initial());wait_ready()
 before=d.state();begin=dialog(0)
 g.type_text('invalidpassword');g.input_keys([28])
 save('wrong-password',outcome(begin,before,False))
 before=d.state();begin=dialog(0);password();proof=outcome(begin,before,True)
 assert proof['after']==before;save('password-retry-no-extension',proof)
 d.driver('grace','0');before=d.state();begin=dialog(1);password();otp(True)
 save('wrong-otp',outcome(begin,before,False))
 d.driver('grace','0');before=d.state();begin=dialog(1);password()
 text=d.screen('gdm-cancel-reauth-otp');assert 'verificat' in text or 'code' in text
 g.input_keys([1]);save('cancel-reauth-otp',outcome(begin,before,False))
 full_success('full-recovery-refresh')
 # Existing native direct session under -1 needs no cache and must not create one.
 d.driver('grace','-1')
 for name in d.state():Path('/run/fic-mfa-grace',name).unlink()
 begin=dialog(0);password();proof=outcome(begin,{},True)
 assert proof['after']=={};save('minus-one-no-cache-no-write',proof)
 full_success('restore-full-trust')
 # Positive window expires while this actual PW transaction remains open.
 d.driver('grace','1');before=d.state();stamp=int(m.record()['full']);begin=dialog(0)
 until=stamp+62_000_000_000
 while time.clock_gettime_ns(time.CLOCK_BOOTTIME)<until:
  time.sleep(max(.01,min(8,(until-time.clock_gettime_ns(time.CLOCK_BOOTTIME))/1e9)))
  g.input_keys([42]) # keep the native password dialog awake, no credential input
 text=d.screen('gdm-expired-password');assert g.USER in text
 password();save('positive-window-expired-in-flight',outcome(begin,before,False,'grace'))
 before=d.state();begin=dialog(1);password();otp();proof=outcome(begin,before,True)
 assert proof['after']!=before;save('expired-next-full-refresh',proof)
 d.driver('grace','1');before=d.state();begin=dialog(0)
 d.driver('grace','2');password()
 save('revision-changed-in-flight',outcome(begin,before,False,'revision'))
 before=d.state();begin=dialog(0);password();proof=outcome(begin,before,True)
 assert proof['after']==before;save('revision-next-password-no-extension',proof)
 d.driver('grace','0');before=d.state();begin=dialog(1);password()
 d.driver('release-unlock');d.driver('apply-unlock');d.driver('grace','1');otp()
 save('generation-changed-in-flight',outcome(begin,before,False,'generation'))
 before=d.state();begin=dialog(1);password();otp();proof=outcome(begin,before,True)
 assert proof['after']!=before;save('new-generation-full-recovery',proof)
 d.driver('grace','0');before=d.state();cache=Path('/run/fic-mfa-grace');cache.chmod(0o755)
 try:
  begin=dialog(1);password();otp();proof=outcome(begin,before,True)
  assert proof['after']==before;save('full-optional-storage-failure',proof)
 finally:cache.chmod(0o700)
 m.stop();save('initial-owner-cleanup-after-reauth',{'state':d.state()})
if __name__=='__main__':main()
