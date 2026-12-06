#!/usr/bin/python3
"""Native locker acceptance through real UID, session, PAM and installed payload."""
import importlib.util, json, os, subprocess, sys, time
from pathlib import Path
spec=importlib.util.spec_from_file_location('gui',Path(__file__).with_name('gui_native.py'))
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
D=os.environ.get('FIC_NATIVE_DRIVER','/home/admsys/fic-g2-stabilization/build/tests/fic_system_mfa_core_driver')
desktop=(g.B/'desktop').read_text();results={}
out=g.OUT/(desktop+('-final-results.json' if '--smoke' in sys.argv else '-results.json'))
def driver(*args):
 p=subprocess.run([D,*args],text=True,capture_output=True,env={**os.environ,'FIC_NATIVE_VERIFIED_EXECUTION':'1'})
 assert p.returncode==0,p.stderr
 if args[0]=='apply-unlock':assert 'apply=1 error=' in p.stdout,p.stdout
 if args[0]=='release-unlock':assert 'release=1 ' in p.stdout,p.stdout
 return p.stdout

def state():
 return {p.name:p.read_text() for p in Path('/run/fic-mfa-grace').glob(str(g.uid())+'-*')}
def passed(label):
 results[label]=dict(status='PASS',sid=g.active(),locked=g.locked(),cache=state())
 out.write_text(json.dumps(results,indent=2)+'\n');os.chmod(out,0o644)
 print(label+': PASS',flush=True)

def lock():
 g.active()
 if not g.locked():g.call('Lock');time.sleep(2)
 assert g.locked()
 if desktop=='plasmax11':g.input_keys([1]);time.sleep(.4)
 g.input_keys([42]);time.sleep(1)

def input_value(text):
 g.active();assert g.locked();g.type_text(text);g.input_keys([28]);time.sleep(2)

def attempt(label,only=False,wrong=False,badotp=False,allow=True,delay=0):
 lock();text=g.screen(label+'-prompt')
 if desktop=='xfce' and 'verificat' in text:
  g.input_keys([1]);time.sleep(1);g.input_keys([42]);time.sleep(1);text=g.screen(label+'-primary-retry')
 assert g.USER in text and 'verificat' not in text,'subject Primary UI not proven'
 if delay:time.sleep(delay)
 fixture=json.loads(g.STORE.read_text())
 if not only and time.time()%30>25:time.sleep(31-time.time()%30)
 value='invalidpassword' if wrong else fixture['password']
 if desktop=='plasmax11' and not only:value+=f'{(g.otp_value(fixture)+(17 if badotp else 0))%1000000:06}'
 input_value(value)
 if desktop=='xfce' and not only and not wrong:
  text=g.screen(label+'-otp');assert 'verificat' in text or 'провер' in text or 'код' in text,text
  input_value(f'{(g.otp_value(fixture)+(17 if badotp else 0))%1000000:06}')
 deadline=time.monotonic()+10
 while g.locked() and allow and time.monotonic()<deadline:time.sleep(.25)
 if not allow:
  stable=time.monotonic()+8
  while time.monotonic()<stable:
   assert g.locked(),label+': late unexpected unlock';time.sleep(.25)
 assert g.locked()!=allow,label+': unexpected lock outcome'
 passed(label)

def main():
 subprocess.run(['systemctl','restart','fic-g2-recovery.timer'],check=True)
 ready=time.monotonic()+40
 while True:
  try:g.active();g.locked();break
  except (AssertionError,subprocess.CalledProcessError):
   assert time.monotonic()<ready,'native ScreenSaver service did not become ready';time.sleep(.5)
 if '--smoke' in sys.argv:
  driver('grace','0');attempt('final-full-success')
  before=state();attempt('final-wrong-primary',wrong=True,allow=False);assert state()==before
  attempt('final-full-recovery');driver('grace','1')
  before=state();attempt('final-password-only',only=True);assert state()==before
  activation=Path('/opt/fic/db/mfa-activation.state').read_text();driver('apply-unlock')
  assert Path('/opt/fic/db/mfa-activation.state').read_text()==activation and state()==before
  passed('final-idempotent-reapply')
  driver('release-unlock');attempt('final-disabled-password-only',only=True)
  print(desktop+': final package native smoke PASS',flush=True);return
 driver('grace','0')
 attempt('full-success')
 before=state();attempt('wrong-primary',wrong=True,allow=False);assert state()==before
 attempt('wrong-otp',badotp=True,allow=False);assert state()==before
 attempt('full-recovery')
 driver('grace','-1');attempt('minus-one-password-only',only=True)
 driver('grace','1')
 # Simulate loss of this account's optional cache before proving a fresh FULL.
 for p in Path('/run/fic-mfa-grace').glob(str(g.uid())+'-*'):p.unlink()
 attempt('positive-seed-full')
 before=state();activation=Path('/opt/fic/db/mfa-activation.state').read_text()
 driver('apply-unlock');assert Path('/opt/fic/db/mfa-activation.state').read_text()==activation and state()==before
 passed('idempotent-reapply')
 attempt('positive-password-repeat',only=True);assert state()==before
 attempt('positive-wrong-password',only=True,wrong=True,allow=False);assert state()==before
 attempt('positive-password-recovery',only=True);assert state()==before
 # Keep the actual PasswordOnly transaction open through its fixed deadline.
 attempt('open-dialog-expired',only=True,allow=False,delay=65)
 attempt('expired-full-recovery')
 before=state();cache=Path('/run/fic-mfa-grace');cache.chmod(0o755)
 try:attempt('optional-cache-storage-failure',only=False)
 finally:cache.chmod(0o700)
 assert state()==before,'failed optional write extended existing trust'
 driver('release-unlock');attempt('disabled-password-only',only=True)
 driver('apply-unlock');driver('grace','1')
 attempt('reenabled-old-trust-rejected',only=True,allow=False)
 attempt('reenabled-full-recovery');attempt('reenabled-password-only',only=True)
 print(desktop+': native matrix PASS',flush=True)
if __name__=='__main__':main()
