#!/usr/bin/python3
"""Real production ssh.service factors; fixed loopback host identity, no PAM writes."""
import importlib.util,json,os,re,subprocess,sys,time
from pathlib import Path
BASE=Path('/home/admsys/fic-g3');B=Path('/root/fic-g3-baseline')
assert os.geteuid()==0 and (B/'fixture.json').exists()
spec=importlib.util.spec_from_file_location('gui',Path(__file__).with_name('gui_native.py'))
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
if len(sys.argv)>1 and sys.argv[1]=='askpass':
 prompt=sys.argv[2].lower();fixture=json.loads(g.STORE.read_text())
 otp=any(word in prompt for word in ('verification','code','код'))
 kind='otp' if otp else 'password'
 with (B/'ssh-prompts').open('a') as f:f.write(kind+'\n')
 print(f'{(g.otp_value(fixture)+(17 if os.environ.get("FIC_TEST_BAD_OTP")=="1" else 0))%1000000:06}' if otp else fixture['password'])
 raise SystemExit(0)
# Dedicated wrapper only transports existing fixture credentials via askpass.
wrapper=B/'ssh-askpass'
wrapper.write_text('#!/bin/sh\nexec /usr/bin/python3 /home/admsys/fic-g3/vm/ssh_native.py askpass "$@"\n');wrapper.chmod(0o700)
key=Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text().split()
known=B/'ssh-known-hosts';known.write_text('fic-g3-loopback '+key[0]+' '+key[1]+'\n');known.chmod(0o600)
rows={}
trust_dir=Path('/run/fic-mfa-grace')
existing = '--existing-trust' in sys.argv
def trust():
 if not trust_dir.exists():
  return {}
 return {p.name:p.read_bytes() for p in trust_dir.iterdir()
         if re.fullmatch(r'[0-9]+-[A-Za-z0-9]+',p.name) and p.is_file()}
initial_trust=trust()
def age():
 assert len(initial_trust)==1
 record=dict(line.split('=',1) for line in next(iter(initial_trust.values())).decode().splitlines())
 assert record['uid']==str(g.uid()) and record['sid']==g.active()
 activation=dict(line.split('=',1) for line in Path('/opt/fic/db/mfa-activation.state').read_text().splitlines() if '=' in line)
 assert record['generation']==activation['generation'] and activation['applied']=='1'
 assert int(activation['grace'])>0
 elapsed=time.clock_gettime_ns(time.CLOCK_BOOTTIME)-int(record['full'])
 assert 0<elapsed<int(activation['grace'])*60_000_000_000
 return elapsed
if existing:
 age()
identity=B/'ssh-fixture-key'
ssh_dir=Path('/home')/g.USER/'.ssh'
auth=ssh_dir/'authorized_keys'
assert not identity.exists() and not auth.exists()
ssh_dir.mkdir(mode=0o700,exist_ok=True)
os.chown(ssh_dir,g.uid(),g.uid())
try:
 subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(identity)],check=True)
 fd=os.open(auth,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as f:f.write(identity.with_suffix('.pub').read_bytes())
 os.chown(auth,g.uid(),g.uid())
 for label,methods,bad,expected,expected_prompts in [
  ('password-otp','password,keyboard-interactive',False,True,['password','otp']),
  ('wrong-otp','password,keyboard-interactive',True,False,['password','otp']),
  ('password-only','password',False,False,['password']),
  ('publickey-otp','publickey,keyboard-interactive',False,True,['otp']),
  ('publickey-only','publickey',False,False,[])]:
  if existing and label in ('password-only','publickey-only'):
   continue
  age_before=age() if existing else None
  if time.time()%30>22:
   time.sleep(31-time.time()%30)
  (B/'ssh-prompts').unlink(missing_ok=True)
  env={**os.environ,'LANG':'C','LC_ALL':'C','DISPLAY':'none','SSH_ASKPASS_REQUIRE':'force',
       'SSH_ASKPASS':str(wrapper),'FIC_TEST_BAD_OTP':'1' if bad else '0'}
  args=['/usr/bin/ssh','-F','/dev/null','-o','ControlMaster=no','-o','ControlPath=none',
   '-o','HostKeyAlias=fic-g3-loopback','-o','HostKeyAlgorithms=ssh-ed25519',
   '-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(known),
   '-o','PreferredAuthentications='+methods,'-o','IdentitiesOnly=yes','-i',str(identity),
   '-o','PubkeyAuthentication='+('yes' if methods.startswith('publickey') else 'no'),
   '-o','NumberOfPasswordPrompts=1','-o','ConnectTimeout=5',g.USER+'@127.0.0.1','true']
  p=subprocess.run(args,env=env,stdin=subprocess.DEVNULL,capture_output=True,start_new_session=True,timeout=40)
  prompts=(B/'ssh-prompts').read_text().splitlines() if (B/'ssh-prompts').exists() else []
  assert (p.returncode==0)==expected,(label,p.returncode,p.stderr.decode(errors='replace'))
  assert prompts==expected_prompts,(label,prompts)
  assert trust()==initial_trust,'SSH changed graphical trust'
  rows[label]={'status':'PASS','returncode':p.returncode,'prompts':prompts,
               'graphical_trust_unchanged':True,'graphical_trust_present':bool(initial_trust)}
  if existing:
   rows[label].update(age_before_ns=age_before, age_after_ns=age(),
                      before={k:v.decode() for k,v in initial_trust.items()},
                      after={k:v.decode() for k,v in trust().items()})
 data=(json.dumps(rows,indent=2)+'\n').encode();fixture=json.loads(g.STORE.read_text())
 assert not any(fixture[k].encode() in data for k in ('password','seed'))
 (BASE/'public/ssh-g3.json').write_bytes(data)
 print('Production SSH factor/no-Grace matrix PASS')
finally:
 for p in (wrapper,known,B/'ssh-prompts',identity,identity.with_suffix('.pub'),auth):p.unlink(missing_ok=True)
