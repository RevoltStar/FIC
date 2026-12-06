#!/usr/bin/python3
"""Real production ssh.service factors; fixed loopback host identity, no PAM writes."""
import importlib.util,json,os,subprocess,sys
from pathlib import Path
BASE=Path('/home/admsys/fic-g2e');B=Path('/root/fic-g2e-baseline')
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
wrapper.write_text('#!/bin/sh\nexec /usr/bin/python3 /home/admsys/fic-g2e/vm/ssh_native.py askpass "$@"\n');wrapper.chmod(0o700)
key=Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text().split()
known=B/'ssh-known-hosts';known.write_text('fic-g2e-loopback '+key[0]+' '+key[1]+'\n');known.chmod(0o600)
rows={}
try:
 for label,methods,bad,expected in [('full','password,keyboard-interactive',False,True),
  ('wrong-otp','password,keyboard-interactive',True,False),('password-only','password',False,False),
  ('full-again-positive-grace','password,keyboard-interactive',False,True)]:
  (B/'ssh-prompts').unlink(missing_ok=True)
  env={**os.environ,'LANG':'C','LC_ALL':'C','DISPLAY':'none','SSH_ASKPASS_REQUIRE':'force',
       'SSH_ASKPASS':str(wrapper),'FIC_TEST_BAD_OTP':'1' if bad else '0'}
  args=['/usr/bin/ssh','-F','/dev/null','-o','ControlMaster=no','-o','ControlPath=none',
   '-o','HostKeyAlias=fic-g2e-loopback','-o','HostKeyAlgorithms=ssh-ed25519',
   '-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(known),
   '-o','PreferredAuthentications='+methods,'-o','PubkeyAuthentication=no',
   '-o','NumberOfPasswordPrompts=1','-o','ConnectTimeout=5',g.USER+'@127.0.0.1','true']
  p=subprocess.run(args,env=env,stdin=subprocess.DEVNULL,capture_output=True,start_new_session=True,timeout=40)
  prompts=(B/'ssh-prompts').read_text().splitlines()
  assert (p.returncode==0)==expected,(label,p.returncode,p.stderr.decode(errors='replace'))
  assert prompts==(['password'] if methods=='password' else ['password','otp']),(label,prompts)
  assert not list(Path('/run/fic-mfa-grace').glob(str(g.uid())+'-*')),'SSH created graphical trust'
  rows[label]={'status':'PASS','returncode':p.returncode,'prompts':prompts,'graphical_trust_absent':True}
 data=(json.dumps(rows,indent=2)+'\n').encode();fixture=json.loads(g.STORE.read_text())
 assert not any(fixture[k].encode() in data for k in ('password','seed'))
 (BASE/'public/ssh-e2.json').write_bytes(data)
 print('Production SSH factor/no-Grace matrix PASS')
finally:
 for p in (wrapper,known,B/'ssh-prompts'):p.unlink(missing_ok=True)
