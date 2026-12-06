#!/usr/bin/python3
"""Focused E2 native package checks through real installed workers and coordinator."""
import hashlib,importlib.util,json,os,subprocess,sys
from pathlib import Path
DM=sys.argv[1];action=sys.argv[2]
spec=importlib.util.spec_from_file_location('session',Path(__file__).with_name('session_checks.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);d=m.d;g=m.g
BASE=Path('/home/admsys/fic-g2e');OUT=BASE/'public';OUT.mkdir(exist_ok=True)
def save(name,value):
 secrets=json.loads(g.STORE.read_text());data=(json.dumps(value,indent=2)+'\n').encode()
 assert not any(secrets[k].encode() in data for k in ('password','seed'))
 (OUT/(name+'.json')).write_bytes(data)
 print(name+': PASS',flush=True)
def snapshot():
 paths=[Path('/opt/fic/db')/directory/name for directory in ('unlock-pam','unlock-pam-password')
        for name in ('kde','xfce4-screensaver')]
 state={}
 for p in paths:
  st=p.stat();state[str(p)]={'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'inode':st.st_ino,
    'mode':oct(st.st_mode&0o7777),'uid':st.st_uid,'gid':st.st_gid}
 p=Path('/usr/lib/x86_64-linux-gnu/security/pam_fic_unlock_totp.so');st=p.stat()
 return {'active':state,'activation':Path('/opt/fic/db/mfa-activation.state').read_text(),
         'pam_module':{'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'inode':st.st_ino},
         'sid':g.active(),'trust':d.state(),
         'alias':os.readlink('/etc/pam.d/gdm-smartcard')}
def grace(value):
 # E2 control only, deliberately NOT evidence of E3 configuration wiring.
 subprocess.run(['/home/admsys/fic-g2d/build/tests/fic_system_mfa_core_driver','grace',str(value)],check=True)
if action=='before':
 grace(5);d.prepare(DM);d.select_subject(DM);d.login(DM)
 initial=m.prove_initial();initial['first_password_unlock']=m.unlock(True)
 save('e2-before-'+DM,{'status':'PASS','initial':initial,'snapshot':snapshot()})
elif action=='epoch-seed':
 grace(5);d.prepare(DM);d.select_subject(DM);d.login(DM)
 initial=m.prove_initial();password=m.unlock(True)
 save('e2-epoch-seed',{'status':'PASS','initial':initial,'password':password,'snapshot':snapshot()})
elif action=='epoch-disabled':
 old=json.loads((OUT/'e2-epoch-seed.json').read_text())['snapshot']
 assert d.state()==old['trust'] and g.active()==old['sid']
 body=Path('/opt/fic/db/mfa-activation.state').read_text()
 assert 'applied=0\n' in body
 assert not any((Path('/opt/fic/db')/directory/name).exists() for directory in
                ('unlock-pam','unlock-pam-password') for name in ('kde','xfce4-screensaver'))
 save('e2-epoch-disabled',{'status':'PASS','old_trust_retained':d.state(),'activation':body,'sid':g.active()})
elif action=='epoch-enabled':
 old=json.loads((OUT/'e2-epoch-seed.json').read_text())['snapshot']
 old_gen=dict(line.split('=',1) for line in old['activation'].splitlines())['generation']
 current=dict(line.split('=',1) for line in Path('/opt/fic/db/mfa-activation.state').read_text().splitlines())
 assert int(current['generation'])>int(old_gen) and d.state()==old['trust']
 assert DM=='gdm'
 # A real correct Primary must still reach OTP: old generation cannot grant PW.
 if not g.locked():g.input_keys([1,1]);g.call('Lock')
 import time
 time.sleep(2);g.input_keys([28]);time.sleep(1)
 before=d.state();f=json.loads(g.STORE.read_text());g.type_text(f['password']);g.input_keys([28]);time.sleep(2)
 text=d.screen('e2-old-generation-otp-required')
 assert g.locked() and ('verificat' in text or 'code' in text),'old generation bypassed OTP'
 assert d.state()==before;g.input_keys([1]);time.sleep(1)
 full=m.unlock(False);password=m.unlock(True)
 assert int(m.record()['generation'])==int(current['generation'])
 m.stop();save('e2-epoch-reenabled',{'status':'PASS','old_generation':old_gen,'new_generation':current['generation'],
              'old_trust_primary_requires_otp':True,'full':full,'password':password,'cleanup':d.state()})
elif action=='after':
 before=json.loads((OUT/('e2-before-'+DM+'.json')).read_text())['snapshot'];after=snapshot()
 assert after['active']==before['active'],'upgrade replaced policy-owned active resources'
 assert after['activation']==before['activation'],'upgrade changed activation context'
 assert after['pam_module']['inode']!=before['pam_module']['inode'],'PAM binary was not unpacked'
 assert after['sid']==before['sid'] and after['trust']==before['trust'],'upgrade changed actual session/trust'
 p=subprocess.run([str(BASE/'mfa_coordinator_native_driver'),'apply'],capture_output=True,text=True,check=True)
 assert json.loads(p.stdout)['ok'],p.stdout
 assert snapshot()['active']==before['active'] and snapshot()['activation']==before['activation']
 password=m.unlock(True);grace(0);full=m.unlock(False);grace(5);again=m.unlock(True)
 save('e2-after-'+DM,{'status':'PASS','before':before,'after':after,'reapply':json.loads(p.stdout),
                     'password':password,'full':full,'password_after_full':again})
 m.stop()
elif action=='login-smoke':
 grace(5);d.prepare(DM);d.select_subject(DM);d.login(DM)
 initial=m.prove_initial();password=m.unlock(True)
 grace(0);full=m.unlock(False);grace(5);again=m.unlock(True)
 m.stop();save('e2-new-login-'+DM,{'status':'PASS','initial':initial,'password':password,
          'full':full,'password_after_full':again,'cleanup_state':d.state()})
else:raise ValueError(action)
