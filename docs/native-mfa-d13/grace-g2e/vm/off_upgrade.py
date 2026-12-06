#!/usr/bin/python3
"""Read-only assertions around ordinary package upgrade while MFA is disabled."""
import hashlib,json,os,sys
from pathlib import Path
BASE=Path('/home/admsys/fic-g2e');B=Path('/root/fic-g2e-baseline')
assert os.geteuid()==0 and (B/'baseline.json').exists()
phase=sys.argv[1];assert phase in ('before','after')
state=Path('/opt/fic/db/mfa-activation.state').read_text();assert 'applied=0\n' in state
conf=Path('/opt/fic/config/IDENTITY_ACCESS.conf').read_text();assert 'mfa_required.status=DISABLE' in conf
for directory in ('unlock-pam','unlock-pam-password'):
 for name in ('kde','xfce4-screensaver'):assert not (Path('/opt/fic/db')/directory/name).exists()
for name in ('fic-sshd-mfa','fic-mfa-ssh-auth'):assert not (Path('/etc/pam.d')/name).exists()
assert 'PAMServiceName fic-sshd-mfa' not in Path('/etc/ssh/sshd_config').read_text()
assert 'pam_google_authenticator.so' not in Path('/etc/pam.d/common-auth').read_text()
p=Path('/usr/lib/x86_64-linux-gnu/security/pam_fic_unlock_totp.so')
value={'status':'PASS','activation':state,'module_inode':p.stat().st_ino,
       'module_sha256':hashlib.sha256(p.read_bytes()).hexdigest(),
       'stock_alias':os.readlink('/etc/pam.d/gdm-smartcard'),'mfa_inactive':True}
if phase=='after':
 before=json.loads((BASE/'public/e2-off-before.json').read_text())
 assert value['activation']==before['activation']
 assert value['stock_alias']==before['stock_alias']=='/etc/alternatives/gdm-smartcard'
 assert value['module_inode']!=before['module_inode'],'upgrade did not replace PAM binary'
raw=(json.dumps(value,indent=2)+'\n').encode();f=json.loads((B/'fixture.json').read_text())
assert not any(f[k].encode() in raw for k in ('password','seed'))
(BASE/('public/e2-off-'+phase+'.json')).write_bytes(raw)
print('Off-MFA upgrade '+phase+' PASS')
