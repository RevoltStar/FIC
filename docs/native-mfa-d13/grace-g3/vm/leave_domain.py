#!/usr/bin/python3
"""Return the G3 guest to its baseline NSS routes after tested SSSD release."""
import hashlib
import json
from pathlib import Path
import subprocess

assert subprocess.check_output(['hostname'],text=True).strip()=='debian13m2'
b=Path('/root/fic-g3-baseline')
assert not (b/'emergency-restored').exists()
conf=Path('/opt/fic/config/IDENTITY_ACCESS.conf').read_text()
assert 'mfa_required.status=DISABLE\n' in conf
assert not Path('/etc/pam.d/fic-sshd-mfa').exists()
selection = subprocess.check_output(['debconf-show','libpam-runtime'],text=True)
profiles = next(line.split(':',1)[1] for line in selection.splitlines()
                if 'libpam-runtime/profiles:' in line)
selected={name.strip() for name in profiles.split(',')}
assert 'sss' in selected and 'fic-sss-failfast' not in selected
assert 'pam_sss.so' in Path('/etc/pam.d/common-auth').read_text()
baseline=json.loads((b/'baseline.json').read_text())
raw=subprocess.check_output(['tar','-xOPf',b/'system.tar','/etc/nsswitch.conf'])
assert hashlib.sha256(raw).hexdigest()==baseline['manifest']['/etc/nsswitch.conf']['sha256']
subprocess.run(['pam-auth-update','--disable','sss'],check=True)
Path('/etc/nsswitch.conf').write_bytes(raw)
subprocess.run(['systemctl','stop','sssd.service','fic-g3-ldap-resumed.service'],check=True)
for path in ('/etc/sssd/sssd.conf','/etc/sssd/fic-g3-ldap-ca.pem'):
    p=Path(path)
    backup=b/('ldap-disabled-'+p.name)
    assert p.is_file() and not p.is_symlink() and not backup.exists()
    p.rename(backup)
assert 'pam_sss.so' not in Path('/etc/pam.d/common-auth').read_text()
assert subprocess.run(['getent','passwd','graceldap@grace.test'],capture_output=True).returncode!=0
print(json.dumps({'status':'PASS','baseline_nss_restored':True,'domain_provider_stopped':True,
                  'stock_sss_was_present_after_mfa_release':True}))
