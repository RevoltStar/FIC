#!/usr/bin/python3
"""Prepare a loopback-only LDAP password user for the G3 Debian guest."""
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import time

base = Path('/root/fic-g3-baseline')
run = subprocess.run
assert os.geteuid()==0
assert subprocess.check_output(['hostname'],text=True).strip()=='debian13m2'
assert (base/'baseline.json').is_file() and not (base/'emergency-restored').exists()
conf = Path('/opt/fic/config/IDENTITY_ACCESS.conf').read_text()
assert 'mfa_required.status=DISABLE\n' in conf
assert not Path('/etc/pam.d/fic-sshd-mfa').exists()
assert not Path('/etc/sssd/sssd.conf').exists()
os.umask(0o077)
fixture = Path('/run/fic-g3-ldap')
fixture.mkdir()
(fixture/'db').mkdir()
cert, key = fixture/'cert.pem', fixture/'key.pem'
run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,
     '-days','2','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],
    check=True, stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
admin = fixture/'bind'
admin.write_text(secrets.token_hex(24))
admin_hash = subprocess.check_output(['slappasswd','-T',admin],text=True).strip()
config = fixture/'slapd.conf'
config.write_text(f'''include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
include /etc/ldap/schema/nis.schema
moduleload /usr/lib/ldap/back_mdb.so
TLSCertificateFile {cert}
TLSCertificateKeyFile {key}
database mdb
maxsize 10485760
suffix dc=grace,dc=test
rootdn cn=admin,dc=grace,dc=test
rootpw {admin_hash}
directory {fixture}/db
access to attrs=userPassword by self write by anonymous auth by * none
access to * by * read
''')
uri = 'ldap://127.0.0.1:1389'
run(['systemd-run','--unit=fic-g3-ldap','-p','LimitNOFILE=1024',
     '/usr/sbin/slapd','-d','0','-f',config,'-h',uri],check=True)
for attempt in range(25):
    q = run(['ldapsearch','-x','-H',uri,'-s','base','-b','','namingContexts'],
            capture_output=True,timeout=3)
    if q.returncode==0:
        break
    time.sleep(.2)
else:
    raise RuntimeError('loopback LDAP failed to start')

name, domain, uid = 'graceldap','grace.test',160001
password = secrets.token_hex(12)+'246810'
record = f'''dn: dc=grace,dc=test
objectClass: top
objectClass: domain
dc: grace

dn: uid={name},dc=grace,dc=test
objectClass: inetOrgPerson
objectClass: posixAccount
cn: Grace Fixture
sn: Fixture
uid: {name}
uidNumber: {uid}
gidNumber: {uid}
homeDirectory: /home/{name}
loginShell: /bin/bash
userPassword: {password}

dn: cn={name},dc=grace,dc=test
objectClass: posixGroup
cn: {name}
gidNumber: {uid}
memberUid: {name}
'''
run(['ldapadd','-x','-H',uri,'-D','cn=admin,dc=grace,dc=test','-y',admin],
    input=record,text=True,stdout=subprocess.DEVNULL,check=True)
domain_fixture = base/'ldap-fixture.json'
seed = base64.b32encode(secrets.token_bytes(20)).decode()
domain_fixture.write_text(json.dumps(
    {'user':f'{name}@{domain}','password':password,'seed':seed,'uid':uid}))
totp = Path('/etc/security/fic-mfa')/f'totp-{name}@{domain}'
fd = os.open(totp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,'w') as stream:
    stream.write(seed+'\n" TOTP_AUTH\n')
cert_public = Path('/etc/sssd/fic-g3-ldap-ca.pem')
cert_public.write_bytes(cert.read_bytes())
cert_public.chmod(0o644)
Path('/etc/sssd/sssd.conf').write_text(f'''[sssd]
domains = {domain}
services = nss, pam

[pam]
pam_cert_auth = false
pam_passkey_auth = false

[domain/{domain}]
id_provider = ldap
auth_provider = ldap
subdomains_provider = none
use_fully_qualified_names = true
cache_credentials = false
cached_auth_timeout = 0
ldap_uri = {uri}
ldap_search_base = dc=grace,dc=test
ldap_id_use_start_tls = true
ldap_tls_reqcert = demand
ldap_tls_cacert = {cert_public}
ldap_network_timeout = 2
ldap_opt_timeout = 2
''')
nss = Path('/etc/nsswitch.conf')
import re
updated = re.sub(r'^(passwd|group):[^\n]*$',r'\1: files sss',nss.read_text(),flags=re.MULTILINE)
assert 'passwd: files sss\n' in updated and 'group: files sss\n' in updated
nss.write_text(updated)
run(['systemctl','restart','sssd.service'],check=True)
run(['pam-auth-update','--enable','sss'],check=True)
entry = subprocess.check_output(['getent','passwd',f'{name}@{domain}'],text=True)
assert entry.split(':')[2]==str(uid)
assert all(line.split(':',1)[0] not in (name,f'{name}@{domain}')
           for line in Path('/etc/shadow').read_text().splitlines())
home = Path('/home')/name
home.mkdir(mode=0o700)
os.chown(home,uid,uid)
print(json.dumps({'provider':'loopback LDAP StartTLS','nss_uid':uid,
                  'name':f'{name}@{domain}','local_shadow_entry':False}))
