#!/usr/bin/python3
"""Native fail-closed regression with real unavailable loopback LDAP."""
import json
from pathlib import Path
import os
import subprocess
import time

import pexpect
import gui_native as g

assert subprocess.check_output(['hostname'],text=True).strip()=='debian13m2'
assert not (g.B/'emergency-restored').exists()
fixture=json.loads((g.B/'ldap-fixture.json').read_text())
user=fixture['user']
file=Path('/home/admsys/fic-g3/public/g3-domain-outage.json')
assert 'cache_credentials = false\n' in Path('/etc/sssd/sssd.conf').read_text()
assert 'mfa_required.status=ENABLE\n' in Path('/opt/fic/config/IDENTITY_ACCESS.conf').read_text()
before = {p.name:p.read_bytes() for p in Path('/run/fic-mfa-grace').glob(f"{fixture['uid']}-*")}

def pam_su(expect_success):
    if time.time()%30>22:
        time.sleep(31-time.time()%30)
    p=pexpect.spawn('/usr/sbin/runuser',['-u','nobody','--','/usr/bin/su','-s','/bin/sh',
                    '-c','/usr/bin/true',user],env={**os.environ,'LANG':'C','LC_ALL':'C'},
                    encoding='utf-8',timeout=30,echo=False)
    prompts=[]
    try:
        index=p.expect([r'(?i)password[^\r\n]*:',pexpect.EOF])
        assert index==0,'SSSD Primary conversation did not start'
        prompts.append('password')
        p.sendline(fixture['password'])
        if p.expect([r'(?i)(?:verification|one.time|otp)[^\r\n]*:',pexpect.EOF])==0:
            prompts.append('otp')
            # The provider outage must stop before reaching OTP.
            assert expect_success,'provider outage reached OTP'
            p.sendline(f'{g.otp_value(fixture):06}')
            p.expect(pexpect.EOF)
    except pexpect.ExceptionPexpect:
        raise RuntimeError('domain su prompt sequence did not complete') from None
    finally:
        p.close(force=True)
    assert (p.exitstatus==0)==expect_success
    assert prompts==(['password','otp'] if expect_success else ['password'])
    assert {q.name:q.read_bytes() for q in Path('/run/fic-mfa-grace').glob(f"{fixture['uid']}-*")}==before
    return {'prompts':prompts,'exit_code':p.exitstatus,'trust_unchanged':True}

rows={'online':pam_su(True)}
# Stop only the fixture backend. Leave SSSD and its cached identity running.
subprocess.run(['systemctl','stop','fic-g3-ldap.service'],check=True)
try:
    exists=subprocess.run(['getent','passwd',user],capture_output=True,timeout=10)
    assert exists.returncode==0,'identity cache no longer resolves fixture UID'
    rows['provider_unavailable']=pam_su(False)
finally:
    subprocess.run(['systemd-run','--unit=fic-g3-ldap-resumed','-p','LimitNOFILE=1024',
                    '/usr/sbin/slapd','-d','0','-f','/run/fic-g3-ldap/slapd.conf',
                    '-h','ldap://127.0.0.1:1389'],check=True)
    subprocess.run(['systemctl','restart','sssd.service'],check=True)
rows['recovered']=pam_su(True)
raw=json.dumps(rows,indent=2)+'\n'
assert all(fixture[key] not in raw for key in ('password','seed'))
file.write_text(raw)
print('real LDAP provider outage with online-only SSSD: PASS')
