#!/usr/bin/python3
"""Exercise real sudo and su with a command-limited temporary sudo grant."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import pexpect

import gui_native as g

assert subprocess.check_output(['hostname'],text=True).strip()=='debian13m2'
assert not (g.B/'emergency-restored').exists()
fixture = json.loads(g.STORE.read_text())
assert g.USER=='ficg3'
user = g.USER
out = Path('/home/admsys/fic-g3/public/local-routes.json')
rule = Path('/etc/sudoers.d/99-fic-g3-probe')
trust_dir = Path('/run/fic-mfa-grace')
def trust():
    return {p.name:p.read_bytes() for p in trust_dir.iterdir()
            if p.is_file() and p.name[:1].isdigit()}
initial = trust()
rows = {}

def probe(label, account, args, wrong_otp):
    if time.time()%30>22:
        time.sleep(31-time.time()%30)
    child = pexpect.spawn('/usr/sbin/runuser',['-u',account,'--',*args],
                          env={**os.environ,'LANG':'C','LC_ALL':'C'},
                          encoding='utf-8',timeout=25,echo=False)
    try:
        index = child.expect([r'(?i)password[^\r\n]*:',pexpect.EOF])
        assert index==0,f'{label} did not request password'
        child.sendline(fixture['password'])
        index = child.expect([r'(?i)(?:verification|one.time|otp)[^\r\n]*:',pexpect.EOF])
        assert index==0,f'{label} did not request OTP after password'
        code = (g.otp_value(fixture)+(17 if wrong_otp else 0))%1000000
        child.sendline(f'{code:06}')
        child.expect(pexpect.EOF)
    except pexpect.ExceptionPexpect:
        raise RuntimeError(f'{label} prompt sequence did not complete') from None
    finally:
        child.close(force=True)
    assert (child.exitstatus==0)==(not wrong_otp),f'{label} unexpected outcome'
    assert trust()==initial,f'{label} changed graphical trust'
    rows[label]={'status':'PASS','exit_code':child.exitstatus,
                 'prompts':['password','otp'],'trust_unchanged':True,
                 'graphical_trust_present':bool(initial)}

def write_exclusive(path, body, mode):
    fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'w') as stream:
        stream.write(body)

if sys.argv[1:]==[]:
    write_exclusive(rule,f'Defaults:{user} passwd_tries=1\n{user} ALL=(root) /usr/bin/true\n',0o440)
    try:
        subprocess.run(['/usr/sbin/visudo','-c','-f',rule],stdout=subprocess.DEVNULL,check=True)
        for wrong in (True,False):
            probe('sudo-wrong-otp' if wrong else 'sudo-full',user,
                  ['/usr/bin/sudo','-k','/usr/bin/true'],wrong)
            probe('su-wrong-otp' if wrong else 'su-full','nobody',
                  ['/usr/bin/su','-s','/bin/sh','-c','/usr/bin/true',user],wrong)
    finally:
        rule.unlink()
elif sys.argv[1:]==['polkit']:
    assert any(Path(directory, 'polkit-1').is_file() for directory in ('/etc/pam.d','/usr/lib/pam.d'))
    rule=Path('/etc/polkit-1/rules.d/49-fic-g3-probe.rules')
    # Select the fixture for this command; never authorize without PAM auth.
    write_exclusive(rule,'polkit.addRule(function(action, subject) {\n    if (subject.user === "ficg3" && action.id === "org.freedesktop.policykit.exec" &&\n        action.lookup("program") === "/usr/bin/true") {\n        return polkit.Result.AUTH_SELF;\n    }\n});\n',0o644)
    try:
        time.sleep(2)
        probe('polkit-full',user,['/usr/bin/pkexec','--user','root','/usr/bin/true'],False)
    finally:
        rule.unlink()
    out = out.with_name('polkit-route.json')
else:
    raise AssertionError('unexpected arguments')
raw=json.dumps(rows,indent=2)+'\n'
assert all(fixture[key] not in raw for key in ('password','seed'))
out.write_text(raw)
print('real local PAM routes: PASS',flush=True)
