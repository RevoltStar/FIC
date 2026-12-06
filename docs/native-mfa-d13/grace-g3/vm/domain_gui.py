#!/usr/bin/python3
"""Exercise native LightDM and XFCE through the loopback LDAP/SSSD fixture."""
import json
from pathlib import Path
import subprocess
import sys
import time

import session_checks as session

d, g = session.d, session.g
assert session.DM=='lightdm'
assert not (g.B/'emergency-restored').exists()
g.STORE = g.B/'ldap-fixture.json'
fixture = json.loads(g.STORE.read_text())
g.USER = fixture['user']
assert g.uid()==fixture['uid']
base = Path('/home/admsys/fic-g3')
out = base/'public/g3-domain-gui.json'
results = {}
run = subprocess.run

def save(label, result):
    results[label] = {'status':'PASS',**result}
    text = json.dumps(results,indent=2)+'\n'
    assert all(fixture[key] not in text for key in ('password','seed'))
    out.write_text(text)
    print(label+': PASS',flush=True)

def grace(value):
    out = subprocess.check_output(
        [base/'mfa_coordinator_native_driver','configure-grace',str(value)],text=True)
    state=json.loads(out)
    assert state['ok'] and state['applied'] and state['desired']['grace']==value

def prompt():
    if not g.locked():
        g.call('Lock')
    time.sleep(2)
    g.input_keys([42])
    time.sleep(1)
    text = d.screen('g3-domain-primary')
    display = g.pwd.getpwnam(g.USER).pw_gecos.split(',')[0].strip().lower()
    assert g.active() and (g.USER.split('@')[0] in text or display and display in text)

def deny(password, otp=False):
    before = d.state()
    prompt()
    g.type_text(password)
    g.input_keys([28])
    if otp:
        time.sleep(2)
        text=d.screen('g3-domain-otp')
        assert 'verificat' in text or 'code' in text
        g.type_text(f'{(g.otp_value(fixture)+17)%1000000:06}')
        g.input_keys([28])
    time.sleep(8)
    assert g.locked() and d.state()==before

if {'--resume','--resume-expired'} & set(sys.argv):
    results = json.loads(out.read_text())
    record = results['domain-initial-full']['record']
    assert session.record()==record
    if '--resume-expired' not in sys.argv:
        assert set(results)=={'domain-initial-full'}
        grace(5)
        assert time.clock_gettime_ns(time.CLOCK_BOOTTIME)<int(record['full'])+265_000_000_000
    else:
        assert {'domain-password-inside-window','domain-wrong-password'}<=results.keys()

else:
    # Manual username at the stock LightDM greeter avoids user-list enumeration.
    grace(1)
    for unit in ('gdm','sddm','lightdm'):
        run(['systemctl','stop',unit],capture_output=True)
    g.write(g.B/'desktop','xfce')
    g.write(g.B/'protocol','x11')
    g.write(g.B/'dm','lightdm')
    conf=Path('/etc/lightdm/lightdm.conf.d/99-fic-g3.conf')
    g.write(conf,'[Seat:*]\nuser-session=xfce\ngreeter-hide-users=true\n'
            'greeter-show-manual-login=true\n',0o644)
    run(['systemctl','start','lightdm'],check=True)
    time.sleep(6)
    cursor_output=subprocess.check_output(
        ['journalctl','-u','lightdm','-n','1','--show-cursor','--no-pager'],text=True)
    cursor=next(line.removeprefix('-- cursor: ') for line in cursor_output.splitlines()
                if line.startswith('-- cursor: '))
    g.x11_environment()
    run(['xdotool','type','--clearmodifiers','--',g.USER],check=True)
    g.input_keys([28])
    time.sleep(2)
    traces=subprocess.check_output(
        ['journalctl','-u','lightdm','--after-cursor',cursor,'--no-pager','-o','cat'],text=True)
    marker=f'pam_fic_mfa_session(lightdm:auth): root-dm begin uid={g.uid()} '
    assert any(line.startswith(marker) and 'operation=0 mode=1' in line for line in traces.splitlines())
    d.login('lightdm')
    initial=session.prove_initial()
    record=initial['record']
    assert record['uid']==str(fixture['uid'])
    save('domain-initial-full',initial)
# Use the known active fixture SID and show both actual prompt fields.
if '--resume-expired' not in sys.argv:
    save('domain-password-inside-window',session.unlock(True))
    deny('wrongpass')
    save('domain-wrong-password',{'trust':session.record()})
grace(1)
until=int(record['full'])+62_000_000_000
while time.clock_gettime_ns(time.CLOCK_BOOTTIME)<until:
    time.sleep(.5)
# A prior PASSWORD conversation can still be open when the desired
# value revises. Cancel it before opening the new expired-window attempt.
assert g.locked()
g.input_keys([1])
time.sleep(2)
deny(fixture['password'],otp=True)
save('expired-window-wrong-otp',{'trust':session.record()})
g.input_keys([1,42])
save('expired-window-full-retry',session.unlock(False))
session.stop()
save('domain-logout-cleanup',{'trust':d.state()})
