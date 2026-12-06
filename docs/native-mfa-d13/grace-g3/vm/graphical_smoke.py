#!/usr/bin/python3
"""Exercise the actual production login and locker on the dedicated G3 fixture."""

import json
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).parent))
import session_checks as session

dm, protocol = sys.argv[1:3]
assert (dm, protocol) in {('sddm','x11'), ('sddm','wayland'), ('gdm','x11'),
                          ('gdm','wayland'), ('lightdm','x11')}
d, g = session.d, session.g
base = Path('/home/admsys/fic-g3')
out = base/'public'/f'smoke-{dm}-{protocol}.json'
otp_only = '--otp-retry' in sys.argv
if otp_only:
    assert (dm,protocol)==('sddm','wayland')
    out = base/'public/g3-kde-otp-retry.json'
results = {}
fixture = json.loads(g.STORE.read_text())

def save(label, result):
    results[label] = result
    raw = json.dumps(results, indent=2)+'\n'
    assert all(fixture[key] not in raw for key in ('password','seed'))
    out.write_text(raw)
    print(f'{label}: PASS', flush=True)

def apply(value):
    cmd = [base/'mfa_coordinator_native_driver','configure-grace',str(value)]
    result = json.loads(subprocess.check_output(cmd, text=True, timeout=75))
    assert result['ok'] and result['applied'] and result['desired']['grace']==value

def prompt():
    deadline = time.monotonic()+35
    while True:
        try:
            locked=g.locked()
            break
        except subprocess.CalledProcessError:
            assert time.monotonic()<deadline,'native ScreenSaver did not become ready'
            time.sleep(.5)
    if not locked:
        g.call('Lock')
    time.sleep(2)
    g.input_keys([28] if dm=='gdm' else [42])
    time.sleep(1)
    assert g.USER in d.screen('g3-smoke-primary')

def deny(wrong_otp=False):
    before = d.state()
    prompt()
    if time.time()%30>22:
        time.sleep(31-time.time()%30)
    value = fixture['password'] if wrong_otp else 'wrongpass'
    code = f'{(g.otp_value(fixture)+17)%1000000:06}'
    if dm=='sddm' and wrong_otp:
        value += code
    g.type_text(value)
    g.input_keys([28])
    if dm!='sddm' and wrong_otp:
        time.sleep(2)
        text=d.screen('g3-smoke-otp')
        assert 'verificat' in text or 'code' in text
        g.type_text(code)
        g.input_keys([28])
    time.sleep(8)
    assert g.locked() and d.state()==before
    save('wrong-otp' if wrong_otp else 'wrong-password', {'locked':True,'trust':session.record()})

if '--reuse' in sys.argv:
    assert otp_only
    results=json.loads(out.read_text())
    assert set(results)=={'initial-full'}
    assert session.record()==results['initial-full']['proof']['record']
else:
    apply(5)
    d.prepare(dm)
    d.select_subject(dm)
    sid = d.login(dm)
    props = subprocess.check_output(['loginctl','show-session',sid,'-p','Type','-p','Service',
                                     '-p','User','-p','Desktop','-p','Class','-p','Leader'],text=True)
    assert f'Type={protocol}\n' in props
    save('initial-full',{'session':props,'proof':session.prove_initial()})
if not otp_only:
    save('password-no-extension',session.unlock(True))
    deny()
    save('password-after-denial',session.unlock(True))
    if dm=='gdm' and protocol=='wayland':
        before = d.state()
        prompt()
        g.input_keys([1])
        time.sleep(2)
        assert g.locked() and d.state()==before
        save('cancel-reauthentication',{'locked':True,'trust':session.record()})
    apply(0)
    if protocol=='wayland':
        deny(wrong_otp=True)
    save('zero-full',session.unlock(False))
else:
    apply(0)
    deny(wrong_otp=True)
    # Dismiss the locker error artwork and open a fresh conversation.
    g.input_keys([1])
    time.sleep(2)
    g.input_keys([42])
    time.sleep(2)
    save('correct-full-after-wrong-otp',session.unlock(False))
session.stop()
save('logout-cleanup',{'trust':d.state()})
