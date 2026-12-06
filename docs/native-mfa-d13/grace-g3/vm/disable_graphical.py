#!/usr/bin/python3
"""Verify normal lockers after the actual guarded MFA lifecycle DISABLE."""
import json
from pathlib import Path
import subprocess
import sys
import time

import session_checks as session

d, g = session.d, session.g
base = Path('/home/admsys/fic-g3')
out = base/'public/g3-disable-gui.json'
guard = 'fic-g3-disable-guard.timer'
assert session.DM=='sddm'
assert not (g.B/'emergency-restored').exists()
fixture = json.loads(g.STORE.read_text())
result = {}

def save():
    raw = json.dumps(result,indent=2)+'\n'
    assert all(fixture[key] not in raw for key in ('password','seed'))
    out.write_text(raw)

def coordinator(*args):
    p = subprocess.run([base/'mfa_coordinator_native_driver',*args],
                       text=True,capture_output=True,timeout=120)
    try:
        r = json.loads(p.stdout)
    except json.JSONDecodeError:
        r = {'ok':False,'detail':p.stderr.strip()[:1000]}
    if p.returncode!=0 or not r['ok']:
        result['coordinator_error']={'command':list(args),'answer':r,'returncode':p.returncode}
        save()
        raise RuntimeError(f'coordinator {args[0]} returned failure; see structured output')
    return r

def unlock_subject():
    deadline = time.monotonic()+35
    while True:
        try:
            g.locked()
            break
        except subprocess.CalledProcessError:
            assert time.monotonic()<deadline
            time.sleep(.5)
    if not g.locked():
        g.call('Lock')
    time.sleep(2)
    g.input_keys([103 if session.DM=='gdm' else 42])
    time.sleep(1)
    assert g.USER in d.screen('g3-off-unlock')
    g.type_text(fixture['password'])
    g.input_keys([28])
    deadline = time.monotonic()+12
    while g.locked() and time.monotonic()<deadline:
        time.sleep(.25)
    assert not g.locked()
    # Released activation may leave a physically present old record until
    # the original PAM owner logs out. The stock unlock must not refresh it.

def prepare():
    r=coordinator('configure-grace','5')
    assert r['applied'] and r['desired']['grace']==5
    d.prepare('sddm')
    d.select_subject('sddm')
    sid=d.login('sddm')
    result['kde_initial'] = session.prove_initial()
    save()
    return sid

mode=sys.argv[2:]
assert mode in ([],['--prepare'],['--reuse'])
if mode==['--prepare']:
    prepare()
    print('KDE preparation PASS',flush=True)
    raise SystemExit(0)

deadline = time.monotonic()+80
while True:
    main = subprocess.check_output(['systemctl','show','ssh.service','-p','MainPID','--value'],text=True).strip()
    children = []
    for path in Path('/proc').glob('[0-9]*/comm'):
        if path.parent.name==main:
            continue
        try:
            if path.read_text().startswith('sshd'):
                children.append(path.parent.name)
        except FileNotFoundError:
            continue
    if not children:
        break
    assert time.monotonic()<deadline,'SSH children did not drain'
    time.sleep(.5)

if mode==['--reuse']:
    result=json.loads(out.read_text())
    assert set(result)=={'kde_initial'}
    assert session.record()==result['kde_initial']['record']
    sid=g.active()
else:
    sid=prepare()
before=d.state()
result['disable']=coordinator('disable')
state=dict(line.split('=',1) for line in Path('/opt/fic/db/mfa-activation.state').read_text().splitlines())
assert state['applied']=='0'
assert not Path('/etc/pam.d/fic-sshd-mfa').exists()
result['release_state']=state
result['ssh_children_drained']=True
save()
subprocess.run(['systemctl','stop',guard],check=True)
unlock_subject()
assert g.active()==sid and d.state()==before
result['kde_existing_session_after_disable']={'password_only':True,'old_trust_unchanged':True}
save()
session.stop()
session.DM='gdm'
d.prepare('gdm')
d.select_subject('gdm')
g.type_text(fixture['password'])
g.input_keys([28])
sid=d.wait_active()
assert not d.state()
unlock_subject()
assert g.active()==sid and not d.state()
result['gnome_after_disable']={'password_only_login_and_unlock':True,'trust_absent':True}
session.stop()
result['status']='PASS'
save()
print('normal KDE/GNOME password-only behavior after DISABLE: PASS',flush=True)
