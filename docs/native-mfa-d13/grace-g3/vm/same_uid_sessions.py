#!/usr/bin/python3
"""Prove isolation between two real DM sessions belonging to the fixture UID."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import session_checks as session

d, g = session.d, session.g
assert session.DM=='gdm' and os.geteuid()==0
assert not (g.B/'emergency-restored').exists()
base = Path('/home/admsys/fic-g3')
different = '--different-uid' in sys.argv
out = base/'public'/('g3-different-uid.json' if different else 'g3-same-uid.json')
fixture = json.loads(g.STORE.read_text())
subject_a, store_a, uid_a = g.USER, g.STORE, g.uid()
subject_b = 'ficg3peer' if different else subject_a
store_b = g.B/'peer-fixture.json' if different else store_a
fixture_b = json.loads(store_b.read_text())
import pwd
uid_b = pwd.getpwnam(subject_b).pw_uid
assert (uid_a!=uid_b)==different
result = {}
run = subprocess.run

def all_trust():
    paths = {p for uid in (uid_a,uid_b) for p in Path('/run/fic-mfa-grace').glob(f'{uid}-*')}
    return {p.name:p.read_text() for p in paths}

def subject(user, store):
    g.USER, g.STORE = user, store
    d.state = all_trust

def save():
    raw = json.dumps(result,indent=2)+'\n'
    assert all(f[key] not in raw for f in (fixture,fixture_b) for key in ('password','seed'))
    out.write_text(raw)

def grace(value):
    r=json.loads(subprocess.check_output(
        [base/'mfa_coordinator_native_driver','configure-grace',str(value)],text=True))
    assert r['ok'] and r['applied'] and r['desired']['grace']==value

def actual(sid):
    return dict(line.split('=',1) for line in subprocess.check_output(
        ['loginctl','show-session',sid,'-p','Id','-p','User','-p','Type','-p','Service',
         '-p','State','-p','Active','-p','Seat'],text=True).splitlines())

def read_trust(sid):
    matches=[]
    for name, body in all_trust().items():
        fields=dict(line.split('=',1) for line in body.splitlines())
        if fields['sid']==sid:
            matches.append((name,body,fields))
    assert len(matches)==1
    return matches[0]

def match_session(sid, desktop, protocol, dm):
    g.write(g.B/'desktop',desktop)
    g.write(g.B/'protocol',protocol)
    g.write(g.B/'dm',dm)
    session.DM = dm
    run(['loginctl','activate',sid],check=True)
    time.sleep(2)
    assert g.active()==sid and actual(sid)['Active']=='yes'

def unlock_only_session(sid, password_only):
    name, body, _ = read_trust(sid)
    def selected():
        return {key:value for key,value in all_trust().items() if key==name}
    d.state = selected
    try:
        return session.unlock(password_only)
    finally:
        d.state = all_trust

grace(5)
if '--reuse-a' in sys.argv:
    assert not different
    result = json.loads(out.read_text())
    assert set(result)=={'session_a'}
    a = result['session_a']['logind']['Id']
    a_record = result['session_a']['initial_full']['record']
    assert read_trust(a)[2]==a_record and actual(a)['State']!='closing'
    run(['systemctl','stop','lightdm'],check=True)
    match_session(a,'gnome-wayland','wayland','gdm')
else:
    d.prepare('gdm')
    d.select_subject('gdm')
    a = d.login('gdm')
    a_proof = session.prove_initial()
    a_record = read_trust(a)[2]
    result['session_a']={'logind':actual(a),'initial_full':a_proof}
    save()

# Keep A alive. Start the stock LightDM on its own X display on the same seat.
lightdm_config=Path('/etc/lightdm/lightdm.conf.d/99-fic-g3.conf')
original=lightdm_config.read_bytes() if lightdm_config.exists() else None
g.write(lightdm_config,'[LightDM]\nminimum-display-number=1\n[Seat:*]\n'
        'user-session=xfce\ngreeter-hide-users=true\ngreeter-show-manual-login=true\n',0o644)
g.write(g.B/'desktop','xfce')
g.write(g.B/'protocol','x11')
g.write(g.B/'dm','lightdm')
subject(subject_b,store_b)
home=Path('/home')/g.USER
g.write(home/'.dmrc','[Desktop]\nSession=xfce\n')
os.chown(home/'.dmrc',g.uid(),g.uid())
for method in ('SetSession','SetXSession'):
    run(['busctl','call','org.freedesktop.Accounts',f'/org/freedesktop/Accounts/User{g.uid()}',
         'org.freedesktop.Accounts.User',method,'s','xfce'],check=True)
run(['systemctl','start','lightdm'],check=True)
time.sleep(6)
try:
    d.select_subject('lightdm')
    b=d.login('lightdm')
    assert a!=b and actual(a)['State']!='closing'
    assert actual(a)['User']==str(uid_a) and actual(b)['User']==str(uid_b)
    b_name,b_bytes,b_record=read_trust(b)
    assert read_trust(a)[2]==a_record and b_record['incarnation']!=a_record['incarnation']
    traces=[row for row in session.events() if f"root-dm trust uid={g.uid()} sid={b} result=0" in row['MESSAGE']]
    assert traces
    worker=traces[-1]['_PID']
    proof=[row for row in session.events() if row['_PID']==worker]
    assert any('operation=0 mode=1' in row['MESSAGE'] for row in proof)
    assert any('receipt=1 stamp='+b_record['full']+' accepted=1' in row['MESSAGE'] for row in proof)
    result['session_b']={'logind':actual(b),'record':b_record,'worker_events':proof}
    save()
    subject(subject_a,store_a)
    match_session(a,'gnome-wayland','wayland','gdm')
    grace(0)
    result['full_a']=unlock_only_session(a,False)
    assert all_trust()[b_name]==b_bytes
    grace(5)
    result['password_a']=unlock_only_session(a,True)
    assert all_trust()[b_name]==b_bytes
    result['independent_refresh_and_password_proven']=True
    save()
    reverse = '--reverse-logout' in sys.argv
    kept_sid, kept_dm = (a,'gdm') if reverse else (b,'lightdm')
    kept_name, kept_bytes, _ = read_trust(kept_sid)
    if reverse:
        subject(subject_b,store_b)
        match_session(b,'xfce','x11','lightdm')
        logout = ['--dest','org.xfce.SessionManager','--object-path','/org/xfce/SessionManager',
                  '--method','org.xfce.Session.Manager.Logout','false','false']
    else:
        logout = ['--dest','org.gnome.SessionManager','--object-path','/org/gnome/SessionManager',
                  '--method','org.gnome.SessionManager.Logout','1']
    prefix=['runuser','-u',g.USER,'--','env',
            f'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{g.uid()}/bus',
            'gdbus','call','--session']
    removed = b_name if reverse else read_trust(a)[0]
    run(prefix+logout,check=True)
    deadline=time.monotonic()+35
    while removed in all_trust():
        assert time.monotonic()<deadline,'trust not cleaned at normal logout'
        time.sleep(.25)
    result['logout_order']='B-before-A' if reverse else 'A-before-B'
    result['trust_after_first_logout'] = list(all_trust())
    save()
    assert all_trust()=={kept_name:kept_bytes}
    result['first_logout_preserves_other']=True
    save()
    if reverse:
        subject(subject_a,store_a)
        match_session(kept_sid,'gnome-wayland','wayland',kept_dm)
    else:
        subject(subject_b,store_b)
        match_session(kept_sid,'xfce','x11',kept_dm)
    session.stop()
    assert not all_trust()
    result['logout_cleanup']=True
    result['status']='PASS'
    save()
finally:
    if original is None:
        lightdm_config.unlink(missing_ok=True)
    else:
        lightdm_config.write_bytes(original)
