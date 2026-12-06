#!/usr/bin/python3
"""Real GDM password reauthentication against the loopback StartTLS LDAP fixture."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import session_checks as session

d, g = session.d, session.g
assert session.DM == 'gdm' and os.environ['FIC_G3_PROTOCOL'] == 'x11'
base = Path('/home/admsys/fic-g3')
g.STORE = g.B/'ldap-fixture.json'
fixture = json.loads(g.STORE.read_text())
g.USER = fixture['user']
assert g.uid() == fixture['uid']
assert 'cache_credentials = false\n' in Path('/etc/sssd/sssd.conf').read_text()
result = {}
run = subprocess.run


def save(name, value):
    result[name] = value
    raw = json.dumps(result, indent=2)+'\n'
    assert all(fixture[key] not in raw for key in ('password', 'seed'))
    (base/'public/gdm-domain-follow-up.json').write_text(raw)
    print(name, flush=True)


def cursor():
    output = subprocess.check_output(
        ['journalctl', '-n', '1', '--show-cursor', '--no-pager'], text=True)
    return next(row.removeprefix('-- cursor: ') for row in output.splitlines()
                if row.startswith('-- cursor: '))


def worker_rows(start):
    output = subprocess.check_output(
        ['journalctl', '--after-cursor', start, '-b', '--no-pager', '-o', 'json'],
        text=True)
    rows = (json.loads(row) for row in output.splitlines())
    return [{key: row.get(key) for key in ('MESSAGE', '_PID', '_UID', '_EXE',
                                          '__MONOTONIC_TIMESTAMP')}
            for row in rows
            if row.get('_EXE') == '/usr/libexec/gdm-session-worker'
            and str(row.get('MESSAGE', '')).startswith(
                ('pam_fic_mfa_session(gdm-password:', 'pam_sss(gdm-password:'))]


def setup():
    initial = json.loads(subprocess.check_output(
        [base/'mfa_coordinator_native_driver', 'save-grace', '3'], text=True))
    assert initial['ok']
    enabled = json.loads(subprocess.check_output(
        [base/'mfa_coordinator_native_driver', 'enable'], text=True))
    assert enabled['ok'] and enabled['applied']
    subprocess.run(['busctl', 'call', 'org.freedesktop.Accounts',
                    '/org/freedesktop/Accounts', 'org.freedesktop.Accounts',
                    'CacheUser', 's', g.USER], check=True)
    # The fixture user is resolved through NSS and has its canonical LDAP home.
    d.prepare('gdm')


def login():
    from PIL import Image, ImageOps

    d.screen('gdm-domain-greeter')
    source = g.OUT/'gdm-domain-greeter.png'
    scaled = g.OUT/'gdm-domain-selector.png'
    with Image.open(source) as image:
        ImageOps.grayscale(image).resize((image.width*3, image.height*3)).save(scaled)
    tsv = subprocess.check_output(
        ['tesseract', str(scaled), 'stdout', '-l', 'eng+rus', '--psm', '11', 'tsv'],
        stderr=subprocess.DEVNULL, text=True)
    matches = []
    for line in tsv.splitlines()[1:]:
        cols = line.split('\t')
        if len(cols) == 12 and re.search(r'^(listed|списке|grace)', cols[11], re.I):
            x, y, w, h = map(int, cols[6:10])
            matches.append((cols[11].lower(), (x+w//2)//3, (y+h//2)//3))
    manual = [entry for entry in matches if entry[0].startswith(('listed', 'списке'))]
    label, x, y = next(iter(manual or matches))
    g.x11_environment()
    start = cursor()
    run(['xdotool', 'mousemove', str(x), str(y), 'click', '1'], check=True)
    if label.startswith(('listed', 'списке')):
        time.sleep(2)
        assert any(word in d.screen('gdm-domain-username') for word in ('username', 'user name', 'имя пользователя'))
        run(['xdotool', 'type', '--clearmodifiers', '--', g.USER], check=True)
        g.input_keys([28])
    time.sleep(2)
    assert any(f'root-dm begin uid={g.uid()} ' in row['MESSAGE']
               and 'operation=0 mode=1' in row['MESSAGE'] for row in worker_rows(start))
    d.login('gdm')
    proof = session.prove_initial()
    identity = subprocess.check_output(['loginctl', 'show-session', g.active(),
                    '-p', 'Id', '-p', 'User', '-p', 'Type', '-p', 'Service',
                    '-p', 'Leader', '-p', 'Class', '-p', 'TimestampMonotonic'], text=True)
    assert 'Type=x11\n' in identity and 'Service=gdm-password\n' in identity
    assert f"TimestampMonotonic={proof['record']['incarnation']}\n" in identity
    save('initial-full', {**proof, 'logind': identity, 'trace': worker_rows(start)})


def age():
    record = session.record()
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    state = dict(line.split('=', 1) for line in
                 Path('/opt/fic/db/mfa-activation.state').read_text().splitlines() if '=' in line)
    assert state['applied'] == '1' and state['generation'] == record['generation']
    elapsed = now-int(record['full'])
    return {'age_ns': elapsed, 'grace_minutes': int(state['grace']),
            'within_window': 0 < elapsed < int(state['grace'])*60_000_000_000}


def reauth(label, *, full=False, deny=None):
    timing = age()
    assert timing['within_window'] != full
    before = d.state()
    start = cursor()
    if not g.locked():
        g.call('Lock')
    time.sleep(2)
    # Enter can submit an empty password when a prior conversation is visible.
    g.input_keys([1])
    time.sleep(.5)
    g.input_keys([103])
    assert 'grace' in d.screen('gdm-domain-primary')
    g.type_text('wrongpass' if deny == 'password' else fixture['password'])
    g.input_keys([28])
    if full:
        time.sleep(2)
        assert any(word in d.screen('gdm-domain-otp') for word in ('verificat', 'code'))
        if time.time()%30>24:
            time.sleep(31-time.time()%30)
        increment = 17 if deny == 'otp' else 0
        g.type_text(f'{(g.otp_value(fixture)+increment)%1000000:06}')
        g.input_keys([28])
    if deny is not None:
        time.sleep(5)
        assert g.locked() and d.state() == before
    else:
        deadline = time.monotonic()+15
        while g.locked() and time.monotonic()<deadline:
            time.sleep(.25)
        assert not g.locked(), 'native GDM unlock failed'
        after = d.state()
        if full:
            assert after.keys() == before.keys()
            old = dict(line.split('=',1) for line in next(iter(before.values())).splitlines())
            actual = session.record()
            assert int(actual.pop('full')) > int(old.pop('full')) and actual == old
        else:
            assert after == before
    rows = worker_rows(start)
    mode = 1 if full else 0
    begin = [row for row in rows if row['_UID'] == '0' and
             f'root-dm begin uid={g.uid()} ' in row['MESSAGE'] and
             f'operation=1 mode={mode}' in row['MESSAGE']]
    assert begin, 'expected native GDM reauthentication route was not observed'
    pids = {row['_PID'] for row in begin}
    after_time = age()
    if not full:
        assert after_time['within_window']
    same = [row for row in rows if row['_PID'] in pids]
    messages = [row['MESSAGE'] for row in same]
    extra = {}
    if deny == 'offline':
        assert any('pam_sss' in msg and ': 9 (' in msg for msg in messages)
        assert not any('accepted=1' in msg for msg in messages)
    if deny is None:
        assert any('pam_sss' in msg and 'authentication success' in msg for msg in messages)
        assert any('auth-tail' in msg and 'accepted=1' in msg for msg in messages)
        if full:
            assert any('step=1 action=2' in msg for msg in messages)
        deadline = time.monotonic()+10
        while any(Path('/proc', pid).exists() for pid in pids):
            assert time.monotonic()<deadline, 'reauthentication worker did not end'
            time.sleep(.25)
        assert d.state() == after
        extra['reauth_worker_ended'] = True
    save(label, {'before': before, 'after': d.state(), 'timing_before': timing,
                 'timing_after': after_time, 'locked': g.locked(), 'trace': same, **extra})


def outage(unit, restart_unit, label):
    sssd_pid = subprocess.check_output(
        ['systemctl', 'show', 'sssd', '-p', 'MainPID', '--value'], text=True)
    run(['systemctl', 'stop', unit], check=True)
    try:
        assert g.uid() == fixture['uid']
        assert run(['systemctl', 'is-active', '--quiet', unit]).returncode != 0
        assert subprocess.check_output(
            ['systemctl', 'show', 'sssd', '-p', 'MainPID', '--value'],
            text=True) == sssd_pid
        reauth(label, deny='offline')
        save(label+'-provider-state',
             {'ldap_stopped': True, 'sssd_pid': int(sssd_pid),
              'nss_uid': g.uid(), 'credential_cache': False})
    finally:
        run(['systemd-run', '--unit='+restart_unit, '-p', 'LimitNOFILE=1024',
             '/usr/sbin/slapd', '-d', '0', '-f', '/run/fic-g3-ldap/slapd.conf',
             '-h', 'ldap://127.0.0.1:1389'], check=True)
        run(['systemctl', 'restart', 'sssd'], check=True)
    assert g.uid() == fixture['uid']


if '--resume' in sys.argv:
    result = json.loads((base/'public/gdm-domain-follow-up.json').read_text())
    assert session.record() == result['initial-full']['record']
    assert 'password-ldap-offline' in result and 'password-provider-recovered' not in result
else:
    setup()
    login()
    reauth('password-online')
    reauth('password-repeat')
    reauth('wrong-domain-password', deny='password')
    outage('fic-g3-ldap.service', 'fic-g3-ldap-resumed', 'password-ldap-offline')

if age()['within_window']:
    reauth('password-provider-recovered')
while age()['within_window']:
    time.sleep(.5)
reauth('expired-wrong-otp', full=True, deny='otp')
reauth('expired-full-retry', full=True)
if 'password-provider-recovered' not in result:
    # Preserve the first outage. Repeat only this case using the new FULL
    # timestamp to prove PASSWORD after provider recovery inside its window.
    outage('fic-g3-ldap-resumed.service', 'fic-g3-ldap-final', 'outage-after-refresh')
    reauth('password-provider-recovered')
session.stop()
assert not d.state()
save('normal-logout', {'trust': {}, 'status': 'PASS'})
