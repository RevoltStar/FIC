#!/usr/bin/python3
"""Measure real guest suspend and verify the corresponding native KDE unlock."""
import json
from pathlib import Path
import subprocess
import sys
import time

import session_checks as session

d, g = session.d, session.g
base = Path('/home/admsys/fic-g3')
out = base/'public/g3-suspend.json'
assert not (g.B/'emergency-restored').exists()
result = {'cases': []}
fixture = json.loads(g.STORE.read_text())

def save():
    raw = json.dumps(result, indent=2)+'\n'
    assert all(fixture[key] not in raw for key in ('password','seed'))
    out.write_text(raw)

def clock():
    return {'realtime_ns': time.time_ns(),
            'boottime_ns': time.clock_gettime_ns(time.CLOCK_BOOTTIME),
            'monotonic_ns': time.monotonic_ns()}

def apply(value):
    r = json.loads(subprocess.check_output(
        [base/'mfa_coordinator_native_driver','configure-grace',str(value)], text=True))
    assert r['ok'] and r['applied'] and r['desired']['grace']==value

apply(5)
if '--reuse-session' not in sys.argv:
    d.prepare('sddm')
    d.select_subject('sddm')
    d.login('sddm')
result['initial'] = session.prove_initial()
ready = time.monotonic()+45
while True:
    try:
        g.locked()
        break
    except subprocess.CalledProcessError:
        assert time.monotonic()<ready,'native ScreenSaver did not become ready'
        time.sleep(.5)
for minutes, seconds, expect_password in ((5,15,True),(1,70,False)):
    apply(minutes)
    if not expect_password:
        apply(0)
        session.unlock(False)
        apply(minutes)
    record = session.record()
    assert not g.locked()
    g.call('Lock')
    time.sleep(2)
    assert g.locked()
    kernel_output = subprocess.check_output(
        ['journalctl','-k','-n','1','--show-cursor','--no-pager'],text=True)
    cursor = next(line.removeprefix('-- cursor: ') for line in kernel_output.splitlines()
                  if line.startswith('-- cursor: '))
    before = clock()
    case = {'grace_minutes':minutes,'rtc_alarm_seconds':seconds,
            'before':before,'before_trust':record,'status':'ARMED'}
    result['cases'].append(case)
    save()
    # Leave enough time for the host observer to see ARMED before the guest
    # network stops. Sample the guest clock again immediately before sleeping.
    time.sleep(8)
    before = clock()
    case['before'] = before
    p = subprocess.run(['/usr/sbin/rtcwake','-m','mem','-s',str(seconds)],
                       text=True,capture_output=True)
    after = clock()
    boot_delta = after['boottime_ns']-before['boottime_ns']
    mono_delta = after['monotonic_ns']-before['monotonic_ns']
    slept = boot_delta-mono_delta
    age = after['boottime_ns']-int(record['full'])
    journal = subprocess.check_output(
        ['journalctl','-k','--after-cursor',cursor,'--no-pager','-o','short-iso-precise'],
        text=True)
    transitions = [line for line in journal.splitlines() if 'PM: suspend ' in line]
    case.update(kernel_transitions=transitions,after=after,rtc_returncode=p.returncode,rtc_output=p.stdout+p.stderr,
                boot_delta_ns=boot_delta,mono_delta_ns=mono_delta,
                measured_sleep_ns=slept,trust_age_ns=age,status='RESUMED')
    save()
    assert p.returncode==0 and boot_delta>=5_000_000_000
    assert len(transitions)==2 and 'PM: suspend entry' in transitions[0]
    assert 'PM: suspend exit' in transitions[1]
    assert (age<minutes*60_000_000_000)==expect_password
    assert session.record()==record
    case['unlock'] = session.unlock(expect_password)
    case['status'] = 'PASS'
    save()
    print(f'suspend {seconds}s / Grace {minutes}m: PASS',flush=True)
session.stop()
result['logout_cleanup'] = d.state()=={}
save()
