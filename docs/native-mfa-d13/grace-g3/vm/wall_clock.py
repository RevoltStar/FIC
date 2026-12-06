#!/usr/bin/python3
"""Native G3 wall-clock check on the dedicated disposable guest."""
import json
from pathlib import Path
import subprocess
import sys
import time

import session_checks as session

assert sys.argv[1]=='sddm'
d, g = session.d, session.g
base = Path('/home/admsys/fic-g3')
out = base/'public/g3-wall-clock.json'
assert not (g.B/'emergency-restored').exists()
assert subprocess.check_output(['timedatectl','show','-p','NTP','--value'],text=True).strip()=='no'
services = ('systemd-timesyncd.service','chrony.service','ntp.service','ntpsec.service')
assert all(subprocess.run(['systemctl','is-active','--quiet',svc]).returncode != 0 for svc in services)
configured = json.loads(subprocess.check_output(
    [base/'mfa_coordinator_native_driver','configure-grace','5'],text=True))
assert configured['ok'] and configured['applied'] and configured['desired']['grace']==5
d.prepare('sddm')
d.select_subject('sddm')
d.login('sddm')
proof = session.prove_initial()
record = session.record()
before = d.state()
reference_wall = time.time_ns()
reference_boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)

def clock():
    return {'realtime_ns':time.time_ns(),
            'boottime_ns':time.clock_gettime_ns(time.CLOCK_BOOTTIME),
            'monotonic_ns':time.monotonic_ns()}

def corrected_time():
    return reference_wall + time.clock_gettime_ns(time.CLOCK_BOOTTIME) - reference_boot

results = {'initial':proof,'before':clock(),'cases':[]}
try:
    for offset in (600,-600):
        time.clock_settime_ns(time.CLOCK_REALTIME,corrected_time()+offset*1_000_000_000)
        start = clock()
        unlock = session.unlock(True)
        end = clock()
        age_ns = end['boottime_ns'] - int(record['full'])
        assert 0<age_ns<300_000_000_000
        assert d.state()==before
        results['cases'].append({'status':'PASS','offset_seconds':offset,
                                 'before_unlock':start,'after_unlock':end,
                                 'trust_age_ns':age_ns,'unlock':unlock})
finally:
    time.clock_settime_ns(time.CLOCK_REALTIME,corrected_time())
    results['restored'] = clock()
    fixture=json.loads(g.STORE.read_text())
    raw=json.dumps(results,indent=2)+'\n'
    assert all(fixture[key] not in raw for key in ('password','seed'))
    out.write_text(raw)
session.stop()
assert not d.state()
print('wall-clock steps +600 and -600: PASS',flush=True)
