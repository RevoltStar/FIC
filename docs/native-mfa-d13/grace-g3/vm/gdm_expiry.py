#!/usr/bin/python3
"""Exercise expiry between native GDM reauthentication begin and completion."""
import json
from pathlib import Path
import subprocess
import time

import session_checks as session

d, g = session.d, session.g
assert session.DM=='gdm'
assert not (g.B/'emergency-restored').exists()
base = Path('/home/admsys/fic-g3')
out = base/'public/g3-gdm-expiry.json'
fixture = json.loads(g.STORE.read_text())
applied = json.loads(subprocess.check_output(
    [base/'mfa_coordinator_native_driver','configure-grace','1'],text=True))
assert applied['ok'] and applied['applied'] and applied['desired']['grace']==1
d.prepare('gdm')
d.select_subject('gdm')
d.login('gdm')
record = session.record()
before = d.state()
expiry = int(record['full'])+60_000_000_000
cutoff = max(int(row['__MONOTONIC_TIMESTAMP']) for row in session.events())
g.input_keys([1,1])
g.call('Lock')
time.sleep(2)
g.input_keys([28])
time.sleep(2)
begin = [row for row in session.events()
         if int(row['__MONOTONIC_TIMESTAMP'])>cutoff
         and 'root-dm begin' in row['MESSAGE']]
assert begin and 'operation=1 mode=0' in begin[-1]['MESSAGE'],begin
worker = begin[-1]['_PID']
prompt_at = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
assert prompt_at<expiry
while time.clock_gettime_ns(time.CLOCK_BOOTTIME)<expiry+1_000_000_000:
    time.sleep(.25)
submitted = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
g.type_text(fixture['password'])
g.input_keys([28])
time.sleep(8)
rows = [row for row in session.events() if row['_PID']==worker
        and int(row['__MONOTONIC_TIMESTAMP'])>cutoff]
assert any('completion refused:' in row['MESSAGE'] for row in rows),rows
assert g.locked() and d.state()==before
result = {'status':'PASS','record':record,'prompt_boottime_ns':prompt_at,
          'expiry_boottime_ns':expiry,'submission_boottime_ns':submitted,
          'worker_events':rows,'locked_after_rejected_completion':True,
          'trust_unchanged':True}
raw = json.dumps(result,indent=2)+'\n'
assert all(fixture[key] not in raw for key in ('password','seed'))
out.write_text(raw)
g.input_keys([1])
session.unlock(False)
session.stop()
result['full_retry_and_logout'] = True
out.write_text(json.dumps(result,indent=2)+'\n')
print('GDM in-flight expiry, FULL retry and logout: PASS',flush=True)
