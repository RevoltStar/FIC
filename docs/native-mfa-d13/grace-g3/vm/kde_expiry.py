#!/usr/bin/python3
"""Exercise expiry while a native KDE privileged helper waits for input."""
import json
import os
from pathlib import Path
import subprocess
import time

import session_checks as session

d, g = session.d, session.g
assert session.DM=='sddm'
assert not (g.B/'emergency-restored').exists()
base = Path('/home/admsys/fic-g3')
out = base/'public/g3-kde-expiry.json'
helper = Path('/usr/libexec/fic/fic-unlock-totp')
fixture = json.loads(g.STORE.read_text())

def helpers():
    found = {}
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            target = Path(os.readlink(entry/'exe'))
            if target == helper:
                status = (entry/'status').read_text()
                effective = next(s for s in status.splitlines() if s.startswith('Uid:')).split()[2]
                if effective == '0':
                    found[entry.name] = (entry/'stat').read_text().rsplit(')',1)[1].split()[19]
        except (FileNotFoundError,PermissionError,ProcessLookupError):
            continue
    return found

def save(result):
    raw = json.dumps(result,indent=2)+'\n'
    assert all(fixture[key] not in raw for key in ('password','seed'))
    out.write_text(raw)

applied = json.loads(subprocess.check_output(
    [base/'mfa_coordinator_native_driver','configure-grace','1'],text=True))
assert applied['ok'] and applied['applied'] and applied['desired']['grace']==1
d.prepare('sddm')
d.select_subject('sddm')
d.login('sddm')
record = session.record()
before = d.state()
expiry = int(record['full'])+60_000_000_000
existing = helpers()
deadline = time.monotonic()+40
while True:
    try:
        g.locked()
        break
    except subprocess.CalledProcessError:
        assert time.monotonic()<deadline
        time.sleep(.5)
g.call('Lock')
time.sleep(2)
g.input_keys([42])
time.sleep(1)
assert g.USER in d.screen('g3-kde-expiry-prompt')
started = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
assert started<expiry
new = {pid:stamp for pid,stamp in helpers().items() if pid not in existing}
result = {'record':record,'prompt_boottime_ns':started,'expiry_boottime_ns':expiry,
          'helper_processes_before_input':new}
save(result)
assert len(new)==1,'new installed privileged helper before input not proven'
while time.clock_gettime_ns(time.CLOCK_BOOTTIME)<expiry+1_000_000_000:
    time.sleep(.25)
assert all(helpers().get(pid)==stamp for pid,stamp in new.items()),'helper replaced before submission'
result['submission_boottime_ns'] = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
g.type_text(fixture['password'])
g.input_keys([28])
time.sleep(8)
assert g.locked() and d.state()==before
result['locked_after_rejected_completion'] = True
result['trust_unchanged'] = True
save(result)
g.input_keys([1,42])
session.unlock(False)
session.stop()
result['full_retry_and_logout'] = True
result['status'] = 'PASS'
save(result)
print('KDE in-flight expiry, FULL retry and logout: PASS',flush=True)
