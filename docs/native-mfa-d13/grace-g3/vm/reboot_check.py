#!/usr/bin/python3
"""Check real boot identity and initial FULL through the packaged KDE stack."""
import json
from pathlib import Path
import subprocess
import sys
import time

import session_checks as session

d, g = session.d, session.g
assert session.DM=='sddm'
assert not (g.B/'emergency-restored').exists()
base=Path('/home/admsys/fic-g3')
out=base/'public/g3-reboot.json'
fixture=json.loads(g.STORE.read_text())
boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
state=Path('/opt/fic/db/mfa-activation.state')

def coordinator(*args):
    p=subprocess.run([base/'mfa_coordinator_native_driver',*args],text=True,
                     capture_output=True,timeout=120)
    value=json.loads(p.stdout)
    assert p.returncode==0 and value['ok'],value
    return value

def save(result):
    raw=json.dumps(result,indent=2)+'\n'
    assert all(fixture[key] not in raw for key in ('password','seed'))
    out.write_text(raw)

if sys.argv[2]=='before':
    coordinator('save-grace','5')
    enabled=coordinator('enable')
    prior=state.read_bytes()
    reapply=coordinator('apply')
    assert state.read_bytes()==prior and reapply['activation']==enabled['activation']
    d.prepare('sddm')
    d.select_subject('sddm')
    d.login('sddm')
    before=session.prove_initial()
    assert before['record']['boot']==boot
    save({'before_boot':boot,'before':before,'idempotent_full_reapply':True,
          'enabled':enabled,'full_reapply':reapply})
    print('pre-reboot FULL and idempotent reapply: PASS',flush=True)
elif sys.argv[2]=='after':
    result=json.loads(out.read_text())
    assert result['before_boot']!=boot and not d.state()
    result.update(after_boot=boot,old_runtime_trust_absent=True)
    save(result)
    # Use the retained, production installation; no direct state writes.
    d.prepare('sddm')
    d.select_subject('sddm')
    d.login('sddm')
    after=session.prove_initial()
    assert after['record']['boot']==boot
    assert after['record']!=result['before']['record']
    result['after']=after
    result['post_reboot_full']=True
    save(result)
    if '--follow-up' in sys.argv:
        original = d.state()
        proof = session.unlock(True)
        assert proof['before'] == proof['after'] == original
        age = time.clock_gettime_ns(time.CLOCK_BOOTTIME) - int(after['record']['full'])
        assert 0 < age < 300_000_000_000
        result['post_reboot_password'] = {'age_ns': age, **proof}
        save(result)
        ssh = subprocess.run([sys.executable, base/'vm/ssh_native.py', '--existing-trust'])
        result['ssh_follow_up_returncode'] = ssh.returncode
        save(result)
    session.stop()
    if '--follow-up' in sys.argv:
        assert not d.state()
        result['post_reboot_logout_cleanup'] = True
        save(result)
    # Restore the normal administrative SSH route after boot evidence.
    subprocess.run(['systemctl','stop','fic.service'],check=True)
    result['disable_after_reboot']=coordinator('disable')
    result['status']='PASS'
    save(result)
    subprocess.run(['systemctl','stop','fic-g3-reboot-guard.timer'],check=True)
    print('native reboot, new FULL and administrative release: PASS',flush=True)
else:
    raise AssertionError('unsupported reboot phase')
