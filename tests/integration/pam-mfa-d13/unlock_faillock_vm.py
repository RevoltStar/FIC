#!/usr/bin/python3
"""Real unlock-route accounting, without substituting a root PAM client."""
import json
import subprocess
import sys
import time

import unlock_gui_native as g
f = g.f
assert sys.argv[2] in ('preauth_required', 'preauth_requisite')
strategy = sys.argv[2]
g.out = f.EVIDENCE / g.desktop / strategy
g.out.mkdir(parents=True, exist_ok=True)
assert not g.locked(), 'start in an unlocked real desktop after the ordinary GUI suite'
inspection = subprocess.check_output([g.driver, 'inspect'], text=True)
if 'inspect=PRESENT' in inspection:
    release = subprocess.check_output([g.driver, 'release'], text=True)
    assert 'release=1 ' in release, release
else:
    assert 'inspect=ABSENT' in inspection, inspection
secret = json.loads(f.STORE.read_text())['seed']
# Reuse the existing core fixture and real pam-auth-update; enrollment via stdin.
subprocess.run([g.driver, 'install', str(f.SRC / 'packaging/deb'), strategy, f.USER],
               input=secret + '\n', text=True, check=True, capture_output=True)
f.write('/etc/security/faillock.conf', 'deny = 3\nunlock_time = 600\nfail_interval = 900\n', 0o644)
apply = subprocess.check_output([g.driver, 'apply'], text=True)
assert 'apply=1 error=' in apply, apply

def reset():
    subprocess.run(['faillock', '--user', f.USER, '--reset'], check=True, capture_output=True)

def tally():
    text = subprocess.check_output(['faillock', '--user', f.USER], text=True)
    return sum(text.count(' ' + kind + ' ') for kind in ('RHOST', 'TTY', 'SVC'))

def attempt(label, accepted, bad_primary=False, bad_otp=False):
    g.lock()
    g.primary(label, wrong=bad_primary, wrong_code=bad_otp)
    if not g.desktop.startswith('kde') and g.locked():
        screen = g.screenshot(label + '-next')
        if 'verification' in screen:
            assert not bad_primary, 'wrong Primary must not reach OTP'
            g.otp(wrong=bad_otp)
        elif accepted or bad_otp:
            raise AssertionError('expected OTP prompt missing')
    if accepted is None:
        # A correct attempt can finish either the old, already-denied PAM
        # transaction or a fresh one; observe it, then require a fresh success.
        time.sleep(3)
    elif accepted:
        g.wait_state(False)
    else:
        time.sleep(3)
        assert g.locked(), label + ' released screen'
    g.screenshot(label + '-result')
    actual = not g.locked()
    g.passed(label, accepted=actual, tally=tally())
    return actual

reset()
attempt('correct', True)
reset()
attempt('wrong-primary', False, bad_primary=True)
assert tally() == 1, 'wrong Primary must be counted exactly once'
attempt('wrong-primary-recovery', True)
# KDE auth-only does not promise account-phase tally reset.
g.results['wrong-primary-recovery']['tally_after_success'] = tally()
reset()
attempt('wrong-otp', False, bad_otp=True)
assert tally() == 0, 'wrong OTP must not count as a wrong password'
attempt('wrong-otp-recovery', True)
reset()
for number in range(1, 4):
    attempt('lockout-primary-' + str(number), False, bad_primary=True)
    assert tally() == number
attempt('already-locked-correct-factors', False)
assert tally() == 3
if g.desktop == 'xfce':
    # XFCE can close the pending dialog. Do that BEFORE reset,
    # so the next attempt observes a fresh preauth and no cancellation tally.
    f.input_keys([1])
    time.sleep(2)
reset()
if g.desktop.startswith('kde') and strategy == 'preauth_required':
    # Stock QML already started the next transaction before reset.
    attempt('inflight-preauth-denial-survives-reset', False)
    assert tally() == 0
if g.desktop.startswith('gnome') and strategy == 'preauth_required':
    # GDM retries after asynchronous pending messages. Its next preauth can
    # run before or after reset. Either first outcome is legal with correct
    # factors; the following fresh transaction MUST unlock with tally zero.
    attempt('first-correct-after-reset-observed', None)
    assert tally() == 0
attempt('after-administrative-tally-reset', True)
# This fixture owns the generated account. Lock the local password separately
# from faillock, then restore it even if the actual locker assertion fails.
shadow = subprocess.check_output(['getent', 'shadow', f.USER], text=True).split(':')[1]
assert shadow and not shadow.startswith(('!', '*'))
try:
    subprocess.run(['usermod', '--lock', f.USER], check=True, capture_output=True)
    attempt('locked-local-account-correct-factors', False)
finally:
    subprocess.run(['usermod', '--unlock', f.USER], check=True, capture_output=True)
reset()
attempt('local-account-restored', True)
release = subprocess.check_output([g.driver, 'release'], text=True)
assert 'release=1 ' in release, release
f.write(g.out / 'result.json', json.dumps(g.results, indent=2) + '\n', 0o644)
print('faillock GUI suite complete: ' + g.desktop + ' ' + strategy, flush=True)
