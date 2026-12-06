#!/usr/bin/env python3
"""Level C: real production PAM/helper/renderer on disposable Debian 13 only.

No fake logind/session context or caller-reported receipt. Without native logind
FULL is mandatory; positive session Grace belongs to the separate GUI gate.
"""
import base64
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import time

assert os.geteuid() == 0
assert Path('/run/.containerenv').exists() or Path('/.dockerenv').exists(), 'disposable container required'
ROOT = Path('/src')
BUILD = Path('/build')
EVIDENCE = Path('/evidence')
DRIVER = str(BUILD / 'tests/fic_system_mfa_core_driver')
PROBE = str(BUILD / 'tests/fic_mfa_auth_probe')
USER = 'ficg2pam'
HELPER = '/usr/libexec/fic/fic-unlock-totp'
results = {}


def run(args, data=None, check=True):
    p = subprocess.run(args, input=data, text=True, capture_output=True, timeout=60)
    if check and p.returncode:
        raise RuntimeError(f'{args[0]} exited {p.returncode}: {p.stdout} {p.stderr}')
    return p


def driver(command, *args, data=None, expect=None):
    p = run([DRIVER, command, *args], data)
    if expect and expect not in p.stdout:
        raise RuntimeError(f'driver {command}: {p.stdout} {p.stderr}')
    return p.stdout


def otp(seed):
    # Avoid a stale-code harness failure at a 30-second boundary.
    if time.time() % 30 > 25:
        time.sleep(30 - time.time() % 30 + .1)
    digest = hmac.new(base64.b32decode(seed), struct.pack('>Q', int(time.time()) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f'{(struct.unpack(">I", digest[offset:offset+4])[0] & 0x7fffffff) % 1000000:06d}'


def tally():
    text = run(['faillock', '--user', USER]).stdout
    return len([line for line in text.splitlines() if re.match(r'^\s*\d{4}-\d\d-\d\d', line)])


def probe(service, password, code):
    p = run(['runuser', '-u', USER, '--', PROBE, service, USER], password + '\n' + code + '\n', False)
    match = re.search(r'pam=(\d+).*password_prompts=(\d+).*otp_prompts=(\d+)', p.stdout)
    if not match:
        raise RuntimeError(f'PAM probe did not report a verdict: {p.stdout} {p.stderr}')
    return dict(auth=int(match[1]), password_prompts=int(match[2]), otp_prompts=int(match[3]), exit=p.returncode)


def no_trust():
    return not list(Path('/run/fic-mfa-grace').iterdir())


def install_resources():
    run(['install', '-d', '-m', '0755', '/usr/libexec/fic', '/opt/fic/share/unlock-pam', '/opt/fic/share/unlock-pam-password', '/opt/fic/db'])
    run(['install', '-d', '-m', '0700', '/run/fic-mfa-grace'])
    run(['install', '-m', '4755', str(BUILD / 'fic/fic-unlock-totp'), HELPER])
    for module in ('pam_fic_unlock_totp.so', 'pam_fic_unlock_stage.so'):
        run(['install', '-m', '0644', str(BUILD / 'fic' / module), '/usr/lib/x86_64-linux-gnu/security/' + module])
    run(['install', '-d', '-m', '0755', '/opt/fic/db/unlock-pam', '/opt/fic/db/unlock-pam-password'])
    run(['install', '-m', '0644', str(ROOT / 'fic/src/resources/pam/fic-unlock-totp'), '/opt/fic/share/unlock-pam/fic-unlock-totp'])


def admission_wait(seed, password):
    """Ordinary fixed helper operation under the real test UID, paused at OTP input."""
    parent, child = socket.socketpair()
    parent.settimeout(15)
    p = subprocess.Popen(['runuser', '-u', USER, '--', HELPER], stdin=child, stdout=child,
                         stderr=subprocess.PIPE, close_fds=True)
    child.close()
    stream = parent.makefile('rwb', buffering=0)

    def send(value):
        stream.write(value.encode() + b'\n')

    def read():
        value = stream.readline(100)
        if not value:
            raise RuntimeError('helper EOF during native stage observation')
        return value.decode().strip()

    try:
        send('v2 mode')
        assert read() == 'v2 mode full'
        send('v2 style interactive')
        assert read() == 'v2 prompt password'
        send(password)
        assert read() == 'v2 prompt otp'
        rate = Path('/run/fic-unlock-totp') / str(__import__('pwd').getpwnam(USER).pw_uid)
        before = rate.read_bytes()
        with rate.open('rb') as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            time.sleep(.1)
            assert rate.read_bytes() == before
            fcntl.flock(fd, fcntl.LOCK_UN)
        return dict(status='PASS', lane_held_while_typing=False, admission_unchanged=True)
    finally:
        stream.close()
        parent.close()
        if p.poll() is None:
            p.terminate()
        p.communicate(timeout=10)


def main():
    install_resources()
    # The image contains SSSD packages for historical tests, but no configured
    # domain. This local-provider fixture explicitly selects files-only NSS.
    Path('/etc/nsswitch.conf').write_text('passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n')
    run(['pam-auth-update', '--disable', 'sss'])
    assert Path('/usr/lib/pam.d/kde').is_file(), 'stock KDE package service required'
    assert Path('/etc/pam.d/xfce4-screensaver').is_file(), 'stock XFCE package service required'
    assert not Path('/etc/pam.d/kde').exists(), 'unexpected pre-existing KDE override'
    baseline_vendor = Path('/usr/lib/pam.d/kde').read_bytes()
    baseline_xfce = Path('/etc/pam.d/xfce4-screensaver').read_bytes()
    run(['useradd', '-m', '-s', '/bin/bash', USER])
    password = secrets.token_urlsafe(18) + '246810'
    run(['chpasswd'], f'{USER}:{password}\n')
    seed = base64.b32encode(secrets.token_bytes(20)).decode()
    for strategy in ('none', 'preauth_required', 'preauth_requisite'):
        group = results[strategy] = {}
        driver('reset-unlock', expect='RESET')
        driver('install', str(ROOT / 'packaging/deb'), strategy, USER, data=seed + '\n', expect='INSTALLED')
        activation_path = Path('/opt/fic/db/mfa-activation.state')
        previous = activation_path.read_bytes() if activation_path.exists() else None
        driver('revise-unlock-grace', '5', expect='apply=0')
        assert (activation_path.read_bytes() if activation_path.exists() else None) == previous
        group['publication/no-owner-refusal'] = dict(status='PASS', applied_unchanged=True)
        driver('apply', expect='apply=1')
        for phase in ('legacy', 'transaction'):
            if phase == 'transaction':
                driver('apply-unlock', expect='apply=1')
                assert Path('/etc/pam.d/kde').is_file(), 'policy-owned KDE override missing'
                driver('verify', expect='verify=PRESENT')
                if strategy != 'none':
                    scope = run([DRIVER, 'verify-unlock-lockout'], check=False)
                    # Stock XFCE has no account stack. Preserve the existing
                    # account proof instead of inventing one for this fixture.
                    assert scope.returncode != 0 and 'account' in scope.stderr.lower(), scope.stderr
                    group['transaction/lockout-scope-account-refusal'] = dict(status='PASS', diagnostic=scope.stderr.strip())
                state = Path('/opt/fic/db/mfa-activation.state').read_bytes()
                driver('apply-unlock', expect='apply=1')
                assert Path('/opt/fic/db/mfa-activation.state').read_bytes() == state, 'idempotent reapply changed generation/revision'
                # Exercise the actual System publisher call site, not a direct
                # noteGracePeriod write. Trusted config capture has a separate
                # root contract; full coordinator wiring belongs to the VM gate.
                state_path = Path('/opt/fic/db/mfa-activation.state')
                def applied():
                    return dict(line.split('=', 1) for line in state_path.read_text().splitlines())
                resources = [p for root in (Path('/etc/pam.d'), Path('/opt/fic/db/unlock-pam'),
                              Path('/opt/fic/db/unlock-pam-password')) for p in root.iterdir()
                             if p.is_file() and not p.is_symlink()]
                physical = {str(p): (p.stat().st_ino, hashlib.sha256(p.read_bytes()).hexdigest()) for p in resources}
                before = applied()
                for value in (5, 5, -1, 0):
                    driver('revise-unlock-grace', str(value), expect='apply=1')
                    after = applied()
                    assert after['generation'] == before['generation'] and after['graph'] == before['graph']
                    assert int(after['revision']) == int(before['revision']) + (int(before['grace']) != value)
                    assert int(after['grace']) == value
                    before = after
                group['publication/desired-values-idempotent'] = dict(status='PASS', generation_stable=True)
                before_bytes = state_path.read_bytes()
                driver('revise-unlock-grace', '5', 'busy', expect='apply=0')
                assert state_path.read_bytes() == before_bytes, 'failed publisher changed applied state'
                group['publication/lease-refusal'] = dict(status='PASS', applied_unchanged=True)
                driver('revise-unlock-grace', '5', expect='apply=1')
                driver('revise-unlock-grace', '0', expect='apply=1')
                assert physical == {str(p): (p.stat().st_ino, hashlib.sha256(p.read_bytes()).hexdigest()) for p in resources}
                group['publication/no-pam-rewrite'] = dict(status='PASS', bytes_and_inodes_unchanged=True)
                # A trusted-but-changed graph needs full reconciliation; a value
                # update cannot silently bless it as a new approved graph.
                shared = Path('/etc/pam.d/common-auth');original = shared.read_bytes()
                before_bytes = state_path.read_bytes()
                try:
                    shared.write_bytes(original + b'\n# deliberate graph drift\n')
                    fault = shared.read_bytes()
                    driver('revise-unlock-grace', '5', expect='apply=0')
                    assert state_path.read_bytes() == before_bytes and shared.read_bytes() == fault
                finally:
                    shared.write_bytes(original)
                group['publication/changed-graph-refusal'] = dict(status='PASS', applied_unchanged=True)
            for service in ('kde', 'xfce4-screensaver'):
                for case in ('correct', 'wrong-otp', 'wrong-password', 'retry'):
                    if case != 'retry':
                        run(['faillock', '--user', USER, '--reset'])
                    time.sleep(3.1)
                    code = otp(seed)
                    actual_password = 'incorrect-password' if case == 'wrong-password' else password
                    actual_code = f'{(int(code)+1)%1000000:06d}' if case == 'wrong-otp' else code
                    value = probe(service, actual_password + actual_code if service == 'kde' else actual_password,
                                  '-' if service == 'kde' else actual_code)
                    value['tally'] = tally()
                    value['no_trust'] = no_trust()
                    expected = case in ('correct', 'retry')
                    assert (value['auth'] == 0) == expected, (phase, service, case, value)
                    assert value['no_trust'], 'a non-session PAM context created trust'
                    if strategy != 'none':
                        assert value['tally'] == (1 if case in ('wrong-password', 'retry') else 0), (phase, service, case, value)
                    if service == 'xfce4-screensaver' and case == 'wrong-password':
                        assert value['otp_prompts'] == 0, 'wrong Primary requested OTP'
                    group[f'{phase}/{service}/{case}'] = dict(status='PASS', **value)
                    (EVIDENCE / 'pam-results.json').write_text(json.dumps(results, indent=2) + '\n')
        run(['faillock', '--user', USER, '--reset'])
        time.sleep(3.1)
        group['transaction/admission-wait-cancel'] = admission_wait(seed, password)
        assert no_trust()
        # Missing registration is a normal negative fixture, not a forged receipt.
        registration = Path('/etc/security/fic-mfa') / ('totp-' + USER)
        registration.rename(registration.with_suffix('.disabled'))
        try:
            value = probe('xfce4-screensaver', password, otp(seed))
            assert value['auth'] != 0 and no_trust(), value
            group['transaction/missing-registration'] = dict(status='PASS', **value)
        finally:
            registration.with_suffix('.disabled').rename(registration)
        driver('release-unlock', expect='release=1')
        assert not Path('/etc/pam.d/kde').exists(), 'created override not removed'
        assert Path('/usr/lib/pam.d/kde').read_bytes() == baseline_vendor, 'vendor service was changed'
        assert Path('/etc/pam.d/xfce4-screensaver').read_bytes() == baseline_xfce, 'XFCE original not restored'
        driver('inspect', expect='inspect=ABSENT')
        group['release'] = dict(status='PASS', kde_override_absent=True, vendor_unchanged=True, xfce_restored=True)
        (EVIDENCE / 'pam-results.json').write_text(json.dumps(results, indent=2) + '\n')
    print('Real PAM legacy/full transactions and release PASS')


try:
    main()
except Exception as error:
    results['failure'] = str(error)
    (EVIDENCE / 'pam-results.json').write_text(json.dumps(results, indent=2) + '\n')
    raise
