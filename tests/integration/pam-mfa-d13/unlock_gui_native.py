#!/usr/bin/python3
"""Native locker gate: real input, locker state and actual screen evidence."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import unlock_gui_fixture as f
desktop = sys.argv[1]
assert desktop in ('xfce', 'kde-x11', 'kde-wayland', 'gnome-wayland', 'gnome-x11')
if desktop == 'xfce':
    bus, path, interface = 'org.xfce.ScreenSaver', '/org/xfce/ScreenSaver', 'org.xfce.ScreenSaver'
elif desktop.startswith('kde'):
    bus, path, interface = 'org.freedesktop.ScreenSaver', '/ScreenSaver', 'org.freedesktop.ScreenSaver'
else:
    bus, path, interface = 'org.gnome.ScreenSaver', '/org/gnome/ScreenSaver', 'org.gnome.ScreenSaver'
fixture = json.loads(f.STORE.read_text())
out = f.EVIDENCE / desktop
out.mkdir(parents=True, exist_ok=True)
results = {}

def assert_active_subject():
    rows = subprocess.check_output(['loginctl', 'list-sessions', '--no-legend'], text=True)
    active = []
    for row in rows.splitlines():
        parts = row.split()
        if len(parts) < 4 or parts[1] != str(f.uid()) or parts[3] != 'seat0':
            continue
        state = subprocess.check_output(['loginctl', 'show-session', parts[0], '-p', 'Active', '--value'], text=True).strip()
        if state == 'yes':
            active.append(parts[0])
    assert len(active) == 1, 'fixture account must own the active seat before input'

def call(method):
    return subprocess.check_output(['runuser', '-u', f.USER, '--', 'env',
        f'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{f.uid()}/bus', 'gdbus', 'call', '--session',
        '--dest', bus, '--object-path', path, '--method', interface + '.' + method], text=True)

def locked():
    status = call('GetActive').strip()
    assert status in ('(true,)', '(false,)'), status
    return status == '(true,)'

def wait_state(wanted, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if locked() == wanted:
            return
        time.sleep(.25)
    raise AssertionError('screen lock state did not become ' + str(wanted))

def screenshot(label):
    target = out / (label + '.png')
    if desktop in ('xfce', 'kde-x11', 'gnome-x11'):
        from PIL import ImageGrab
        f.x11_environment()
        ImageGrab.grab(xdisplay=':0').save(target)
    else:
        command = ['ffmpeg', '-nostdin', '-y', '-v', 'error', '-f', 'kmsgrab', '-i', '-', '-frames:v', '1',
                   '-vf', 'hwdownload,format=bgr0', str(target)]
        capture = subprocess.run(command, capture_output=True, timeout=15)
        if capture.returncode and b'No usable planes found' in capture.stderr:
            # Escape can put the locked monitor into DPMS. Wake it without
            # submitting credentials; still require a real subsequent frame.
            f.input_keys([42])
            time.sleep(1)
            capture = subprocess.run(command, capture_output=True, timeout=15)
        assert capture.returncode == 0, capture.stderr.decode(errors='replace')
    os.chmod(target, 0o644)
    from PIL import Image
    image = Image.open(target)
    w, h = image.size
    crop = out / 'ocr-current.png'
    image.crop((w//4, h//4, 3*w//4, h-60)).resize((w, 2*(h-h//4-60))).save(crop)
    return subprocess.check_output(['tesseract', str(crop), 'stdout', '-l', 'eng', '--psm', '6'],
                                   stderr=subprocess.DEVNULL, text=True, timeout=10,
                                   env={**os.environ, 'OMP_THREAD_LIMIT': '1'}).lower()

def wake():
    # GDM ignores Shift on the curtain; Enter can submit an empty password
    # when the dialog is already visible. Up shows its prompt without adding
    # a character or submitting a separate authentication attempt.
    f.input_keys([103 if desktop.startswith('gnome') else 42])
    time.sleep(.5)

def primary(label, wrong=False, wrong_code=False, password_only=False, mfa=True):
    assert_active_subject()
    assert locked(), 'credentials must never be typed into an unlocked desktop'
    if desktop.startswith('kde'):
        f.input_keys([1])
        time.sleep(.4)
    wake()
    time.sleep(.7)
    screen = screenshot(label + '-primary-prompt')
    if not desktop.startswith('kde') and 'verification' in screen:
        # Cancel only an unfinished second-factor prompt. Cancelling an
        # existing Primary prompt is a separate PAM conversation failure and
        # can itself be counted by the stock Primary/faillock path.
        f.input_keys([1])
        time.sleep(1)
        wake()
        time.sleep(.7)
        screen = screenshot(label + '-primary-prompt')
    if f.USER not in screen:
        wake(); time.sleep(.5)
        screen = screenshot(label + '-primary-prompt')
    import difflib, re
    names = [re.sub('[^a-z0-9]', '', line) for line in screen.splitlines()]
    assert difflib.get_close_matches(f.USER, names, n=1, cutoff=.75) and 'verification' not in screen, 'primary UI not proven: ' + screen
    value = 'invalidpassword' if wrong else fixture['password']
    if desktop.startswith('kde') and mfa and not password_only:
        code = f.otp_value(fixture)
        if wrong_code: code = (code + 17) % 1000000
        value += f'{code:06}'
    assert_active_subject()
    f.type_text(value)
    f.input_keys([28])
    time.sleep(2)

def otp_prompt(label):
    assert locked()
    screen = screenshot(label + '-otp-prompt')
    assert 'verification' in screen, 'second prompt not proven: ' + screen

def otp(wrong=False):
    assert locked()
    assert_active_subject()
    code = f.otp_value(fixture)
    if wrong:
        code = (code + 17) % 1000000
    f.type_text(f'{code:06}')
    f.input_keys([28])

def lock():
    if not locked():
        call('Lock')
    wait_state(True)
    time.sleep(1)

def passed(label, **extra):
    results[label] = {'status': 'PASS', **extra}
    f.write(out / 'result.json', json.dumps(results, indent=2) + '\n', 0o644)
    print(time.strftime('%H:%M:%S ') + label + ': PASS', flush=True)

def success(label):
    primary(label)
    if not desktop.startswith('kde'):
        otp_prompt(label)
        otp()
    wait_state(False)
    screenshot(label + '-unlocked')
    passed(label, prompts=1 if desktop.startswith('kde') else 2, screen_locked=False)

driver = str(f.BUILD / 'tests/fic_system_mfa_core_driver')

def owner_unlock_probe():
    """Observe an existing session owner's logind control, not PAM auth."""
    assert not locked()
    apply = subprocess.check_output([driver, 'apply'], text=True)
    assert 'apply=1 error=' in apply, apply
    rows = subprocess.check_output(['loginctl', 'list-sessions', '--no-legend'], text=True)
    sessions = [row.split()[0] for row in rows.splitlines()
                if len(row.split()) >= 4 and row.split()[1] == str(f.uid())
                and row.split()[3] == 'seat0']
    assert len(sessions) == 1
    lock()
    request = subprocess.run(['runuser', '-u', f.USER, '--', 'loginctl',
                              'unlock-session', sessions[0]], capture_output=True, text=True, timeout=15)
    time.sleep(2)
    stayed_locked = locked()
    screenshot('owner-logind-unlock')
    f.write(out / 'owner-logind-unlock.json', json.dumps({
        'uid': f.uid(), 'request_exit': request.returncode,
        'screen_locked_after_request': stayed_locked,
        'boundary': 'code already executing as owner of the existing graphical session; not PAM authentication'
    }, indent=2) + '\n', 0o644)
    if stayed_locked:
        success('owner-probe-correct-recovery')
    release = subprocess.check_output([driver, 'release'], text=True)
    assert 'release=1 ' in release, release

def suite(smoke=False):
    # logind marks the session active before the desktop owns its locker bus.
    deadline = time.monotonic() + 45
    while True:
        try:
            locked()
            break
        except subprocess.CalledProcessError:
            assert time.monotonic() < deadline, 'stock locker did not become ready'
            time.sleep(1)
    # A failed diagnostic run may leave the screen locked; recover only with both factors.
    if locked():
        success('initial-correct-recovery')
    # Existing production backend, no manual PAM publication.
    before = Path('/etc/pam.d/common-auth').read_bytes()
    seed_before = Path('/etc/security/fic-mfa/totp-' + f.USER).read_bytes()
    apply = subprocess.check_output([driver, 'apply'], text=True)
    assert 'apply=1 error=' in apply, apply
    assert before == Path('/etc/pam.d/common-auth').read_bytes(), 'reapply modified common-auth'
    assert seed_before == Path('/etc/security/fic-mfa/totp-' + f.USER).read_bytes()
    passed('reapply-idempotent')
    lock(); success('correct-password-otp')
    cases = ('wrong-otp',) if smoke else (
        'password-only', 'wrong-otp', 'wrong-password', 'missing-registration', 'component-error', 'cancel')
    for case in cases:
        if desktop.startswith('gnome') and case == 'missing-registration':
            # The in-process Google provider reads the seed before its OTP
            # prompt. Remove it before starting a new reauth transaction.
            credential = Path('/etc/security/fic-mfa/totp-' + f.USER)
            original = credential.read_bytes()
            try:
                credential.unlink()
                lock()
                primary(case)
                time.sleep(4)
                assert locked(), case + ' released screen'
                screenshot(case + '-denied')
            finally:
                f.write(credential, original.decode(), 0o600)
            passed(case, screen_locked=True)
            success(case + '-correct-retry')
            continue
        lock()
        if desktop.startswith('kde'):
            credential = Path('/etc/security/fic-mfa/totp-' + f.USER)
            original = credential.read_bytes()
            helper = Path('/usr/libexec/fic/fic-unlock-totp')
            try:
                if case == 'missing-registration': credential.unlink()
                if case == 'component-error': os.chmod(helper, 0o755)
                if case == 'cancel':
                    wake(); f.input_keys([1])
                else:
                    primary(case, wrong=case == 'wrong-password', wrong_code=case == 'wrong-otp',
                            password_only=case == 'password-only')
                time.sleep(4)
                assert locked(), case + ' released screen'
                screenshot(case + '-denied')
            finally:
                if case == 'missing-registration': f.write(credential, original.decode(), 0o600)
                os.chmod(helper, 0o4755)
            passed(case, screen_locked=True)
            time.sleep(3.1)
            success(case + '-correct-retry')
            continue
        primary(case, wrong=case == 'wrong-password')
        if case == 'wrong-password':
            time.sleep(2)
            assert locked()
            screenshot(case + '-denied')
        else:
            otp_prompt(case)
            if case in ('password-only', 'cancel'):
                assert locked()
                if case == 'cancel':
                    f.input_keys([1]); time.sleep(.5)
                screenshot(case + '-denied')
            else:
                credential = Path('/etc/security/fic-mfa/totp-' + f.USER)
                original = credential.read_bytes()
                helper = Path('/usr/libexec/fic/fic-unlock-totp')
                try:
                    if case == 'missing-registration':
                        credential.unlink()
                    if case == 'component-error' and desktop.startswith('gnome'):
                        pids = subprocess.check_output(['pgrep', '-f', '^gdm-session-worker \\[pam/gdm-password\\]$'], text=True).split()
                        assert len(pids) == 2, 'could not distinguish session and reauth workers'
                        os.kill(max(map(int, pids)), signal.SIGKILL)
                    else:
                        if case == 'component-error':
                            os.chmod(helper, 0o755)
                        otp(wrong=case == 'wrong-otp')
                    time.sleep(4)
                    assert locked(), case + ' released screen'
                    screenshot(case + '-denied')
                finally:
                    if case == 'missing-registration':
                        f.write(credential, original.decode(), 0o600)
                    os.chmod(helper, 0o4755)
        passed(case, screen_locked=True)
        time.sleep(3.1)
        success(case + '-correct-retry')
    lock(); success('repeat-lock-requires-both')
    release = subprocess.check_output([driver, 'release'], text=True)
    assert 'release=1 ' in release and 'error=\n' in release, release
    assert 'pam_fic_unlock_totp.so' not in Path('/etc/pam.d/common-auth').read_text()
    lock(); primary('disabled-password-only', mfa=False)
    wait_state(False)
    screenshot('disabled-password-only-unlocked')
    passed('disable-restores-password-only', prompts=1, screen_locked=False)
    print('GUI suite complete: ' + desktop, flush=True)

if __name__ == "__main__":
    if sys.argv[2:] == ['--owner-unlock-probe']:
        owner_unlock_probe()
    elif sys.argv[2:] == ['--correct-recovery']:
        success('diagnostic-correct-recovery')
    elif sys.argv[2:] == ['--disabled-recovery']:
        state = subprocess.check_output([driver, 'inspect'], text=True)
        assert 'inspect=ABSENT' in state, 'password-only recovery requires proven MFA absence'
        primary('disabled-idle-recovery', mfa=False)
        wait_state(False)
        screenshot('disabled-idle-recovery-unlocked')
    else:
        assert sys.argv[2:] in ([], ['--smoke'])
        suite(smoke=sys.argv[2:] == ['--smoke'])
