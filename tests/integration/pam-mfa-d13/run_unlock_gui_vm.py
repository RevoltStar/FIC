#!/usr/bin/python3
"""Start a stock desktop and run the real locker gate on an acknowledged VM."""
import json
from pathlib import Path
import subprocess
import sys
import time

import unlock_gui_fixture as f

name = sys.argv[1]
assert sys.argv[2:] in ([], ['--smoke'])
sessions = {'kde-x11': 'plasmax11', 'kde-wayland': 'plasma', 'xfce': 'xfce',
            'gnome-wayland': 'gnome', 'gnome-x11': 'gnome-xorg'}
assert name in sessions
root = Path(__file__).resolve().parent
driver = str(f.BUILD / 'tests/fic_system_mfa_core_driver')
state = subprocess.check_output([driver, 'inspect'], text=True)
if 'inspect=PRESENT' in state:
    release = subprocess.check_output([driver, 'release'], text=True)
    assert 'release=1 ' in release, release
else:
    assert 'inspect=ABSENT' in state, state
# These are test payload installs, not a package-manager E2E claim.
f.run('install', '-d', '-m', '0755', '/usr/libexec/fic', '/opt/fic/share/unlock-pam')
f.run('install', '-m', '4755', str(f.BUILD / 'fic/fic-unlock-totp'), '/usr/libexec/fic/fic-unlock-totp')
f.run('install', '-m', '0644', str(f.BUILD / 'fic/pam_fic_unlock_totp.so'),
      '/usr/lib/x86_64-linux-gnu/security/pam_fic_unlock_totp.so')
f.run('install', '-m', '0644', str(f.SRC / 'fic/src/resources/pam/fic-unlock-totp'),
      '/opt/fic/share/unlock-pam/fic-unlock-totp')
for profile in ('fic-mfa-before', 'fic-mfa-after'):
    f.run('install', '-m', '0644', str(f.SRC / 'packaging/deb/pam-configs' / profile),
          '/usr/share/pam-configs/' + profile)
# The ordinary GUI suite explicitly exercises absence of faillock. Each
# strategy is installed separately by unlock_faillock_vm.py after DISABLE.
f.run(driver, 'install', str(f.SRC / 'packaging/deb'), 'none', f.USER,
      input=json.loads(f.STORE.read_text())['seed'] + '\n', text=True, capture_output=True)
f.run('python3', str(root / 'unlock_gui_fixture.py'), 'session', sessions[name])
time.sleep(5)
if name.startswith('gnome'):
    # Confirm the selected account before putting any fixture credential into UI.
    from PIL import Image
    for _ in range(3):
        f.input_keys([108]); f.input_keys([28]); time.sleep(.5)
        target = f.EVIDENCE / 'greeter-account.png'
        subprocess.run(['ffmpeg', '-nostdin', '-y', '-v', 'error', '-f', 'kmsgrab', '-i', '-',
                        '-frames:v', '1', '-vf', 'hwdownload,format=bgr0', str(target)],
                       check=True, capture_output=True, timeout=15)
        im = Image.open(target)
        w, h = im.size
        im.crop((w//4, h//4, 3*w//4, h-60)).resize((w, 2*(h-h//4-60))).save(target)
        text = subprocess.check_output(['tesseract', str(target), 'stdout', '-l', 'eng', '--psm', '6'],
                                       stderr=subprocess.DEVNULL, text=True,
                                       env={**f.os.environ, 'OMP_THREAD_LIMIT': '1'}).lower()
        if f.USER in text and 'admsys' not in text:
            break
        f.input_keys([1])
    else:
        raise AssertionError('GDM fixture account selection not proven')
f.type_text(json.loads(f.STORE.read_text())['password'])
f.input_keys([28])
expected = 'wayland' if name.endswith('wayland') else 'x11'
deadline = time.monotonic() + 30
while True:
    sessions_text = subprocess.check_output(['loginctl', 'list-sessions', '--no-legend'], text=True)
    matched = []
    for row in sessions_text.splitlines():
        parts = row.split()
        if len(parts) < 4 or parts[1] != str(f.uid()) or parts[3] != 'seat0':
            continue
        actual = subprocess.check_output(['loginctl', 'show-session', parts[0], '-p', 'Type', '--value'], text=True).strip()
        active = subprocess.check_output(['loginctl', 'show-session', parts[0], '-p', 'Active', '--value'], text=True).strip()
        if actual == expected and active == 'yes':
            matched.append(parts[0])
    if len(matched) == 1:
        break
    assert time.monotonic() < deadline, 'real fixture session did not become active'
    time.sleep(.5)
f.write(f.EVIDENCE / (name + '-session.json'), json.dumps({
    'desktop': name, 'session_id': matched[0], 'uid': f.uid(),
    'type': expected, 'seat': 'seat0', 'active': True}, indent=2) + '\n', 0o644)
apply = subprocess.check_output([driver, 'apply'], text=True)
assert 'apply=1 error=' in apply, apply
f.run('python3', str(root / 'unlock_gui_native.py'), name, *sys.argv[2:])
