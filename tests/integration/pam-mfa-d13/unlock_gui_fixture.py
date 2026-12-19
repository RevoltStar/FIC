#!/usr/bin/python3
"""Guarded real-DE fixture for an explicitly disposable Debian 13 VM.

Never run on a workstation. Credentials stay root-only on the VM.
"""
import base64
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import pwd
import platform
import re
import struct
import subprocess
import sys
import time

assert os.geteuid() == 0
assert os.environ.get('FIC_UNLOCK_DISPOSABLE_VM') == '1', 'explicit disposable VM acknowledgement required'
assert subprocess.run(['systemd-detect-virt', '--vm'], stdout=subprocess.DEVNULL).returncode == 0
release = platform.freedesktop_os_release()
assert release.get('ID') == 'debian' and release.get('VERSION_ID') == '13'
STORE = Path('/root/fic-unlock-fixture.json')
SRC = Path(os.environ.get('FIC_UNLOCK_SOURCE', str(Path(__file__).resolve().parents[3])))
BUILD = Path(os.environ.get('FIC_UNLOCK_BUILD', str(SRC / 'build-check')))
EVIDENCE = Path(os.environ.get('FIC_UNLOCK_EVIDENCE', str(SRC / 'build-unlock-gui')))
EVIDENCE.mkdir(parents=True, exist_ok=True)

def uid():
    return pwd.getpwnam(USER).pw_uid
USER = 'ficunlock'

def run(*args, **kw):
    return subprocess.run(args, check=True, **kw)

def write(path, text, mode):
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    os.fchmod(fd, mode)
    with os.fdopen(fd, 'w') as stream:
        stream.write(text)

def input_keys(keys):
    fd = os.open('/dev/uinput', os.O_WRONLY | os.O_NONBLOCK)
    try:
        fcntl.ioctl(fd, 0x40045564, 1)  # UI_SET_EVBIT EV_KEY
        for key in range(1, 256):
            fcntl.ioctl(fd, 0x40045565, key)
        os.write(fd, struct.pack('80sHHHHI', b'FIC disposable GUI fixture', 3, 1, 1, 1, 0) + bytes(1024))
        fcntl.ioctl(fd, 0x5501)  # UI_DEV_CREATE
        time.sleep(1)
        def emit(key, value):
            os.write(fd, struct.pack('llHHi', 0, 0, 1, key, value))
            os.write(fd, struct.pack('llHHi', 0, 0, 0, 0, 0))
        for key in keys:
            chord = key if isinstance(key, tuple) else (key,)
            for code in chord:
                emit(code, 1)
            time.sleep(.025)
            for code in reversed(chord):
                emit(code, 0)
            time.sleep(.025)
        time.sleep(.25)
    finally:
        fcntl.ioctl(fd, 0x5502)
        os.close(fd)

def type_text(text):
    mapping = dict(zip('1234567890', range(2, 12)))
    mapping.update(zip('qwertyuiop', range(16, 26)))
    mapping.update(zip('asdfghjkl', range(30, 39)))
    mapping.update(zip('zxcvbnm', range(44, 51)))
    mapping.update({key.upper(): (42,code) for key,code in tuple(mapping.items()) if key.isalpha()})
    mapping['@'] = (42, 3)
    mapping['-'] = 12
    mapping['_'] = (42, 12)
    input_keys([mapping[c] for c in text])

def x11_environment():
    import shlex
    lines = subprocess.check_output(['ps', '-C', 'Xorg', '-o', 'args='], text=True).splitlines()
    args = shlex.split(lines[0])
    os.environ['XAUTHORITY'] = args[args.index('-auth') + 1]
    os.environ['DISPLAY'] = ':0'

def otp_value(fixture):
    msg = struct.pack('>Q', int(time.time()) // 30)
    digest = hmac.new(base64.b32decode(fixture['seed']), msg, hashlib.sha1).digest()
    return (struct.unpack('>I', digest[digest[-1] & 15:(digest[-1] & 15) + 4])[0] & 0x7fffffff) % 1000000

def main():
    command = sys.argv[1]
    if command == 'setup':
        assert not STORE.exists()
        backup = Path('/root/fic-unlock-original-nsswitch.conf')
        assert not backup.exists()
        package = subprocess.run(['dpkg-query', '-W', '-f=${Status}', 'fic'],
                                 capture_output=True, text=True)
        assert package.stdout.strip() != 'install ok installed', 'use a clean VM, not an installed FIC system'
        try:
            pwd.getpwnam(USER)
        except KeyError:
            pass
        else:
            raise AssertionError('refusing to overwrite an existing account')
        fixture = {'password': secrets.token_hex(12),
                   'seed': base64.b32encode(secrets.token_bytes(20)).decode()}
        write(STORE, json.dumps(fixture), 0o600)
        run('useradd', '-m', '-s', '/bin/bash', USER)
        run('chpasswd', input=f'{USER}:{fixture["password"]}\n', text=True)
        # Installing libpam-sss can automatically select SSSD in PAM/NSS.
        # This GUI fixture deliberately owns a local files-only baseline;
        # real SSSD is exercised by the separate native package harness.
        nss = Path('/etc/nsswitch.conf').read_text()
        write(backup, nss, 0o600)
        for database in ('passwd', 'shadow'):
            nss, count = re.subn(r'^' + database + r'\s*:.*$', database + ': files', nss, flags=re.M)
            assert count == 1
        write('/etc/nsswitch.conf', nss, 0o644)
        run('pam-auth-update', '--disable', 'sss', '--force',
            env={**os.environ, 'DEBIAN_FRONTEND': 'noninteractive'}, capture_output=True)
        run(str(BUILD / 'tests/fic_system_mfa_core_driver'), 'install',
            str(SRC / 'packaging/deb'), 'none', USER,
            input=fixture['seed'] + '\n', text=True, capture_output=True)
        print('fixture provisioned; secrets retained root-only')
    elif command == 'neutral':
        driver = str(BUILD / 'tests/fic_system_mfa_core_driver')
        state = subprocess.check_output([driver, 'inspect'], text=True)
        if 'inspect=PRESENT' in state:
            released = subprocess.check_output([driver, 'release'], text=True)
            assert 'release=1 ' in released, released
        else:
            assert 'inspect=ABSENT' in state, state
        fixture = json.loads(STORE.read_text())
        run(driver, 'install', str(SRC / 'packaging/deb'), 'none', USER,
            input=fixture['seed'] + '\n', text=True, capture_output=True)
        state = subprocess.check_output([driver, 'inspect'], text=True)
        assert 'inspect=ABSENT' in state, state
        print('MFA absent; fixture faillock slots neutral')
    elif command.startswith('type-'):
        fixture = json.loads(STORE.read_text())
        if command == 'type-user':
            type_text(USER)
        elif command == 'type-password':
            type_text(fixture['password'])
        elif command == 'type-combined':
            type_text(fixture['password'] + f'{otp_value(fixture):06}')
        elif command == 'type-wrong-password':
            type_text('invalidpassword')
        elif command in ('type-otp', 'type-wrong-otp'):
            otp = otp_value(fixture)
            if command == 'type-wrong-otp':
                otp = (otp + 17) % 1000000
            type_text(f'{otp:06}')
        else:
            raise ValueError(command)
        print(command + ': submitted through virtual keyboard')
    elif command == 'key':
        input_keys([{'enter': 28, 'esc': 1, 'tab': 15, 'space': 57, 'up': 103, 'down': 108}[sys.argv[2]]])
    elif command == 'screenshot':
        from PIL import ImageGrab
        x11_environment()
        ImageGrab.grab(xdisplay=':0').save('/tmp/fic-unlock-screen.png')
        os.chmod('/tmp/fic-unlock-screen.png', 0o644)
        print('screenshot captured')
    elif command == 'click':
        x11_environment()
        run('xdotool', 'mousemove', sys.argv[2], sys.argv[3], 'click', '1')
    elif command == 'clear':
        x11_environment()
        run('xdotool', 'key', 'ctrl+a', 'BackSpace')
    elif command == 'session':
        session = sys.argv[2]
        assert session in ('xfce', 'plasmax11', 'plasma', 'gnome', 'gnome-xorg')
        for service in ('gdm', 'sddm'):
            subprocess.run(['systemctl', 'stop', service], check=False)
        subprocess.run(['loginctl', 'terminate-user', USER], check=False)
        deadline = time.monotonic() + 30
        while subprocess.run(['systemctl', 'is-active', '--quiet', f'user@{uid()}.service']).returncode == 0:
            assert time.monotonic() < deadline, 'previous user manager did not stop'
            time.sleep(.25)
        Path('/var/lib/AccountsService/users').mkdir(parents=True, exist_ok=True)
        write('/var/lib/AccountsService/users/' + USER,
              '[User]\nSession=' + session + '\nXSession=' + session + '\nSystemAccount=false\n', 0o600)
        if session.startswith('gnome'):
            run('busctl', 'call', 'org.freedesktop.Accounts',
                f'/org/freedesktop/Accounts/User{uid()}', 'org.freedesktop.Accounts.User',
                'SetSessionType', 's', 'x11' if session == 'gnome-xorg' else 'wayland')
            run('systemctl', 'start', 'gdm')
        else:
            Path('/var/lib/sddm').mkdir(exist_ok=True)
            kind = 'wayland-sessions' if session == 'plasma' else 'xsessions'
            write('/var/lib/sddm/state.conf', '[Last]\nSession=/usr/share/' + kind + '/' + session + '.desktop\nUser=' + USER + '\n', 0o644)
            run('systemctl', 'start', 'sddm')
        print('started stock display manager for ' + session)
    elif command == 'helper-tests':
        fixture = json.loads(STORE.read_text())
        helper = '/usr/libexec/fic/fic-unlock-totp'
        credential_path = Path('/etc/security/fic-mfa/totp-' + USER)
        service_path = Path('/opt/fic/share/unlock-pam/fic-unlock-totp')
        result = {}
        def check(label, expected, raw=None, user=USER, args=()):
            if raw is None:
                raw = f'{otp_value(fixture):06}\n'.encode()
            call = subprocess.run(['runuser', '-u', user, '--', helper, *args], input=raw,
                                  capture_output=True, timeout=15)
            assert call.returncode == expected and not call.stdout and not call.stderr, label
            result[label] = 'PASS'
        check('correct-otp', 0)
        check('immediate-retry-rate-limited', 1)
        time.sleep(3.1)
        check('wrong-otp', 1, raw=f'{(otp_value(fixture)+17)%1000000:06}\n'.encode())
        time.sleep(3.1)
        check('correct-retry-after-failure', 0)
        check('caller-cannot-select-other-username', 1, args=('root',))
        check('different-uid-cannot-use-enrolled-otp', 1, user='nobody')
        for label, raw in [('short', b'123\n'), ('oversized', b'123456789\n'),
                           ('embedded-nul', b'123\x00456\n'), ('no-terminator', b'123456'),
                           ('traversal-request', b'../root\n')]:
            check(label, 1, raw=raw)
        read = subprocess.run(['runuser', '-u', USER, '--', 'test', '-r', str(credential_path)])
        assert read.returncode == 1
        result['client-cannot-read-seed'] = 'PASS'
        original = credential_path.read_bytes()
        try:
            credential_path.unlink()
            check('missing-registration', 1)
            write(credential_path, 'invalid\n', 0o600)
            time.sleep(3.1)
            check('corrupt-registration', 1)
        finally:
            write(credential_path, original.decode(), 0o600)
        original = credential_path.read_text()
        original_gid = credential_path.stat().st_gid
        try:
            for label, body in [('missing-totp-marker', fixture['seed'] + '\n'),
                                ('hotp-registration', fixture['seed'] + '\n\" HOTP_COUNTER 0\n'),
                                ('scratch-code-registration', original + '12345678\n')]:
                write(credential_path, body, 0o600)
                check(label, 1)
            write(credential_path, original, 0o600)
            os.chown(credential_path, 0, 65534)
            time.sleep(3.1)
            check('root-owned-private-registration-retains-group', 0)
        finally:
            write(credential_path, original, 0o600)
            os.chown(credential_path, 0, original_gid)
        original = service_path.read_text()
        try:
            write(service_path, 'auth sufficient pam_permit.so\n', 0o644)
            check('altered-fixed-service-no-fallback', 1)
        finally:
            write(service_path, original, 0o644)
        try:
            os.chmod(helper, 0o755)
            check('missing-privilege', 1)
        finally:
            os.chmod(helper, 0o4755)
        time.sleep(3.1)
        check('resources-restored-success', 0)
        write(EVIDENCE / 'helper-result.json', json.dumps(result, indent=2) + '\n', 0o644)
        print(json.dumps(result, indent=2))
    else:
        raise ValueError(command)

if __name__ == "__main__":
    main()
