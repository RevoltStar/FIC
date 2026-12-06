#!/usr/bin/env python3
"""Dedicated VM test infrastructure; never shipped in FIC packages."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess

assert os.geteuid() == 0
assert 'VERSION_ID="13"' in Path('/etc/os-release').read_text()
B = Path('/root/fic-g2e-baseline')
assert not (B / 'baseline.json').exists(), 'baseline already exists; do not overwrite it'
B.mkdir(mode=0o700, exist_ok=True)
os.chmod(B, 0o700)
paths = [Path(p) for p in (
    '/etc/pam.d', '/usr/share/pam-configs', '/var/lib/pam', '/etc/security/fic-mfa',
    '/etc/ssh', '/etc/nsswitch.conf', '/etc/lightdm', '/etc/sddm.conf.d', '/etc/gdm3',
    '/etc/X11/default-display-manager', '/opt/fic', '/usr/libexec/fic',
    '/run/fic-unlock-totp', '/run/fic-mfa-grace',
    '/usr/lib/tmpfiles.d/fic.conf', '/usr/lib/tmpfiles.d/fic-mfa-grace.conf')]
paths += [Path('/usr/lib/x86_64-linux-gnu/security') / name for name in (
    'pam_fic_mfa_session.so', 'pam_fic_unlock_totp.so', 'pam_fic_unlock_stage.so', 'pam_fic_access.so',
    'pam_fic_pwtxn.so', 'pam_fic_ssh_stage.so')]
present = [str(p) for p in paths if p.exists() or p.is_symlink()]
subprocess.run(['tar', '--acls', '--xattrs', '--numeric-owner', '-Pcpf', str(B / 'system.tar'), *present], check=True)
os.chmod(B / 'system.tar', 0o600)
manifest = {}
for root in paths:
    for p in ([root] + list(root.rglob('*')) if root.is_dir() else [root]):
        if p.is_file() and not p.is_symlink():
            info = p.stat()
            manifest[str(p)] = dict(sha256=hashlib.sha256(p.read_bytes()).hexdigest(),
                                    mode=stat.S_IMODE(info.st_mode), uid=info.st_uid, gid=info.st_gid)
units = {}
for unit in ('gdm.service', 'sddm.service', 'lightdm.service', 'fic.service'):
    p = subprocess.run(['systemctl', 'is-active', unit], text=True, capture_output=True)
    units[unit] = p.stdout.strip()
packages = subprocess.check_output(['dpkg-query', '-W', '-f=${binary:Package}\t${Version}\n'], text=True)
vendor = Path('/usr/lib/pam.d/kde')
vendor_hash = hashlib.sha256(vendor.read_bytes()).hexdigest() if vendor.exists() else None
baseline = dict(paths=[str(p) for p in paths], present=present, manifest=manifest,
                vendor_kde_hash=vendor_hash, units=units, users=[p.pw_name for p in pwd.getpwall()], packages=packages)
(B / 'baseline.json').write_text(json.dumps(baseline, indent=2) + '\n')
os.chmod(B / 'baseline.json', 0o600)
# Recovery executable is copied from the uploaded reviewed test infrastructure.
shutil.copyfile(Path(__file__).with_name('restore_vm.py'), B / 'restore_vm.py')
os.chmod(B / 'restore_vm.py', 0o700)
unit_dir = Path('/etc/systemd/system')
(unit_dir / 'fic-g2e-recovery.service').write_text('[Unit]\nDescription=FIC G2 dedicated VM emergency PAM recovery\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 /root/fic-g2e-baseline/restore_vm.py --emergency\n')
(unit_dir / 'fic-g2e-recovery.timer').write_text('[Unit]\nDescription=FIC G2 dedicated VM recovery deadline\n[Timer]\nOnActiveSec=60min\nAccuracySec=1s\nUnit=fic-g2e-recovery.service\n')
(unit_dir / 'fic-g2e-boot-recovery.service').write_text('[Unit]\nDescription=FIC G2 dedicated VM boot PAM recovery\nDefaultDependencies=no\nAfter=local-fs.target\nBefore=display-manager.service fic.service\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 /root/fic-g2e-baseline/restore_vm.py --emergency\n[Install]\nWantedBy=multi-user.target\n')
subprocess.run(['systemctl', 'daemon-reload'], check=True)
subprocess.run(['systemctl', 'enable', 'fic-g2e-boot-recovery.service'], check=True)
subprocess.run(['systemctl', 'start', 'fic-g2e-recovery.timer'], check=True)
# Public evidence deliberately does not export private manifest/seed hashes.
print(json.dumps(dict(baseline_files=len(manifest), units=units, recovery_armed=True,
                      baseline_archive_private=str(B / 'system.tar'))))
