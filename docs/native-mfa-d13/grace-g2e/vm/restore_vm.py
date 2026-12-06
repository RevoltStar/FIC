#!/usr/bin/env python3
"""Bounded restoration of the dedicated VM baseline; not a policy rollback engine.

Normal cleanup must first use actual backend release and package uninstall.
Emergency mode restores PAM access and stops test writers without removing ELF
payload needed for a later ordinary package cleanup. The private baseline never
leaves this VM.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

assert os.geteuid() == 0
B = Path('/root/fic-g2e-baseline')
baseline = json.loads((B / 'baseline.json').read_text())
emergency = '--emergency' in sys.argv
vendor = Path('/usr/lib/pam.d/kde')
assert (hashlib.sha256(vendor.read_bytes()).hexdigest() if vendor.exists() else None) == baseline['vendor_kde_hash'], 'vendor KDE changed; restoration must not mask this'

for unit in ('fic.service', 'sddm.service', 'lightdm.service', 'gdm.service'):
    subprocess.run(['systemctl', 'stop', unit], capture_output=True)
subprocess.run(['loginctl', 'terminate-user', 'ficg2e'], capture_output=True)
# Remove only the typed created KDE override introduced by this test operation.
kde = Path('/etc/pam.d/kde')
if str(kde) not in baseline['manifest'] and kde.exists():
    text = kde.read_text()
    assert text.startswith('# FIC unlock system=') and '\n# origin=vendor\n' in text, 'foreign KDE file; refusing removal'
    kde.unlink()
if emergency:
    selected = [p for p in baseline['present'] if p.startswith(('/etc/', '/usr/share/pam-configs', '/var/lib/pam'))]
else:
    selected = baseline['present']
# Directories in this dedicated baseline are restored exactly, after writers
# stop. Production owner release / package removal is not replaced by this step.
for raw in selected:
    p = Path(raw)
    if p.is_dir() and not p.is_symlink():
        shutil.rmtree(p)
    elif p.exists() or p.is_symlink():
        p.unlink()
subprocess.run(['tar', '--acls', '--xattrs', '--numeric-owner', '-Pxpf', str(B / 'system.tar'), *selected], check=True)
if not emergency:
    for raw in baseline['paths']:
        if raw not in baseline['present']:
            p = Path(raw)
            if p.is_dir() and not p.is_symlink():
                shutil.rmtree(p)
            elif p.exists() or p.is_symlink():
                p.unlink()
    subprocess.run(['systemctl', 'disable', '--now', 'fic-g2e-recovery.timer', 'fic-g2e-boot-recovery.service'], capture_output=True)
    for name in ('fic-g2e-recovery.timer', 'fic-g2e-recovery.service', 'fic-g2e-boot-recovery.service'):
        (Path('/etc/systemd/system') / name).unlink(missing_ok=True)
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    for unit, state in baseline['units'].items():
        if state == 'active':
            subprocess.run(['systemctl', 'start', unit], check=True)
    # Dedicated account and selector state are test UI infrastructure, not policy resources.
    if 'ficg2e' not in baseline['users']:
        subprocess.run(['userdel', '--remove', 'ficg2e'], capture_output=True)
        Path('/var/lib/AccountsService/users/ficg2e').unlink(missing_ok=True)
    if (B / 'sddm-state.captured').exists():
        target = Path('/var/lib/sddm/state.conf')
        if (B / 'sddm-state.original').exists():
            target.write_bytes((B / 'sddm-state.original').read_bytes())
        else:
            target.unlink(missing_ok=True)
    for name in ('fixture.json', 'desktop'):
        (B / name).unlink(missing_ok=True)
    # This directory existed empty before the fixture; only its two known test files were added.
    for name in ('journal.json', 'journal.json.initialized'):
        (Path('/var/lib/fic-mfa-native') / name).unlink(missing_ok=True)
    mismatches = []
    for raw, expected in baseline['manifest'].items():
        p = Path(raw)
        if not p.is_file():
            mismatches.append(raw)
            continue
        info = p.stat()
        actual = dict(sha256=hashlib.sha256(p.read_bytes()).hexdigest(),
                      mode=stat.S_IMODE(info.st_mode), uid=info.st_uid, gid=info.st_gid)
        if actual != expected:
            mismatches.append(raw)
    result = dict(baseline_files=len(baseline['manifest']), mismatch=mismatches,
                  recovery_disarmed=True, emergency=False)
    (B / 'cleanup-public.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))
    assert not mismatches
else:
    (B / 'emergency-restored').write_text('PAM recovery performed\n')
    print('Emergency baseline PAM restored; normal package cleanup still required')
