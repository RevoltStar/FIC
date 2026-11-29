#!/usr/bin/env python3
"""Disposable Docker IPC gate for static hardware vs generated udev policy.

Run after building fic-dick in a compatible builder with /src read-only and
/build writable: python3 /src/tests/integration/device-control/static_hardware_ipc_gate.py /build /src
The lifecycle file and udevadm are test fixtures, not package installation or
physical udev enforcement evidence.
"""
import json
import grp
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import time

build, repo = map(Path, sys.argv[1:])
root = Path('/opt/fic')
assert Path('/.dockerenv').exists() and os.getuid() == 0
helper_source = (repo / 'tests/integration/device-control/lib/common.sh').read_text().split("<<'PY'\n", 1)[1].split('\nPY\n', 1)[0]
helper = {'__name__': 'fic_dc_vm_helper'}
exec(compile(helper_source, 'device-control/lib/common.sh:helper', 'exec'), helper)
for path in (root, Path('/run/fic'), Path('/var/lib/fic-lifecycle')):
    path.mkdir(parents=True, exist_ok=True)
for name in ('bin', 'config', 'db', 'log', 'notify', 'share', 'image'):
    (root / name).mkdir(exist_ok=True)
shutil.copy2(build / 'fic-dick/fic-dick', root / 'bin/fic-dick')
for path in [*(repo / 'fic/src/resources/config').glob('*.conf'), *(build / 'fic/generated/scripts/config').glob('*.conf')]:
    shutil.copy2(path, root / 'config' / path.name)
# Disposable test admission fixture; this does not exercise package installation.
life = Path('/var/lib/fic-lifecycle')
life.chmod(0o700)
(life / 'status').write_text('INSTALLED\n')
(life / 'status').chmod(0o600)
subprocess.run(['groupadd', '-f', 'fic'], check=True)
fic_gid = grp.getgrnam('fic').gr_gid
for path in [root, *root.rglob('*')]:
    os.chown(path, 0, fic_gid)
    if path.is_dir(): path.chmod(0o2750)
    elif path.parent.name == 'config': path.chmod(0o640)
udevadm = Path('/usr/bin/udevadm')
udevadm.write_text('#!/bin/sh\nif [ "$1" = control ]; then exit 0; fi\nif [ "$1" = info ]; then exit 0; fi\nexit 1\n')
udevadm.chmod(0o755)
log = open(build / 'static-ipc-daemon.log', 'w')
proc = subprocess.Popen([str(root / 'bin/fic-dick'), '--daemon'], stdout=log, stderr=log)
sock = Path('/run/fic/fic-device.sock')
try:
    deadline = time.monotonic() + 30
    while not sock.exists():
        assert proc.poll() is None, (build / 'static-ipc-daemon.log').read_text()
        assert time.monotonic() < deadline, 'device daemon socket timeout'
        time.sleep(.1)
    def ipc(request):
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
            client.settimeout(15)
            client.connect(str(sock))
            request['api_version'] = 1
            client.send(json.dumps(request).encode())
            return helper['receive_response'](client)
    boot_id = ipc({'command': 'boot_id'})['boot_id']
    db_path = root / 'db/devices.db'
    rules_path = Path('/etc/udev/rules.d/99-fic-devices.rules')
    baseline = rules_path.read_bytes()
    with sqlite3.connect(db_path) as db:
        static_ids = {}
        for subsystem in ('cpu', 'board', 'memory'):
            parent = db.execute('SELECT id FROM devices WHERE subsystem=?', ('__' + subsystem + '__',)).fetchone()[0]
            static_ids[subsystem] = db.execute(
                'INSERT INTO devices(device_hash,devpath,subsystem,device_type,parent_id,control_level,control_explicit,ignore_hierarchy,boot_id) VALUES(?,?,?,?,?,?,0,1,?)',
                ('gate-' + subsystem, '/' + subsystem + '_list/gate-' + subsystem, subsystem, subsystem, parent, 'allowed', boot_id)).lastrowid
        parent = db.execute("SELECT id FROM devices WHERE subsystem='__udev__'").fetchone()[0]
        usb_id = db.execute("INSERT INTO devices(device_hash,devpath,subsystem,device_type,parent_id,control_level,control_explicit,boot_id) VALUES('gate-usb','/devices/gate-usb','usb','usb_device',?,'allowed',0,'old-boot')", (parent,)).lastrowid
    proof_path = Path('/run/fic/static-inventory.state')
    # Before ANY reliable static inventory exists, a blocked present CPU must
    # not produce an incident: its presence is not proven for this boot.
    result = ipc({'command':'device_update_control_level','device_id':static_ids['cpu'], 'control_level':'blocked','ignore_hierarchy':True})
    assert result['ok'], result
    assert result['static_device_incident']['reported'] is False, result
    result = ipc({'command':'device_update_control_level','device_id':static_ids['cpu'], 'control_level':'allowed','ignore_hierarchy':True})
    assert result['ok'], result
    unproven = ipc({'command':'device_check_permanent'})
    assert unproven['static_inventory_proven'] is False, unproven
    assert unproven['static_blocked'] == [], unproven

    # A completed reliable inventory publishes the per-boot proof.
    proof_path.write_text(json.dumps({
        'boot_id': boot_id, 'cpu': True, 'board': True, 'memory': True}) + '\n')
    proof_path.chmod(0o600)

    for subsystem, level in (('cpu','permanent'),('board','blocked'),('memory','ignored')):
        result = ipc({'command':'device_update_control_level','device_id':static_ids[subsystem], 'control_level':level,'ignore_hierarchy':True})
        assert result['ok'], result
        if level == 'blocked':
            # The rule is persisted and the present board is reported at once.
            # No main daemon socket exists in this fixture, so the delivery
            # itself is a recorded failure - not a rejected rule.
            incident = result.get('static_device_incident', {})
            assert incident.get('static_blocked'), result
            assert incident.get('static_incident_delivered') is False, result
        else:
            assert 'static_device_incident' not in result, result
        if rules_path.read_bytes() != baseline:
            import difflib
            print(''.join(difflib.unified_diff(baseline.decode().splitlines(True), rules_path.read_text().splitlines(True))), file=sys.stderr)
            raise AssertionError('static rule changed udev bytes')
        with sqlite3.connect(db_path) as db:
            desired, active = db.execute('SELECT desired_revision,active_revision FROM device_policy_state').fetchone()
            assert desired == active, (desired,active)
    # Relaxing and re-blocking the same static device must report a NEW
    # violation: the device daemon keeps no per-device "already reported" cache,
    # so a second established violation is never suppressed.
    result = ipc({'command':'device_update_control_level','device_id':static_ids['board'],'control_level':'allowed','ignore_hierarchy':True})
    assert result['ok'] and 'static_device_incident' not in result, result
    result = ipc({'command':'device_update_control_level','device_id':static_ids['board'],'control_level':'blocked','ignore_hierarchy':True})
    assert result['ok'], result
    reblocked = result.get('static_device_incident', {})
    assert [item['device_id'] for item in reblocked.get('static_blocked', [])] == [static_ids['board']], result
    assert reblocked.get('static_incident_delivered') is False, result
    result = ipc({'command':'device_check_permanent'})
    assert result.get('missing', []) == [], result
    assert result['static_inventory_proven'] is True, result
    assert [item['device_id'] for item in result['static_blocked']] == [static_ids['board']], result
    assert result['static_incident_delivered'] is False and result['ok'] is False, result
    # Losing the proof suspends every static check again: no violation and no
    # missing static device is derived from an unproven inventory.
    proof_path.unlink()
    suspended = ipc({'command':'device_check_permanent'})
    assert suspended['static_inventory_proven'] is False, suspended
    assert suspended['static_blocked'] == [] and suspended.get('missing', []) == [], suspended
    proof_path.write_text(json.dumps({
        'boot_id': boot_id, 'cpu': True, 'board': True, 'memory': True}) + '\n')
    proof_path.chmod(0o600)
    result = ipc({'command':'device_update_control_level','device_id':usb_id,'control_level':'blocked','ignore_hierarchy':False})
    assert result['ok'], result
    changed = rules_path.read_bytes()
    assert changed != baseline and b'/devices/gate-usb' in changed
    # A connected dynamic device can not be blocked: the change is rejected
    # before any persistent write, so rows, revisions and udev rules stay
    # untouched.
    with sqlite3.connect(db_path) as db:
        parent = db.execute("SELECT id FROM devices WHERE subsystem='__udev__'").fetchone()[0]
        connected_usb = db.execute(
            "INSERT INTO devices(device_hash,devpath,subsystem,device_type,parent_id,control_level,control_explicit,boot_id) "
            "VALUES('gate-usb-connected','/devices/gate-usb-connected','usb','usb_device',?,'allowed',0,?)",
            (parent, boot_id)).lastrowid
        before = db.execute('SELECT desired_revision,active_revision FROM device_policy_state').fetchone()
    rejected = ipc({'command':'device_update_control_level','device_id':connected_usb,'control_level':'blocked'})
    assert not rejected['ok'], rejected
    assert rejected['blocking_connected_devices'], rejected
    with sqlite3.connect(db_path) as db:
        stored = db.execute('SELECT control_level,control_explicit FROM devices WHERE id=?', (connected_usb,)).fetchone()
        after = db.execute('SELECT desired_revision,active_revision FROM device_policy_state').fetchone()
    assert stored == ('allowed', 0), stored
    assert after == before, (before, after)
    assert rules_path.read_bytes() == changed
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE devices SET boot_id='old-boot' WHERE id=?", (static_ids['cpu'],))
    result = ipc({'command':'device_check_permanent'})
    assert any(item['device_id'] == static_ids['cpu'] for item in result.get('missing', [])), result
    assert 'incident_requested_severity' in result, result

    # The pass result is explicit: a completed pass is never inferred from the
    # presence of a violation list, so a successful pass without violations is
    # processed exactly once. (A cadence assertion is not used here: without a
    # main daemon every detector delivery fails, and the existing incident retry
    # re-runs the check by design.)
    assert result.get('scan_completed') is True, result
    no_violation = ipc({'command':'device_check_permanent'})
    assert no_violation.get('scan_completed') is True, no_violation
    with sqlite3.connect(db_path) as db:
        # The forbidden, present static device and the missing permanent CPU are
        # journalled as real `incident` events (the journal schema accepts them).
        incidents = db.execute(
            "SELECT device_id, event_type FROM device_events WHERE event_type='incident'").fetchall()
        assert any(row[0] == static_ids['board'] for row in incidents), incidents
        assert any(row[0] == static_ids['cpu'] for row in incidents), incidents
        # No journal row may reference a synthetic device id.
        assert db.execute(
            "SELECT COUNT(*) FROM device_events WHERE event_type='incident' AND device_id<=0").fetchone()[0] == 0, (
            'no incident journal row may reference a synthetic device id')

    # A repeated static inventory run must reset the presence of the PREVIOUS
    # run before it collects: the blocked board inserted above carries the
    # current boot_id, and must not be read as present hardware of the new run.
    with sqlite3.connect(db_path) as db:
        assert db.execute('SELECT boot_id FROM devices WHERE id=?', (static_ids['board'],)).fetchone()[0] == boot_id
    inventory = subprocess.run([str(root / 'bin/fic-dick'), 'cpu_board_memory'],
                               capture_output=True, text=True, timeout=120)
    # The collectors run with placeholder records here (the command hash store is
    # absent in this fixture), so the published proof must be unproven; a
    # placeholder is never proof of presence or absence.
    published = json.loads(proof_path.read_text())
    assert published['boot_id'] == boot_id, published
    assert published['board'] is False and published['memory'] is False, published
    assert inventory.stdout or inventory.stderr, inventory
    after_inventory = ipc({'command':'device_check_permanent'})
    assert after_inventory.get('scan_completed') is True, after_inventory
    assert after_inventory['static_inventory_proven'] is False, after_inventory
    assert after_inventory['static_blocked'] == [], after_inventory
    with sqlite3.connect(db_path) as db:
        boot_after, control_after = db.execute(
            'SELECT boot_id, control_level FROM devices WHERE id=?', (static_ids['board'],)).fetchone()
    assert boot_after == '', (boot_after, 'a previous inventory record must not stay present')
    assert control_after == 'blocked', control_after

    print('PASS: static IPC updates, unchanged udev rules, later USB activation, missing permanent CPU scan, '
          'explicit pass result, incident journal, presence reset on re-inventory')
finally:
    proc.terminate()
    proc.wait(timeout=15)
    log.close()
