#!/usr/bin/python3
"""Run the two real guest suspend cases with out-of-band keyboard wake."""
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

guest = ['ssh','-F','/dev/null','-o','HostKeyAlias=192.168.1.196','-o','StrictHostKeyChecking=yes',
         '-o','BatchMode=yes','-S','/tmp/fic-g3-control','admsys@192.168.1.195']
hypervisor = ['ssh','-F','/dev/null','-o','StrictHostKeyChecking=yes','-o','BatchMode=yes',
              '-S','/tmp/fic-g3-hv','root@192.168.1.200']
vm = '/home/admsys/fic-g3'
wake_code = Path(__file__).with_name('qmp_wake.py').read_text()
output = Path(sys.argv[1])
output.mkdir(parents=True,exist_ok=True)
events = []

def call(args, *, check=True, data=None, timeout=5):
    return subprocess.run(args,capture_output=True,text=True,input=data,
                          timeout=timeout,check=check)

def note(**event):
    events.append({'host_monotonic_ns':time.monotonic_ns(),'host_realtime_ns':time.time_ns(),**event})
    (output/'suspend-observer.json').write_text(json.dumps(events,indent=2)+'\n')
    print(event,flush=True)

def qmp(mode=''):
    return json.loads(call(hypervisor+[f'python3 - {mode}'],data=wake_code).stdout)

def accessible():
    try:
        with socket.create_connection(('192.168.1.195',22),timeout=1):
            return True
    except OSError:
        return False

def evidence():
    data = call(guest+[f'cat {vm}/public/g3-suspend.json'],check=False,timeout=3)
    return json.loads(data.stdout) if data.returncode==0 else None

deadline = time.monotonic()+240
while True:
    state = call(guest+['systemctl is-active fic-g3-gdm-expiry fic-g3-ssh-factors'],check=False)
    if not any(line in ('active','activating') for line in state.stdout.splitlines()):
        break
    assert time.monotonic()<deadline,'prior G3 jobs still running'
    time.sleep(2)

note(event='before-start',qmp=qmp())
call(guest+[f'sudo -n mv {vm}/public/g3-suspend.json {vm}/public/g3-suspend-first.json && '
            f'sudo -n systemd-run --unit=fic-g3-suspend-observed --setenv=FIC_G3_PROTOCOL=wayland '
            f'/usr/bin/python3 {vm}/vm/suspend.py sddm'])
for index, expected in enumerate((15,70)):
    deadline = time.monotonic()+100
    while time.monotonic()<deadline:
        try:
            sample = evidence()
        except (subprocess.TimeoutExpired,json.JSONDecodeError):
            sample = None
        if sample and len(sample['cases'])>index:
            case = sample['cases'][index]
            assert case['rtc_alarm_seconds']==expected
            if case['status'] in ('RESUMED','PASS'):
                note(event='resumed-before-host-input',case=index+1)
                break
            if case['status']=='ARMED':
                armed = time.monotonic()
                note(event='armed',case=index+1,rtc_alarm_seconds=expected)
                while time.monotonic()<armed+8+expected+1:
                    time.sleep(.25)
                if not accessible():
                    status = qmp()
                    note(event='host-wake',case=index+1,qmp=qmp(
                         'wake' if status['before']['status']=='suspended' else 'keyboard-wake'))
                else:
                    note(event='rtc-or-guest-awake',case=index+1)
                break
        time.sleep(.4)
    else:
        raise RuntimeError(f'suspend case {index+1} did not arm')

deadline = time.monotonic()+65
while time.monotonic()<deadline:
    if accessible():
        status = call(guest+['systemctl show fic-g3-suspend-observed -p ActiveState -p Result'],timeout=5).stdout
        if 'ActiveState=active' not in status:
            data=evidence()
            if data:
                (output/'suspend-observed.json').write_text(json.dumps(data,indent=2)+'\n')
            note(event='terminal',status=status.strip())
            assert data and all(c['status']=='PASS' for c in data['cases'])
            assert len(data['cases'])==2 and data['logout_cleanup']
            sys.exit(0)
    time.sleep(1)
raise RuntimeError('suspend job not terminal after wake')
