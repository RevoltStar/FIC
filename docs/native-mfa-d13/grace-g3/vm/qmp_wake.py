#!/usr/bin/python3
"""Read or wake only the dedicated Proxmox fixture through its QMP socket."""
import json
from pathlib import Path
import socket
import sys

configuration = Path('/etc/pve/qemu-server/101.conf').read_text().splitlines()
assert 'name: debian13m2' in configuration
assert any(line.startswith('net0: virtio=BC:24:11:1F:BA:C7,') for line in configuration)
assert sys.argv[1:] in ([], ['wake'], ['keyboard-wake'])
with socket.socket(socket.AF_UNIX) as connection:
    connection.settimeout(5)
    connection.connect('/var/run/qemu-server/101.qmp')
    stream = connection.makefile('rwb')

    def request(command, **arguments):
        stream.write((json.dumps({'execute':command,'id':command,'arguments':arguments})+'\n').encode())
        stream.flush()
        while True:
            result = json.loads(stream.readline())
            if result.get('id')==command:
                return result

    assert 'QMP' in json.loads(stream.readline())
    assert 'return' in request('qmp_capabilities')
    status = request('query-status')['return']
    result = {'vmid':101,'before':status}
    if sys.argv[1:] == ['wake']:
        # A QEMU pause and guest suspend are distinct states.
        assert status['status']=='suspended', 'guest suspend not proven through QMP'
        result['wake'] = request('system_wakeup')
        result['after'] = request('query-status')
        assert 'return' in result['wake']
    elif sys.argv[1:] == ['keyboard-wake']:
        # Linux s2idle may leave QEMU running. Try ordinary console input.
        assert status['status']=='running'
        result['wake'] = request('send-key',keys=[{'type':'qcode','data':'shift'}],**{'hold-time':100})
        assert 'return' in result['wake']
    print(json.dumps(result,indent=2))
