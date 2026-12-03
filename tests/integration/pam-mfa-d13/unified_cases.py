"""Joint production MFA gate; called only by the guarded Debian13 package runner.
Secrets and responses stay in the disposable container work dir, never evidence.
"""
import json
import os
import secrets
import subprocess
from pathlib import Path


def exercise_unified(run, user, password, otp, wrong_otp, authenticate):
    out = Path('/var/tmp/fic-package-results')
    work = Path('/run/fic-openssh-work')
    driver = '/usr/local/bin/fic-openssh-driver'
    cli = '/opt/fic/bin/fic-cli'
    main = Path('/etc/ssh/sshd_config')
    original_ssh = main.read_bytes()
    stock_sss = Path('/usr/share/pam-configs/sss').read_bytes()
    main.write_bytes(b'PasswordAuthentication yes\nHostKey /etc/ssh/ssh_host_ed25519_key\n' + original_ssh)
    Path('/etc/default/ssh').write_text('SSHD_OPTS=\n')
    run('systemctl', 'enable', '--now', 'ssh.service')
    for name in ('enable_authentication_lockout', 'deny_empty_password_login'):
        run(cli, 'policy', 'enable', 'IDENTITY_ACCESS', name)
        run(cli, 'policy', 'apply', 'IDENTITY_ACCESS', name)
    # The hidden policy must not become reachable through the product CLI.
    run(cli, 'policy', 'enable', 'NET', 'ssh_mfa_required', expected=False)
    run(cli, 'policy', 'enable', 'IDENTITY_ACCESS', 'mfa_required', expected=False)
    assert 'ssh_mfa_required.status' not in Path('/opt/fic/config/NET.conf').read_text()
    seed = secrets.token_hex(4)
    evidence = []
    def invoke(action, expected=True, fault=""):
        run('systemctl', 'stop', 'fic.service')
        request = work / 'unified-request.json'
        request.write_text(json.dumps({"paths":[], "fault":fault}))
        result = run(driver, 'unified-mfa-' + action, str(request))
        data = json.loads(result.stdout)
        assert data.get('success') is expected, data
        assert 'harness_error' not in data, data
        evidence.append({'action': action, 'fault':fault, 'result': data})
        run('systemctl', 'start', 'fic.service')
        return data

    # Actual publickey signature, actual controlled ssh.service and dedicated PAM.
    key = work / ('unified-key-' + seed)
    run('ssh-keygen', '-t', 'ed25519', '-N', '', '-q', '-f', str(key))
    import pwd
    entry = pwd.getpwnam(user)
    home = Path(entry.pw_dir)
    home.mkdir(exist_ok=True)
    os.chown(home, entry.pw_uid, entry.pw_gid)
    sshdir = home / '.ssh'
    sshdir.mkdir(mode=0o700, exist_ok=True)
    os.chown(sshdir, entry.pw_uid, entry.pw_gid)
    authorized = sshdir / 'authorized_keys'
    authorized.write_bytes(key.with_suffix('.pub').read_bytes())
    authorized.chmod(0o600)
    os.chown(authorized, entry.pw_uid, entry.pw_gid)
    ask = Path('/var/tmp/fic-unified-askpass')
    ask.write_text('''#!/bin/sh
case "$1" in
 *'Verification code:'*) echo otp >> "$FIC_REPLY_DIR/prompts"; cat "$FIC_REPLY_DIR/otp" ;;
 *'assword:'*) echo password >> "$FIC_REPLY_DIR/prompts"; cat "$FIC_REPLY_DIR/password" ;;
 *) echo unknown >> "$FIC_REPLY_DIR/prompts"; exit 1 ;;
esac
''')
    ask.chmod(0o700)
    environment = dict(os.environ, DISPLAY='none', SSH_ASKPASS_REQUIRE='force',
                       SSH_ASKPASS=str(ask), FIC_REPLY_DIR=str(work), LC_ALL='C')
    attempt = 2
    def login(method, success, key_auth=False, bad_otp=False, expected_prompts=None, bad_password=False):
        nonlocal attempt
        (work/'otp').write_text((wrong_otp() if bad_otp else otp())+'\n')
        (work/'password').write_text(('invalid-native-password' if bad_password else password)+'\n')
        (work/'prompts').write_text('')
        attempt += 1
        command = ['ssh', '-b', f'127.0.0.{attempt}', '-o', 'StrictHostKeyChecking=no',
                   '-o', 'UserKnownHostsFile=/dev/null', '-o', 'LogLevel=ERROR',
                   '-o', 'NumberOfPasswordPrompts=1', '-o', f'PreferredAuthentications={method}']
        if key_auth:
            command += ['-o', 'IdentitiesOnly=yes', '-i', str(key)]
        completed = subprocess.run(command+['-l', user, '127.0.0.1', 'printf UNIFIED_MFA_OK'],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, env=environment, timeout=30)
        assert (completed.returncode==0 and completed.stdout=='UNIFIED_MFA_OK') is success, (method, completed.returncode, completed.stderr)
        prompts = (work/'prompts').read_text().splitlines()
        if expected_prompts is not None:
            assert prompts == expected_prompts, (method, prompts)
        evidence.append({'ssh': method, 'accepted': success, 'prompts': prompts})

    try:
        # Failure before SSH publication: an unowned slot must not be adopted.
        slot = Path('/etc/pam.d/fic-mfa-ssh-auth')
        slot.write_text('auth required pam_deny.so\n')
        try:
            failed = invoke('enable', False)
            assert not any(row['active'] for row in failed['owners'])
        finally:
            slot.unlink()
        invoke('apply',False,'ssh')
        partial = invoke('apply',False,'pam')
        assert sum(row['active'] for row in partial['owners'])==1
        partial = invoke('apply',False,'final-ssh')
        assert sum(row['active'] for row in partial['owners'])==2
        enabled = invoke('apply')
        assert sum(row['active'] for row in enabled['owners']) == 2
        for context in ('', 'user=root,host=localhost,addr=127.0.0.1',
                        'user=fic-mfa-probe,host=localhost,addr=::1'):
            args = ['/usr/sbin/sshd','-T'] + (['-C',context] if context else [])
            effective = run(*args).stdout
            assert 'pamservicename fic-sshd-mfa' in effective
            assert 'authenticationmethods publickey,keyboard-interactive:pam password,keyboard-interactive:pam' in effective
        run('/usr/sbin/sshd','-t')
        login('password,keyboard-interactive', True, expected_prompts=['password','otp'])
        login('publickey,keyboard-interactive', True, key_auth=True, expected_prompts=['otp'])
        login('password', False)
        login('publickey', False, key_auth=True)
        login('publickey,keyboard-interactive', False, key_auth=True, bad_otp=True)
        run('faillock','--user',user,'--reset')
        login('password,keyboard-interactive',False,bad_password=True)
        failed_tally=run('faillock','--user',user).stdout
        assert failed_tally.count(' RHOST ')+failed_tally.count(' TTY ')+failed_tally.count(' SVC ')>=1, failed_tally
        login('publickey,keyboard-interactive',False,key_auth=True,bad_otp=True)
        assert run('faillock','--user',user).stdout==failed_tally
        login('publickey,keyboard-interactive',True,key_auth=True,expected_prompts=['otp'])
        authenticate('unified local PAM', user, password, otp(), True)
        # Real ordinary policy path must preserve the active MFA obligation.
        run(cli,'policy','set','NET','ssh_root_login','no')
        run(cli,'policy','enable','NET','ssh_root_login')
        run(cli,'policy','apply','NET','ssh_root_login')
        assert 'ssh_root_login' in main.read_text()
        login('publickey,keyboard-interactive',True,key_auth=True,expected_prompts=['otp'])
        active = Path('/etc/pam.d/common-auth').read_bytes()
        selected = Path('/var/lib/pam/auth').read_bytes()
        reapplied = invoke('apply')
        assert reapplied['owners'] == enabled['owners']
        assert Path('/etc/pam.d/common-auth').read_bytes()==active
        assert Path('/var/lib/pam/auth').read_bytes()==selected
        # New closure after common-auth change: harmless external comment,
        # real adapter must re-capture it, with no second OTP in the session.
        Path('/etc/pam.d/common-auth').write_bytes(active+b'\n# unified native generation change\n')
        invoke('apply')
        login('publickey,keyboard-interactive', True, key_auth=True, expected_prompts=['otp'])
        Path('/etc/pam.d/common-auth').write_bytes(active)
        # Tampered dedicated body refuses disable in PREPARE: desired ENABLE
        # remains and neither backend is physically detached.
        body = slot.read_bytes()
        slot.write_bytes(body+b'auth sufficient pam_permit.so\n')
        try:
            failed = invoke('disable',False)
            assert not failed['saved'] and not failed['applied']
            assert 'mfa_required.status=ENABLE' in Path('/opt/fic/config/IDENTITY_ACCESS.conf').read_text()
            assert Path('/etc/pam.d/common-auth').read_bytes()==active
        finally:
            slot.write_bytes(body)
        # The generic config editor ignores inline-commented declarations.
        # Never publish a duplicate status when the authoritative reader and
        # editor disagree; refuse before save and keep both owners.
        authority = Path('/opt/fic/config/IDENTITY_ACCESS.conf')
        configured = authority.read_bytes()
        authority.write_bytes(configured.replace(b'mfa_required.status=ENABLE',
                                                b'mfa_required.status=ENABLE # native save-plan mismatch'))
        try:
            commented = authority.read_bytes()
            failed = invoke('disable',False)
            assert not failed['saved'] and authority.read_bytes()==commented
            assert sum(row['active'] for row in failed['owners'])==2
        finally:
            authority.write_bytes(configured)
        failed = invoke('disable',False,'save')
        assert not failed['saved'] and sum(row['active'] for row in failed['owners'])==2
        failed = invoke('disable',False,'release-ssh')
        assert failed['saved'] and not failed['applied'] and sum(row['active'] for row in failed['owners'])==2
        failed = invoke('disable',False,'ack')
        assert failed['saved'] and not slot.exists() and sum(row['active'] for row in failed['owners'])==2
        failed = invoke('disable',False,'release-pam')
        assert failed['saved'] and sum(row['active'] for row in failed['owners'])==1
        disabled = invoke('disable')
        assert disabled['saved'] and disabled['applied']
        assert not any(row['active'] for row in disabled['owners'])
        assert not slot.exists() and not Path('/etc/pam.d/fic-sshd-mfa').exists()
        assert 'ssh_root_login' in main.read_text()
        invoke('disable')
        invoke('enable')
        login('password,keyboard-interactive',True,expected_prompts=['password','otp'])
        assert Path('/usr/share/pam-configs/sss').read_bytes()==stock_sss
        # Real package uninstall must find both hidden owners and preserve
        # values. Administrative management is docker exec, not SSH.
        saved = Path('/opt/fic/config/IDENTITY_ACCESS.conf').read_bytes()
        removed = run('apt-get','-y','remove','fic',timeout=240)
        assert not Path('/etc/pam.d/fic-sshd-mfa').exists() and not slot.exists()
        assert Path('/opt/fic/config/IDENTITY_ACCESS.conf').read_bytes()==saved
        assert 'd13_mfa_' not in main.read_text()
        assert Path('/usr/share/pam-configs/sss').read_bytes()==stock_sss
        assert 'Removing fic' in removed.stdout
        records = json.loads(Path('/opt/fic/db/mutation-journal.json').read_text())['records']
        owners = [{'id': row['id'], 'policy': row['policy'], 'status': row['status']}
                  for row in records if row['policy']['policy'] in ('mfa_required', 'ssh_mfa_required')]
        assert len(owners)==4 and all(row['status']=='rolled_back' for row in owners), owners
        assert Path('/var/lib/fic-lifecycle/status').read_text()=='REMOVED\n'
        evidence.append({'package_uninstall':'PASS', 'owners':owners, 'configuration_preserved':True})
    finally:
        (out/'unified-results.json').write_text(json.dumps(evidence,indent=2))
    print('PASS: joint production PAM/OpenSSH MFA, prompt counts, reapply, disable, hidden-owner package uninstall',flush=True)
