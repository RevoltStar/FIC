"""Joint production MFA gate; called only by the guarded Debian13 package runner.
Secrets and responses stay in the disposable container work dir, never evidence.
"""
import json
import os
import secrets
import subprocess
import time
from pathlib import Path


def probe_unlock_forwarding(run, user, password, otp, wrong_otp, configured_strategy):
    # A real non-root PAM client, explicitly NOT a GUI E2E claim. It proves
    # that the bridge forwards Primary to pam_unix/pam_sss without sending it
    # to the helper, with exactly one combined prompt and correct accounting.
    service = Path('/etc/pam.d/kde')
    assert not service.exists(), 'do not overwrite an installed desktop service'
    service.write_text('auth include common-auth\naccount include common-account\n')
    domain = '@' in user
    factor = (lambda: '') if domain else otp
    outcomes = []
    try:
        uid = int(run('runuser', '-u', user, '--', 'id', '-u').stdout.strip())
        assert uid != 0
        cases = [
            ('correct', password, factor, True, 0),
            ('wrong-primary', 'invalid-native-password', factor, False,
             0 if domain or configured_strategy == 'none' else 1),
            ('correct-retry', password, factor, True, 0),
        ]
        if not domain:
            cases.insert(2, ('wrong-otp', password, wrong_otp, False, 0))
        for label, primary, reply, accepted, expected_tally in cases:
            run('faillock', '--user', user, '--reset')
            time.sleep(3.1)
            result = run('runuser', '-u', user, '--', '/var/tmp/d13-pam-auth', 'kde', user,
                         input=primary + reply() + '\n-\n', expected=accepted)
            assert 'password_prompts=1 otp_prompts=0' in result.stdout, result.stdout
            tally = run('faillock', '--user', user).stdout
            count = sum(tally.count(' ' + kind + ' ') for kind in ('RHOST', 'TTY', 'SVC'))
            assert count == expected_tally, (label, count)
            outcomes.append({'case': label, 'uid': uid, 'accepted': accepted,
                             'tally': count, 'pam': result.stdout.strip()})
        Path('/var/tmp/fic-package-results/unlock-forwarding.json').write_text(
            json.dumps({'client': 'non-root PAM probe; not a graphical session',
                        'provider': 'SSSD' if '@' in user else 'local',
                        'outcomes': outcomes}, indent=2) + '\n')
    finally:
        service.unlink()
        run('faillock', '--user', user, '--reset')


def probe_unknown_sssd(out):
    # Match the production pam_sss use_first_pass invocation. A token-seeding
    # test module isolates provider semantics; it is not an MFA topology proof.
    service=Path('/etc/pam.d/fic-followup-unknown')
    service.write_text('auth required /var/tmp/d13-pam-outcome.so seed-token\n'
                       'auth required pam_sss.so use_first_pass\n')
    try:
        ready=subprocess.run(['ldapsearch','-x','-H','ldap://127.0.0.1:1389','-s','base','-b','','namingContexts'],
                             capture_output=True,text=True,timeout=5)
        assert ready.returncode==0
        result=subprocess.run(['/var/tmp/d13-pam-auth',service.name,'fic-unknown@test'],input='-\n-\n',
                              env=dict(os.environ,FIC_FIXTURE_PASSWORD='invalid-native-password'),
                              capture_output=True,text=True,timeout=30)
        value={'provider':'real pam_sss / LDAP','subject':'unknown qualified user',
               'accepted':result.returncode==0,'raw':result.stdout.strip(),
               'token_source':'test module; SSSD use_first_pass as production'}
        (out/'sssd-unknown.json').write_text(json.dumps(value,indent=2)+'\n')
        assert result.returncode!=0 and 'pam=10 ' in result.stdout,value
    finally:service.unlink(missing_ok=True)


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
    configured_strategy=os.environ.get('FIC_MFA_FAILLOCK_STRATEGY','preauth_required')
    for name in ('enable_authentication_lockout', 'deny_empty_password_login'):
        if name=='enable_authentication_lockout':
            if configured_strategy=='none': continue
            run(cli,'policy','set','IDENTITY_ACCESS',name,configured_strategy)
        run(cli, 'policy', 'enable', 'IDENTITY_ACCESS', name)
        run(cli, 'policy', 'apply', 'IDENTITY_ACCESS', name)
    # The hidden policy must not become reachable through the product CLI.
    run(cli, 'policy', 'enable', 'NET', 'ssh_mfa_required', expected=False)
    run(cli, 'policy', 'enable', 'IDENTITY_ACCESS', 'mfa_required', expected=False)
    assert 'ssh_mfa_required.status' not in Path('/opt/fic/config/NET.conf').read_text()
    domain = '@' in user
    password_prompts = ['password'] if domain else ['password', 'otp']
    key_prompts = [] if domain else ['otp']
    seed = secrets.token_hex(4)
    evidence = []
    def invoke(action, expected=True, fault=""):
        run('systemctl', 'stop', 'fic.service')
        request = work / 'unified-request.json'
        request.write_text(json.dumps({"paths":[], "fault":fault}))
        result = run(driver, 'unified-mfa-' + action, str(request))
        data = json.loads(result.stdout)
        assert expected is None or data.get('success') is expected, data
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
        accepted = completed.returncode==0 and completed.stdout=='UNIFIED_MFA_OK'
        assert success is None or accepted is success, (method, completed.returncode, completed.stderr)
        prompts = (work/'prompts').read_text().splitlines()
        if expected_prompts is not None:
            assert prompts == expected_prompts, (method, prompts)
        evidence.append({'ssh': method, 'accepted': accepted, 'prompts': prompts})

    if configured_strategy=='authsucc' and not os.environ.get('FIC_MFA_FOLLOWUP_CASE'):
        resources=[Path('/etc/ssh/sshd_config'),Path('/opt/fic/db/mutation-journal.json')]
        resources += list(Path('/etc/pam.d').iterdir())
        before={str(p):p.read_bytes() for p in resources if p.is_file()}
        try:
            rejected=invoke('enable',False)
            assert 'incompatible with authsucc' in rejected['detail'],rejected
            assert not any(row['active'] for row in rejected['owners'])
            assert all(Path(p).read_bytes()==v for p,v in before.items())
            assert not Path('/etc/pam.d/fic-mfa-ssh-auth').exists()
            assert not Path('/etc/pam.d/fic-sshd-mfa').exists()
            run('apt-get','-y','remove','fic',timeout=240)
            evidence.append({'authsucc':'refused before PAM/SSH/journal mutation','uninstall':'PASS'})
        finally:
            (out/'unified-results.json').write_text(json.dumps(evidence,indent=2))
        return

    if os.environ.get('FIC_MFA_FOLLOWUP_CASE') in ('system-only','audit:system-only'):
        import hashlib,stat,re
        observational=os.environ['FIC_MFA_FOLLOWUP_CASE'].startswith('audit:')
        stock_profiles={p.name:p.read_bytes() for p in Path('/usr/share/pam-configs').iterdir()
                        if p.is_file() and not p.name.startswith('fic-')}
        def snapshot():
            files=set()
            for directory in ('/usr/share/pam-configs','/var/lib/pam','/etc/pam.d','/etc/ssh/sshd_config.d'):
                files.update(p for p in Path(directory).rglob('*') if p.is_file())
            files.add(main)
            files.update(Path('/opt/fic/db').glob('mutation-journal*'))
            return {str(p):{'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),
                            'mode':stat.S_IMODE(p.stat().st_mode),'uid':p.stat().st_uid,'gid':p.stat().st_gid}
                    for p in sorted(files) if p.is_file()}
        def local_mfa():
            authenticate('System-only partial DISABLE',user,password,otp(),True)
            if not domain:
                authenticate('System-only wrong OTP',user,password,wrong_otp(),False)
        try:
            enabled=invoke('enable')
            assert sum(r['active'] for r in enabled['owners'])==2
            partial=invoke('disable',False,'release-pam')
            assert not any(r['active'] for r in partial['owners'] if r['policy'].startswith('NET:'))
            assert sum(r['active'] for r in partial['owners'])==1
            assert 'mfa_required.status=DISABLE' in Path('/opt/fic/config/IDENTITY_ACCESS.conf').read_text()
            selection=Path('/var/lib/pam/auth').read_text()
            assert all(name in selection for name in ('fic-mfa-before','fic-mfa-empty-password-guard','fic-mfa-after'))
            assert not Path('/etc/pam.d/fic-sshd-mfa').exists()
            local_mfa()
            for target in ('authsucc','preauth_requisite','none'):
                if target!='none':run(cli,'policy','set','IDENTITY_ACCESS','enable_authentication_lockout',target)
                before=snapshot()
                changed=subprocess.run([cli,'policy','disable' if target=='none' else 'apply',
                    'IDENTITY_ACCESS','enable_authentication_lockout'],capture_output=True,text=True,timeout=120)
                after=snapshot()
                evidence.append({'target':target,'returncode':changed.returncode,'stdout':changed.stdout,
                                 'stderr':changed.stderr,'unchanged':before==after})
                (out/('system-only-'+target+'-before.json')).write_text(json.dumps(before,indent=2))
                (out/('system-only-'+target+'-after.json')).write_text(json.dumps(after,indent=2))
                if observational: break
                assert changed.returncode!=0 and before==after,evidence[-1]
                local_mfa()
            if not observational:
                run(cli,'policy','set','IDENTITY_ACCESS','enable_authentication_lockout','preauth_required')
                run(cli,'policy','apply','IDENTITY_ACCESS','enable_authentication_lockout')
                run(cli,'policy','set','IDENTITY_ACCESS','failed_authentication_attempts','4')
                run(cli,'policy','enable','IDENTITY_ACCESS','failed_authentication_attempts')
                run(cli,'policy','apply','IDENTITY_ACCESS','failed_authentication_attempts')
                assert re.search(r'(?m)^\s*deny\s*=\s*4\s*$',Path('/etc/security/faillock.conf').read_text())
                local_mfa()
                evidence.append({'unchanged_reapply':'PASS','deny_parameter':'PASS'})
                released=invoke('disable')
                assert not any(r['active'] for r in released['owners'])
                common=Path('/etc/pam.d/common-auth').read_text()
                assert 'pam_google_authenticator.so' not in common and 'pam_fic_access.so mfa' not in common
                run(cli,'policy','set','IDENTITY_ACCESS','enable_authentication_lockout','preauth_requisite')
                run(cli,'policy','apply','IDENTITY_ACCESS','enable_authentication_lockout')
                evidence.append({'disable_retry':'PASS','strategy_change_after_release':'PASS'})
                assert Path('/usr/share/pam-configs/sss').read_bytes()==stock_sss
                assert stock_profiles=={name:(Path('/usr/share/pam-configs')/name).read_bytes() for name in stock_profiles}
                selection=Path('/var/lib/pam/auth').read_text()
                assert all(name not in selection for name in ('fic-mfa-before','fic-mfa-empty-password-guard','fic-mfa-after'))
                run('apt-get','-y','remove','fic',timeout=240)
                evidence.append({'uninstall':'PASS','stock_sss':'unchanged'})
        finally:
            (out/'system-only-results.json').write_text(json.dumps(evidence,indent=2))
        return

    audit = os.environ.get('FIC_MFA_FOLLOWUP_CASE')
    if audit:
        observational=audit.startswith('audit:')
        audit=audit.removeprefix('audit:')
        partial=audit.startswith('partial:')
        audit=audit.removeprefix('partial:')
        initial, target = audit.split(':')
        lockout = 'enable_authentication_lockout'
        def policy(*args):
            return subprocess.run([cli,'policy',*args],capture_output=True,text=True,timeout=120)
        try:
            if initial=='none':
                assert policy('disable','IDENTITY_ACCESS',lockout).returncode==0
            else:
                assert policy('set','IDENTITY_ACCESS',lockout,initial).returncode==0
                assert policy('apply','IDENTITY_ACCESS',lockout).returncode==0
            invoke('enable',not partial,'pam' if partial else '')
            resources=['/etc/pam.d/common-auth','/etc/pam.d/fic-mfa-ssh-auth']
            resources += [str(p) for p in Path('/etc/pam.d').glob('fic-faillock-*')]
            resources += ['/opt/fic/db/mutation-journal.json']
            before={p:Path(p).read_bytes() for p in resources}
            for i,(p,data) in enumerate(before.items()): (out/f'contract-before-{i}.pam').write_bytes(data) if not p.endswith('.json') else None
            if target=='none':
                changed=policy('disable','IDENTITY_ACCESS',lockout)
            else:
                assert policy('set','IDENTITY_ACCESS',lockout,target).returncode==0
                assert policy('enable','IDENTITY_ACCESS',lockout).returncode==0
                changed=policy('apply','IDENTITY_ACCESS',lockout)
            evidence.append({'transition':audit,'returncode':changed.returncode,'stdout':changed.stdout,'stderr':changed.stderr,
                             'unchanged':{p:Path(p).read_bytes()==v for p,v in before.items()}})
            if not observational:
                assert changed.returncode!=0 and all(Path(p).read_bytes()==v for p,v in before.items())
            login('password,keyboard-interactive',None if observational else True)
            login('publickey,keyboard-interactive',None if observational else True,key_auth=True)
            local=subprocess.run(['/var/tmp/d13-pam-auth','login',user],input=password+'\n'+otp()+'\n',capture_output=True,text=True,timeout=30)
            evidence.append({'local_pam':local.returncode,'output':local.stdout})
            if not observational: assert local.returncode==0,local.stdout
            invoke('apply',None if observational else True)
            invoke('disable',None if observational else True)
            if not observational and not partial and initial=='preauth_required' and target=='preauth_requisite':
                assert policy('apply','IDENTITY_ACCESS',lockout).returncode==0
                invoke('enable')
                login('password,keyboard-interactive',True,expected_prompts=password_prompts)
                login('publickey,keyboard-interactive',True,key_auth=True,expected_prompts=key_prompts)
                invoke('disable')
                evidence.append({'change_after_mfa_disable':'PASS','new_strategy':target,'reenable':'PASS'})
            if observational and target=='authsucc':
                slot=Path('/etc/pam.d/fic-mfa-ssh-auth')
                original=slot.read_bytes()
                try:
                    candidate=original.replace(b'[success=4 auth_err=',b'[success=5 auth_err=')
                    candidate=candidate.replace(b'auth [success=done default=die] pam_google_authenticator.so',
                                                b'auth [success=ok default=die] pam_google_authenticator.so')
                    body=candidate.decode().splitlines(True)
                    index=next(i for i,line in enumerate(body) if 'pam_google_authenticator.so' in line)
                    body.insert(index+1,'auth [success=done default=die] pam_faillock.so authsucc\n')
                    slot.write_text(''.join(body))
                    def tally():
                        text=run('faillock','--user',user).stdout
                        return sum(text.count(' '+kind+' ') for kind in ('RHOST','TTY','SVC'))
                    run('faillock','--user',user,'--reset')
                    login('password,keyboard-interactive',False,bad_password=True)
                    assert tally()==1
                    login('password,keyboard-interactive',False,bad_otp=True)
                    assert tally()==1
                    login('publickey,keyboard-interactive',False,key_auth=True,bad_otp=True)
                    assert tally()==1
                    login('publickey,keyboard-interactive',True,key_auth=True,expected_prompts=key_prompts)
                    assert tally()==0
                    for _ in range(3):login('password,keyboard-interactive',False,bad_password=True)
                    login('publickey,keyboard-interactive',False,key_auth=True)
                    run('faillock','--user',user,'--reset')
                    login('password,keyboard-interactive',True,expected_prompts=password_prompts)
                    evidence.append({'authsucc_post_otp_prototype':'PASS'})
                finally: slot.write_bytes(original)
            removed=subprocess.run(['apt-get','-y','remove','fic'],capture_output=True,text=True,timeout=240)
            evidence.append({'uninstall':removed.returncode})
            if not observational: assert removed.returncode==0
        finally:
            (out/'followup-results.json').write_text(json.dumps(evidence,indent=2))
        return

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
        probe_unlock_forwarding(run, user, password, otp, wrong_otp, configured_strategy)
        for context in ('', 'user=root,host=localhost,addr=127.0.0.1',
                        'user=fic-mfa-probe,host=localhost,addr=::1'):
            args = ['/usr/sbin/sshd','-T'] + (['-C',context] if context else [])
            effective = run(*args).stdout
            assert 'pamservicename fic-sshd-mfa' in effective
            assert 'authenticationmethods publickey,keyboard-interactive:pam password,keyboard-interactive:pam' in effective
        run('/usr/sbin/sshd','-t')
        login('password,keyboard-interactive', True, expected_prompts=password_prompts)
        login('publickey,keyboard-interactive', True, key_auth=True, expected_prompts=key_prompts)
        if '@' in user:
            # Real loopback LDAP/SSSD supplied by r2_auth.py, not a mock provider.
            import signal,base64
            from __main__ import totp as native_totp
            ldap_pid=int(Path('/run/sssd-ldap/slapd.pid').read_text())
            def count_tally():
                text=run('faillock','--user',user).stdout
                return sum(text.count(' '+kind+' ') for kind in ('RHOST','TTY','SVC'))
            run('faillock','--user',user,'--reset')
            login('password,keyboard-interactive',False,bad_password=True)
            before_outage=count_tally(); assert before_outage==0
            os.kill(ldap_pid,signal.SIGSTOP)
            try:
                login('password,keyboard-interactive',False)
                failed=subprocess.run(['/var/tmp/d13-pam-auth','login',user],input=password+'\n'+otp()+'\n',
                                      text=True,capture_output=True,timeout=45)
                assert failed.returncode!=0 and 'pam=9 ' in failed.stdout,failed.stdout
                assert count_tally()==before_outage
                local='fic-mfa-test'
                local_key=base64.b32decode((Path('/etc/security/fic-mfa')/('totp-'+local)).read_bytes().splitlines()[0])
                authenticate('local Unix during LDAP outage',local,os.environ['FIC_FIXTURE_LOCAL_PASSWORD'],native_totp(local_key),True)
                evidence.append({'sssd_outage':'PAM_AUTHINFO_UNAVAIL','tally_before':before_outage,'tally_after':count_tally(),
                                 'local_unix':'PASS','cache_credentials':False})
            finally:
                os.kill(ldap_pid,signal.SIGCONT)
                run('systemctl','restart','sssd.service')
            login('password,keyboard-interactive',True,expected_prompts=password_prompts)
            assert count_tally()==0
            # Cache credentials online, then prove a real offline password login.
            sssd_conf=Path('/etc/sssd/sssd.conf')
            text=sssd_conf.read_text(); assert 'cache_credentials = false' in text
            sssd_conf.write_text(text.replace('cache_credentials = false','cache_credentials = true'))
            run('systemctl','restart','sssd.service')
            login('password,keyboard-interactive',True,expected_prompts=password_prompts)
            os.kill(ldap_pid,signal.SIGSTOP)
            try:
                login('password,keyboard-interactive',True,expected_prompts=password_prompts)
                login('password,keyboard-interactive',False,bad_password=True)
                assert count_tally()==0
                login('publickey,keyboard-interactive',True,key_auth=True,expected_prompts=key_prompts)
                assert count_tally()==0
                rejected=invoke('apply',False)
                assert 'cache_credentials=false' in rejected['detail'],rejected
                evidence.append({'sssd_offline_cache':'PAM/SSH semantics PASS; outside supported verified MFA contract',
                                 'verified_reapply':'refused'})
            finally:
                os.kill(ldap_pid,signal.SIGCONT)
                sssd_conf.write_text(text)
                run('systemctl','restart','sssd.service')
            probe_unknown_sssd(out)
            invoke('apply')
        login('password', False)
        login('publickey', False, key_auth=True)
        if not domain:
            login('publickey,keyboard-interactive', False, key_auth=True, bad_otp=True)
        def tally():
            text=run('faillock','--user',user).stdout
            return sum(text.count(' '+kind+' ') for kind in ('RHOST','TTY','SVC'))
        run('faillock','--user',user,'--reset')
        login('password,keyboard-interactive',False,bad_password=True)
        assert tally()==(0 if domain or configured_strategy=='none' else 1)
        if not domain:
            login('password,keyboard-interactive',False,bad_otp=True)
            login('publickey,keyboard-interactive',False,key_auth=True,bad_otp=True)
        assert tally()==(0 if domain or configured_strategy=='none' else 1)
        login('publickey,keyboard-interactive',True,key_auth=True,expected_prompts=key_prompts)
        assert tally()==0
        if configured_strategy!='none' and not domain:
            for _ in range(3):login('password,keyboard-interactive',False,bad_password=True)
            assert tally()==3
            login('publickey,keyboard-interactive',False,key_auth=True)
            login('password,keyboard-interactive',False)
            run('faillock','--user',user,'--reset')
            run(cli,'policy','apply','IDENTITY_ACCESS','enable_authentication_lockout')
        registration = Path('/etc/security/fic-mfa') / ('totp-' + user)
        if domain:
            assert not registration.exists()
            login('password,keyboard-interactive', True, expected_prompts=password_prompts)
            login('publickey,keyboard-interactive', True, key_auth=True, expected_prompts=key_prompts)
            assert tally() == 0
        else:
            held = registration.with_suffix('.held')
            registration.rename(held)
            try:
                login('password,keyboard-interactive', False)
                login('publickey,keyboard-interactive', False, key_auth=True)
                assert tally() == 0
            finally:
                held.rename(registration)
        evidence.append({'faillock_strategy': configured_strategy, 'accounting': 'PASS',
                         'missing_registration': 'allowed for domain' if domain else 'denied'})
        if '@' not in user and configured_strategy=='preauth_required':
            # Dispatcher semantics probe only, not a substitute for FIC topology
            # verification or a domain-login claim. Production paths ran above.
            service=Path('/etc/pam.d/fic-followup-provider-control')
            try:
                for legacy in (True,False):
                    for outcome in ('auth_err','user_unknown','authinfo_unavail','system_err','cred_insufficient'):
                        control='default=ignore' if legacy else 'auth_err=ignore user_unknown=ignore default=die'
                        service.write_text('auth [success=3 default=ignore] pam_unix.so\n'
                            +'auth [success=2 '+control+'] /var/tmp/d13-pam-outcome.so '+outcome+'\n'
                            +'auth [default=die] pam_faillock.so authfail\nauth requisite pam_deny.so\nauth required pam_permit.so\n')
                        run('faillock','--user',user,'--reset')
                        probe=subprocess.run(['/var/tmp/d13-pam-auth',service.name,user],input='invalid-native-password\n-\n',
                                             capture_output=True,text=True,timeout=30)
                        expected_count=int(legacy or outcome in ('auth_err','user_unknown'))
                        assert probe.returncode!=0 and tally()==expected_count,(legacy,outcome,probe.stdout,tally())
                        if not legacy and outcome=='authinfo_unavail':assert 'pam=9 ' in probe.stdout
                        evidence.append({'sssd_control_semantics':outcome,'legacy_ignore':legacy,
                                         'raw':probe.stdout.strip(),'tally':tally()})
            finally:
                service.unlink(missing_ok=True)
                run('faillock','--user',user,'--reset')
        if configured_strategy=='preauth_required' and '@' not in user:
            # Parameters do not change the pinned presence/strategy contract.
            parameter='failed_authentication_attempts'
            run(cli,'policy','set','IDENTITY_ACCESS',parameter,'4')
            run(cli,'policy','enable','IDENTITY_ACCESS',parameter)
            run(cli,'policy','apply','IDENTITY_ACCESS',parameter)
            import re
            assert re.search(r'(?m)^\s*deny\s*=\s*4\s*$',Path('/etc/security/faillock.conf').read_text())
            run(cli,'policy','set','IDENTITY_ACCESS',parameter,'3')
            run(cli,'policy','apply','IDENTITY_ACCESS',parameter)
            evidence.append({'faillock_parameter_change':'PASS','presence_and_strategy':'unchanged'})
        authenticate('unified local PAM', user, password, otp(), True)
        # Real ordinary policy path must preserve the active MFA obligation.
        run(cli,'policy','set','NET','ssh_root_login','no')
        run(cli,'policy','enable','NET','ssh_root_login')
        run(cli,'policy','apply','NET','ssh_root_login')
        assert 'ssh_root_login' in main.read_text()
        login('publickey,keyboard-interactive',True,key_auth=True,expected_prompts=key_prompts)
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
        login('publickey,keyboard-interactive', True, key_auth=True, expected_prompts=key_prompts)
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
        login('password,keyboard-interactive',True,expected_prompts=password_prompts)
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
