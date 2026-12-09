"""Use the validated fixture's real passwd/StartTLS driver; export observations only."""
from contextlib import redirect_stdout
import importlib
import json
from pathlib import Path
import sys

history = Path('/etc/security/opasswd')
carry_domain = '--carry-domain' in sys.argv
plans = [arg for arg in sys.argv[1:] if arg != '--carry-domain']
assert len(plans) == 2
sys.path.insert(0, '/exp/scripts')
observations = {}
for run, user, plan in zip(('local', 'domain'), ('fic-local', 'fic-domain'), plans):
    before = history.read_bytes() if history.exists() else None
    sys.argv = ['drive.py', run, user, plan]
    driver = importlib.reload(sys.modules['drive']) if 'drive' in sys.modules else importlib.import_module('drive')
    driver.PLANS['local-quality-only'] = [
        ('weak-rejected', 'W', False), ('change-1', 'P1', True),
        ('reuse-previous', 'P0', True),
    ]
    driver.PLANS['domain-foreign-history'] = [('change-1', 'P1', True)]
    if run == 'domain' and carry_domain:
        verify_password = driver.verify
        current_password = None

        def verify_and_remember(current, previous):
            global current_password
            result = verify_password(current, previous)
            current_password = current
            return result

        driver.verify = verify_and_remember
    with redirect_stdout(sys.stderr):
        driver.main()
    evidence = Path('/evidence', run)
    assert not json.loads((evidence/'secret-scan.json').read_text())['hits']
    result = json.loads((evidence/'results.json').read_text())
    assert result['local_passwd_entries'] == ['fic-local']
    rows = []
    for step in result['steps']:
        expected = step['expected_passwd_success']
        assert step['success'] == (True if expected is None else expected), (plan, step['step'])
        verify = step['verify']
        assert verify['pam_login_current'], (plan, step['step'])
        if run == 'domain':
            assert verify['ldap_bind_current'] and not verify['ldap_bind_previous']
        assert not verify.get('pam_login_previous', False), (plan, step['step'])
        assert not any(name.startswith('fic-domain:') for name in step['opasswd_after'])
        rows.append({key: step[key] for key in ('step', 'exit_status', 'success', 'verify')})
    output = {'plan': plan, 'steps': rows}
    after = history.read_bytes() if history.exists() else None
    if run == 'domain' or plan in ('local-quality-only', 'local-none'):
        assert before == after, plan
        output['local_history_preserved'] = True
    else:
        assert before != after and after is not None, plan
        output['local_history_written'] = True
    observations[run] = output
    if run == 'domain' and carry_domain:
        # This file stays on the fixture's private volume until cleanup.
        assert current_password is not None
        Path('/shared/domain-initial.pw').write_text(current_password + '\n')
print(json.dumps(observations, indent=2))
