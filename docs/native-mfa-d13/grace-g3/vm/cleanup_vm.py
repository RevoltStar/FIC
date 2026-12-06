#!/usr/bin/python3
"""Dedicated VM cleanup planning. Baseline/credentials remain VM-local."""
import json,os,pwd,shutil,subprocess,sys
from pathlib import Path
BASE=Path('/home/admsys/fic-g3');B=Path('/root/fic-g3-baseline')
assert os.geteuid()==0
baseline=json.loads((B/'baseline.json').read_text())
original={row.split('\t',1)[0] for row in baseline['packages'].splitlines()}
current={row.split('\t',1)[0] for row in subprocess.check_output(['dpkg-query','-W','-f=${binary:Package}\t${db:Status-Status}\n'],text=True).splitlines() if row.endswith('\tinstalled')}
added=sorted(current-original)
print(json.dumps({'added_packages_since_baseline':added}))
if sys.argv[1]=='plan':
    sys.exit(0)
assert sys.argv[1]=='apply'
allowed={'libayatana-ido3-0.4-0','libayatana-indicator3-7','liblightdm-gobject-1-0',
         'libnotify-bin','lightdm','lightdm-gtk-greeter','pkexec','sssd-ldap',
         'sssd-tools','sssd-common','libnss-sss','libpam-sss','slapd','ldap-utils',
         'libsss-certmap0','libwbclient0','python3-sss','libsss-idmap0',
         'libsss-nss-idmap0','libldb2','libargon2-1','libodbc2','python3-systemd','sssd-krb5-common'}
assert added, 'expected fixture dependencies to be installed'
def package_key(name):
    return name.split(':',1)[0]
assert {package_key(p) for p in added}<=allowed, 'unexpected added packages; inspect before removal'
assert Path('/var/lib/fic-lifecycle/status').read_text()=='REMOVED\n'
assert not Path('/opt/fic/bin/fic').exists()
assert not subprocess.check_output(['dpkg','--audit'],text=True).strip()
follow_up = '--domain-follow-up' in sys.argv
if follow_up:
    assert (B/'sssd-before-fixture').is_dir()
    user = 'graceldap@grace.test'
    if Path('/var/lib/AccountsService/users', user).exists():
        subprocess.run(['busctl', 'call', 'org.freedesktop.Accounts',
                        '/org/freedesktop/Accounts', 'org.freedesktop.Accounts',
                        'UncacheUser', 's', user], check=True)
    assert not Path('/var/lib/AccountsService/users', user).exists()
for name in ('fic-g3-ldap.service','fic-g3-ldap-resumed.service','fic-g3-ldap-final.service',
             'sssd.service','slapd.service'):
    subprocess.run(['systemctl','stop',name],capture_output=True)
if follow_up:
    config = Path('/etc/sssd/sssd.conf')
    assert config.is_file() and not config.is_symlink()
    assert 'domains = grace.test\n' in config.read_text()
    assert 'ldap_uri = ldap://127.0.0.1:1389\n' in config.read_text()
    config.unlink()
    Path('/etc/sssd/fic-g3-ldap-ca.pem').unlink()
if added:
    plan=subprocess.check_output(['apt-get','-s','purge',*added],text=True)
    removals=[line.split()[1] for line in plan.splitlines() if line.startswith(('Remv ','Purg '))]
    assert {package_key(p) for p in removals}<={package_key(p) for p in added}, removals
    assert not ({package_key(p) for p in removals}&{package_key(p) for p in original})
    (BASE/'cleanup-apt-plan.log').write_text(plan)
    with (BASE/'cleanup-apt.log').open('w') as log:
        subprocess.run(['apt-get','-y','purge',*added],stdout=log,stderr=subprocess.STDOUT,check=True,
                       env={**os.environ,'DEBIAN_FRONTEND':'noninteractive'})
units=subprocess.check_output(['systemctl','list-units','--all','--plain','--no-legend','fic-g3-*'],text=True)
for line in units.splitlines():
    name=line.split()[0]
    if name.startswith('fic-g3-'):
        subprocess.run(['systemctl','stop',name],capture_output=True,check=True)
subprocess.run(['python3',str(B/'restore_vm.py')],check=True)
if follow_up:
    for leaf in ('config.ldb','cache_grace.test.ldb','timestamps_grace.test.ldb'):
        backup = B/'sssd-before-fixture'/leaf
        path = Path('/var/lib/sss/db')/leaf
        path.unlink(missing_ok=True)
        if backup.exists():
            assert path.parent.is_dir()
            subprocess.run(['cp','-a','--',backup,path],check=True)
            assert path.read_bytes() == backup.read_bytes()
            assert path.stat().st_uid == backup.stat().st_uid
            assert path.stat().st_gid == backup.stat().st_gid
            assert path.stat().st_mode == backup.stat().st_mode
    if 'openldap' not in baseline['users']:
        try:
            account = pwd.getpwnam('openldap')
        except KeyError:
            pass
        else:
            assert account.pw_dir == '/var/lib/ldap'
            assert subprocess.run(['pgrep','-u',str(account.pw_uid)],
                                  capture_output=True).returncode == 1
            subprocess.run(['userdel','openldap'],check=True)
if 'ficg3peer' not in baseline['users']:
    subprocess.run(['loginctl','terminate-user','ficg3peer'],capture_output=True)
    subprocess.run(['userdel','--remove','ficg3peer'],capture_output=True)
    Path('/var/lib/AccountsService/users/ficg3peer').unlink(missing_ok=True)
for path in ('/home/graceldap','/run/fic-g3-ldap',
             '/var/lib/lightdm-data/ficg3','/var/lib/lightdm-data/ficg3peer',
             '/var/lib/lightdm-data/graceldap@grace.test'):
    p=Path(path)
    if p.exists():
        assert p.is_dir() and not p.is_symlink()
        if path=='/home/graceldap':
            assert p.stat().st_uid==160001
        shutil.rmtree(p)
for leaf in ('peer-fixture.json','ldap-fixture.json','ssh-fixture-key','ssh-fixture-key.pub'):
    (B/leaf).unlink(missing_ok=True)
for p in ('/etc/sudoers.d/99-fic-g3-probe','/etc/polkit-1/rules.d/49-fic-g3-probe.rules'):
    assert not Path(p).exists(),f'temporary rule left by a job: {p}'
assert all(subprocess.run(['getent','passwd',name],capture_output=True).returncode!=0
           for name in ('ficg3peer','graceldap@grace.test'))
assert not Path('/home/ficg3peer').exists()
assert not Path('/home/graceldap').exists()
# Do not clear unrelated failed units.
for line in units.splitlines():
    name=line.split()[0]
    if name.startswith('fic-g3-'):
        subprocess.run(['systemctl','reset-failed',name],capture_output=True)
result=json.loads((B/'cleanup-public.json').read_text())
assert subprocess.run(['getent','passwd','ficg3'],capture_output=True).returncode!=0
assert not Path('/home/ficg3').exists()
assert not Path('/etc/security/fic-mfa/totp-ficg3').exists()
assert not (B/'fixture.json').exists()
assert not subprocess.check_output(['dpkg','--audit'],text=True).strip()
result.update(removed_task_packages=added,fixture_account_absent=True,dpkg_audit_empty=True,
              lifecycle=Path('/var/lib/fic-lifecycle/status').read_text().strip(),
              default_display_manager=Path('/etc/X11/default-display-manager').read_text().strip(),
              display_manager_alias=os.path.realpath('/etc/systemd/system/display-manager.service'),
              gdm_active=subprocess.check_output(['systemctl','is-active','gdm.service'],text=True).strip())
assert result['gdm_active']=='active'
if follow_up:
    assert {row.pw_name for row in pwd.getpwall()} == set(baseline['users'])
    assert not Path('/etc/sssd/sssd.conf').exists()
    assert not Path('/etc/sssd/fic-g3-ldap-ca.pem').exists()
    result.update(sssd_cache_restored=True, account_set_matches_baseline=True,
                  provider_config_absent=True)
(BASE/'public/final-cleanup.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result))
