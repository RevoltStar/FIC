#!/usr/bin/python3
"""Dedicated VM cleanup planning. Baseline/credentials remain VM-local."""
import json,os,subprocess,sys
from pathlib import Path
BASE=Path('/home/admsys/fic-g2e');B=Path('/root/fic-g2e-baseline')
assert os.geteuid()==0
baseline=json.loads((B/'baseline.json').read_text())
original={row.split('\t',1)[0] for row in baseline['packages'].splitlines()}
current={row.split('\t',1)[0] for row in subprocess.check_output(['dpkg-query','-W','-f=${binary:Package}\t${db:Status-Status}\n'],text=True).splitlines() if row.endswith('\tinstalled')}
added=sorted(current-original)
print(json.dumps({'added_packages_since_baseline':added}))
if sys.argv[1]=='plan':
    sys.exit(0)
assert sys.argv[1]=='apply'
allowed={'libayatana-ido3-0.4-0:amd64','libayatana-indicator3-7:amd64','liblightdm-gobject-1-0:amd64','libnotify-bin','lightdm','lightdm-gtk-greeter','tesseract-ocr-rus'}
assert set(added)<=allowed, 'unexpected added packages; inspect before removal'
assert Path('/var/lib/fic-lifecycle/status').read_text()=='REMOVED\n'
assert not Path('/opt/fic/bin/fic').exists()
assert not subprocess.check_output(['dpkg','--audit'],text=True).strip()
if added:
    plan=subprocess.check_output(['apt-get','-s','purge',*added],text=True)
    removals=[line.split()[1] for line in plan.splitlines() if line.startswith(('Remv ','Purg '))]
    def package_key(name):
        return name.split(':',1)[0]
    assert {package_key(p) for p in removals}<={package_key(p) for p in added}, removals
    assert not ({package_key(p) for p in removals}&{package_key(p) for p in original})
    (BASE/'cleanup-apt-plan.log').write_text(plan)
    with (BASE/'cleanup-apt.log').open('w') as log:
        subprocess.run(['apt-get','-y','purge',*added],stdout=log,stderr=subprocess.STDOUT,check=True,
                       env={**os.environ,'DEBIAN_FRONTEND':'noninteractive'})
units=subprocess.check_output(['systemctl','list-units','--all','--plain','--no-legend','fic-g2e-*'],text=True)
for line in units.splitlines():
    name=line.split()[0]
    if name.startswith('fic-g2e-'):
        subprocess.run(['systemctl','stop',name],capture_output=True,check=True)
subprocess.run(['python3',str(B/'restore_vm.py')],check=True)
# Do not clear unrelated failed units.
for line in units.splitlines():
    name=line.split()[0]
    if name.startswith('fic-g2e-'):
        subprocess.run(['systemctl','reset-failed',name],capture_output=True)
result=json.loads((B/'cleanup-public.json').read_text())
assert subprocess.run(['getent','passwd','ficg2e'],capture_output=True).returncode!=0
assert not Path('/home/ficg2e').exists()
assert not Path('/etc/security/fic-mfa/totp-ficg2e').exists()
assert not (B/'fixture.json').exists()
assert not subprocess.check_output(['dpkg','--audit'],text=True).strip()
result.update(removed_task_packages=added,fixture_account_absent=True,dpkg_audit_empty=True,
              lifecycle=Path('/var/lib/fic-lifecycle/status').read_text().strip(),
              default_display_manager=Path('/etc/X11/default-display-manager').read_text().strip(),
              display_manager_alias=os.path.realpath('/etc/systemd/system/display-manager.service'),
              gdm_active=subprocess.check_output(['systemctl','is-active','gdm.service'],text=True).strip())
assert result['gdm_active']=='active'
(BASE/'public/final-cleanup.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result))
