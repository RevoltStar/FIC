#!/usr/bin/python3
"""Final actual-package fresh/default0 and normal off-MFA purge, not a mock."""
import json,os,subprocess
from pathlib import Path
BASE=Path('/home/admsys/fic-g2e');B=Path('/root/fic-g2e-baseline');OUT=BASE/'public'
assert os.geteuid()==0 and not (B/'emergency-restored').exists()
assert not Path('/etc/fic-uninstall-overload').exists()
prior=json.loads((BASE/'transition-purge.json').read_text())
assert prior['status']=='PASS' and not prior['emergency_used'] and prior['configuration_bytes_preserved']
(OUT/'e2-final-active-remove.json').write_bytes((BASE/'transition-purge.json').read_bytes())
assert Path('/var/lib/fic-lifecycle/status').read_text()=='REMOVED\n'
assert not Path('/opt/fic/bin/fic').exists() and not Path('/opt/fic/db/mfa-activation.state').exists()
def invoke(args,label):
 p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180)
 (BASE/(label+'.log')).write_bytes(p.stdout)
 assert p.returncode==0,(label,p.returncode,p.stdout[-1500:].decode(errors='replace'))
 return p
packages=sorted((BASE/'v9').glob('*.deb'));assert len(packages)==4
invoke(['apt-get','-y','install',*map(str,packages)],'final-fresh-v9')
assert Path('/var/lib/fic-lifecycle/status').read_text()=='INSTALLED\n'
subprocess.run(['systemctl','stop','fic.service'],check=True)
capture=json.loads(invoke([str(BASE/'mfa_coordinator_native_driver'),'capture'],'final-fresh-capture').stdout)
assert capture['ok'] and not capture['applied'] and capture['desired']=={'enabled':False,'grace':0}
companion=json.loads(invoke([str(BASE/'mfa_coordinator_native_driver'),'apply-grace'],'final-fresh-companion').stdout)
assert companion['ok'] and not companion['applied'] and companion['desired']=={'enabled':False,'grace':0}
for name in ('fic-sshd-mfa','fic-mfa-ssh-auth'):assert not Path('/etc/pam.d',name).exists()
for directory in ('unlock-pam','unlock-pam-password'):
 assert not list(Path('/opt/fic/db',directory).iterdir())
assert 'pam_google_authenticator.so' not in Path('/etc/pam.d/common-auth').read_text()
assert not Path('/opt/fic/db/mfa-activation.state').exists(),'disabled companion created applied state'
subprocess.run(['systemctl','start','fic.service'],check=True)
invoke(['apt-get','-y','purge','fic','fic-cli','fic-dick','fic-session-agent'],'final-off-purge-v9')
assert Path('/var/lib/fic-lifecycle/status').read_text()=='REMOVED\n'
for raw in ('/opt/fic/bin/fic','/opt/fic/config/IDENTITY_ACCESS.conf','/opt/fic/db/mfa-activation.state',
            '/opt/fic/db/mutation-journal.json','/opt/fic/db/mutation-journal.json.initialized'):
 assert not Path(raw).exists(),raw
assert not subprocess.check_output(['dpkg','--audit'],text=True).strip()
value={'status':'PASS','final_version':'0.0.0~g2e.9','plain_apt_fresh_install':True,
       'capture':capture,'companion_off_apply':companion,'MFA_hooks_or_applied_state_created':False,
       'normal_off_purge':True,'lifecycle':'REMOVED','dpkg_audit_empty':True,
       'emergency_used':False,'conffile_options_used':False}
raw=(json.dumps(value,indent=2)+'\n').encode();f=json.loads((B/'fixture.json').read_text())
assert not any(f[k].encode() in raw for k in ('password','seed'))
(OUT/'final-fresh-v9.json').write_bytes(raw)
print('Final v9 fresh default0/off companion/no hooks/ordinary purge PASS')
