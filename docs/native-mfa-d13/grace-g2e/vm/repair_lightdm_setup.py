#!/usr/bin/python3
"""Repair the optional DM package after a documented pre-DM baseline restore.

Not policy rollback/normalization: restore missing stock package conffiles only,
using dpkg's supported --force-confmiss and the exact installed LightDM version.
"""
import json,os,subprocess
from pathlib import Path
BASE=Path('/home/admsys/fic-g2e');B=Path('/root/fic-g2e-baseline')
assert os.geteuid()==0 and (B/'failed-cycle1/emergency-restored-before-cycle2').exists()
assert not Path('/etc/pam.d/lightdm-greeter').exists()
assert '/etc/pam.d/lightdm-greeter' in subprocess.check_output(['dpkg-query','-L','lightdm'],text=True).splitlines()
version=subprocess.check_output(['dpkg-query','-W','-f=${Version}','lightdm'],text=True)
p=subprocess.run(['apt-get','-y','-o','Dpkg::Options::=--force-confmiss','--reinstall','install','lightdm='+version],text=True,capture_output=True,timeout=180)
(BASE/'lightdm-stock-setup-repair.log').write_text(p.stdout+'\n'+p.stderr)
assert p.returncode==0,(p.returncode,p.stdout[-1200:],p.stderr[-1200:])
for name in ('lightdm','lightdm-greeter'):
 assert Path('/etc/pam.d',name).is_file()
subprocess.run(['systemctl','stop','lightdm.service'],check=True)
subprocess.run(['systemctl','reset-failed','lightdm.service'],check=True)
value={'status':'PASS','purpose':'optional stock DM setup repair before XFCE acceptance',
       'package':'lightdm','version':version,'exact_version_reinstall':True,
       'force_confmiss':True,'manual_PAM_write':False,'ordinary_uninstall_acceptance':False}
(BASE/'public/lightdm-stock-setup-repair.json').write_text(json.dumps(value,indent=2)+'\n')
print(json.dumps(value))
