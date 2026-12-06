#!/usr/bin/python3
"""Old/new read-only inventory reproducer in a disposable Debian container."""
import json,os,subprocess
from pathlib import Path
assert os.geteuid()==0 and (Path('/.dockerenv').exists() or Path('/run/.containerenv').exists())
P=Path('/etc/pam.d');S=Path('/var/lib/pam');S.mkdir(exist_ok=True)
for facility in ['auth','account','password','session']:(S/facility).write_text('\n')
results={}
def probe(label,old_ok,new_ok):
 row={}
 for version,exe,expected in [('old','/old-probe',old_ok),('new','/new-probe',new_ok)]:
  p=subprocess.run([exe,'proof'],env={**os.environ,'FIC_MAINTENANCE_NATIVE':'1'},capture_output=True,text=True)
  row[version]={'returncode':p.returncode,'output':p.stdout.strip()+' '+p.stderr.strip()}
  assert (p.returncode==0)==expected,(label,version,row)
 results[label]=row
probe('baseline',True,True)
backup=P/'common-auth.pam-old';body='auth required pam_fic_unlock_totp.so\n';backup.write_text(body)
probe('unreferenced-standard-backup',False,True)
(P/'fic-e2-include-fixture').write_text('auth substack common-auth.pam-old\n')
probe('actually-included-backup',False,False)
(P/'fic-e2-include-fixture').unlink();assert backup.read_text()==body;backup.unlink()
A=Path('/etc/alternatives/gdm-smartcard');target=P/'gdm-smartcard-sssd-or-password'
target.write_text('auth required pam_unix.so\n');A.symlink_to(target);(P/'gdm-smartcard').symlink_to(A)
probe('stock-absolute-alternatives',False,True)
target.write_text('auth required pam_fic_unlock_totp.so\n')
probe('actual-reference-through-stock-alias',False,False)
Path('/evidence/inventory-old-new.json').write_text(json.dumps(results,indent=2)+'\n')
print('old/new inventory reproductions PASS')
