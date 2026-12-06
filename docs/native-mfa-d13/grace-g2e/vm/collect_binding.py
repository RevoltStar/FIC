#!/usr/bin/python3
"""Public artifact identity, never credential/configuration content."""
import hashlib,json,os,stat,subprocess
from pathlib import Path
BASE=Path('/home/admsys/fic-g2e');B=Path('/root/fic-g2e-baseline')
assert os.geteuid()==0 and not (B/'emergency-restored').exists()
paths=['/opt/fic/bin/fic','/usr/libexec/fic/fic-unlock-totp',
 '/usr/lib/x86_64-linux-gnu/security/pam_fic_unlock_totp.so',
 '/usr/lib/x86_64-linux-gnu/security/pam_fic_unlock_stage.so',
 '/usr/lib/x86_64-linux-gnu/security/pam_fic_mfa_session.so',
 '/usr/lib/x86_64-linux-gnu/sddm/sddm-helper','/usr/libexec/gdm-session-worker','/usr/sbin/lightdm',
 str(BASE/'mfa_coordinator_native_driver')]
files={}
for raw in paths:
 p=Path(raw);s=p.stat();assert p.is_file()
 files[raw]={'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':s.st_size,
             'uid':s.st_uid,'gid':s.st_gid,'mode':oct(stat.S_IMODE(s.st_mode)),'inode':s.st_ino}
packages=subprocess.check_output(['dpkg-query','-W','-f=${binary:Package}\t${Version}\n',
 'fic','fic-cli','fic-dick','fic-session-agent','gdm3','sddm','lightdm'],text=True)
value={'packages':packages,'files':files,'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
       'source_snapshot':'source-e3.json','test_frontend_snapshot':'tests-e3.json',
       'actual_PAM_services':{n:Path('/etc/pam.d',n).exists() for n in ('sddm','lightdm','gdm-password','kde','xfce4-screensaver')}}
raw=(json.dumps(value,indent=2)+'\n').encode();f=json.loads((B/'fixture.json').read_text())
assert not any(f[k].encode() in raw for k in ('password','seed'))
(BASE/'public/artifact-binding-v9.json').write_bytes(raw)
print('Production v9 artifact identities collected; no credentials/configuration exported')
