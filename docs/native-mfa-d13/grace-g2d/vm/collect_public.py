#!/usr/bin/python3
"""Explicit public evidence whitelist. No screenshots, baseline or credential export."""
import hashlib,json,os,subprocess
from pathlib import Path
B=Path('/root/fic-g2d-baseline');BASE=Path('/home/admsys/fic-g2d')
private=json.loads((B/'fixture.json').read_text())
secrets=[private['password'].encode(),private['seed'].encode()]
OUT=BASE/'public';OUT.mkdir(mode=0o755,exist_ok=True)
def write(name,value):
 raw=(json.dumps(value,indent=2,ensure_ascii=True)+'\n').encode()
 assert not any(value in raw for value in secrets),'credential in export payload'
 path=OUT/name;path.write_bytes(raw);os.chmod(path,0o644)
 return dict(file=name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
files=[]
allowed=['sddm-g2d-initial.json','lightdm-g2d-initial.json','gdm-g2d-initial.json',
 'gdm-reauth-matrix.json','gdm-authority-matrix.json','gdm-first-full-reauth.json',
 'forced-stop-orphan.json','plasmax11-final-results.json','xfce-final-results.json',
 'rc2-final-initial-smoke.json']
for name in allowed:
 path=BASE/'gui-evidence'/name
 if path.exists():
  value=json.loads(path.read_text());assert isinstance(value,dict)
  files.append(write(name,value))
workers={'/usr/sbin/lightdm','/usr/libexec/gdm-session-worker',
 '/usr/lib/x86_64-linux-gnu/sddm/sddm-helper'}
rows=[]
p=subprocess.run(['journalctl','--no-pager','-g','root-dm','-o','json'],capture_output=True,text=True,check=True)
for line in p.stdout.splitlines():
 row=json.loads(line);message=row.get('MESSAGE','')
 if row.get('_EXE') in workers and message.startswith(('pam_fic_mfa_session(','PAM root-dm ')):
  rows.append({k:row.get(k) for k in ('MESSAGE','_PID','_UID','_GID','_EXE','__MONOTONIC_TIMESTAMP','_BOOT_ID')})
files.append(write('root-worker-traces.json',rows))
packages=subprocess.check_output(['dpkg-query','-W','-f=${binary:Package}\t${Version}\n',
 'fic','fic-dick','fic-cli','fic-session-agent','gdm3','sddm','lightdm'],text=True)
files.append(write('native-packages.json',{'packages':packages,'worker_files':{
 p:{'sha256':hashlib.sha256(Path(p).read_bytes()).hexdigest(),
    'mode':oct(Path(p).stat().st_mode&0o7777),'uid':Path(p).stat().st_uid,'gid':Path(p).stat().st_gid}
 for p in workers},'module_sha256':hashlib.sha256(Path('/usr/lib/x86_64-linux-gnu/security/pam_fic_mfa_session.so').read_bytes()).hexdigest()}))
write('export-manifest.json',{'files':files,'private_credentials_scanned':True,
 'screenshots_exported':False,'baseline_exported':False})
print(json.dumps({'files':len(files),'private_credentials_scanned':True,'public_directory':str(OUT)}))
