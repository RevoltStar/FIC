#!/usr/bin/python3
"""Bounded credential-scanned JSON export. Never export baseline or screenshots."""
import hashlib,json,os,pwd,sys,tarfile
from pathlib import Path
BASE=Path('/home/admsys/fic-g2e');B=Path('/root/fic-g2e-baseline')
assert os.geteuid()==0
cycle=sys.argv[1];assert cycle in ('e2-cycle1','final')
fixture=json.loads((B/'fixture.json').read_text());secrets=[fixture[k].encode() for k in ('password','seed')]
if cycle=='e2-cycle1':
 allowed=['e2-before-sddm','e2-after-sddm','e2-new-login-lightdm','e2-new-login-gdm','ssh-e2',
  'e2-epoch-seed','e2-epoch-disabled','e2-epoch-disable-transition','e2-epoch-reenabled',
  'e2-off-disable-transition','e2-off-before','e2-off-after']
else:
 allowed=['e2-before-sddm','e2-after-sddm','e2-off-before','e2-off-after',
  'e3-sddm-off','e3-sddm-active','e3-gdm-active','e3-lightdm-active',
  'e3-gdm-epoch-seed','e3-gdm-epoch-off','e3-gdm-epoch-on','ssh-e3',
  'artifact-binding-v9','cycle1-recovery','cycle2-admission','lightdm-stock-setup-repair',
  'e3-duration-change-diagnostic','e2-final-active-remove','final-fresh-v9']
OUT=BASE/'public';files=[];paths=[]
for name in allowed:
 p=OUT/(name+'.json')
 if not p.exists():continue
 raw=p.read_bytes();assert not any(s in raw for s in secrets),'credential in export payload'
 assert isinstance(json.loads(raw),dict)
 files.append(dict(file=p.name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()));paths.append(p)
if cycle=='e2-cycle1':
 p=BASE/'transition-purge.json';raw=p.read_bytes();assert not any(s in raw for s in secrets)
 value=json.loads(raw);assert value['status']=='FAIL'
 p=OUT/'e2-failed-remove.json';p.write_bytes(raw);paths.append(p)
 files.append(dict(file=p.name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
if cycle=='final':
 p=BASE/'e3-direct-disable.json';raw=p.read_bytes();assert not any(x in raw for x in secrets)
 value=json.loads(raw);assert value['ok'] and value['saved']
 target=OUT/'e3-direct-disable.json';target.write_bytes(raw);paths.append(target)
 files.append(dict(file=target.name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
 # Preserve exact merged command output as bytes, no whitespace normalization.
 logs=['cycle2-fresh-v6.log','final-active-upgrade-v8.log','final-off-upgrade-v9.log',
       'transition-remove.log','transition-purge.log','final-fresh-v9.log','final-off-purge-v9.log',
       'lightdm-stock-setup-repair.log']
 for name in logs:
  source=BASE/name;raw=source.read_bytes();assert not any(x in raw for x in secrets)
  target=OUT/('raw-'+name);target.write_bytes(raw);paths.append(target)
  files.append(dict(file=target.name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
manifest=OUT/(cycle+'-export-manifest.json')
manifest.write_text(json.dumps({'files':files,'private_credentials_scanned':True,
 'screenshots_exported':False,'baseline_exported':False},indent=2)+'\n')
archive=BASE/(cycle+'-public.tar.gz')
with tarfile.open(archive,'w:gz') as tar:
 for p in paths+[manifest]:tar.add(p,arcname=p.name,recursive=False)
subject=pwd.getpwnam('admsys');os.chown(archive,subject.pw_uid,subject.pw_gid);archive.chmod(0o644)
print(json.dumps({'files':len(files),'archive':str(archive),'sha256':hashlib.sha256(archive.read_bytes()).hexdigest()}))
