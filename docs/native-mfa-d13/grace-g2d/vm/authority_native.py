#!/usr/bin/python3
"""Native fault injection at the applied-context boundary, not a forged receipt."""
import importlib.util,json,fcntl,os,stat,sys,time
from pathlib import Path
spec=importlib.util.spec_from_file_location('reauth',Path(__file__).with_name('reauth_matrix.py'))
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
m=r.m;d=m.d;g=m.g
OUT=g.OUT/'gdm-authority-matrix.json';results={}
def save(label,data):
 results[label]={'status':'PASS',**data}
 OUT.write_text(json.dumps(results,indent=2)+'\n');os.chmod(OUT,0o644)
 print(label+': PASS',flush=True)
def main():
 m.fresh(0)
 lock=Path('/opt/fic/db/mfa-activation.state.context-lock')
 fd=os.open(lock,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
 info=os.fstat(fd)
 assert stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1
 try:
  fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  d.login('gdm');assert d.state()=={}
  sid=g.active()
  rows=m.events();zero=[e for e in rows if 'receipt=1 stamp=0 accepted=1' in e['MESSAGE']]
  assert zero,'optional lease failure did not preserve actual FULL receipt'
  pid=zero[-1]['_PID'];same=[e for e in rows if e['_PID']==pid]
  assert any('step=0 action=1' in e['MESSAGE'] for e in same),'initial lifecycle ownership was discarded'
  save('initial-full-busy-lease-no-trust',{'sid':sid,'state':d.state(),'worker_events':same})
 finally:fcntl.flock(fd,fcntl.LOCK_UN);os.close(fd)
 # The same initial handle must later remove a reauth-written record, although
 # its own initial cache write was unavailable. No candidate/receipt injection.
 before=d.state();begin=r.dialog(1);r.password();r.otp();proof=r.outcome(begin,before,True)
 assert proof['after'] and m.record()['sid']==sid
 save('later-full-reauth-real-refresh',proof)
 m.stop();save('no-cache-initial-owner-cleans-later-refresh',{'state':d.state()})
 # A root worker cannot excuse an unapproved graph by simply falling through
 # to a raw FULL stack. Keep the actual factors intact; alter only a comment.
 d.driver('apply-unlock');d.driver('grace','0')
 path=Path('/etc/pam.d/common-session');original=path.read_bytes()
 fault=original+b'\n# G2-D native graph-drift fixture\n'
 try:
  path.write_bytes(fault)
  d.prepare('gdm');d.select_subject('gdm');d.login('gdm',allow=False)
  assert d.state()=={}
  rows=m.events();errors=[e for e in rows if 'root-dm no applied proof:' in e['MESSAGE']]
  assert errors,'known worker missing-authority refusal not observed'
  pid=errors[-1]['_PID'];same=[e for e in rows if e['_PID']==pid]
  save('unapproved-graph-denies-known-worker',{'state':d.state(),'worker_events':same})
 finally:
  m.stop();assert path.read_bytes()==fault,'foreign concurrent PAM change'
  path.write_bytes(original);d.driver('apply-unlock')
 print('native applied-context authority/optional ownership PASS',flush=True)
if __name__=='__main__':main()
