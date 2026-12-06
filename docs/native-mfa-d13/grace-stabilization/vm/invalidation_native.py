#!/usr/bin/python3
"""Real kernel DAC fault at the production release call site; no forged state."""
import hashlib,json,os,stat,subprocess,shutil
from pathlib import Path
assert os.geteuid()==0
B=Path('/root/fic-g2-baseline');assert (B/'baseline.json').exists()
state=Path('/opt/fic/db/mfa-activation.state');parent=state.parent
assert 'applied=1\n' in state.read_text()
def snapshot():
 paths=list(Path('/etc/pam.d').glob('*'))+list(Path('/opt/fic/share').glob('unlock-pam*/*'))
 return {str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths if p.is_file()}
before=snapshot();oldstate=state.read_bytes();mode=stat.S_IMODE(parent.stat().st_mode)
driver=B/'dac-test-driver'
shutil.copyfile(os.environ.get('FIC_NATIVE_DRIVER','/home/admsys/fic-g2-stabilization/build/tests/fic_system_mfa_core_driver'),driver);driver.chmod(0o700)
try:
 parent.chmod(0o500)
 result=subprocess.run(['setpriv','--bounding-set=-dac_override,-dac_read_search','--inh-caps=-all','--ambient-caps=-all','env','FIC_NATIVE_VERIFIED_EXECUTION=1',str(driver),'release-unlock'],capture_output=True,text=True)
 assert result.returncode==0,result.stderr
 assert 'release=0 ' in result.stdout and 'previous applied proof could not be durably invalidated' in result.stdout,result.stdout
 assert state.read_bytes()==oldstate,'old readable applied record changed despite failed write'
 assert snapshot()==before,'PAM changed despite failed mandatory invalidation'
finally:
 parent.chmod(mode)
 driver.unlink()
print(json.dumps(dict(status='PASS',fault='real EACCES with DAC override capabilities dropped',release_refused=True,old_applied_record_preserved=True,pam_unchanged=True,diagnostic=result.stdout.strip())))
