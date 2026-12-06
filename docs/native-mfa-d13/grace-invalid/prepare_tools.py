#!/usr/bin/python3
"""Reuse existing VM scripts with isolated task paths; no new recovery logic."""
import sys
from pathlib import Path
source=Path(__file__).parent.parent/'grace-g2e/vm'
out=Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=True)
for name in ('prepare_baseline.py','restore_vm.py','transition_native.py','recover_failed_cycle.py','cleanup_vm.py'):
 text=(source/name).read_text().replace('fic-g2e','fic-grace-invalid')
 if name=='recover_failed_cycle.py':
  text=text.replace("BASE/'transition-purge.json'","BASE/'transition-disable.json'")
 if name=='transition_native.py':
  text=text.replace('fic-grace-invalid-final-ssh-guard.timer','fic-grace-invalid-final-ssh-guard2.timer')
  text=text.replace(" details={}\n", " assert 'mfa_unlock_grace_period.value=61\\n' in Path('/opt/fic/config/IDENTITY_ACCESS.conf').read_text()\n details={'invalid_desired_before_operation':61}\n")
  text=text.replace("'desired_ENABLE_retained':True", "'invalid_desired_before_operation':61,'invalid_desired_preserved_by_remove':True,'desired_ENABLE_retained':True")
 (out/name).write_text(text)
