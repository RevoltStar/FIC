#!/usr/bin/python3
"""Final rc2 initial seed + existing six-case KDE/XFCE smoke, no full repetition."""
import importlib.util,json,os,subprocess,sys
from pathlib import Path
DM=sys.argv[1];assert DM in ('sddm','lightdm')
spec=importlib.util.spec_from_file_location('initial',Path(__file__).with_name('initial_matrix.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
d=m.d;g=m.g
path=g.OUT/'rc2-final-initial-smoke.json'
results=json.loads(path.read_text()) if path.exists() else {}
m.fresh(1);d.login(DM)
proof=m.prove_initial();proof['first_password_unlock']=m.unlock(True)
results[DM]={'status':'PASS',**proof}
path.write_text(json.dumps(results,indent=2)+'\n');os.chmod(path,0o644)
print(DM+': rc2 actual initial seed + first PASSWORD PASS',flush=True)
subprocess.run(['/usr/bin/python3',str(Path(__file__).with_name('unlock_smoke.py')),'--smoke'],check=True)
m.stop()
