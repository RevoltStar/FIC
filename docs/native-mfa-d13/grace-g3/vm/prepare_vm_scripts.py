#!/usr/bin/python3
"""Materialize the G3 adjustments to the previously reviewed G2-E fixtures."""
from pathlib import Path
import subprocess
import sys

source = Path(__file__).resolve().parents[2]/'grace-g2e/vm'
target = Path(sys.argv[1]).resolve()
target.mkdir(parents=True,exist_ok=True)
for name in ('gui_native','dm_native','session_checks','grace_configuration',
             'prepare_baseline','restore_vm'):
    filename = name+'.py'
    text=(source/filename).read_text()
    if name in ('prepare_baseline','restore_vm'):
        text=text.replace('fic-g2e','fic-g3').replace('ficg2e','ficg3')
    (target/filename).write_text(text)
subprocess.run(['patch','--batch','--fuzz=0','-p1','-d',target],
               input=Path(__file__).with_name('g2e-gui-fixture.patch').read_text(),
               text=True,check=True)
