import os
import subprocess
import sys

env = dict(os.environ, LC_ALL="C.UTF-8")
normal = subprocess.run([sys.argv[1], "mfa", "help"], env=env, capture_output=True, timeout=10)
assert normal.returncode == 0 and b"mfa status" in normal.stdout and not normal.stderr

unavailable = subprocess.run([sys.argv[2], "mfa", "enable"], env=env, capture_output=True, timeout=10)
assert unavailable.returncode == 1
assert unavailable.stderr.strip().splitlines()[-1] == b"Unavailable" and not unavailable.stdout
