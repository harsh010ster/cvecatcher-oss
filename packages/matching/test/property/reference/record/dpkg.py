"""Debian reference order: dpkg --compare-versions. Usage: python3 -I dpkg.py inputs... > ../deb.json"""
import os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import emit, groups, read_inputs

def dpkg(*args):
    return subprocess.run(['dpkg', '--compare-versions', *args], capture_output=True)

ok, bad = [], []
for v in read_inputs(sys.argv[1:]):
    # dpkg only warns on bad syntax; --validate-version is the strict check
    r = subprocess.run(['dpkg', '--validate-version', v], capture_output=True)
    (ok if r.returncode == 0 else bad).append(v)

cache = {}
def cmp(a, b):
    if (a, b) not in cache:
        cache[(a, b)] = -1 if dpkg(a, 'lt', b).returncode == 0 else 1 if dpkg(a, 'gt', b).returncode == 0 else 0
    return cache[(a, b)]

ver = subprocess.run(['dpkg', '--version'], capture_output=True, text=True).stdout.split('\n')[0]
emit(['deb'], ver.replace("Debian 'dpkg' package management program version", 'dpkg').strip() + ' (dpkg --compare-versions)', 'record/dpkg.py', groups(ok, cmp), bad)
