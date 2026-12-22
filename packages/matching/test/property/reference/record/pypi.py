"""PyPI reference order: packaging.version.Version. Usage: python3 -I pypi.py inputs... > ../pypi.json"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import packaging
from packaging.version import InvalidVersion, Version
from common import emit, groups, read_inputs

ok, bad = [], []
for v in read_inputs(sys.argv[1:]):
    try:
        Version(v)
        ok.append(v)
    except InvalidVersion:
        bad.append(v)

def cmp(a, b):
    x, y = Version(a), Version(b)
    return -1 if x < y else 1 if x > y else 0

emit(['pypi'], f'packaging {packaging.__version__} (packaging.version.Version)', 'record/pypi.py', groups(ok, cmp), bad)
