"""Hackage / CRAN reference order.

No Haskell or R toolchain is available where the fixtures were recorded, so this encodes the two DEFINITIONS directly:
 - Hackage: Data.Version (Cabal's Version) is a list of Ints compared lexicographically by the derived Ord instance
   ("1.0" < "1.0.0"); only non-negative decimal components without leading zeros are valid.
 - CRAN: base::package_version / numeric_version splits on "." and "-" and compares the integer lists the same way;
   it needs at least two components.
Usage: python3 -I numeric_lists.py hackage|cran inputs... > ../hackage.json
"""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import emit, groups, read_inputs

eco = sys.argv[1]
if eco == 'hackage':
    valid = re.compile(r'^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$')
    parts = lambda v: [int(x) for x in v.split('.')]
    ref = 'Data.Version derived Ord (lexicographic Int lists), encoded in record/numeric_lists.py'
else:
    valid = re.compile(r'^[0-9]+([.-][0-9]+)+$')
    parts = lambda v: [int(x) for x in re.split(r'[.-]', v)]
    ref = 'R numeric_version ordering (lexicographic integer lists, "." = "-"), encoded in record/numeric_lists.py'

ok, bad = [], []
for v in read_inputs(sys.argv[2:]):
    (ok if valid.match(v) else bad).append(v)

def cmp(a, b):
    x, y = parts(a), parts(b)
    return -1 if x < y else 1 if x > y else 0

emit([eco], ref, 'record/numeric_lists.py', groups(ok, cmp), bad)
