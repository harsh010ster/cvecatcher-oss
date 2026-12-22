"""Golden corpus (Wave 6 E): keep only the OSV records a case needs.

usage: python3 osv_subset.py <case-dir> <osv-mirror-dir>
Reads <case-dir>/sbom.cdx.json (the reconciled SBOM build.mts wrote), and for every OSV dump in the mirror writes
<case-dir>/osv/<Ecosystem>.zip with the records whose affected package (name compared as the scan compares it) is
in the SBOM. Run by hand; the output is committed.
"""
import json, os, re, sys, zipfile
from urllib.parse import unquote

case, mirror = sys.argv[1], sys.argv[2]
purl_type_to_osv = {'npm': 'npm', 'pypi': 'PyPI', 'maven': 'Maven', 'golang': 'Go', 'cargo': 'crates.io', 'nuget': 'NuGet',
                    'gem': 'RubyGems', 'composer': 'Packagist', 'hex': 'Hex', 'pub': 'Pub', 'cran': 'CRAN', 'hackage': 'Hackage'}
def norm(eco, n):
    if eco == 'PyPI': return re.sub(r'[-_.]+', '-', n.lower())
    if eco in ('npm', 'NuGet', 'Packagist'): return n.lower()
    return n

wanted = {}
for c in json.load(open(os.path.join(case, 'sbom.cdx.json'))).get('components', []):
    m = re.match(r'^pkg:([^/]+)/(.+?)(@[^?#]*)?([?#].*)?$', c.get('purl', ''))
    if not m or m.group(1) not in purl_type_to_osv: continue
    eco = purl_type_to_osv[m.group(1)]
    name = unquote(m.group(2))
    if eco == 'Maven': name = name.replace('/', ':', 1)
    wanted.setdefault(eco, set()).add(norm(eco, name))

os.makedirs(os.path.join(case, 'osv'), exist_ok=True)
for eco, names in sorted(wanted.items()):
    src = os.path.join(mirror, eco, 'all.zip')
    if not os.path.exists(src):
        print(f'{eco}: no dump in the mirror'); continue
    kept = 0
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(os.path.join(case, 'osv', f'{eco}.zip'), 'w', zipfile.ZIP_DEFLATED) as zout:
        for info in sorted(zin.infolist(), key=lambda i: i.filename):
            raw = zin.read(info)
            try: rec = json.loads(raw)
            except ValueError: continue
            if any(norm(eco, (a.get('package') or {}).get('name', '')) in names for a in rec.get('affected', [])):
                zout.writestr(info.filename, raw); kept += 1
    print(f'{eco}: {kept} records for {len(names)} packages')
