"""Golden image cases: keep only the OSV records a case needs.

usage: python3 -I osv_subset.py <case-dir> <osv-mirror-dir> <wanted.json>
wanted.json (written by build.mts): { "<dump>": { "releases": ["Debian:12"] | null, "names": [...] } }. For each dump,
writes <case-dir>/osv/<dump>.zip with the records that name one of the packages (binary or source name) for one of the
releases (any ecosystem string for language dumps). Records are copied verbatim; a dump with no relevant record keeps
one unrelated record (unzip rejects an empty archive). Run by hand; the output is committed.
"""
import json, os, re, sys, zipfile

case, mirror, wanted_path = sys.argv[1], sys.argv[2], sys.argv[3]
wanted = json.load(open(wanted_path))

def norm(dump, n):
    if dump == 'PyPI': return re.sub(r'[-_.]+', '-', n.lower())
    if dump in ('npm', 'NuGet', 'Packagist'): return n.lower()
    return n

os.makedirs(os.path.join(case, 'osv'), exist_ok=True)
for dump, w in sorted(wanted.items()):
    names = {norm(dump, n) for n in w['names']}
    releases = set(w['releases']) if w['releases'] is not None else None
    src = os.path.join(mirror, dump, 'all.zip')
    if not os.path.exists(src):
        print(f'{dump}: no dump in the mirror'); continue
    kept = 0
    first = None
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(os.path.join(case, 'osv', f'{dump}.zip'), 'w', zipfile.ZIP_DEFLATED) as zout:
        for info in sorted(zin.infolist(), key=lambda i: i.filename):
            raw = zin.read(info)
            try: rec = json.loads(raw)
            except ValueError: continue
            if first is None: first = (info.filename, raw)
            for a in rec.get('affected', []):
                p = a.get('package') or {}
                if norm(dump, p.get('name', '')) in names and (releases is None or p.get('ecosystem') in releases):
                    zi = zipfile.ZipInfo(info.filename, date_time=(2026, 11, 28, 0, 0, 0))
                    zi.compress_type = zipfile.ZIP_DEFLATED
                    zout.writestr(zi, raw); kept += 1
                    break
        if kept == 0 and first is not None:
            # unzip rejects an empty archive (exit 1): keep one record the case does not use, so the dump reads as
            # "0 relevant advisories" instead of "could not be read".
            zi = zipfile.ZipInfo(first[0], date_time=(2026, 11, 28, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, first[1])
    print(f'{dump}: {kept} records for {len(names)} package names, releases {sorted(releases) if releases else "all"}')
