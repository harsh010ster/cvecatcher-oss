"""Pairwise reference fixtures transcribed mechanically from the upstream projects' own test data, for ecosystems whose
reference tool is not available where fixtures are recorded (no rpm, apk-tools, PHP or .NET). Run by hand:

  curl -sSfLO https://raw.githubusercontent.com/rpm-software-management/rpm/master/tests/rpmvercmp.at
  curl -sSfL  https://raw.githubusercontent.com/alpinelinux/apk-tools/v2.14.4/test/version.data -o apk-version.data
  curl -sSfLO https://raw.githubusercontent.com/composer/semver/main/tests/ComparatorTest.php
  curl -sSfLO https://raw.githubusercontent.com/NuGet/NuGet.Client/dev/test/NuGet.Core.Tests/NuGet.Versioning.Test/VersionComparerTests.cs
  curl -sSfLO https://raw.githubusercontent.com/composer/semver/main/tests/VersionParserTest.php
  curl -sSfLO https://raw.githubusercontent.com/dart-lang/tools/main/pkgs/pub_semver/test/version_test.dart
  python3 -I upstream_pairs.py rpm rpmvercmp.at > ../rpm.json      (and apk / composer / nuget likewise)
  python3 -I upstream_pairs.py composer-normalize VersionParserTest.php > ../composer-normalize.json
  python3 -I upstream_pairs.py pub version_test.dart > ../pub.json

The downloaded files are only parsed as text, never executed. Output: {"pairs": [[a, op, b], ...]} where op is one of
< <= = >= > != and the relation holds in the reference implementation.
"""
import json, re, sys

eco, path = sys.argv[1], sys.argv[2]
text = open(path, encoding='utf-8').read()
pairs, source = [], ''
NEG = {'<': '>=', '<=': '>', '>': '<=', '>=': '<', '=': '!=', '!=': '='}

if eco == 'rpm':
    source = 'rpm tests/rpmvercmp.at (rpmvercmp(), one EVR component)'
    for a, b, r in re.findall(r'^RPMVERCMP\(([^,]*), ([^,]*), (-?1|0)\)', text, re.M):
        pairs.append([a, {'-1': '<', '0': '=', '1': '>'}[r], b])
elif eco == 'apk':
    source = 'apk-tools v2.14.4 test/version.data (apk_version_compare)'
    for line in text.split('\n'):
        if '#' in line or not line.strip():
            continue  # the commented lines exercise invalid input (string-sort fallback)
        a, op, b = line.split()
        pairs.append([a, op, b])
elif eco == 'composer':
    source = 'composer/semver tests/ComparatorTest.php (Comparator::compare; dev-* branches omitted)'
    providers = {'greaterThanProvider': '>', 'greaterThanOrEqualToProvider': '>=', 'lessThanProvider': '<',
                 'lessThanOrEqualToProvider': '<=', 'equalToProvider': '=', 'notEqualToProvider': '!='}
    for name, body in re.findall(r'function (\w+Provider)\(\)\s*\{\s*return array\((.*?)\n\s*\);', text, re.S):
        for args in re.findall(r"array\(([^()]*)\)", body):
            vals = [x.strip() for x in args.split(',')]
            strs = [v.strip("'") for v in vals]
            if name == 'compareProvider':
                a, op, b, exp = strs
            else:
                a, b, exp = strs
                op = providers[name]
            if a.startswith('dev-') or b.startswith('dev-'):
                continue
            op = {'==': '=', '<>': '!='}.get(op, op)
            pairs.append([a, op if exp == 'true' else NEG[op], b])
elif eco == 'nuget':
    source = 'NuGet.Client NuGet.Versioning.Test/VersionComparerTests.cs (VersionComparer.Default)'
    methods = {'VersionComparisonDefaultEqual': '=', 'VersionComparisonDefaultEqualWithNuGetVersion': '=',
               'VersionComparisonDefaultNotEqualWithNuGetVersion': '!=', 'VersionComparisonDefaultLess': '<'}
    pending = []
    for line in text.split('\n'):
        m = re.search(r'\[InlineData\("([^"]*)", "([^"]*)"\)\]', line)
        if m:
            pending.append((m.group(1), m.group(2)))
            continue
        m = re.search(r'public void (\w+)\(', line)
        if m:
            op = methods.get(m.group(1))
            if op:
                pairs.extend([a, op, b] for a, b in pending)
            pending = []
elif eco == 'composer-normalize':
    # VersionParser::normalize expectations: successfulNormalizedVersions (input -> normalized) and
    # failingNormalizedVersions (must throw). Branch/alias/stability-flag inputs are kept: normalize handles them.
    def provider(name):
        m = re.search(r'function ' + name + r'\(\)\s*\{\s*return array\((.*?)\n\s*\);', text, re.S)
        rows = []
        for line in m.group(1).split('\n'):
            if line.strip().startswith('//'):
                continue
            a = re.search(r"=> array\((.*)\),?\s*$", line)
            if a:
                rows.append([x for x in re.findall(r"'((?:[^'\\]|\\.)*)'", a.group(1))])
        return rows
    out = {'ecosystems': ['composer'], 'reference': 'composer/semver tests/VersionParserTest.php (VersionParser::normalize)',
           'recordedWith': 'record/upstream_pairs.py',
           'normalize': [r[:2] for r in provider('successfulNormalizedVersions')],
           'invalid': [r[0] for r in provider('failingNormalizedVersions')]}
    json.dump(out, sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write('\n')
    sys.exit(0)
elif eco == 'pub':
    # pub_semver's 'comparison' group: "A correctly sorted list of versions" (build metadata takes part in the order).
    m = re.search(r"group\('comparison'.*?var versions = \[(.*?)\];", text, re.S)
    versions = re.findall(r"'([^']*)'", m.group(1))
    json.dump({'ecosystems': ['pub'], 'reference': 'pub_semver test/version_test.dart (Version.compareTo, comparison group)',
               'recordedWith': 'record/upstream_pairs.py', 'order': [[v] for v in versions], 'rejected': []},
              sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write('\n')
    sys.exit(0)
else:
    sys.exit(f'unknown ecosystem {eco}')

json.dump({'ecosystems': [eco], 'reference': source, 'recordedWith': 'record/upstream_pairs.py', 'pairs': pairs},
          sys.stdout, indent=1, ensure_ascii=False)
sys.stdout.write('\n')
