"""Shared helpers for the WP-68 reference recorders (run by hand, never in CI)."""
import functools, json, sys


def read_inputs(paths):
    seen, out = set(), []
    for p in paths:
        with open(p, encoding='utf-8') as f:
            for line in f.read().split('\n'):
                if line == '' or line.startswith('#') or line in seen:
                    continue
                seen.add(line)
                out.append(line)
    return out


def groups(values, cmp):
    """Sorts with the reference comparator and groups equal neighbours. Ties keep input order (stable)."""
    s = sorted(values, key=functools.cmp_to_key(cmp))
    out = []
    for v in s:
        if out and cmp(out[-1][0], v) == 0:
            out[-1].append(v)
        else:
            out.append([v])
    # self-check: the reference order must itself be consistent on this list
    for i in range(len(out)):
        for j in range(i + 1, len(out)):
            assert cmp(out[i][0], out[j][0]) < 0, (out[i][0], out[j][0])
    return out


def emit(ecosystems, reference, recorder, order, rejected):
    json.dump({
        'ecosystems': ecosystems,
        'reference': reference,
        'recordedWith': recorder,
        'order': order,
        'rejected': sorted(rejected),
    }, sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write('\n')
