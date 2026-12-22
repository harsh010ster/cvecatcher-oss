import { readFile } from 'node:fs/promises';
import { describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import { EXAMPLE } from './fixtures.js';
import { describeRule, loadOwnershipConfig, OwnershipConfigError, undefinedTeamReferences } from '../src/config.js';


describe('loadOwnershipConfig', () => {
  it('parses the documented example', () => {
    const c = loadOwnershipConfig(EXAMPLE);
    expect(c.teams.map((t) => t.id)).toEqual(['it-ops', 'payments', 'platform']);
    expect(c.teams.find((t) => t.id === 'payments')).toEqual({
      id: 'payments', name: 'payments', channels: { slack: '#payments-sec', jira: 'PAY' }, notifyThreshold: 'medium', githubTeam: 'acme/payments',
    });
    expect(c.teams.find((t) => t.id === 'platform')).toMatchObject({ notifyThreshold: 'high', onCallSlackGroup: '@platform-oncall', department: 'engineering' });
    expect(c.teams.find((t) => t.id === 'it-ops')?.channels).toEqual({ servicenow: 'IT-OPS', msteams: 'it-ops' });
    expect(c.rules.map((r) => [r.index, r.team])).toEqual([[0, 'payments'], [1, 'platform'], [2, 'it-ops']]);
    expect(c.default).toBe('security-triage');
    expect(undefinedTeamReferences(c)).toEqual(['security-triage']);
    expect(describeRule(c.rules[0]!)).toBe('ownership.yaml:rules[0] {repo: acme/payments-*} -> payments');
  });

  it('is deterministic regardless of team key order', () => {
    const a = loadOwnershipConfig('teams:\n  b: {}\n  a: {}\n');
    const b = loadOwnershipConfig('teams:\n  a: {}\n  b: {}\n');
    expect(canonicalJson(a)).toBe(canonicalJson(b));
  });

  it('accepts lists of globs and multi-key rules', () => {
    const c = loadOwnershipConfig('rules:\n  - match: { repo: [a/x, a/y], path: "services/**" }\n    team: t\n');
    expect(c.rules[0]!.match).toEqual({ repo: ['a/x', 'a/y'], path: ['services/**'] });
  });

  it('accepts an empty file', () => {
    expect(loadOwnershipConfig('')).toEqual({ teams: [], rules: [] });
  });

  it('reports every problem at once', () => {
    const bad = `
teamz: {}
teams:
  Payments: { slack: 42, colour: red, notifyThreshold: urgent, department: hr }
  a: { github_team: acme/x }
  b: { github_team: "@ACME/X", channels: { pager: x } }
  c: { slack: "#c", channels: { slack: "#c2" } }
rules:
  - match: {}
    team: x
  - match: { owner: x }
  - team: y
    match: { repo: "" }
default: 7
`;
    let err: OwnershipConfigError | undefined;
    try { loadOwnershipConfig(bad); } catch (e) { err = e as OwnershipConfigError; }
    expect(err).toBeInstanceOf(OwnershipConfigError);
    const text = err!.issues.join('\n');
    for (const fragment of [
      'unknown top-level key "teamz"',
      'teams.Payments: team id must match',
      'teams.Payments.slack: must be a non-empty string',
      'teams.Payments: unknown key "colour"',
      'teams.Payments.notifyThreshold',
      'teams.Payments.department',
      'teams.b.github_team: "acme/x" is already used by team "a"',
      'teams.b.channels: unknown channel "pager"',
      'teams.c: channel "slack" set both inline and under channels',
      'rules[0].match: must be a non-empty mapping',
      'rules[1].match: unknown key "owner"',
      'rules[1].team: must be a team id',
      'rules[2].match.repo',
      'default: invalid team id',
    ]) expect(text).toContain(fragment);
  });

  it('rejects malformed YAML and duplicate keys', () => {
    expect(() => loadOwnershipConfig('teams: [')).toThrow(OwnershipConfigError);
    expect(() => loadOwnershipConfig('teams:\n  a: {}\n  a: {}\n')).toThrow(OwnershipConfigError);
    expect(() => loadOwnershipConfig('- a')).toThrow(/top level must be a mapping/);
  });

  it('the README example is valid', async () => {
    const readme = await readFile(new URL('../README.md', import.meta.url), 'utf8');
    const block = /```yaml\n([\s\S]*?)```/.exec(readme);
    expect(block).not.toBeNull();
    const c = loadOwnershipConfig(block![1]!);
    expect(c.rules.length).toBeGreaterThan(0);
  });
});
