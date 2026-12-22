/**
 * ownership.yaml: the explicit ownership map (teams, ordered rules, default team).
 * loadOwnershipConfig() parses and strictly validates it; the result is normalized and deterministic
 * (teams sorted by id, rules kept in file order, match values kept in file order).
 */
import { parseDocument } from 'yaml';
import type { PriorityTier, Team, TeamChannels } from '@cvecatcher/contracts';

export type Department = NonNullable<Team['department']>;
export const DEPARTMENTS: readonly Department[] = ['engineering', 'it', 'security', 'other'];
export const PRIORITY_TIERS: readonly PriorityTier[] = ['critical', 'high', 'medium', 'low'];
export const CHANNEL_KEYS: readonly (keyof TeamChannels)[] = ['slack', 'jira', 'linear', 'msteams', 'servicenow'];
export const MATCH_KEYS = ['repo', 'image', 'vendor', 'department', 'path'] as const;
export type MatchKey = (typeof MATCH_KEYS)[number];

/** Used when a team does not set notifyThreshold. */
export const DEFAULT_NOTIFY_THRESHOLD: PriorityTier = 'high';
/** Used when ownership.yaml has no `default` and the store has no default team. */
export const FALLBACK_DEFAULT_TEAM_ID = 'security-triage';

const TEAM_ID_RE = /^[a-z0-9][a-z0-9._-]{0,99}$/;

export interface OwnershipTeamConfig {
  id: string;
  name: string;
  channels: TeamChannels;
  notifyThreshold: PriorityTier;
  onCallSlackGroup?: string;
  department?: Department;
  /** Normalized GitHub team handle: lower-case, no `@`, either "org/slug" or "slug". */
  githubTeam?: string;
}

/** Every key present must match (AND); within a key, any of the globs may match (OR). */
export type OwnershipRuleMatch = Partial<Record<MatchKey, string[]>>;

export interface OwnershipRule {
  /** 0-based position in the file; rules are evaluated in this order and the first match wins. */
  index: number;
  match: OwnershipRuleMatch;
  team: string;
}

export interface OwnershipConfig {
  teams: OwnershipTeamConfig[];
  rules: OwnershipRule[];
  default?: string;
}

export class OwnershipConfigError extends Error {
  constructor(readonly issues: string[]) {
    super(`Invalid ownership.yaml:\n  - ${issues.join('\n  - ')}`);
    this.name = 'OwnershipConfigError';
  }
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

export function normalizeGithubTeam(handle: string): string {
  return handle.trim().replace(/^@/, '').toLowerCase();
}

/** Parses and validates ownership.yaml. Throws OwnershipConfigError listing every problem found. */
export function loadOwnershipConfig(yamlText: string): OwnershipConfig {
  const doc = parseDocument(yamlText, { uniqueKeys: true, prettyErrors: false });
  if (doc.errors.length) throw new OwnershipConfigError(doc.errors.map((e) => `YAML: ${e.message.split('\n')[0]}`));
  return validateOwnershipConfig(doc.toJS() ?? {});
}

/** Validates an already-parsed object (e.g. from JSON). */
export function validateOwnershipConfig(raw: unknown): OwnershipConfig {
  const issues: string[] = [];
  if (!isObj(raw)) throw new OwnershipConfigError(['top level must be a mapping']);
  for (const k of Object.keys(raw)) {
    if (!['version', 'teams', 'rules', 'default'].includes(k)) issues.push(`unknown top-level key "${k}"`);
  }
  if (raw.version !== undefined && raw.version !== 1) issues.push('version must be 1');

  const teams = parseTeams(raw.teams, issues);
  const rules = parseRules(raw.rules, issues);

  let def: string | undefined;
  if (raw.default !== undefined && raw.default !== null) {
    if (typeof raw.default !== 'string' || !TEAM_ID_RE.test(raw.default)) issues.push(`default: invalid team id ${JSON.stringify(raw.default)}`);
    else def = raw.default;
  }

  if (issues.length) throw new OwnershipConfigError(issues);
  return { teams, rules, ...(def !== undefined ? { default: def } : {}) };
}

function parseTeams(raw: unknown, issues: string[]): OwnershipTeamConfig[] {
  if (raw === undefined || raw === null) return [];
  if (!isObj(raw)) {
    issues.push('teams must be a mapping of team id -> settings');
    return [];
  }
  const out: OwnershipTeamConfig[] = [];
  const byGithubTeam = new Map<string, string>();
  for (const id of Object.keys(raw).sort()) {
    const at = `teams.${id}`;
    if (!TEAM_ID_RE.test(id)) issues.push(`${at}: team id must match ${TEAM_ID_RE}`);
    const t = raw[id] ?? {};
    if (!isObj(t)) {
      issues.push(`${at}: must be a mapping`);
      continue;
    }
    const channels: TeamChannels = {};
    const setChannel = (key: keyof TeamChannels, v: unknown, where: string) => {
      if (v === null || v === undefined) return;
      if (typeof v !== 'string' || !v.trim()) return void issues.push(`${where}: must be a non-empty string or null`);
      if (channels[key] !== undefined) return void issues.push(`${at}: channel "${key}" set both inline and under channels`);
      channels[key] = v.trim();
    };
    const team: OwnershipTeamConfig = { id, name: id, channels, notifyThreshold: DEFAULT_NOTIFY_THRESHOLD };
    for (const [k, v] of Object.entries(t)) {
      if ((CHANNEL_KEYS as readonly string[]).includes(k)) setChannel(k as keyof TeamChannels, v, `${at}.${k}`);
      else if (k === 'channels') {
        if (v === null) continue;
        if (!isObj(v)) issues.push(`${at}.channels: must be a mapping`);
        else for (const [ck, cv] of Object.entries(v)) {
          if ((CHANNEL_KEYS as readonly string[]).includes(ck)) setChannel(ck as keyof TeamChannels, cv, `${at}.channels.${ck}`);
          else issues.push(`${at}.channels: unknown channel "${ck}" (allowed: ${CHANNEL_KEYS.join(', ')})`);
        }
      } else if (k === 'name') {
        if (typeof v !== 'string' || !v.trim()) issues.push(`${at}.name: must be a non-empty string`);
        else team.name = v.trim();
      } else if (k === 'notifyThreshold') {
        if (!(PRIORITY_TIERS as readonly unknown[]).includes(v)) issues.push(`${at}.notifyThreshold: must be one of ${PRIORITY_TIERS.join(', ')}`);
        else team.notifyThreshold = v as PriorityTier;
      } else if (k === 'onCallSlackGroup') {
        if (v === null) continue;
        if (typeof v !== 'string' || !v.trim()) issues.push(`${at}.onCallSlackGroup: must be a non-empty string`);
        else team.onCallSlackGroup = v.trim();
      } else if (k === 'department') {
        if (v === null) continue;
        if (!(DEPARTMENTS as readonly unknown[]).includes(v)) issues.push(`${at}.department: must be one of ${DEPARTMENTS.join(', ')}`);
        else team.department = v as Department;
      } else if (k === 'github_team') {
        if (v === null) continue;
        if (typeof v !== 'string' || !/^@?[A-Za-z0-9_.-]+(\/[A-Za-z0-9_.-]+)?$/.test(v.trim())) {
          issues.push(`${at}.github_team: must look like "org/team-slug" or "team-slug"`);
        } else {
          const gh = normalizeGithubTeam(v);
          const prev = byGithubTeam.get(gh);
          if (prev) issues.push(`${at}.github_team: "${gh}" is already used by team "${prev}"`);
          byGithubTeam.set(gh, id);
          team.githubTeam = gh;
        }
      } else issues.push(`${at}: unknown key "${k}"`);
    }
    out.push(team);
  }
  return out;
}

function parseRules(raw: unknown, issues: string[]): OwnershipRule[] {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) {
    issues.push('rules must be a list');
    return [];
  }
  const out: OwnershipRule[] = [];
  raw.forEach((r: unknown, index) => {
    const at = `rules[${index}]`;
    if (!isObj(r)) return void issues.push(`${at}: must be a mapping with "match" and "team"`);
    for (const k of Object.keys(r)) if (k !== 'match' && k !== 'team') issues.push(`${at}: unknown key "${k}"`);
    if (typeof r.team !== 'string' || !TEAM_ID_RE.test(r.team)) issues.push(`${at}.team: must be a team id`);
    const match: OwnershipRuleMatch = {};
    if (!isObj(r.match) || Object.keys(r.match).length === 0) {
      issues.push(`${at}.match: must be a non-empty mapping of ${MATCH_KEYS.join('/')} -> glob(s)`);
    } else {
      for (const [k, v] of Object.entries(r.match)) {
        if (!(MATCH_KEYS as readonly string[]).includes(k)) {
          issues.push(`${at}.match: unknown key "${k}" (allowed: ${MATCH_KEYS.join(', ')})`);
          continue;
        }
        const globs = Array.isArray(v) ? v : [v];
        if (globs.length === 0 || globs.some((g) => typeof g !== 'string' || !g.trim())) {
          issues.push(`${at}.match.${k}: must be a non-empty glob string or list of glob strings`);
          continue;
        }
        match[k as MatchKey] = globs.map((g) => (g as string).trim());
      }
    }
    if (typeof r.team === 'string') out.push({ index, match, team: r.team });
  });
  return out;
}

/** Team ids referenced by rules/default that have no entry under `teams` (sorted). */
export function undefinedTeamReferences(config: OwnershipConfig): string[] {
  const defined = new Set(config.teams.map((t) => t.id));
  const refs = new Set<string>(config.rules.map((r) => r.team));
  if (config.default) refs.add(config.default);
  return [...refs].filter((id) => !defined.has(id)).sort();
}

/** Builds the contract Team for a configured team. */
export function teamFromConfig(tenantId: string, t: OwnershipTeamConfig): Team {
  return {
    id: t.id,
    tenantId,
    name: t.name,
    channels: { ...t.channels },
    notifyThreshold: t.notifyThreshold,
    ...(t.onCallSlackGroup !== undefined ? { onCallSlackGroup: t.onCallSlackGroup } : {}),
    ...(t.department !== undefined ? { department: t.department } : {}),
  };
}

/** Human-readable, deterministic description of a rule for OwnerMatch.matchedRule. */
export function describeRule(rule: OwnershipRule): string {
  const parts = MATCH_KEYS.filter((k) => rule.match[k]).map((k) => `${k}: ${rule.match[k]!.join('|')}`);
  return `ownership.yaml:rules[${rule.index}] {${parts.join(', ')}} -> ${rule.team}`;
}
