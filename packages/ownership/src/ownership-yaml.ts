/**
 * ownership.yaml ownership source: ordered rules, first match wins.
 * The `default` entry is NOT applied here; the resolver falls back to TeamRepository.defaultTeamId()
 * (which syncTeamsFromConfig() keeps in line with ownership.yaml's `default`).
 */
import type { Asset, OwnerMatch, OwnershipSource, Target, TenantContext } from '@cvecatcher/contracts';
import { describeRule, MATCH_KEYS, type MatchKey, type OwnershipConfig, type OwnershipRule } from './config.js';
import { globToRegExp, normalizeRepoPath } from './glob.js';
import type { OwnershipConfigProvider } from './providers.js';

/** The values a rule can match against for one asset. undefined = the rule key cannot match. */
export type RuleSubject = Record<MatchKey, string | undefined>;

export interface OwnershipYamlSourceOptions {
  config: OwnershipConfigProvider;
  /**
   * Optional override for an asset's department. By default `Target.department` (contracts v0.2) is used.
   */
  departmentOf?: (asset: Asset, target: Target) => string | undefined;
}

export function ruleSubject(asset: Asset, target: Target, departmentOf?: OwnershipYamlSourceOptions['departmentOf']): RuleSubject {
  return {
    repo: target.kind === 'repo' ? target.ref : undefined,
    image: target.kind === 'image' ? target.ref : undefined,
    vendor: asset.vendor,
    department: departmentOf?.(asset, target) ?? target.department,
    path: asset.location.manifestPath ? normalizeRepoPath(asset.location.manifestPath) : undefined,
  };
}

const regexCache = new Map<string, RegExp>();
function compiled(key: MatchKey, glob: string): RegExp {
  // Vendor and department names are compared case-insensitively; repo/image/path are case-sensitive.
  const ci = key === 'vendor' || key === 'department';
  const k = `${ci ? 'i' : 's'}\0${glob}`;
  let re = regexCache.get(k);
  if (!re) {
    re = globToRegExp(key === 'path' ? normalizeRepoPath(glob) : glob, { caseInsensitive: ci });
    regexCache.set(k, re);
  }
  return re;
}

export function ruleMatches(rule: OwnershipRule, subject: RuleSubject): boolean {
  for (const key of MATCH_KEYS) {
    const globs = rule.match[key];
    if (!globs) continue;
    const value = subject[key];
    if (value === undefined) return false;
    if (!globs.some((g) => compiled(key, g).test(value))) return false;
  }
  return true;
}

/** Pure: first rule (in file order) that matches, or null. */
export function firstMatchingRule(config: OwnershipConfig, subject: RuleSubject): OwnershipRule | null {
  return config.rules.find((r) => ruleMatches(r, subject)) ?? null;
}

export class OwnershipYamlSource implements OwnershipSource {
  readonly key = 'ownership-yaml' as const;
  constructor(private readonly opts: OwnershipYamlSourceOptions) {}

  async resolve(ctx: TenantContext, asset: Asset, target: Target): Promise<OwnerMatch | null> {
    const config = await this.opts.config(ctx, target);
    if (!config) return null;
    const rule = firstMatchingRule(config, ruleSubject(asset, target, this.opts.departmentOf));
    if (!rule) return null;
    return { teamId: rule.team, resolvedBy: 'ownership-yaml', matchedRule: describeRule(rule) };
  }
}
