/**
 * CODEOWNERS ownership source (GitHub semantics: gitignore-style patterns, last match wins).
 * Resolves per manifest path, so a monorepo routes each service to its own team.
 */
import type { Asset, Clock, OwnerMatch, OwnershipSource, Target, TenantContext } from '@cvecatcher/contracts';
import { CODEOWNERS_PATHS_BY_PROVIDER, isGitHostGap, providerOf, type OwnershipGitClient, type OwnershipGitRouter } from './git-hosts.js';
import { compileCodeownersPattern, normalizeRepoPath, type PathPattern } from './glob.js';
import { isTeamHandle, mapGithubTeam, TtlCache, type OwnershipConfigProvider } from './providers.js';

/** GitHub's lookup order; the first file found is used. */
export const CODEOWNERS_PATHS = ['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS'] as const;

export interface CodeownersEntry {
  /** 1-based line number in the file. */
  line: number;
  pattern: PathPattern;
  /** Owners as written. May be empty: an entry with no owners un-owns the matching paths. */
  owners: string[];
}

export interface CodeownersFile {
  path: string;
  entries: CodeownersEntry[];
}

/** Parses CODEOWNERS text. Unsupported lines (negation) are skipped, as GitHub does. */
export function parseCodeowners(text: string): CodeownersEntry[] {
  const out: CodeownersEntry[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    // Strip comments: `#` starts a comment unless escaped.
    let line = '';
    for (let j = 0; j < raw.length; j++) {
      if (raw[j] === '\\' && raw[j + 1] === '#') { line += '\\#'; j++; continue; }
      if (raw[j] === '#') break;
      line += raw[j];
    }
    line = line.trim();
    if (!line) return;
    // Tokens are whitespace-separated; `\ ` escapes a space inside the pattern.
    const tokens = line.match(/(?:\\.|\S)+/g) ?? [];
    const [pattern, ...owners] = tokens;
    if (!pattern || pattern.startsWith('!')) return;
    out.push({ line: i + 1, pattern: compileCodeownersPattern(pattern), owners });
  });
  return out;
}

/** Last matching entry wins (GitHub semantics). Returns null if nothing matches. */
export function matchCodeowners(entries: CodeownersEntry[], path: string): CodeownersEntry | null {
  const norm = normalizeRepoPath(path);
  for (let i = entries.length - 1; i >= 0; i--) {
    if (entries[i]!.pattern.matches(norm)) return entries[i]!;
  }
  return null;
}

export interface CodeownersSourceOptions {
  /** GitHubClient (or any client with readFile/listRepoTeams); used for every target when `git` is absent. */
  github: OwnershipGitClient;
  /** The target's own host client (GitLab, Bitbucket, ...). Absent = `github` for every target. */
  git?: OwnershipGitRouter;
  /** ownership.yaml, used to map @org/team handles to team ids via `github_team`. */
  config?: OwnershipConfigProvider;
  clock?: Clock;
  /** CODEOWNERS files are cached per (tenant, repo, ref). Default 5 minutes; 0 disables caching. */
  cacheTtlMs?: number;
}

export class CodeownersSource implements OwnershipSource {
  readonly key = 'codeowners' as const;
  private readonly cache: TtlCache<CodeownersFile | null>;

  constructor(private readonly opts: CodeownersSourceOptions) {
    this.cache = new TtlCache(opts.cacheTtlMs ?? 300_000, opts.clock);
  }

  clearCache(): void {
    this.cache.clear();
  }

  async resolve(ctx: TenantContext, asset: Asset, target: Target): Promise<OwnerMatch | null> {
    if (target.kind !== 'repo' || !asset.location.manifestPath) return null;
    const file = await this.load(ctx, target);
    if (!file) return null;
    const entry = matchCodeowners(file.entries, asset.location.manifestPath);
    if (!entry) return null;
    // Teams only: individual users/emails are personal data and are never used for routing.
    const team = entry.owners.find(isTeamHandle);
    if (!team) {
      ctx.logger.debug('codeowners: matching entry has no team owner', { file: file.path, line: entry.line, targetId: target.id });
      return null;
    }
    const config = this.opts.config ? await this.opts.config(ctx, target) : null;
    return {
      teamId: mapGithubTeam(team, config),
      resolvedBy: 'codeowners',
      matchedRule: `CODEOWNERS:${entry.pattern.source} ${team.toLowerCase()}`,
    };
  }

  private load(ctx: TenantContext, target: Target): Promise<CodeownersFile | null> {
    const ref = target.defaultBranch;
    const provider = providerOf(target);
    // GitHub keeps its historical cache key; other hosts add provider, host and connection (same repo name on two hosts).
    const key = provider === 'github' && !this.opts.git
      ? `${ctx.tenantId}\0${target.ref}\0${ref ?? ''}`
      : `${ctx.tenantId}\0${provider}\0${target.host ?? ''}\0${target.connectionId ?? ''}\0${target.ref}\0${ref ?? ''}`;
    return this.cache.get(key, async () => {
      try {
        // Inside the try: forTarget itself throws for a provider without a client.
        const client = this.opts.git ? this.opts.git.forTarget(target) : this.opts.github;
        for (const path of CODEOWNERS_PATHS_BY_PROVIDER[provider]) {
          const text = await client.readFile(ctx, target.ref, path, ref);
          if (text !== null) return { path, entries: parseCodeowners(text) };
        }
      } catch (e) {
        if (!isGitHostGap(e)) throw e;
        ctx.logger.warn('codeowners: git host unavailable for this target; ownership falls through', { target_id: target.id, provider, error: (e as Error).name });
      }
      return null;
    });
  }
}
