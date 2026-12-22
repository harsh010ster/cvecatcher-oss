/**
 * GitHub Actions `uses:` references as inventory (the most common blind spot: 33 of 34 golden repositories
 * had workflows the census could only name as "GitHub Actions uses: references ... not inventoried").
 *
 * Read statically from `.github/workflows/*.yml`, `.gitea|.forgejo/workflows`, `workflow-templates/` and composite
 * `action.yml` files. Each remote reference becomes one asset attributed to the file it is written in, so the census
 * no longer reports that file. Local actions (`./x`) are not dependencies; `docker://image` step images become `oci`
 * assets on the workflow file (`dockerStepAssets`).
 *
 * How the ref is read (what the workflow actually runs):
 *  - full SHA with a version comment (`@<40 hex> # v4.1.7`, the pinact/Renovate/Dependabot convention): the commented
 *    version, `exact`. The SHA is what runs; the comment is what the pinning tool wrote for it.
 *  - full SHA without a comment: `unresolved` (the version needs a tag lookup; never guessed);
 *  - full release tag (`v4.1.7`, `1.2.3`): `exact`;
 *  - moving major/minor tag (`v4`, `v4.1`): `range` (it follows the newest release of that line; matchers decide with
 *    `isMovingTag`, never as if it were `4.0.0`);
 *  - branch (`main`, `master`, `release/v1`) or expression (`${{ ... }}`): `unresolved`.
 *
 * Assets: purl `pkg:github/<owner>/<repo>@<ref>#<subpath>` (the purl type cdxgen uses for actions; matching labels it
 * "GitHub Actions"), `name` = `owner/repo` (the OSV "GitHub Actions" package name), scope `build`.
 * TODO(contracts): an Ecosystem 'github-actions' (OSV "GitHub Actions", GHSA "actions") so the main matcher evaluates
 * these assets; until then `matchActionAdvisories` in @cvecatcher/ecosystems does (PR "Contract-change requests").
 *
 * Pure apart from `applyActionsInventory` (reads a checkout). Output is sorted and deterministic.
 */
import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { assetId, type Asset, type Sbom } from '@cvecatcher/contracts';
import { DEFAULT_SKIP_DIRS } from './reconcile.js';
import { familiarImageName, imageRefPurl, parseImageRef } from './image-refs.js';

/** Workflow and composite-action files whose `uses:` lines are dependencies. */
export const ACTIONS_FILE = /(^|\/)(workflow-templates|\.(github|gitea|forgejo)\/workflows)\/[^/]+\.ya?ml$|(^|\/)action\.ya?ml$/;

export type ActionRefKind = 'sha' | 'tag' | 'moving-tag' | 'branch' | 'expression';

export interface ActionReference {
  /** Repo-relative file the reference is written in. */
  path: string;
  /** 1-based line of the `uses:`. */
  line: number;
  owner: string;
  repo: string;
  /** Path inside the action repository (`github/codeql-action/init` -> "init"; reusable workflows: ".github/workflows/x.yml"). */
  subpath?: string;
  /** The ref as written after `@`. */
  ref: string;
  refKind: ActionRefKind;
  /** Version the ref stands for: the tag itself, or the version comment of a SHA pin. */
  version?: string;
  versionStatus: 'exact' | 'range' | 'unresolved';
  /** A reusable workflow (`owner/repo/.github/workflows/x.yml@ref`), not a step action. */
  reusableWorkflow: boolean;
}

export interface ActionsDiscovery {
  references: ActionReference[];
  /** `docker://` image references (path, line, image as written). */
  dockerImages: { path: string; line: number; image: string }[];
  /** Files read. */
  files: string[];
}

const SHA = /^[0-9a-f]{40}$/i;
const FULL_VERSION = /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const MOVING = /^v?\d+(?:\.\d+)?$/;
/** The version a pinning tool writes after a SHA: `# v4.1.7`, `# tag=v4.1.7`, `# pin @v4.1.7`, `# v4.1.7 (2024-06-11)`. */
const COMMENT_VERSION = /#\s*(?:tag\s*[=:]\s*|pin\s*@?\s*|ratchet:[^@\s]+@|[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@)?(v?\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.-]+)?)\b/;
const USES = /^\s*(?:-\s+)?uses\s*:\s*(['"]?)([^'"#\s][^'"#]*?)\1\s*(#.*)?$/;
const NAME = /^[A-Za-z0-9_.-]+$/;

/** Classifies an action ref (pure). `comment` is the trailing comment of the `uses:` line, if any. */
export function classifyActionRef(ref: string, comment?: string): Pick<ActionReference, 'refKind' | 'version' | 'versionStatus'> {
  if (ref.includes('${{')) return { refKind: 'expression', versionStatus: 'unresolved' };
  if (SHA.test(ref)) {
    const v = comment ? COMMENT_VERSION.exec(comment)?.[1] : undefined;
    if (v && FULL_VERSION.test(v)) return { refKind: 'sha', version: v, versionStatus: 'exact' };
    if (v && MOVING.test(v)) return { refKind: 'sha', version: v, versionStatus: 'range' };
    return { refKind: 'sha', versionStatus: 'unresolved' };
  }
  if (FULL_VERSION.test(ref)) return { refKind: 'tag', version: ref, versionStatus: 'exact' };
  if (MOVING.test(ref)) return { refKind: 'moving-tag', version: ref, versionStatus: 'range' };
  return { refKind: 'branch', versionStatus: 'unresolved' };
}

/** `uses:` references of one workflow or action file (pure, sorted by line). */
export function parseActionUses(path: string, content: string): Pick<ActionsDiscovery, 'references' | 'dockerImages'> {
  const references: ActionReference[] = [];
  const dockerImages: ActionsDiscovery['dockerImages'] = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = USES.exec(lines[i]!);
    if (!m) continue;
    const value = m[2]!.trim();
    const comment = m[3];
    if (value.startsWith('./') || value.startsWith('../')) continue; // local action: part of this repository
    if (value.startsWith('docker://')) { dockerImages.push({ path, line: i + 1, image: value.slice('docker://'.length) }); continue; }
    const at = value.lastIndexOf('@');
    if (at <= 0) continue; // `uses: owner/repo` without a ref is invalid in GitHub Actions
    const [owner, repo, ...rest] = value.slice(0, at).split('/');
    const ref = value.slice(at + 1);
    if (!owner || !repo || !NAME.test(owner) || !NAME.test(repo) || !ref) continue;
    const subpath = rest.filter(Boolean).join('/') || undefined;
    references.push({
      path, line: i + 1, owner, repo, ...(subpath ? { subpath } : {}), ref, ...classifyActionRef(ref, comment),
      reusableWorkflow: !!subpath && /^\.github\/workflows\/[^/]+\.ya?ml$/.test(subpath),
    });
  }
  return { references, dockerImages };
}

/** Discovers references across files (pure). Input order does not matter. */
export function discoverActionReferences(files: readonly { path: string; content: string }[]): ActionsDiscovery {
  const out: ActionsDiscovery = { references: [], dockerImages: [], files: [] };
  for (const f of [...files].sort((a, b) => cmp(a.path, b.path))) {
    if (!ACTIONS_FILE.test(f.path)) continue;
    // A file named action.yml is only an action when it says so (runs:), not any YAML of that name.
    if (/(^|\/)action\.ya?ml$/.test(f.path) && !/^runs\s*:/m.test(f.content)) continue;
    const r = parseActionUses(f.path, f.content);
    out.files.push(f.path);
    out.references.push(...r.references);
    out.dockerImages.push(...r.dockerImages);
  }
  return out;
}

/** purl of a reference (`pkg:github/actions/checkout@v4#init`); the version is the ref as written (what runs). */
export function actionPurl(r: Pick<ActionReference, 'owner' | 'repo' | 'ref' | 'subpath'>): string {
  const enc = (s: string) => encodeURIComponent(s);
  return `pkg:github/${enc(r.owner.toLowerCase())}/${enc(r.repo.toLowerCase())}@${enc(r.ref)}${r.subpath ? `#${r.subpath.split('/').map(enc).join('/')}` : ''}`;
}

/** One asset per (file, action, ref), sorted by id. */
export function actionAssets(d: Pick<ActionsDiscovery, 'references'>, sbom: Pick<Sbom, 'tenantId' | 'targetId'>): Asset[] {
  const byId = new Map<string, Asset>();
  for (const r of d.references) {
    const purl = actionPurl(r);
    const id = assetId(sbom.tenantId, sbom.targetId, r.path, purl);
    if (byId.has(id)) continue;
    byId.set(id, {
      id, tenantId: sbom.tenantId, kind: 'package', purl, name: `${r.owner}/${r.repo}`.toLowerCase(),
      version: r.version ?? r.ref, versionStatus: r.versionStatus,
      location: { targetId: sbom.targetId, manifestPath: r.path, direct: true, scope: 'build' },
    });
  }
  return [...byId.values()].sort((a, b) => cmp(a.id, b.id));
}

/** `docker://` step images as `oci` assets on the workflow file (exact when tagged or pinned by digest). Sorted by id. */
export function dockerStepAssets(d: Pick<ActionsDiscovery, 'dockerImages'>, sbom: Pick<Sbom, 'tenantId' | 'targetId'>): Asset[] {
  const byId = new Map<string, Asset>();
  for (const x of d.dockerImages) {
    if (x.image.includes('${{')) continue;
    const r = parseImageRef(x.image);
    if (!r) continue;
    const purl = imageRefPurl(r);
    const id = assetId(sbom.tenantId, sbom.targetId, x.path, purl);
    if (byId.has(id)) continue;
    const tagged = (r.tag !== undefined && r.tag !== 'latest' && !/^(master|main|edge|nightly)$/.test(r.tag)) || r.digest !== undefined;
    byId.set(id, {
      id, tenantId: sbom.tenantId, kind: 'package', purl, ecosystem: 'oci', name: familiarImageName(r), version: r.tag ?? r.digest ?? 'latest',
      versionStatus: tagged ? 'exact' : 'unresolved', location: { targetId: sbom.targetId, manifestPath: x.path, direct: true, scope: 'build' },
    });
  }
  return [...byId.values()].sort((a, b) => cmp(a.id, b.id));
}

/** Reads every workflow/action file of a checkout (same skip dirs as reconcile; files over `maxBytes` skipped). */
export async function collectActionFiles(root: string, o: { excluded?: (rel: string) => boolean; maxBytes?: number } = {}): Promise<{ path: string; content: string }[]> {
  const max = o.maxBytes ?? 1024 * 1024;
  const out: { path: string; content: string }[] = [];
  const visit = async (dir: string): Promise<void> => {
    let entries;
    try { entries = await readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => cmp(a.name, b.name))) {
      const full = join(dir, e.name);
      const rel = relative(root, full).split(sep).join('/');
      if (o.excluded?.(rel)) continue;
      if (e.isDirectory()) {
        if (!DEFAULT_SKIP_DIRS.has(e.name) || e.name === '.github') await visit(full);
      } else if (e.isFile() && ACTIONS_FILE.test(rel)) {
        try {
          if ((await stat(full)).size <= max) out.push({ path: rel, content: await readFile(full, 'utf8') });
        } catch { /* unreadable: the census still names it */ }
      }
    }
  };
  await visit(root);
  return out;
}

/** Adds the checkout's action references to the SBOM (deduplicated, sorted). */
export async function applyActionsInventory(sbom: Sbom, o: { root: string; excluded?: (rel: string) => boolean }): Promise<{ sbom: Sbom; discovery: ActionsDiscovery }> {
  const discovery = discoverActionReferences(await collectActionFiles(o.root, o.excluded ? { excluded: o.excluded } : {}));
  const assets = [...actionAssets(discovery, sbom), ...dockerStepAssets(discovery, sbom)];
  if (!assets.length) return { sbom, discovery };
  const ids = new Set(sbom.components.map((c) => c.id));
  const components = [...sbom.components, ...assets.filter((a) => !ids.has(a.id))].sort((a, b) => cmp(a.id, b.id));
  return { sbom: { ...sbom, components }, discovery };
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
