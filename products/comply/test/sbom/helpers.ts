/**
 * Test helpers for WP-133: golden-corpus inventories and the official JSON schemas.
 *
 * - Golden inventories: what `vc scan` inventories for each golden-corpus case (readers, static resolution and the
 *   recorded cdxgen output, replayed like apps/cli/test/golden.test.ts), stored in fixtures/golden-inventories (see its
 *   README) and mapped back with @cvecatcher/inventory's own CycloneDX mapping. comply does not depend on inventory (its package.json is not
 *   WP-133's to edit), so the test imports inventory's source by path; the integrator may add it as a devDependency.
 * - Validation: ajv 8 (the workspace's copy, resolved through packages/ai, which depends on it) with the official
 *   schemas vendored in ./schemas (sources and sha256 in ./schemas/README.md).
 */
import { readFileSync, readdirSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Asset, Sbom, Target } from '@cvecatcher/contracts';
import { cycloneDxToSbom, parseCycloneDxJson } from '../../../../packages/inventory/src/cyclonedx.js';

const here = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = join(here, '../../../..');
const FIXTURES = join(here, 'fixtures/golden-inventories');

export const TENANT = 'tenant-sbom';
export const REVISION = '0123456789abcdef0123456789abcdef01234567';
export const GENERATED_AT = '2026-12-01T10:00:00.000Z';

export function goldenCases(): string[] {
  return readdirSync(FIXTURES)
    .filter((f) => f.endsWith('.cdx.json.gz'))
    .map((f) => f.slice(0, -'.cdx.json.gz'.length))
    .sort();
}

export function targetFor(name: string): Target {
  return { id: `tgt-${name}`, tenantId: TENANT, kind: 'repo', ref: `golden/${name}`, environment: 'prod', internetFacing: false };
}

export function goldenSbom(name: string): { sbom: Sbom; target: Target } {
  const text = gunzipSync(readFileSync(join(FIXTURES, `${name}.cdx.json.gz`))).toString('utf8');
  const target = targetFor(name);
  const sbom = cycloneDxToSbom(parseCycloneDxJson(text), {
    tenantId: TENANT,
    targetId: target.id,
    generatedAt: GENERATED_AT,
    generator: { name: 'cdxgen', version: 'golden' },
    sourceRevision: REVISION,
  });
  return { sbom, target };
}

type ValidateFn = ((data: unknown) => boolean) & { errors?: unknown[] | null };
interface AjvLike {
  addSchema(schema: object): AjvLike;
  addFormat(name: string, format: RegExp | ((s: string) => boolean)): AjvLike;
  compile(schema: object): ValidateFn;
}

const requireFromAi = createRequire(join(REPO_ROOT, 'packages/ai/package.json'));
const schema = (f: string) => JSON.parse(readFileSync(join(here, 'schemas', f), 'utf8')) as Record<string, unknown>;

function addFormats(ajv: AjvLike): void {
  const dateTime = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
  ajv.addFormat('date-time', dateTime);
  ajv.addFormat('uri', (s) => /^[a-z][a-z0-9+.-]*:\S+$/i.test(s));
  ajv.addFormat('iri-reference', (s) => !/\s/.test(s));
  ajv.addFormat('uri-reference', (s) => !/\s/.test(s));
  ajv.addFormat('email', (s) => /^[^\s@]+@[^\s@]+$/.test(s));
  ajv.addFormat('idn-email', (s) => /^[^\s@]+@[^\s@]+$/.test(s));
  ajv.addFormat('regex', (s) => {
    try {
      new RegExp(s);
      return true;
    } catch {
      return false;
    }
  });
}

let cdx: ValidateFn | undefined;
let spdx: ValidateFn | undefined;

export function cycloneDxValidator(): ValidateFn {
  if (!cdx) {
    const Ajv = requireFromAi('ajv').default as new (o: object) => AjvLike;
    const ajv = new Ajv({ strict: false, allErrors: true });
    addFormats(ajv);
    ajv.addSchema(schema('spdx.schema.json')).addSchema(schema('jsf-0.82.schema.json'));
    cdx = ajv.compile(schema('bom-1.6.schema.json'));
  }
  return cdx;
}

export function spdxValidator(): ValidateFn {
  if (!spdx) {
    const Ajv2019 = requireFromAi('ajv/dist/2019').default as new (o: object) => AjvLike;
    const ajv = new Ajv2019({ strict: false, allErrors: true });
    addFormats(ajv);
    spdx = ajv.compile(schema('spdx-2.3.schema.json'));
  }
  return spdx;
}

export function errorsOf(v: ValidateFn): string {
  return JSON.stringify((v.errors ?? []).slice(0, 5), null, 1);
}

/** Order-independent identity of an inventory: package identity, version text, manifest path. */
export function componentSet(assets: readonly Asset[]): string[] {
  const rows = assets.map((a) => {
    const exact = (a.versionStatus ?? 'exact') === 'exact';
    const ref = a.purl ? (exact ? a.purl : a.purl.replace(/@[^?#]*/, '')) : a.cpe!;
    return `${ref}|${exact ? a.version : '~'}|${a.location.manifestPath ?? ''}`;
  });
  return [...new Set(rows)].sort();
}
