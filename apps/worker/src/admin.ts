#!/usr/bin/env -S npx tsx
/**
 * cvecatcher-admin: one-shot operations against a deployment's database (same env as the worker).
 *
 *   seed      tenant from config; a repo target per VC_DEV_LOCAL_REPOS entry (or --target owner/repo), on --branch;
 *             teams + default team from the repo's ownership.yaml (if present)
 *   secret    `secret <name>`: stores the tenant secret <name> from stdin (never argv), KMS-encrypted
 *   backfill  full OSV bulk import (--ecosystems <list>, default: every language ecosystem in the ecosystem table; dumps cached under --mirror), then KEV + EPSS
 *
 * Idempotent: re-running updates in place.
 */
import { parseArgs } from 'node:util';
import { resolve } from 'node:path';
import { DEFAULT_OSV_BACKFILL, sha256Hex, type Target, type TenantContext } from '@cvecatcher/contracts';
import {
  createPgDb, FetchHttpClient, JsonLogger, LocalCheckoutGitHubClient, migrate, NodeCommandRunner, parseDeploymentConfig,
} from '@cvecatcher/platform-core';
import { PgSecretStore, PgTenantRepository } from '@cvecatcher/platform-core';
import { EpssFeed, KevFeed, PgAdvisoryStore, backfillEnrichments, importOsvBulk } from '@cvecatcher/advisory-plane';
import { PgTargetRepository } from '@cvecatcher/inventory';
import { loadOwnershipConfig, PgTeamRepository, syncTeamsFromConfig } from '@cvecatcher/ownership';
import { bootstrapTenant, createKms, migrationDirs } from './compose.js';
import { parseWorkerExtraEnv } from './extra-env.js';

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { target: { type: 'string', multiple: true }, ecosystems: { type: 'string' }, mirror: { type: 'string' }, 'internet-facing': { type: 'boolean' }, branch: { type: 'string' } },
  });
  const cmd = positionals[0];
  if (cmd !== 'seed' && cmd !== 'backfill' && cmd !== 'secret') {
    console.error('usage: cvecatcher-admin seed [--target owner/repo]... [--branch main] [--internet-facing] | secret <name> < value | backfill [--ecosystems npm,PyPI,...] [--mirror dir]');
    process.exit(2);
  }
  const config = parseDeploymentConfig({ ...process.env, VC_COMPONENT: 'worker' });
  const extra = parseWorkerExtraEnv(process.env);
  const logger = new JsonLogger({ app: 'cvecatcher-admin' });
  const db = await createPgDb(config.databaseUrl!);
  try {
    await migrate(db, migrationDirs());
    const clock = { now: () => new Date() };
    const ctx: TenantContext = { tenantId: config.tenant.id, region: config.tenant.region, logger };

    if (cmd === 'secret') {
      const name = positionals[1];
      if (!name) throw new Error('usage: cvecatcher-admin secret <name> < value');
      const chunks: Buffer[] = [];
      for await (const c of process.stdin) chunks.push(c as Buffer);
      const value = Buffer.concat(chunks).toString('utf8').trim();
      if (!value) throw new Error('empty secret value on stdin');
      await new PgSecretStore(db, createKms(config, db, logger)).put(config.tenant.id, name, value);
      console.log(`secret ${name} stored for ${config.tenant.id}`);
    } else if (cmd === 'seed') {
      await bootstrapTenant(new PgTenantRepository(db), config, clock);
      const repos = { ...(extra.devLocalRepos ?? {}) };
      for (const t of values.target ?? []) if (!repos[t]) repos[t] = '';
      const targets = new PgTargetRepository(db);
      const teams = new PgTeamRepository(db);
      const gh = extra.devLocalRepos ? new LocalCheckoutGitHubClient(extra.devLocalRepos) : null;
      for (const ref of Object.keys(repos).sort()) {
        const target: Target = {
          id: `repo-${sha256Hex(ref).slice(0, 12)}`, tenantId: config.tenant.id, kind: 'repo', ref, defaultBranch: values.branch ?? 'main',
          internetFacing: !!values['internet-facing'], environment: 'prod',
        };
        await targets.upsert(ctx, target);
        console.log(`target ${target.id} -> ${ref}`);
        const yaml = gh ? await gh.readFile(ctx, ref, 'ownership.yaml') : null;
        if (yaml) {
          const r = await syncTeamsFromConfig(ctx, teams, loadOwnershipConfig(yaml));
          console.log(`teams from ${ref}/ownership.yaml: ${JSON.stringify(r)}`);
        }
      }
    } else {
      const store = new PgAdvisoryStore(db);
      const http = new FetchHttpClient();
      const ecosystems = (values.ecosystems ?? DEFAULT_OSV_BACKFILL.join(',')).split(',').map((s) => s.trim()).filter(Boolean);
      const t0 = Date.now();
      const res = await importOsvBulk({
        ecosystems, store, runner: new NodeCommandRunner(), http, logger,
        mirrorDir: resolve(values.mirror ?? '.cvecatcher/osv-mirror'), cacheDownloads: true, batchSize: 2000,
      });
      for (const r of res.ecosystems) console.log(`${r.ecosystem}: ${r.imported} imported, ${r.skipped} skipped`);
      console.log(`osv backfill: ${Math.round((Date.now() - t0) / 1000)}s, cursor ${res.cursor}`);
      await store.setCursor('kev', null);
      await store.setCursor('epss', null);
      console.log('kev', await backfillEnrichments(new KevFeed({ http, logger }), store, logger));
      console.log('epss', await backfillEnrichments(new EpssFeed({ http, logger }), store, logger));
    }
  } finally {
    await db.close();
  }
}

main().catch((e) => {
  console.error(e instanceof Error ? e.stack ?? e.message : e);
  process.exit(1);
});
