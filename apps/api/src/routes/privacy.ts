/**
 * GDPR data-subject requests, keyed by personal_refs id (the API never accepts a raw handle or email).
 * - export (Art. 15): the ref's metadata, the external id it stands for, the audit events where the person acted,
 *   and the findings that reference them. Resolving the external id is audited (PersonalRefStore contract).
 * - erase (Art. 17): PersonalRefStore.erase(); the ref stays as a tombstone, so the hash-chained audit log keeps
 *   verifying while no longer pointing to a person.
 */
import type { AuditEvent } from '@cvecatcher/contracts';
import { isPersonalRefId } from '@cvecatcher/platform-core';
import { collectFindings } from '../findings-query.js';
import { HttpError, readJson, requireRecord } from '../http.js';
import type { RequestContext, Route } from '../router.js';

const AUDIT_PAGE = 1000;

function parseRef(v: unknown): string {
  if (typeof v !== 'string' || !isPersonalRefId(v)) throw new HttpError(400, 'ref must be a personal_refs id (pr_...)');
  return v;
}

async function auditEventsBy(ctx: RequestContext, ref: string): Promise<AuditEvent[]> {
  const out: AuditEvent[] = [];
  let afterSeq = 0;
  for (;;) {
    const page = await ctx.deps.audit.list(ctx.tenant.tenantId, { afterSeq, limit: AUDIT_PAGE });
    for (const e of page) if (e.actor.ref === ref || e.subject.id === ref) out.push(e);
    if (page.length < AUDIT_PAGE) return out;
    afterSeq = page.at(-1)!.seq;
  }
}

export const privacyRoutes: Route[] = [
  {
    method: 'GET',
    path: '/v1/privacy/export',
    permission: 'privacy.read',
    async handler(ctx) {
      const ref = parseRef(ctx.url.searchParams.get('ref'));
      const meta = await ctx.deps.personalRefs.get(ctx.tenant.tenantId, ref);
      if (!meta) throw new HttpError(404, 'unknown personal ref');
      // Record the access first: if the audit write fails, nothing personal is disclosed.
      await ctx.audit('privacy.exported', { type: 'personal_ref', id: ref }, { erased: !!meta.erasedAt });
      const externalId = await ctx.deps.personalRefs.resolve(ctx.tenant.tenantId, ref);
      const findings = (await collectFindings(ctx.deps.findings, ctx.tenant, { kind: 'tenant' }))
        .filter((f) => f.assigneeRef === ref || f.verdict?.actorRef === ref)
        .map((f) => ({ id: f.id, advisoryId: f.advisoryId, state: f.state, assignee: f.assigneeRef === ref, verdictBy: f.verdict?.actorRef === ref }));
      const events = (await auditEventsBy(ctx, ref)).map((e) => ({ seq: e.seq, at: e.at, action: e.action, subject: e.subject, asActor: e.actor.ref === ref }));
      return {
        json: { ref: meta, externalId, findings, auditEvents: events },
        headers: { 'Content-Disposition': `attachment; filename="privacy-export-${ref}.json"` },
      };
    },
  },
  {
    method: 'POST',
    path: '/v1/privacy/erase',
    permission: 'privacy.erase',
    async handler(ctx) {
      const ref = parseRef(requireRecord(await readJson(ctx.req, ctx.deps.maxBodyBytes))['ref']);
      const meta = await ctx.deps.personalRefs.get(ctx.tenant.tenantId, ref);
      if (!meta) throw new HttpError(404, 'unknown personal ref');
      const alreadyErased = !!meta.erasedAt;
      await ctx.deps.personalRefs.erase(ctx.tenant.tenantId, ref);
      await ctx.audit('privacy.erased', { type: 'personal_ref', id: ref }, { alreadyErased });
      const after = await ctx.deps.personalRefs.get(ctx.tenant.tenantId, ref);
      const chain = await ctx.deps.audit.verify(ctx.tenant.tenantId);
      return { json: { ref, erasedAt: after?.erasedAt ?? null, alreadyErased, auditChain: chain } };
    },
  },
];
