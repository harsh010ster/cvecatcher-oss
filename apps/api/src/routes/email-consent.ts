/**
 * Optional e-mail (alerts, scan-done mails, the weekly summary) is opt-in per person, default off.
 *
 *   GET /v1/email-consent   signed in   { optedIn, optedInAt?, optedOutAt?, asked }; `asked` is false until the person
 *                                       answered once, which is when the first-run card stops showing
 *   PUT /v1/email-consent   signed in   { optedIn: boolean }
 */
import { hasEmailOptIn, type EmailConsentState, type EmailConsentStore } from '@cvecatcher/contracts';
import { requireSession } from '../auth/hosted.js';
import type { PublicRoute } from '../auth/session-auth.js';
import { HttpError, readJson, requireRecord } from '../http.js';
import type { Route } from '../router.js';

export const EMAIL_CONSENT_SESSION_ROUTES: readonly PublicRoute[] = [
  { method: 'GET', path: '/v1/email-consent' },
  { method: 'PUT', path: '/v1/email-consent' },
];

function consentJson(st: EmailConsentState | null) {
  return {
    optedIn: hasEmailOptIn(st),
    ...(st?.optedInAt ? { optedInAt: st.optedInAt } : {}),
    ...(st?.optedOutAt ? { optedOutAt: st.optedOutAt } : {}),
    asked: !!(st?.optedInAt || st?.optedOutAt),
  };
}

export function emailConsentRoutes(opts: { store: EmailConsentStore }): Route[] {
  return [
    {
      method: 'GET',
      path: '/v1/email-consent',
      permission: 'workspace.read',
      async handler(ctx) {
        return { json: consentJson(await opts.store.get(requireSession(ctx).userId)) };
      },
    },
    {
      method: 'PUT',
      path: '/v1/email-consent',
      permission: 'workspace.read',
      async handler(ctx) {
        const s = requireSession(ctx);
        const b = requireRecord(await readJson(ctx.req));
        for (const k of Object.keys(b)) if (k !== 'optedIn') throw new HttpError(400, `unknown field ${k.slice(0, 40)}`, { code: 'invalid_request' });
        if (typeof b['optedIn'] !== 'boolean') throw new HttpError(400, 'optedIn must be true or false', { code: 'invalid_request' });
        if (b['optedIn']) await opts.store.optIn(s.userId, ctx.now());
        else await opts.store.optOut(s.userId, ctx.now());
        await ctx.audit(b['optedIn'] ? 'account.email_opted_in' : 'account.email_opted_out', { type: 'user', id: s.userId });
        return { json: consentJson(await opts.store.get(s.userId)) };
      },
    },
  ];
}
