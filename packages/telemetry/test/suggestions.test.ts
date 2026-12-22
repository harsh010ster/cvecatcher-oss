/** "suggestion" feedback (feature request / problem report): validation, redaction, storage, insights. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import {
  InvalidFeedbackError, PgTelemetryStore, TELEMETRY_MIGRATIONS_DIR, computeInsights, suggestionKeywords, validateEvent, validateFeedback,
  type TelemetryFeedbackEntry,
} from '../src/index.js';
import { NOW, ago, hash } from './helpers.js';

const base = { tenantId: 't-acme', actor: hash('u1'), at: NOW };
const ws = (n: number, prefix = 'ws') => Array.from({ length: n }, (_, i) => `${prefix}-${i + 1}`);
const suggestion = (t: string, topic: 'feature' | 'problem', text: string, at = ago(1)): TelemetryFeedbackEntry =>
  ({ tenantId: t, actor: hash(`${t}-u`), kind: 'suggestion', topic, text, at });

describe('suggestion validation', () => {
  it('accepts a topic and one redacted line of text', () => {
    expect(validateFeedback({ ...base, kind: 'suggestion', topic: 'feature', text: 'GitLab support please, ask jane@acme.io\nsee https://acme.io/x' }))
      .toEqual({ ...base, kind: 'suggestion', topic: 'feature', text: 'GitLab support please, ask [email] see [url]' });
  });

  it('needs a topic and text, and takes nothing else', () => {
    expect(() => validateFeedback({ ...base, kind: 'suggestion', text: 'x' })).toThrow(/topic/);
    expect(() => validateFeedback({ ...base, kind: 'suggestion', topic: 'feature' })).toThrow(/text/);
    expect(() => validateFeedback({ ...base, kind: 'suggestion', topic: 'feature', text: '   ' })).toThrow(/text/);
    expect(() => validateFeedback({ ...base, kind: 'suggestion', topic: 'idea' as 'feature', text: 'x' })).toThrow(/topic/);
    expect(() => validateFeedback({ ...base, kind: 'suggestion', topic: 'problem', text: 'x', rating: 1 })).toThrow(InvalidFeedbackError);
    expect(() => validateFeedback({ ...base, kind: 'suggestion', topic: 'problem', text: 'x', advisoryId: 'CVE-2021-44228' })).toThrow(/topic and text only/);
    expect(() => validateFeedback({ ...base, kind: 'comment', topic: 'feature', text: 'x' })).toThrow(/only a suggestion/);
  });

  it('errors name the rule, never the text', () => {
    try {
      validateFeedback({ ...base, kind: 'suggestion', topic: 'nope' as 'feature', text: 'my-secret-repo' });
      expect.unreachable();
    } catch (e) {
      expect(String(e)).not.toMatch(/secret|nope/);
    }
  });

  it('the feedback_given event may carry kind suggestion and the topic, as enumerations', () => {
    expect(validateEvent({ name: 'feedback_given', tenantId: 't-a', at: NOW, props: { kind: 'suggestion', topic: 'problem' } }).props)
      .toEqual({ kind: 'suggestion', topic: 'problem' });
    expect(() => validateEvent({ name: 'feedback_given', tenantId: 't-a', at: NOW, props: { topic: 'my repo is slow' } })).toThrow(/enumeration/);
  });
});

describe('suggestion storage (PGlite)', () => {
  let db: Db;
  let store: PgTelemetryStore;
  beforeAll(async () => {
    db = await createPgliteDb();
    await migrate(db, [TELEMETRY_MIGRATIONS_DIR]);
    store = new PgTelemetryStore(db);
  });
  afterAll(async () => { await db.close(); });

  it('stores the topic and the redacted text, reads them back', async () => {
    await store.insertFeedback(suggestion('t-a', 'problem', 'Scan of /home/jane/app times out', ago(1)));
    expect(await store.feedbackSince(ago(2))).toEqual([
      { tenantId: 't-a', actor: hash('t-a-u'), kind: 'suggestion', topic: 'problem', text: 'Scan of [path] times out', at: ago(1) },
    ]);
  });

  it('the database refuses a suggestion without a topic and an unknown kind', async () => {
    await expect(db.withTenant('t-a', (sql) => sql.query(`INSERT INTO product_feedback (tenant_id, actor, kind, text, at) VALUES ('t-a', $1, 'suggestion', 'x', now())`, [hash('u')]))).rejects.toThrow();
    await expect(db.withTenant('t-a', (sql) => sql.query(`INSERT INTO product_feedback (tenant_id, actor, kind, text, at) VALUES ('t-a', $1, 'rant', 'x', now())`, [hash('u')]))).rejects.toThrow();
    await expect(db.withTenant('t-a', (sql) => sql.query(`INSERT INTO product_feedback (tenant_id, actor, kind, topic, at) VALUES ('t-a', $1, 'comment', 'other', now())`, [hash('u')]))).rejects.toThrow();
  });

  it('retention clears suggestion text after 180 days but keeps the topic', async () => {
    await store.insertFeedback(suggestion('t-b', 'feature', 'jira integration', ago(200)));
    const r = await store.prune(NOW);
    expect(r.texts).toBeGreaterThanOrEqual(1);
    const old = (await store.feedbackSince(ago(400))).find((f) => f.tenantId === 't-b');
    expect(old).toEqual({ tenantId: 't-b', actor: hash('t-b-u'), kind: 'suggestion', topic: 'feature', at: ago(200) });
  });
});

describe('suggestion insights', () => {
  it('maps text onto the keyword vocabulary only', () => {
    expect(suggestionKeywords('Please add GitLab and Jira, my repo acme/app is a pnpm workspace')).toEqual(['gitlab', 'jira', 'monorepo', 'npm']);
    expect(suggestionKeywords('jane doe lives at 5 main street')).toEqual([]);
  });

  it('counts by topic, shows themes and keywords of >= 3 workspaces, never the text', () => {
    const feedback: TelemetryFeedbackEntry[] = [
      ...ws(3).map((t) => suggestion(t, 'feature', `GitLab support for ${t}-hidden-project`)),
      ...ws(3).map((t) => suggestion(t, 'problem', 'scans are slow on our gitlab mirror')),
      suggestion('ws-9', 'feature', 'bitbucket please, from jane'),
      { tenantId: 'ws-1', actor: hash('c'), kind: 'comment', text: 'so slow', at: ago(1) },
    ];
    const r = computeInsights({ events: [], feedback }, { now: NOW });
    expect(r.suggestions.total).toBe(7);
    expect(r.suggestions.features).toBe(4);
    expect(r.suggestions.problems).toBe(3);
    expect(r.suggestions.keywords).toEqual([{ keyword: 'gitlab', topic: 'both', mentions: 6, workspaces: 3 }]);
    expect(r.suggestions.themes).toEqual([{ theme: 'coverage', mentions: 3, workspaces: 3 }, { theme: 'speed', mentions: 3, workspaces: 3 }]);
    // Suggestions are not comments: the single comment stays under its own (suppressed) count.
    expect(r.feedback.comments).toBeNull();
    expect(JSON.stringify(r)).not.toMatch(/hidden-project|jane|mirror|bitbucket/);
  });

  it('withholds counts below 3 workspaces', () => {
    const r = computeInsights({ events: [], feedback: [suggestion('a', 'feature', 'sso'), suggestion('b', 'feature', 'sso')] }, { now: NOW });
    expect(r.suggestions).toEqual({ total: null, features: null, problems: 0, themes: [], keywords: [] });
  });
});

describe('auto-merged fix PRs', () => {
  it('count as merged PRs but not as a person being active', () => {
    const tenants = ws(3);
    const auto = tenants.map((t) => ({ name: 'fix_pr_merged' as const, tenantId: t, at: ago(1), props: { ecosystem: 'npm', source: 'worker', auto: true } }));
    const r = computeInsights({ events: auto, feedback: [] }, { now: NOW });
    expect(r.activity.weeks.every((w) => w.activeWorkspaces === 0)).toBe(true);
    expect(r.quality.fixPrs[0]).toMatchObject({ ecosystem: 'npm', merged: 3 });
    const human = auto.map(({ props: { auto: _a, ...p }, ...e }) => ({ ...e, props: p }));
    expect(computeInsights({ events: human, feedback: [] }, { now: NOW }).activity.weeks.some((w) => w.activeWorkspaces === 3)).toBe(true);
    expect(validateEvent(auto[0]).props).toEqual({ auto: true, ecosystem: 'npm', source: 'worker' });
  });
});
