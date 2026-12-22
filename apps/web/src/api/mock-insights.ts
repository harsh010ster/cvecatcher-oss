/** Sample GET /v1/admin/insights answer for the mock API (dev and screenshots); same shape as packages/telemetry's InsightsReport. */
export const MOCK_INSIGHTS = {
  generatedAt: '2026-11-30T12:00:00.000Z', window: { from: '2026-09-07T00:00:00.000Z', to: '2026-11-30T12:00:00.000Z', weeks: 12 }, minWorkspaces: 3, suppressedCells: 5,
  funnel: { cohort: 9, steps: [{ step: 'workspace_created', workspaces: 9, rate: 1 }, { step: 'finding_triaged', workspaces: null, rate: null }], timeToFirstReport: { workspaces: 6, p50Hours: 4.8, p90Hours: 60 } },
  activity: { weeks: [{ week: '2026-W48', activeWorkspaces: 3 }, { week: '2026-W49', activeWorkspaces: null }] },
  retention: { cohorts: [{ week: '2026-W47', size: 4, retained: [1, 0.75, null] }] },
  scanHealth: { scans: 8, failed: 3, failureRate: 0.375, failureReasons: [{ reason: 'timeout', scans: null }], byEcosystem: [{ ecosystem: 'npm', scans: 4, failureRate: 0, p50Ms: 2000, p95Ms: 90_000, components: 400, gapRate: 0.0375 }], coverageGaps: [{ kind: 'unread-manifest', ecosystem: null, basename: 'conanfile.txt', workspaces: 5, components: 0 }] },
  quality: { falsePositiveCandidates: [{ advisoryId: 'GHSA-aaaa-aaaa-aaaa', ecosystem: 'npm', reports: 4, workspaces: 3, notAffected: 0, reasons: { 'not-used': 3, 'wrong-version': 1 } }], fixPrs: [{ ecosystem: 'npm', opened: 6, merged: 3, failedCi: 3, mergeRate: 0.5, ciFailureRate: 0.5 }] },
  feedback: { thumbsUp: 3, thumbsDown: 0, reasons: [{ reason: 'not-used', reports: 5 }], comments: 4, themes: [{ theme: 'speed', mentions: 3, workspaces: 3 }] },
  cost: { currency: 'EUR', days: 30, activeWorkspaces: 4, scans: 8, repos: 10, totals: { computeSeconds: 2000, registryCalls: 160, advisoryCalls: 20, emailsSent: 1000, storageGb: 5 }, perScan: { computeSeconds: 250, registryCalls: 20, advisoryCalls: 2.5 }, monthly: { total: 61.3, server: 60, metered: 1.3, perActiveWorkspace: 15.33, perRepo: 6.13 }, perWorkspaceMetered: { p50: null, p95: null } },
};
