// @cvecatcher/web: the web app (WP-97, on WP-26's server), static bundle builder, and the app's api client.
export { createWebHandler, createWebServer, SECURITY_HEADERS, API_DOWN_PAGE, wantsPage, MAGIC_LINK_VERIFY_PATH, type WebServerOptions } from './server.js';
// /add-repo and its repository address check.
export { checkRepoUrl, type CheckedRepoUrl } from './client/repoUrl.js';
export { findRepo, ADD_REPO_PATH } from './client/views/addRepo.js';
export { buildStaticBundle, type BuildOptions, type BuildResult } from './build.js';
export { startWeb, proxyHttpClient, type RunningWeb, type StartWebDeps } from './main.js';
export { proxyUpstream, FORWARDED_REQUEST_HEADERS, FORWARDED_RESPONSE_HEADERS, type ApiUpstream, type UpstreamRequest, type UpstreamResponse } from './upstream.js';
export { HttpApiClient, CSRF_HEADER, errorFrom, findingsQueryString, matchesClientFilters, signInUrl, type FetchInit, type FetchLike, type HttpApiClientOptions } from './api/client.js';
export { MockApiClient, MOCK_SCAN_COUNTS, MOCK_LIMITS, createMockUpstream, demoDataset, queryKey, type MockApiOptions, type MockWorld } from './api/mock.js';
export * from './api/types.js';
// WP-115 reporting: dynamic urgency, new vs known vs fixed, the weekly trend (pure, browser-safe).
export { DEFAULT_DUE_DAYS, dueRuleText, dueText, noveltyOf, overdueStreak, rankByUrgency, scanIndex, urgencyOf, weeklyTrend, type DuePolicy, type ExploitationNow, type Urgency } from './client/urgency.js';
// The sidebar's entries (single list, grouped).
export { ADMIN_PAGES, NAV_ITEMS, navFor, navItemFor, type NavItem, type NavGroup } from './client/sidebar.js';
// Old addresses, scan progress wording, the connect callback kept through sign-in, settings choices.
export { redirectFor } from './client/router.js';
export { CAUSE_TEXT, GENERIC_FAILURE, STALE_AFTER_MS, doneLine, duration, failureText, isStale, remember, scanSteps, type ScanMemory, type ScanResult, type ScanStep } from './client/components/scanProgress.js';
export { CALLBACK_STASH_KEY, CALLBACK_STASH_MS, callbackParams, stashCallback, takeCallback } from './client/views/connect.js';
export { EMAIL_CHOICES, emailChoiceOf, teamWithChoice, type EmailChoice } from './client/views/settings.js';
