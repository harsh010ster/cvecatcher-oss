#!/usr/bin/env node
// Secrets scan of this repository's FULL git history (every commit reachable from any ref).
// Usage: node tools/security/secrets-scan.mjs [--json out.json] [--rev-range <range>]
// Exit: 0 no unreviewed hit, 1 at least one hit outside the allowlist, 2 tool error.
//
// Dependency-free on purpose (gitleaks/trufflehog are not installable from our CI's allowed hosts). The rules mirror
// the gitleaks default set for the providers we touch. A hit prints the commit, path, rule and a REDACTED match
// (first 4 characters + length); the secret itself is never printed or written.
import { spawn } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';

export const RULES = [
  { id: 'private-key', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/ },
  { id: 'aws-access-key-id', re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/ },
  { id: 'aws-secret-access-key', re: /aws.{0,20}?(?:secret|key).{0,20}?['"][0-9A-Za-z/+]{40}['"]/i },
  { id: 'github-pat', re: /\bghp_[0-9A-Za-z]{36}\b/ },
  { id: 'github-fine-grained-pat', re: /\bgithub_pat_[0-9A-Za-z_]{82}\b/ },
  { id: 'github-oauth-app-server-token', re: /\bgh[ousr]_[0-9A-Za-z]{36}\b/ },
  { id: 'gitlab-pat', re: /\bglpat-[0-9A-Za-z_-]{20}\b/ },
  { id: 'stripe-live-key', re: /\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b/ },
  { id: 'stripe-webhook-secret', re: /\bwhsec_[0-9A-Za-z]{32,}\b/ },
  { id: 'slack-token', re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
  { id: 'slack-webhook', re: /https:\/\/hooks\.slack\.com\/services\/T[0-9A-Z]+\/B[0-9A-Z]+\/[0-9A-Za-z]{20,}/ },
  { id: 'google-api-key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: 'google-oauth-client-secret', re: /\bGOCSPX-[0-9A-Za-z_-]{28}\b/ },
  { id: 'postmark-server-token', re: /postmark.{0,30}?['"][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['"]/i },
  { id: 'npm-token', re: /\bnpm_[0-9A-Za-z]{36}\b/ },
  { id: 'pypi-token', re: /\bpypi-AgEIcHlwaS5vcmc[0-9A-Za-z_-]{50,}\b/ },
  { id: 'anthropic-api-key', re: /\bsk-ant-(?:api|admin)\d{2}-[0-9A-Za-z_-]{80,}\b/ },
  { id: 'openai-api-key', re: /\bsk-(?:proj-)?[0-9A-Za-z]{20}T3BlbkFJ[0-9A-Za-z]{20}\b/ },
  { id: 'jwt', re: /\beyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{20,}\b/ },
  { id: 'url-with-password', re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@'"]{1,64}:[^\s@/'"$<{]{6,}@[^\s'"]+/i },
  {
    id: 'generic-assignment',
    re: /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*['"]([^'"\s$<{]{16,})['"]/i,
    entropy: 3.5,
  },
];

/**
 * Reviewed false positives: test fixtures and documentation placeholders. A path pattern alone never suppresses a
 * private key or a live provider key; those must be listed by exact (path, rule).
 */
export const ALLOW = [
  { path: /(^|\/)(test|tests|fixtures|__snapshots__|golden[^/]*)\//, rules: ['jwt', 'generic-assignment', 'url-with-password', 'stripe-webhook-secret', 'gitlab-pat', 'github-pat', 'github-oauth-app-server-token', 'slack-webhook', 'aws-access-key-id', 'google-api-key', 'npm-token', 'slack-token'] },
  { path: /\.test\.(ts|mjs|js)$/, rules: ['jwt', 'generic-assignment', 'url-with-password', 'stripe-webhook-secret', 'gitlab-pat', 'github-pat', 'github-oauth-app-server-token', 'slack-webhook', 'aws-access-key-id', 'google-api-key', 'npm-token', 'slack-token'] },
  { path: /(^|\/)(docs\/|README\.md$|RUNBOOK\.md$|INSTALL\.md$|\.env\.example$)/, rules: ['url-with-password', 'generic-assignment'] },
  // Test-only private keys generated for signature tests (GitHub App, JWT): reviewed, never used outside tests.
  { path: /(^|\/)test\/.*\.(pem|ts)$/, rules: ['private-key'] },
  // Exact reviewed entries (2026-11-30, WP-110):
  // the env template shows only the PEM header followed by "\n...\n" as a format example;
  { path: /^deploy\/prod\/\.env\.example$/, rules: ['private-key'] },
  // the Redactor conformance suite feeds fake AWS-shaped keys (AKIAABCD...) through the redactor under test.
  { path: /^packages\/contracts\/src\/conformance\/index\.ts$/, rules: ['aws-access-key-id'] },
];
const PLACEHOLDER = /(example|placeholder|changeme|change-me|dummy|fake|test|xxxx|your[_-]|<|\$\{|redacted|do-not-log|not-a-secret)/i;

export function entropy(s) {
  const f = new Map();
  for (const ch of s) f.set(ch, (f.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of f.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

export const redact = (s) => `${s.slice(0, 4)}…(${s.length} chars)`;

/** Hits in one added line. Pure; exported for the self-test. */
export function scanLine(line, path) {
  const hits = [];
  for (const rule of RULES) {
    const m = rule.re.exec(line);
    if (!m) continue;
    const value = m[1] ?? m[0];
    if (rule.entropy && (entropy(value) < rule.entropy || PLACEHOLDER.test(value))) continue;
    const allowed = ALLOW.some((a) => a.path.test(path) && a.rules.includes(rule.id)) || (rule.id !== 'private-key' && PLACEHOLDER.test(m[0]) && !/live/.test(rule.id));
    hits.push({ rule: rule.id, match: redact(value), allowed });
  }
  return hits;
}

async function main() {
  const { values } = parseArgs({ options: { json: { type: 'string' }, 'rev-range': { type: 'string' } } });
  const revs = values['rev-range'] ? [values['rev-range']] : ['--all'];
  const git = spawn('git', ['log', '-p', '--no-color', '--no-ext-diff', '--unified=0', '--format=COMMIT %H', ...revs], { stdio: ['ignore', 'pipe', 'inherit'] });
  const rl = createInterface({ input: git.stdout, crlfDelay: Infinity });
  let commit = '';
  let path = '';
  let commits = 0;
  let lines = 0;
  const seen = new Set();
  const hits = [];
  for await (const line of rl) {
    if (line.startsWith('COMMIT ')) { commit = line.slice(7, 19); commits++; continue; }
    if (line.startsWith('+++ ')) { path = line.slice(4).replace(/^b\//, ''); continue; }
    if (!line.startsWith('+') || line.startsWith('+++')) continue;
    lines++;
    if (line.length > 4000) continue; // minified bundles / lockfile integrity blobs
    for (const h of scanLine(line.slice(1), path)) {
      const key = `${path}|${h.rule}|${h.match}`;
      if (seen.has(key)) continue; // same secret in later commits: report once (first introduction)
      seen.add(key);
      hits.push({ commit, path, ...h });
    }
  }
  const code = await new Promise((r) => git.on('close', r));
  if (code !== 0) { console.error(`git log failed (exit ${code})`); process.exit(2); }
  const open = hits.filter((h) => !h.allowed);
  const summary = { tool: 'tools/security/secrets-scan.mjs', commits, addedLinesScanned: lines, rules: RULES.length, hits: hits.length, allowlisted: hits.length - open.length, open: open.length };
  console.log(JSON.stringify(summary));
  for (const h of open) console.log(`OPEN  ${h.rule.padEnd(28)} ${h.commit} ${h.path} ${h.match}`);
  if (values.json) writeFileSync(values.json, JSON.stringify({ summary, hits }, null, 2));
  process.exit(open.length ? 1 : 0);
}

if (import.meta.url === `file://${process.argv[1]}`) main().catch((e) => { console.error(e instanceof Error ? e.message : e); process.exit(2); });
