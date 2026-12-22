#!/usr/bin/env node
// Downloads the Temporal time-skipping test server once into $TEMPORAL_TEST_SERVER_DOWNLOAD_DIR.
// Without it every Temporal suite downloads the ~85 MB binary into its own temp dir (one download per test file),
// and parallel suites would race on a shared dir. The tests read the same variable (packages/testkit/src/temporal.ts).
import { mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';

const downloadDir = process.env['TEMPORAL_TEST_SERVER_DOWNLOAD_DIR'];
if (!downloadDir) { console.error('TEMPORAL_TEST_SERVER_DOWNLOAD_DIR is not set'); process.exit(2); }
mkdirSync(downloadDir, { recursive: true });
// @temporalio/testing is a dependency of the testkit package, not of the root.
const require = createRequire(resolve('packages/testkit/package.json'));
const { TestWorkflowEnvironment } = require('@temporalio/testing');
const started = Date.now();
const env = await TestWorkflowEnvironment.createTimeSkipping({ server: { executable: { type: 'cached-download', downloadDir } } });
await env.teardown();
console.log(`temporal test server ready in ${downloadDir} (${((Date.now() - started) / 1000).toFixed(1)}s)`);
