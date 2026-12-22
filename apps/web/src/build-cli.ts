/** `pnpm --filter @cvecatcher/web build`: writes the static bundle to ./dist (or the first argument). */
import { resolve } from 'node:path';
import { buildStaticBundle } from './build.js';

const out = resolve(process.argv[2] ?? 'dist');
const result = await buildStaticBundle({ outDir: out });
process.stdout.write(`built ${result.files.join(', ')} into ${result.outDir}\n`);
