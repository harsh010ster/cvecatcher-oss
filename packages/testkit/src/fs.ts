/** Fixture file access. All reads are synchronous and relative to the package's `fixtures/` directory. */
import { cpSync, existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

/** Absolute path of `packages/testkit/fixtures`. */
export const FIXTURES_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures');

export function fixturePath(...segments: string[]): string {
  const p = join(FIXTURES_DIR, ...segments);
  if (!p.startsWith(FIXTURES_DIR)) throw new Error(`fixture path escapes fixtures dir: ${segments.join('/')}`);
  return p;
}

export function readFixtureText(...segments: string[]): string {
  const p = fixturePath(...segments);
  if (!existsSync(p)) throw new Error(`testkit: missing fixture ${relative(FIXTURES_DIR, p)}`);
  return readFileSync(p, 'utf8');
}

export function readFixtureJson<T>(...segments: string[]): T {
  return JSON.parse(readFixtureText(...segments)) as T;
}

/** Recursively lists files under a fixture directory, as sorted POSIX paths relative to it. */
export function listFixtureFiles(...segments: string[]): string[] {
  const root = fixturePath(...segments);
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) walk(p);
      else out.push(relative(root, p).split(sep).join('/'));
    }
  };
  walk(root);
  return out.sort();
}

/** Copies a fixture directory to `dest` (e.g. a temp dir acting as a checkout). */
export function copyFixtureDir(dest: string, ...segments: string[]): void {
  cpSync(fixturePath(...segments), dest, { recursive: true });
}
