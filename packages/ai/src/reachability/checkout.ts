import { lstat, readdir, readFile } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';

/** Read-only view of a checkout. Paths are POSIX-style and relative to the root. */
export interface CheckoutReader {
  /** All regular source-candidate files under root, sorted. Never follows symlinks. */
  listFiles(root: string): Promise<string[]>;
  /** File text, or null when missing, binary or larger than the reader's limit. */
  readText(root: string, relPath: string): Promise<string | null>;
}

/** Directories that never hold the application's own code. */
export const SKIPPED_DIRS: ReadonlySet<string> = new Set([
  '.git', '.hg', '.svn', 'node_modules', 'bower_components', 'vendor', 'third_party', 'dist', 'build', 'out', 'target',
  '.venv', 'venv', '__pycache__', '.tox', '.mypy_cache', '.next', '.nuxt', 'coverage', '.gradle', '.idea', '.vscode',
]);

export interface NodeCheckoutReaderOptions {
  maxFiles?: number;
  maxFileBytes?: number;
}

/** Filesystem reader for checkouts prepared by an activity. Does not follow symlinks (no escape from the checkout). */
export class NodeCheckoutReader implements CheckoutReader {
  private readonly maxFiles: number;
  private readonly maxFileBytes: number;
  constructor(opts: NodeCheckoutReaderOptions = {}) {
    this.maxFiles = opts.maxFiles ?? 50_000;
    this.maxFileBytes = opts.maxFileBytes ?? 512 * 1024;
  }

  async listFiles(root: string): Promise<string[]> {
    const out: string[] = [];
    const walk = async (dir: string): Promise<void> => {
      if (out.length >= this.maxFiles) return;
      let entries;
      try { entries = await readdir(dir, { withFileTypes: true }); } catch { return; }
      entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      for (const e of entries) {
        if (out.length >= this.maxFiles) return;
        const full = join(dir, e.name);
        if (e.isSymbolicLink()) continue;
        if (e.isDirectory()) { if (!SKIPPED_DIRS.has(e.name)) await walk(full); continue; }
        if (e.isFile()) out.push(relative(root, full).split(sep).join('/'));
      }
    };
    await walk(root);
    return out.sort();
  }

  async readText(root: string, relPath: string): Promise<string | null> {
    if (relPath.split('/').includes('..')) return null;
    const full = join(root, ...relPath.split('/'));
    try {
      const st = await lstat(full);
      if (!st.isFile() || st.size > this.maxFileBytes) return null;
      const buf = await readFile(full);
      if (buf.includes(0)) return null; // binary
      return buf.toString('utf8');
    } catch {
      return null;
    }
  }
}

/** In-memory checkout (tests, or callers that already hold the files). The root argument is ignored. */
export class InMemoryCheckoutReader implements CheckoutReader {
  constructor(private readonly files: Record<string, string>) {}
  async listFiles(): Promise<string[]> {
    return Object.keys(this.files)
      .filter((p) => !p.split('/').slice(0, -1).some((d) => SKIPPED_DIRS.has(d)))
      .sort();
  }
  async readText(_root: string, relPath: string): Promise<string | null> {
    return this.files[relPath] ?? null;
  }
}
