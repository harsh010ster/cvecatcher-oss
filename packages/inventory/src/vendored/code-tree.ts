/**
 * The read port of the fingerprint, binary and build-script detectors.
 *
 * Privacy (see README "Privacy design"): callers get paths, sizes and git blob ids; `read` returns bytes that the
 * detector reduces in memory to (path, size, hash, extracted name/version) and drops. Nothing here logs or stores
 * content. A git checkout lists blob ids without reading any file (`git ls-tree -r -l`), so source fingerprinting of
 * a git checkout reads zero files.
 */
import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import type { CommandRunner } from '@cvecatcher/contracts';

export interface CodeTreeEntry {
  /** Repo-relative "/" path. */
  path: string;
  /** Bytes; -1 for a gitlink. */
  size: number;
  /** Full git blob id (40 hex) when the tree came from git; for a gitlink, the submodule commit. */
  blobId?: string;
  /** Submodule pointer (mode 160000): no content in this tree. */
  gitlink?: boolean;
  /** Executable bit (git mode 100755, or any x bit on disk). */
  executable?: boolean;
}

export interface CodeTree {
  /** Every file (and gitlink), sorted by path. */
  list(): Promise<CodeTreeEntry[]>;
  read(path: string): Promise<Uint8Array>;
}

/** Directories never descended into by the filesystem walker. */
export const CODE_TREE_SKIP_DIRS: ReadonlySet<string> = new Set(['.git', 'node_modules', '.hg', '.svn']);

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** Filesystem tree (uploads, non-git checkouts). No blob ids: the fingerprinter reads candidate files to hash them. */
export function fsCodeTree(root: string, excluded: (rel: string) => boolean = () => false): CodeTree {
  return {
    async list() {
      const out: CodeTreeEntry[] = [];
      const walk = async (rel: string): Promise<void> => {
        let entries;
        try { entries = await readdir(rel ? join(root, rel) : root, { withFileTypes: true }); } catch { return; }
        for (const e of entries) {
          const p = rel ? `${rel}/${e.name}` : e.name;
          if (e.isDirectory()) {
            if (CODE_TREE_SKIP_DIRS.has(e.name) || excluded(`${p}/`) || excluded(p)) continue;
            await walk(p);
          } else if (e.isFile() && !excluded(p)) {
            let st;
            try { st = await stat(join(root, p)); } catch { continue; }
            out.push({ path: p, size: st.size, ...((st.mode & 0o111) !== 0 ? { executable: true } : {}) });
          }
        }
      };
      await walk('');
      return out.sort((a, b) => cmp(a.path, b.path));
    },
    read: async (p) => new Uint8Array(await readFile(join(root, p))),
  };
}

/** Parses `git ls-tree -r -l -z <rev>` output. */
export function parseLsTree(out: string): CodeTreeEntry[] {
  const entries: CodeTreeEntry[] = [];
  for (const rec of out.split('\0')) {
    const m = /^(\d{6}) (blob|commit|tree) ([0-9a-f]{40,64}) +(-|\d+)\t([\s\S]+)$/.exec(rec);
    if (!m) continue;
    if (m[1] === '120000') continue; // symlink: never followed
    if (m[2] === 'commit') entries.push({ path: m[5]!, size: -1, blobId: m[3]!, gitlink: true });
    else if (m[2] === 'blob') entries.push({ path: m[5]!, size: Number(m[4]), blobId: m[3]!, ...(m[1] === '100755' ? { executable: true } : {}) });
  }
  return entries.sort((a, b) => cmp(a.path, b.path));
}

/**
 * Git checkout: list from `git ls-tree -r -l -z HEAD` (blob ids, sizes, gitlinks), read from the working tree.
 * Falls back to the filesystem walk when git fails (not a repository, shallow oddities).
 */
export function gitCodeTree(root: string, runner: CommandRunner, excluded: (rel: string) => boolean = () => false, rev = 'HEAD'): CodeTree {
  const fallback = fsCodeTree(root, excluded);
  return {
    async list() {
      try {
        const res = await runner.run({ bin: 'git', args: ['ls-tree', '-r', '-l', '-z', '--full-tree', rev], cwd: root, timeoutMs: 120_000 });
        if (res.exitCode === 0) {
          return parseLsTree(res.stdout).filter((e) => !excluded(e.path) && !e.path.split('/').some((s) => CODE_TREE_SKIP_DIRS.has(s)));
        }
      } catch { /* fall back */ }
      return fallback.list();
    },
    read: fallback.read,
  };
}

/** In-memory tree for tests and for callers that already hold the files. */
export function memoryCodeTree(files: Record<string, string | Uint8Array>, gitlinks: Record<string, string> = {}, withBlobIds?: (bytes: Uint8Array) => string): CodeTree {
  const enc = new TextEncoder();
  const bytes = new Map(Object.entries(files).map(([p, c]) => [p, typeof c === 'string' ? enc.encode(c) : c]));
  return {
    async list() {
      const out: CodeTreeEntry[] = [...bytes.entries()].map(([path, b]) => ({ path, size: b.byteLength, ...(withBlobIds ? { blobId: withBlobIds(b) } : {}) }));
      for (const [path, commit] of Object.entries(gitlinks)) out.push({ path, size: -1, blobId: commit, gitlink: true });
      return out.sort((a, b) => cmp(a.path, b.path));
    },
    async read(p) {
      const b = bytes.get(p);
      if (!b) throw new Error('not found');
      return b;
    },
  };
}
