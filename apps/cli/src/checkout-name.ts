import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

/** "owner/repo" of the checkout's origin remote, or undefined. In a container every project is mounted at the same path. */
export async function checkoutName(dir: string): Promise<string | undefined> {
  const config = await readFile(join(dir, '.git', 'config'), 'utf8').catch(() => '');
  const url = /\[remote "origin"\][^[]*?\n\s*url\s*=\s*(\S+)/.exec(config)?.[1];
  // The last two path parts only: never the host, a user name or a token in the URL.
  return url && /[/:]([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/.exec(url.replace(/^[a-z+]+:\/\/[^/]*/i, ''))?.[1];
}
