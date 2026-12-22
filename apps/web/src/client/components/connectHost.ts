/**
 * "Connect another Git host" on /repos/add: GitLab, Bitbucket, Azure DevOps or Gitea with a read-only access token, so
 * no OAuth app has to be registered first. The token goes to the API once and is stored encrypted; it is never shown again.
 */
import type { Connection, FeatureFlags, GitProviderKey } from '../../api/types.js';
import { h } from '../dom.js';
import { hostEnabled } from '../flags.js';
import { PROVIDER_LABEL } from '../model.js';
import { busy, errorSlot, type AppContext } from '../ui.js';

type TokenHost = Exclude<GitProviderKey, 'github' | 'generic'>;

const HOSTS: Record<TokenHost, { token: string; server: string }> = {
  gitlab: { token: 'A personal, group or project access token with the scopes read_api and read_repository.', server: 'https://gitlab.example.com' },
  gitea: { token: 'An access token with read access to repositories and organisations.', server: 'https://gitea.example.com' },
  bitbucket: { token: 'An access token that can read repositories.', server: 'https://bitbucket.example.com' },
  'azure-devops': { token: 'A personal access token with the scope Code (read).', server: 'https://dev.azure.com' },
};

export const tokenHosts = (flags: FeatureFlags): TokenHost[] => (Object.keys(HOSTS) as TokenHost[]).filter((p) => hostEnabled(flags, p));

/** The form, or null when every such host is switched off. */
export function connectHostForm(ctx: AppContext, onConnected: (c: Connection) => void): HTMLElement | null {
  const hosts = tokenHosts(ctx.flags);
  if (!hosts.length) return null;
  const errors = errorSlot();
  const host = h('select', { id: 'connect-host', name: 'provider' }, hosts.map((p) => h('option', { value: p }, PROVIDER_LABEL[p]))) as HTMLSelectElement;
  const server = h('input', { type: 'url', id: 'connect-server', name: 'server', inputmode: 'url', autocomplete: 'off', spellcheck: 'false' }) as HTMLInputElement;
  const token = h('input', { type: 'password', id: 'connect-token', name: 'token', autocomplete: 'off', spellcheck: 'false', required: true, 'aria-describedby': 'connect-token-hint' }) as HTMLInputElement;
  const hint = h('p', { class: 'muted small', id: 'connect-token-hint' });
  const describe = () => {
    const x = HOSTS[host.value as TokenHost];
    server.placeholder = x.server;
    hint.textContent = `${x.token} It is stored encrypted and only used to read.`;
  };
  host.addEventListener('change', describe);
  describe();
  const button = h('button', { type: 'submit', class: 'button' }, 'Connect');
  const form = h(
    'form',
    { class: 'connect-host-form', novalidate: true },
    h('div', { class: 'field' }, h('label', { for: 'connect-host' }, 'Git host'), host),
    h('div', { class: 'field' }, h('label', { for: 'connect-server' }, 'Server address (only if you run your own)'), server),
    h('div', { class: 'field' }, h('label', { for: 'connect-token' }, 'Access token'), token, hint),
    button,
    errors.el,
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    errors.clear();
    if (!token.value.trim()) {
      token.focus();
      return;
    }
    const provider = host.value as TokenHost;
    const address = server.value.trim().replace(/\/+$/, '');
    void busy(button, 'Connecting…', async () => {
      const r = await ctx.api.startConnection({ provider, auth: 'token', token: token.value.trim(), ...(address ? { host: address } : {}) });
      token.value = '';
      if (r.flow !== 'created') throw new Error('unexpected answer to a token connection');
      ctx.announce(`${PROVIDER_LABEL[provider]} is connected. Pick the repositories to add.`);
      onConnected(r.connection);
    }).catch((err: unknown) => errors.show(err));
  });
  return h('details', { class: 'connect-host' }, h('summary', null, `Connect ${hosts.length === 1 ? PROVIDER_LABEL[hosts[0]!] : 'another Git host'}`), form);
}
