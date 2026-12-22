/**
 * Local development without apps/api: serves the web app with the in-process mock api (api/mock.ts).
 *   pnpm --filter @cvecatcher/web dev [--world=demo|new] [--products=detect,watch] [--role=owner] [--signed-out] [--port=5173]
 * --world=new starts as a freshly signed-up workspace (onboarding); --signed-out starts at the sign-in page.
 * --operator adds the platform-admin role (the /admin/flags page).
 */
import type { WorkspaceRole } from '@cvecatcher/contracts';
import { MockApiClient, createMockUpstream } from './api/mock.js';
import { PRODUCT_KEYS, WORKSPACE_ROLES, type Product } from './api/types.js';
import { startWeb } from './main.js';

const arg = (name: string): string | undefined => process.argv.find((a) => a.startsWith(`--${name}=`))?.split('=')[1];
const world = arg('world') === 'new' ? 'new' : 'demo';
const products = (arg('products') ?? (world === 'new' ? 'detect,watch' : 'detect,watch,fix')).split(',').filter((p): p is Product => PRODUCT_KEYS.includes(p as Product));
const role = WORKSPACE_ROLES.find((r) => r === arg('role')) as WorkspaceRole | undefined;
const port = arg('port') ?? '5173';
const api = new MockApiClient({
  world, products, ...(role ? { role } : {}), signedIn: !process.argv.includes('--signed-out'), scanMs: 8000, history: world === 'demo',
  ...(process.argv.includes('--operator') ? { roles: ['tenant-admin', 'platform-admin'] } : {}),
});

const web = await startWeb(
  { VC_COMPONENT: 'web', VC_TENANT_ID: 't-acme', VC_TENANT_NAME: 'Acme', VC_REGION: 'eu', PORT: port, LOG_LEVEL: 'info' },
  // --host=0.0.0.0 inside a container (deploy/local `demo`); the published port stays on 127.0.0.1 there.
  { upstream: createMockUpstream(api), host: arg('host') ?? '127.0.0.1' },
);
await web.ready;
process.stdout.write(`cvecatcher web (mock api, ${world} workspace, products: ${products.join(', ')}) on http://127.0.0.1:${web.port}/\n`);
