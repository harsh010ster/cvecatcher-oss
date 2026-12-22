/** Browser entry point (bundled by build.ts). Same-origin /v1 calls; the web server forwards them to the api. */
import { HttpApiClient } from '../api/client.js';
import { mountApp } from './app.js';

const root = document.getElementById('app');
if (root) {
  const api = new HttpApiClient({ fetch: (url, init) => window.fetch(url, init) });
  mountApp(root, api);
}
