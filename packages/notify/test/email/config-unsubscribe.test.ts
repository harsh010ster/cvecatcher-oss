/** WP-104 (PR #98 finding 2): unsubscribe links go to the API, which serves /email/unsubscribe. */
import { describe, expect, it } from 'vitest';
import { emailConfigFromEnv, unsubscribeBaseUrl, unsubscribeUrl } from '../../src/email/index.js';

const base = {
  VC_EMAIL_PROVIDER: 'resend', VC_RESEND_API_KEY: 'k',
  VC_EMAIL_FROM: 'alerts@mail.cvecatcher.example', VC_EMAIL_COMPANY_NAME: 'Cvecatcher Ltd', VC_EMAIL_POSTAL_ADDRESS: '1 Example Street, Berlin',
  VC_EMAIL_UNSUBSCRIBE_SECRETS: 'a'.repeat(32),
};

describe('unsubscribe link base', () => {
  it('the worker: VC_APP_BASE_URL is the web app, VC_PUBLIC_API_URL the API; links go to the API', () => {
    const c = emailConfigFromEnv({ ...base, VC_APP_BASE_URL: 'https://app.x.example', VC_PUBLIC_API_URL: 'https://api.x.example/' });
    expect(new URL(unsubscribeUrl(c.appBaseUrl, 'tok')).host).toBe('api.x.example');
    expect(unsubscribeUrl(c.appBaseUrl, 'tok')).toBe('https://api.x.example/email/unsubscribe?token=tok');
  });

  it('without VC_PUBLIC_API_URL it falls back to VC_APP_BASE_URL (self-hosted, older deployments)', () => {
    expect(emailConfigFromEnv({ ...base, VC_APP_BASE_URL: 'https://vc.internal.example' }).appBaseUrl).toBe('https://vc.internal.example');
    expect(unsubscribeBaseUrl({ VC_APP_BASE_URL: ' https://a.example ', VC_PUBLIC_API_URL: '  ' })).toBe('https://a.example');
  });

  it('names both variables when neither is set, and still requires https', () => {
    expect(() => emailConfigFromEnv(base)).toThrow('VC_PUBLIC_API_URL (or VC_APP_BASE_URL) is not set');
    expect(() => emailConfigFromEnv({ ...base, VC_PUBLIC_API_URL: 'http://api.x.example' })).toThrow(/must be https/);
  });
});
