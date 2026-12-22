/**
 * Open-redirect-safe return paths. Sign-in flows only ever redirect to the configured web app origin; the caller may
 * choose a path on it, never another host. Rejects absolute URLs, scheme-relative "//host", backslash tricks
 * ("/\\host"), control characters and over-long values; returns the normalised path or the default.
 */
export const DEFAULT_RETURN_PATH = '/';

export function safeReturnPath(raw: unknown, fallback = DEFAULT_RETURN_PATH): string {
  if (typeof raw !== 'string' || !raw || raw.length > 512) return fallback;
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.includes('\\') || /[\u0000-\u001f\u007f]/.test(raw)) return fallback;
  let u: URL;
  try {
    u = new URL(raw, 'https://app.invalid');
  } catch {
    return fallback;
  }
  if (u.origin !== 'https://app.invalid') return fallback;
  return `${u.pathname}${u.search}${u.hash}`;
}

/** Absolute URL on the web app for a safe path. */
export function appUrl(appOrigin: string, path: string): string {
  return `${appOrigin.replace(/\/+$/, '')}${safeReturnPath(path)}`;
}
