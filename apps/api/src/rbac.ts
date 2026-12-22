/**
 * Role-based access control. Roles come from the OIDC token (see auth/principal.ts); permissions are the only thing
 * routes check. The matrix is deliberately explicit (no role inheritance) so a review can read it in one place.
 */
export const ROLES = ['viewer', 'team-owner', 'security-admin', 'tenant-admin', 'platform-admin'] as const;
export type Role = (typeof ROLES)[number];

export const PERMISSIONS = [
  'findings.read',
  'findings.write', // human verdicts, assignment
  'teams.read',
  'teams.write', // teams, ownership.yaml
  'entitlements.read',
  'entitlements.write',
  'comply.read', // VEX, SBOM attestation, CRA draft
  'audit.export',
  'privacy.read', // GDPR access requests
  'privacy.erase', // GDPR erasure
  'codec.use', // Temporal codec server (decrypted payloads)
  'workspace.read',
  'coverage.admin', // Cross-tenant coverage-gap aggregates (cvecatcher operators only)
] as const;
export type Permission = (typeof PERMISSIONS)[number];

/**
 * - viewer: tenant-wide read-only.
 * - team-owner: reads and acts on findings of their own teams only (enforced by scope, see principal.findingScope).
 * - security-admin: security operations: verdicts on any finding, compliance evidence, audit export, codec server.
 * - tenant-admin: tenant configuration (entitlements, teams, ownership.yaml) and GDPR requests; read-only on findings.
 * - platform-admin: cvecatcher operators (mapped from an operator IdP group via roleMap), never a customer role:
 *   only cross-tenant aggregates that carry no tenant data (coverage-gap kinds and file basenames).
 */
export const ROLE_PERMISSIONS: Readonly<Record<Role, readonly Permission[]>> = {
  viewer: ['findings.read', 'teams.read', 'workspace.read'],
  'team-owner': ['findings.read', 'findings.write', 'teams.read', 'workspace.read'],
  'security-admin': ['findings.read', 'findings.write', 'teams.read', 'comply.read', 'audit.export', 'codec.use', 'workspace.read'],
  'tenant-admin': [
    'findings.read',
    'teams.read',
    'teams.write',
    'entitlements.read',
    'entitlements.write',
    'comply.read',
    'audit.export',
    'privacy.read',
    'privacy.erase',
    'workspace.read',
  ],
  'platform-admin': ['coverage.admin'],
};

/** Roles whose finding access is tenant-wide. A principal holding only `team-owner` is limited to its teams. */
export const TENANT_WIDE_FINDING_ROLES: readonly Role[] = ['viewer', 'security-admin', 'tenant-admin'];

export function permissionsFor(roles: readonly Role[]): Permission[] {
  const set = new Set<Permission>();
  for (const r of roles) for (const p of ROLE_PERMISSIONS[r]) set.add(p);
  return PERMISSIONS.filter((p) => set.has(p));
}

export function isRole(v: string): v is Role {
  return (ROLES as readonly string[]).includes(v);
}
