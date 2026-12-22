/**
 * Workspace roles (hosted product, contracts saas.ts) -> apps/api RBAC roles (rbac.ts). The RBAC matrix itself is
 * unchanged; a session principal simply holds the mapped roles:
 *
 *   owner  -> tenant-admin + security-admin   (everything a customer can do; owner additionally manages billing
 *                                              and other owners, checked by the workspace routes)
 *   admin  -> tenant-admin + security-admin
 *   member -> team-owner                      (findings of their own teams; teams come from team assignment,
 *                                              which the hosted product does not have yet, see the PR notes)
 *   viewer -> viewer                          (tenant-wide read-only)
 *
 * platform-admin is never reachable from a workspace role.
 * TODO: copy this table into the rbac.ts header comment (rbac.ts is outside WP-89's paths).
 */
import type { WorkspaceRole } from '@cvecatcher/contracts';
import type { Role } from '../rbac.js';

export const WORKSPACE_ROLE_MAP: Readonly<Record<WorkspaceRole, readonly Role[]>> = {
  owner: ['security-admin', 'tenant-admin'],
  admin: ['security-admin', 'tenant-admin'],
  member: ['team-owner'],
  viewer: ['viewer'],
};

export function rolesForWorkspaceRole(role: WorkspaceRole): Role[] {
  return [...WORKSPACE_ROLE_MAP[role]];
}

/** Who may manage members and invites (and with which roles). */
export function canManageMembers(role: WorkspaceRole): boolean {
  return role === 'owner' || role === 'admin';
}

/** Only owners grant, change or remove the owner role. */
export function canAssignRole(actor: WorkspaceRole, target: WorkspaceRole): boolean {
  if (actor === 'owner') return true;
  return actor === 'admin' && target !== 'owner';
}
