import { loadOwnershipConfig, OwnershipConfigError, syncTeamsFromConfig, CHANNEL_KEYS, DEPARTMENTS, PRIORITY_TIERS } from '@cvecatcher/ownership';
import { sha256Hex, type Team, type TeamChannels } from '@cvecatcher/contracts';
import { HttpError, readBody, readJson, requireRecord } from '../http.js';
import type { RequestContext, Route } from '../router.js';

const TEAM_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MAX_CHANNEL_CHARS = 200;
/** A personal_refs id (never an e-mail address or a name). */
const MEMBER_REF = /^[A-Za-z0-9][A-Za-z0-9._:|-]{0,127}$/;

function teamMembersOf(ctx: RequestContext) {
  const store = ctx.deps.teamMembers;
  if (!store) throw new HttpError(503, 'team membership is not configured', { code: 'team_members_not_configured' });
  return store;
}

async function existingTeam(ctx: RequestContext, id: string) {
  const t = await ctx.deps.teams.get(ctx.tenant, id);
  if (!t) throw new HttpError(404, 'team not found', { code: 'unknown_team' });
  return t;
}

async function memberRefParam(ctx: RequestContext): Promise<string> {
  const ref = ctx.params['ref']!;
  if (!MEMBER_REF.test(ref)) throw new HttpError(400, 'person must be a personal ref id (not an email address)', { code: 'invalid_member' });
  if (!(await ctx.deps.personalRefs.get(ctx.tenant.tenantId, ref))) throw new HttpError(404, 'person not found', { code: 'unknown_user' });
  // Hosted: only people who are members of the workspace now.
  if (ctx.deps.people && !(await ctx.deps.people.names(ctx.tenant)).has(ref)) throw new HttpError(404, 'person not found', { code: 'unknown_user' });
  return ref;
}

function parseTeam(tenantId: string, id: string, raw: unknown): Team {
  const b = requireRecord(raw);
  const allowed = new Set(['name', 'channels', 'notifyThreshold', 'onCallSlackGroup', 'department']);
  const unknown = Object.keys(b).filter((k) => !allowed.has(k));
  if (unknown.length) throw new HttpError(400, `unknown team fields: ${unknown.sort().join(', ')}`);
  const name = b['name'] ?? id;
  if (typeof name !== 'string' || !name.trim() || name.length > 200) throw new HttpError(400, 'name must be a non-empty string (max 200)');
  const channelsRaw = b['channels'] ?? {};
  const cr = requireRecord(channelsRaw, 'channels');
  const channels: TeamChannels = {};
  for (const [k, v] of Object.entries(cr)) {
    if (!(CHANNEL_KEYS as readonly string[]).includes(k)) throw new HttpError(400, `unknown channel "${k}" (allowed: ${CHANNEL_KEYS.join(', ')})`);
    if (v === null) continue;
    if (typeof v !== 'string' || !v || v.length > MAX_CHANNEL_CHARS) throw new HttpError(400, `channels.${k} must be a non-empty string`);
    channels[k as keyof TeamChannels] = v;
  }
  const notifyThreshold = b['notifyThreshold'] ?? 'high';
  if (!(PRIORITY_TIERS as readonly unknown[]).includes(notifyThreshold)) throw new HttpError(400, `notifyThreshold must be one of ${PRIORITY_TIERS.join(', ')}`);
  const onCall = b['onCallSlackGroup'];
  if (onCall !== undefined && onCall !== null && (typeof onCall !== 'string' || !onCall || onCall.length > MAX_CHANNEL_CHARS)) throw new HttpError(400, 'onCallSlackGroup must be a string');
  const department = b['department'];
  if (department !== undefined && department !== null && !(DEPARTMENTS as readonly unknown[]).includes(department)) throw new HttpError(400, `department must be one of ${DEPARTMENTS.join(', ')}`);
  return {
    id,
    tenantId,
    name: name.trim(),
    channels,
    notifyThreshold: notifyThreshold as Team['notifyThreshold'],
    ...(typeof onCall === 'string' ? { onCallSlackGroup: onCall } : {}),
    ...(typeof department === 'string' ? { department: department as NonNullable<Team['department']> } : {}),
  };
}

export const teamRoutes: Route[] = [
  {
    method: 'GET',
    path: '/v1/teams',
    permission: 'teams.read',
    async handler(ctx) {
      const teams = (await ctx.deps.teams.list(ctx.tenant)).sort((a, b) => a.id.localeCompare(b.id));
      // Who is in each team (personal_refs ids), when the server keeps team membership.
      const members: Record<string, string[]> = {};
      if (ctx.deps.teamMembers) {
        for (const t of teams) members[t.id] = [];
        for (const m of await ctx.deps.teamMembers.list(ctx.tenant)) members[m.teamId]?.push(m.memberRef);
      }
      return { json: { teams, defaultTeamId: await ctx.deps.teams.defaultTeamId(ctx.tenant), ...(ctx.deps.teamMembers ? { members } : {}) } };
    },
  },
  {
    method: 'DELETE',
    path: '/v1/teams/:id',
    permission: 'teams.write',
    async handler(ctx) {
      const id = ctx.params['id']!;
      await existingTeam(ctx, id);
      if (!ctx.deps.teams.remove) throw new HttpError(503, 'team deletion is not configured', { code: 'not_supported' });
      if ((await ctx.deps.teams.defaultTeamId(ctx.tenant)) === id) {
        throw new HttpError(409, 'the default team cannot be deleted: findings no rule matches go to it', { code: 'default_team' });
      }
      const removedMembers = ctx.deps.teamMembers ? await ctx.deps.teamMembers.removeTeam(ctx.tenant, id) : 0;
      await ctx.deps.teams.remove(ctx.tenant, id);
      // Findings keep the team id as their owner; the default team takes over at their next scan's ownership pass.
      await ctx.audit('team.deleted', { type: 'team', id }, { removedMembers });
      return { json: { id, deleted: true, removedMembers } };
    },
  },
  {
    method: 'PUT',
    path: '/v1/teams/:id/members/:ref',
    permission: 'teams.write',
    async handler(ctx) {
      const store = teamMembersOf(ctx);
      const team = await existingTeam(ctx, ctx.params['id']!);
      const ref = await memberRefParam(ctx);
      const added = await store.add(ctx.tenant, team.id, ref, await ctx.principal.actorRef(), ctx.now());
      await ctx.audit('team.member_added', { type: 'team', id: team.id }, { memberRef: ref, alreadyMember: !added });
      return { status: added ? 201 : 200, json: { teamId: team.id, memberRef: ref, added } };
    },
  },
  {
    method: 'DELETE',
    path: '/v1/teams/:id/members/:ref',
    permission: 'teams.write',
    async handler(ctx) {
      const store = teamMembersOf(ctx);
      const team = await existingTeam(ctx, ctx.params['id']!);
      const ref = ctx.params['ref']!;
      if (!MEMBER_REF.test(ref)) throw new HttpError(400, 'person must be a personal ref id (not an email address)', { code: 'invalid_member' });
      const removed = await store.remove(ctx.tenant, team.id, ref);
      if (!removed) throw new HttpError(404, 'not a member of this team', { code: 'not_member' });
      await ctx.audit('team.member_removed', { type: 'team', id: team.id }, { memberRef: ref });
      return { json: { teamId: team.id, memberRef: ref, removed: true } };
    },
  },
  {
    method: 'GET',
    path: '/v1/teams/:id',
    permission: 'teams.read',
    async handler(ctx) {
      const t = await ctx.deps.teams.get(ctx.tenant, ctx.params['id']!);
      if (!t) throw new HttpError(404, 'team not found');
      return { json: t };
    },
  },
  {
    method: 'PUT',
    path: '/v1/teams/:id',
    permission: 'teams.write',
    async handler(ctx) {
      const id = ctx.params['id']!;
      if (!TEAM_ID.test(id)) throw new HttpError(400, 'team id must match [a-z0-9][a-z0-9._-]*');
      const team = parseTeam(ctx.tenant.tenantId, id, await readJson(ctx.req, ctx.deps.maxBodyBytes));
      const existed = !!(await ctx.deps.teams.get(ctx.tenant, id));
      await ctx.deps.teams.upsert(ctx.tenant, team);
      await ctx.audit('team.upserted', { type: 'team', id }, { created: !existed, channels: Object.keys(team.channels).sort(), notifyThreshold: team.notifyThreshold });
      return { status: existed ? 200 : 201, json: team };
    },
  },
  {
    method: 'GET',
    path: '/v1/ownership',
    permission: 'teams.read',
    async handler(ctx) {
      const text = await ctx.deps.ownershipDocs.get(ctx.tenant.tenantId);
      if (text === null) throw new HttpError(404, 'no ownership.yaml uploaded');
      return { text, contentType: 'application/yaml; charset=utf-8' };
    },
  },
  {
    method: 'PUT',
    path: '/v1/ownership',
    permission: 'teams.write',
    async handler(ctx) {
      const ct = String(ctx.req.headers['content-type'] ?? '');
      let text: string;
      if (/^application\/json\b/i.test(ct)) {
        const y = requireRecord(await readJson(ctx.req, ctx.deps.maxBodyBytes))['yaml'];
        if (typeof y !== 'string') throw new HttpError(400, 'body must be { "yaml": "<ownership.yaml text>" }');
        text = y;
      } else if (/^(application\/(x-)?yaml|text\/(x-)?yaml|text\/plain)\b/i.test(ct)) {
        text = await readBody(ctx.req, ctx.deps.maxBodyBytes);
      } else {
        throw new HttpError(415, 'content-type must be application/yaml or application/json');
      }
      let config;
      try {
        config = loadOwnershipConfig(text);
      } catch (e) {
        if (e instanceof OwnershipConfigError) throw new HttpError(400, 'invalid ownership.yaml', { issues: e.issues });
        throw e;
      }
      await ctx.deps.ownershipDocs.put(ctx.tenant.tenantId, text);
      const result = await syncTeamsFromConfig(ctx.tenant, ctx.deps.teams, config);
      await ctx.audit('ownership.updated', { type: 'ownership-config', id: 'ownership.yaml' }, {
        sha256: sha256Hex(text),
        teams: config.teams.length,
        rules: config.rules.length,
        defaultTeamId: result.defaultTeamId,
        placeholders: result.placeholders,
      });
      return { json: { ...result, sha256: sha256Hex(text) } };
    },
  },
];
