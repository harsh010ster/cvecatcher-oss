// Shared vitest defaults (integrator-owned). PGlite starts a real Postgres in-process; cold starts on CI can take several seconds.
export const sharedTestConfig = { testTimeout: 30_000, hookTimeout: 30_000 } as const;
