import { FactoryRegistry, type Ecosystem, type EcosystemAdapter, type Remediator, type RemediatorKey, type TenantContext } from '@cvecatcher/contracts';
import {
  ADV_LODASH,
  FakeEcosystemAdapter,
  FakeGitHubClient,
  FakeRedactor,
  fixedClock,
  InMemoryAdvisoryStore,
  InMemoryAiCallLog,
  InMemoryFindingRepository,
  InMemoryTargetRepository,
  InMemoryTenantRepository,
  RecordingLogger,
  RecordingRemediator,
  sampleFinding,
  sampleFix,
  sampleTarget,
  sampleTenant,
  T,
} from '@cvecatcher/contracts/fakes';
import { AiPatchRemediator, createFixActivities, type FixActivityDeps, type WorkflowDispatcher } from '../../src/activities/index.js';

export class RecordingDispatcher implements WorkflowDispatcher {
  readonly dispatches: { repo: string; workflow: string; ref: string; inputs: Record<string, string> }[] = [];
  async dispatchWorkflow(_ctx: TenantContext, repo: string, workflow: string, ref: string, inputs: Record<string, string>) {
    this.dispatches.push({ repo, workflow, ref, inputs });
  }
}

export const NOW = '2026-01-01T00:00:00.000Z';
export const NOTES_KEY = 'lodash@4.17.20..4.17.21';

export interface Fixture {
  ctx: TenantContext;
  logger: RecordingLogger;
  findings: InMemoryFindingRepository;
  targets: InMemoryTargetRepository;
  tenants: InMemoryTenantRepository;
  github: FakeGitHubClient;
  renovate: RecordingRemediator;
  dispatcher: RecordingDispatcher;
  aiCallLog: InMemoryAiCallLog;
  aiPatch: AiPatchRemediator;
  findingId: string;
  deps: FixActivityDeps;
  activities: ReturnType<typeof createFixActivities>;
}

export async function fixture(opts: { aiProvider?: 'anthropic-api' | 'disabled'; releaseNotes?: string; remediators?: Remediator[] } = {}): Promise<Fixture> {
  const logger = new RecordingLogger();
  const ctx: TenantContext = { tenantId: T, region: 'eu', logger: logger.child({ tenant_id: T }) };
  const clock = fixedClock(NOW);
  const findings = new InMemoryFindingRepository(clock);
  const targets = new InMemoryTargetRepository();
  const tenants = new InMemoryTenantRepository();
  const advisories = new InMemoryAdvisoryStore();
  await advisories.upsert([ADV_LODASH]);
  await targets.upsert(ctx, sampleTarget());
  const aiProvider = opts.aiProvider ?? 'anthropic-api';
  await tenants.upsert(sampleTenant({ aiProvider, aiTokenBudget: aiProvider === 'disabled' ? 0 : 100_000 }));
  const finding = sampleFinding(undefined, undefined, { state: 'FIX_AVAILABLE', fix: sampleFix({ risk: { breaking: true, areas: ['template'], confidence: 0.9, source: 'ai' } }) });
  await findings.upsert(ctx, finding);

  const renovate = new RecordingRemediator('renovate');
  const remediators = new FactoryRegistry<RemediatorKey, Remediator>('RemediatorFactory');
  for (const r of opts.remediators ?? [renovate]) remediators.register(r);
  const ecosystems = new FactoryRegistry<Ecosystem, EcosystemAdapter>('EcosystemFactory').register(
    new FakeEcosystemAdapter('npm', {}, undefined, { [NOTES_KEY]: opts.releaseNotes ?? 'BREAKING: template() now escapes by default.' }),
  );
  const github = new FakeGitHubClient();
  const dispatcher = new RecordingDispatcher();
  const aiCallLog = new InMemoryAiCallLog();
  const aiPatch = new AiPatchRemediator({ dispatcher, tenants, redactor: new FakeRedactor(), aiCallLog, clock });
  remediators.register(aiPatch);
  const deps: FixActivityDeps = {
    contextFor: async () => ctx,
    findings, targets, advisories, remediators, github, aiPatch, ecosystems,
  };
  return { ctx, logger, findings, targets, tenants, github, renovate, dispatcher, aiCallLog, aiPatch, findingId: finding.id, deps, activities: createFixActivities(deps) };
}
