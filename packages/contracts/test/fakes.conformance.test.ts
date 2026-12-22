import * as C from '../src/conformance/index.js';
import * as F from '../src/fakes/index.js';

C.versionSchemeConformance('SimpleSemverScheme', () => new F.SimpleSemverScheme(), { lower: '1.2.3', higher: '1.2.4', patchOf: '1.2.9', minorOf: '1.3.0', majorOf: '2.0.0' });
C.advisoryFeedConformance('StaticAdvisoryFeed', () => new F.StaticAdvisoryFeed('osv', [{ advisories: [{ ...F.ADV_LODASH, sources: ['osv'] }] }, { advisories: [] }]));
C.advisoryStoreConformance('InMemoryAdvisoryStore', () => new F.InMemoryAdvisoryStore());
C.kmsConformance('FakeKms', () => new F.FakeKms());
C.logScrubberConformance('BasicLogScrubber', () => new F.BasicLogScrubber());
C.auditLogConformance('InMemoryAuditLog', () => new F.InMemoryAuditLog());
C.personalRefConformance('InMemoryPersonalRefStore', () => new F.InMemoryPersonalRefStore());
C.findingRepositoryConformance('InMemoryFindingRepository', () => new F.InMemoryFindingRepository());
C.verdictCacheConformance('InMemoryVerdictCache', () => new F.InMemoryVerdictCache());
C.redactorConformance('FakeRedactor', () => new F.FakeRedactor());
C.notifierConformance('RecordingNotifier', () => new F.RecordingNotifier());
C.ecosystemAdapterConformance('FakeEcosystemAdapter', () => new F.FakeEcosystemAdapter('npm', { lodash: [{ version: '4.17.20' }, { version: '4.17.21' }, { version: '5.0.0' }] }), { packageName: 'lodash', vulnerable: '4.17.20', expectedFix: '4.17.21', advisory: F.ADV_LODASH });
C.autoMergePolicyConformance('referenceAutoMergePolicy', F.referenceAutoMergePolicy);
C.vexBuilderConformance('ReferenceVexBuilder', () => new F.ReferenceVexBuilder());
