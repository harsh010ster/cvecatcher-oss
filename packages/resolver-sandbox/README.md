# @cvecatcher/resolver-sandbox

Runs the **real resolver** (uv / pip, Maven, Gradle) for builds that have **no lockfile**, inside a locked-down,
ephemeral container, and returns a dependency list only. A cheap tier that runs no code (deps.dev graphs of pinned
direct dependencies) fills in when the sandbox is off or fails. Everything it cannot resolve becomes a named gap.

Threat model and controls: [`docs/security/resolver-sandbox.md`](../../docs/security/resolver-sandbox.md).
Image, proxy and network: [`deploy/resolver-sandbox/`](../../deploy/resolver-sandbox/).

## Usage

```ts
import { createTieredResolver, DepsDevEstimator, DockerResolverSandbox } from '@cvecatcher/resolver-sandbox';
import { ResolvedInventorySource } from '@cvecatcher/inventory'; // packages/inventory/src/resolved-source.ts

const resolver = createTieredResolver({
  sandbox: workspaceOptedIn ? new DockerResolverSandbox({ runtime: 'auto' }) : null, // off by default
  estimator: new DepsDevEstimator({ http: registryCache }), // the shared registry cache (public coordinates only)
});
const source = new ResolvedInventorySource({ inner: cdxgenRepoSource, port: resolver, github, enabled: flagFor('inventory.resolverSandbox') });
```

`resolver.resolveAll(ctx, dependencyFiles)` plans one unit per build without a lockfile (`planResolutions`), runs the
sandbox, falls back to the estimate, and returns one outcome per unit: `resolved` (label `resolved` or `estimated`,
packages with direct flags, scopes, configurations and `introducedBy` chains) or `failed` (reason + detail, no
source, no tool output).

## Tiers and labels

| Tier | When | Label | Runs code |
|---|---|---|---|
| Lockfile / exact pin (existing readers) | always | `locked` | no |
| `DockerResolverSandbox` | workspace opted in, Docker + image + network present | `resolved` | yes, sandboxed |
| `DepsDevEstimator` | sandbox off or failed; PyPI `==` pins, Maven literal versions | `estimated` | no |
| gap (`resolution-failed`) | neither worked | none | n/a |

Locked always wins (see `mergeResolvedInventory` in packages/inventory/src/resolved-source.ts).

## Resolvers (inside the image)

| Tool | Command | Notes |
|---|---|---|
| pip | `uv pip compile <file> --python-version <requires-python> --python-platform linux --annotation-style split`; fallback `pip install --dry-run --report` | graph from `# via` annotations / `requires_dist` |
| maven | `mvn org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree -DoutputType=json` | plugin pre-fetched into a read-only tail repository; collection only (no build) |
| gradle | `gradle --init-script init.gradle cvcDependencies` | compile/runtime classpaths of every project; the Gradle version the wrapper names when baked into the image, else the closest same-major one |

Tool versions are pinned and checksum-verified in `deploy/resolver-sandbox/Dockerfile`.

## Design decisions

- **Inputs on stdin, result on stdout**: no volume mounts, so nothing on the worker host is visible inside. The host
  reads stdout through a byte cap (`NodeCappedProcessRunner`) and validates the single `CVC-RESULT <nonce>` line
  (`parseSandboxOutput`): closed schema, purls rebuilt outside, caps on counts.
- **Network**: `--internal` + `inhibit_ipv4` network. A plain `--internal` network still reaches services on the host's
  bridge address (verified here); `inhibit_ipv4` removes that address, and `available()` refuses any network without it.
- **No Gradle downloads in the sandbox**: services.gradle.org redirects to github.com, an upload channel hostile code
  could use. The image bakes several Gradle versions instead.
- **No dependency on @cvecatcher/inventory** (and vice versa): the port is structural on both sides.

## Tests

- Hermetic (default `pnpm test`): input selection, planning, output validation, `docker run` flags, sandbox failure
  mapping with a fake docker CLI, the capped runner, the egress proxy on loopback, deps.dev with a fake HTTP client,
  the tiers.
- `test/docker.integration.test.ts` (needs Docker, the image and `network.sh up`; `CVC_RESOLVER_SANDBOX_IT=1`):
  pip/Maven/Gradle resolution, and hostile `setup.py` / `build.gradle` that try to read env, reach 169.254.169.254, a
  non-registry host and the host network, write outside tmp, fork-bomb, print 1 GB and exhaust memory. All fail closed.
- `test/acceptance.integration.test.ts`: resolves real checkouts (`CVC_RESOLVER_ACCEPTANCE=name=path,...`).
