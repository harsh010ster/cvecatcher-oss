# Resolver sandbox: threat model and design

Status: a library (`packages/resolver-sandbox`) and its image (`deploy/resolver-sandbox`). **It is not connected to the worker
yet**, so no scan uses it.

## Why it exists

Some dependencies exist only after a build tool resolves them. A `requirements.txt` without a
lock names ranges, not versions; a Gradle build without `gradle.lockfile` has no static answer for its classpaths. Only
the real resolver gives the answer, and running a resolver runs the repository's code:

| Input | Code that runs during resolution |
|---|---|
| `setup.py`, PEP 517 backends in `pyproject.toml`, sdists of any dependency | arbitrary Python (metadata build) |
| `build.gradle(.kts)`, `settings.gradle(.kts)`, `buildSrc/`, `build-logic/`, Gradle plugins | arbitrary JVM code at configuration time |
| `pom.xml` build extensions (`<extensions>true</extensions>`), parent POMs, Maven plugins | arbitrary JVM code |

So the input is **attacker-controlled code**. Anyone who can push to a scanned repository (or publish a package one of
its dependencies pulls) can run code inside the resolver.

## Assets to protect

1. Credentials: worker tokens (GitHub App, database, KMS, Temporal, cloud role), other tenants' anything.
2. Other users' data, and this project's source code (we never store it, and must not let it leak).
3. Our network position: cloud metadata (169.254.169.254), internal services, private ranges.
4. Availability of the worker host (CPU, memory, pids, disk, time).
5. Integrity of the inventory: a malicious build must not be able to forge findings away silently.

## Attacker capabilities (assumed)

- Full code execution inside the sandbox as the sandbox user, for the whole run.
- Controls everything the sandbox prints, writes and sends over the network it can reach.
- Can make the result JSON say anything (any packages, any size, malformed).
- Knows this document.

## Controls

| Threat | Control | Where |
|---|---|---|
| Steal worker credentials | Container gets **no env from the worker**: `docker run` receives only an explicit allow-list (`HOME`, proxy address, tool flags); no mounted volumes, no docker socket, no service-account token, no files except the dependency files we send on stdin | `dockerRunArgs` (packages/resolver-sandbox/src/docker.ts) |
| Cloud metadata / internal network | Container joins an `--internal` Docker network with `inhibit_ipv4` and no IPv6: **no default route and no host address on the bridge** (a plain `--internal` network still lets containers reach host services on its gateway IP; verified 2026-12-02, and `available()` refuses such a network). Its only peer is the egress proxy. The proxy resolves the name itself and refuses any address in loopback, private (RFC 1918), CGNAT, link-local (169.254.0.0/16 incl. metadata), multicast, reserved, ULA and IPv4-mapped forms | `deploy/resolver-sandbox/network.sh`, `src/egress/proxy.ts` |
| Exfiltration to an attacker host | Egress proxy allows `CONNECT host:443` **only** to an exact host allow-list: `pypi.org`, `files.pythonhosted.org`, `repo1.maven.org`, `repo.maven.apache.org`, `maven.google.com`, `dl.google.com`, `plugins.gradle.org`, `plugins-artifacts.gradle.org`. Plain HTTP, other ports, IP literals, other hosts: 403. Residual: data can be encoded into requests to an allowed registry (e.g. a 404 path on pypi.org); see "Residual risks" | `src/egress/policy.ts` |
| Container escape | gVisor (`--runtime runsc`) when the daemon has it; always: `--cap-drop ALL`, `--security-opt no-new-privileges`, Docker's default seccomp profile (never `unconfined`), never `--privileged`, non-root uid `65532`, `--read-only` root, `--ipc private`, no devices | `dockerRunArgs` |
| Write outside tmp / persistence | Read-only root filesystem; writable only `tmpfs` `/work` and `/tmp` (size-capped, `nosuid,nodev`); container `--rm` and killed by name on timeout, so nothing survives the run | `dockerRunArgs`, `DockerResolverSandbox` |
| Resource exhaustion | `--cpus`, `--memory` = `--memory-swap` (no swap), `--pids-limit` (fork bomb hits it), tmpfs sizes (disk), `--ulimit nofile`, wall-clock timeout with `docker kill` | `DEFAULT_LIMITS` |
| Flooding the worker (print 1 GB) | Host reads the container's stdout through a **byte cap** (default 16 MiB) and kills the container when it is exceeded; stderr is drained and discarded (never logged, it can contain source). `--log-driver none` so Docker does not buffer it either | `src/process.ts` |
| Forged / malformed result | Output is parsed **outside** the sandbox: size cap, strict schema (closed field set, purl grammar, ecosystem allow-list per tool, at most 20 000 components / 200 000 edges, string lengths), anything else → the whole run is a gap. A malicious build can only *add* or *misreport* packages of its own build; it can never remove a locked or reader-found package, because locked results always win in the merge | `src/output.ts`, `packages/inventory/src/resolved-source.ts` |
| Source code leaving the tenant | Only dependency/build files go in (allow-list per tool, `src/inputs.ts`: manifests, requirement/constraint files, `pom.xml`, Gradle scripts, catalogs, `gradle.properties` minus credential keys, and the convention-plugin sources of `buildSrc`/`build-logic` that Gradle needs to configure). Nothing comes out except package coordinates. Files exist only in tmpfs memory for the run; nothing is stored or logged | `selectInputs` |
| Secrets committed in build files | `gradle.properties`/`settings.xml`-style credential keys (`*password*`, `*token*`, `*secret*`, `*apikey*`, `*credentials*`) are stripped before the files enter; `.netrc`, `settings.xml`, `.npmrc`, `pip.conf` are never sent | `selectInputs` |
| Log leakage | Logger gets counts, durations, reason codes and tool names only; never file content, tool output, paths outside the repo, or URLs | everywhere |
| Fetching tools at run time | The sandbox never downloads a build tool: services.gradle.org redirects to github.com, which would be an upload channel, so Gradle versions are baked into the image (the wrapper's *version* picks one; its URL is ignored). Android SDK platforms come from dl.google.com (a download-only host) into a tmpfs overlay | `Dockerfile`, `entrypoint.py` |
| Forged result injected by hostile code | Each run gets a random nonce on stdin; the host accepts exactly one `CVC-RESULT <nonce>` line. Hostile code running as the same uid could still learn the nonce, so a forged result is possible but only for that build's own packages (bounded by the merge rules above) | `output.ts` |
| Using the project's CI minutes / manual work | Runs on our worker, automatically, no user action | n/a |

### Fail closed

Every failure (image missing, daemon down, timeout, output cap, OOM-kill, non-zero exit, invalid output, a blocked
network request that made resolution fail) produces a **named gap** (`resolution-failed`, with the reason code) and the
scan continues with the cheaper tiers. Nothing in the sandbox can make the scan crash or hang longer than the timeout.

## Labels (exact vs resolved vs estimated)

| Label | Meaning | Source |
|---|---|---|
| `locked` | from a lockfile or exact pin the repository committed | existing readers |
| `resolved` | what the real resolver picks **today** for the committed ranges; may differ from what the project's build picked | sandbox |
| `estimated` | deps.dev's published dependency graph for a pinned direct dependency; no code ran | `DepsDevEstimator` |

Locked always wins: a package the readers found with an exact version is never replaced. A resolved or estimated
version replaces only a `range`/`unresolved` reader version, or adds a package the readers did not see.

## Residual risks (accepted, tracked)

- **Covert channel through an allowed registry.** Code can encode data in request paths/headers to pypi.org or Maven
  Central. The data it can see is the dependency files we sent it (the project's own build files, never other tenants'
  and never credentials), so the impact is bounded to what the build author already has. Mitigation option: a
  path-filtering MITM proxy (would require a CA inside the sandbox); not done.
- **Kernel bugs** without gVisor (runc + seccomp default). Operators should install runsc; `runtime: 'auto'` picks it
  when available and the run reports which runtime was used.
- **Malicious registry content** (typosquat sdists) runs in the same sandbox with the same controls.
- **Resolver result is not what ships.** Labelled `resolved`, never `locked`.

## Operations

- Image: `deploy/resolver-sandbox/Dockerfile` (pinned uv, pip, Maven, Gradle, JDK, maven-dependency-plugin).
- Network + proxy: `deploy/resolver-sandbox/network.sh up` creates the internal network and starts the egress proxy.
- The worker needs the Docker socket (or a rootless Docker / remote daemon) **only** for this feature; run the worker
  that has it on a dedicated node pool.
