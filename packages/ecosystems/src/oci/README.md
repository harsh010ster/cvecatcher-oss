# OCI base-image adapter

```ts
import { OciAdapter } from '@cvecatcher/ecosystems';
const oci = new OciAdapter({ http: new FetchHttpClient(), scheme: numericScheme, logger, credentials: async (registry) => null });
oci.parseManifest('Dockerfile', dockerfileText);           // FROM images
await oci.listVersions('node');                            // tags via Registry v2
await oci.minimalSafeUpgrade({ packageName: 'node', currentVersion: '20.11-alpine', advisory, otherAdvisories, now });
// -> targetVersion '20.12-alpine'
```

- **Names** are Docker "familiar" names: `node`, `bitnami/redis`, `ghcr.io/org/img`. `docker.io/library/node` is the same
  image as `node`, and advisories match under either spelling. **Versions are tags.**
- **Registry**: `GET https://<host>/v2/<repo>/tags/list` (Docker Hub goes to `registry-1.docker.io`). It follows `Link: <...>;
  rel="next"` pagination up to `maxPages` (default 100) and logs a warning if it truncates. On a 401 Bearer challenge it gets a
  token from the realm: anonymously, or with Basic credentials from the optional `credentials(registry)` callback. Tokens stay
  in memory per repository and are never logged. 404 gives `[]`. Other statuses throw `RegistryResponseError`.
- **Tag families**: a tag splits into an optional `v`, a dotted numeric version and a suffix. Two tags are in the same family
  only if all three parts agree: the `v` matches, the number of numeric components is equal and the suffix is identical.
  A commit-hash suffix is build metadata (`20230617_a144551` is family `|1|+build`), so dated builds can move.
  Tags without a leading number (`latest`, `lts-alpine`) get no upgrade proposal (`null`).
- **Upgrade tiers**: `minimalSafeUpgrade` never leaves the tag's *variant* and widens only when it must:
  1. the same family (`20.11-alpine` -> `20.12-alpine`, never `20.12-bookworm`);
  2. if the family has no safe tag: the same prefix and suffix at any precision, for upstreams that changed their tag
     scheme (`v28` -> `v30.17.0`, couchdb-exporter in the helm-charts dogfood);
  3. if that has none either: the same variant with the Alpine release free (`-alpine3.19` -> `-alpine3.21`).
  `-slim`, `-distroless`, Debian/Ubuntu codenames and every other suffix must match exactly. The first tier with a clean
  target (no `remainingAdvisories`) wins; otherwise the narrowest tier's target is returned with its remaining advisories.
  Leaving the family is logged (`oci: upgrade leaves the tag family`).
- **Advisory semantics**: ranges are evaluated on the numeric part (`fixed: "20.12"`). An OSV `versions` list may also name
  full tags (`"20.12-alpine"`). `bump` is computed on the numeric part.
- **Dockerfile parsing**: handles the `# escape=` directive, line continuations, comments, `--platform`, `AS name` and
  case-insensitive `FROM`. Global `ARG`s (those before the first `FROM`) are substituted with `$V`, `${V}`, `${V:-d}` and
  `${V:+a}`. Constructor `buildArgs` override them, like `--build-arg`. Stage references, `scratch` and references that still
  contain unresolved variables are skipped. Output is deduplicated by (name, tag) and sorted. `constraint` is the tag (`latest`
  if omitted, `""` for digest-only refs) and `resolved` is the tag when present. The digest is not carried, because
  `ManifestDeclaration` has no field for it.
- **releaseNotes** returns `""`.

## `OciVersionScheme`

The `oci` `VersionScheme` (`key: 'oci'`), so the scheme registry has a dedicated ordering for image tags instead of no
scheme (or the generic fallback):

```ts
import { OciVersionScheme } from '@cvecatcher/ecosystems';
schemes.register(new OciVersionScheme());
new OciAdapter({ http, scheme: schemes.get('oci'), logger });
```

- Valid versions are numeric tags (`20.11-alpine`, `v1.13.1-distroless`, `20230617_a144551`); `latest` is not a version.
- Order: numeric components (zero-padded), then the `v` prefix, then the suffix, then precision. Total and deterministic.
- `isAffected`: OSV events on the numeric part; `versions` may list full tags or numbers; an unparsable bound counts as
  affected. `satisfies`: the exact tag, or comparators on the numeric part. `bumpType` on the numeric part.
- Pure; it imports only contracts, so the matching package could host it if the integrator prefers.
