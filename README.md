# cvecatcher

Finds known vulnerabilities in the open-source packages your projects use, says which upgrade fixes each one, and tells you
plainly what it could not check.

Use it in two ways:

- **The CLI** scans one project or container image on your machine. No account, no server.
- **The platform** is a web app you host yourself. It watches all your repositories, checks new advisories every hour and
  tells the right team.

![Overview page with sample data](docs/images/overview.png)

## Scan a project

You need Git, Node.js 22 or newer with pnpm (`corepack enable`), and `unzip`.

```sh
git clone https://github.com/harsh010ster/cvecatcher-oss && cd cvecatcher-oss
pnpm install
pnpm --filter @cvecatcher/cli bundle
node apps/cli/dist/cvecatcher.mjs scan path/to/project
```

Or with Docker only:

```sh
docker build -f deploy/docker/cli.Dockerfile -t cvecatcher .
```

```sh
cd path/to/project
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -v cvecatcher-cache:/cache cvecatcher scan /src
```

Both write `cvecatcher-report.md` to read and `cvecatcher-report.json` for tools. The first scan downloads public advisory
data (about 200 MB for a JavaScript project), which takes a minute or two. Later scans reuse it.

Part of a report, from the deliberately vulnerable [OWASP NodeGoat](https://github.com/OWASP/NodeGoat):

> **Coverage**: checked 1,092 of 1,101 components (99.1%). 5 parts of the project could not be checked.
>
> | Priority | Advisory | Package | Found in |
> |---|---|---|---|
> | critical (83) **KEV** | CVE-2020-11023 | jquery@1.10.2 | app/assets/vendor/jquery.min.js |
> | high (62) | CVE-2021-23358 | underscore@1.9.1 | package-lock.json |

In a pipeline, `--fail-on critical` fails the job. Ready-made files for GitHub Actions and GitLab CI are in
[deploy/ci](deploy/ci/README.md). Everything else about the CLI: [apps/cli/INSTALL.md](apps/cli/INSTALL.md).

## Host the platform

| | Guide | You need |
|---|---|---|
| Try it on your computer | [docs/local-testing.md](docs/local-testing.md) | Docker with about 6 GB of memory |
| Run it for your team | [deploy/prod](deploy/prod/README.md) | one server with 4 CPUs and 8 GB, and a domain |
| Kubernetes | [deploy/helm](deploy/helm/README.md) | a cluster, Postgres and Temporal |
| Without internet access | [deploy/airgap](deploy/airgap/README.md) | a way to carry files in |

To try it:

```sh
deploy/local/up.sh
```

It connects GitHub, GitLab, Bitbucket, Azure DevOps and Gitea with read-only access, plus any Git repository by address. It
downloads dependency files only, not your source code ([what is read and stored](docs/trust/README.md)). Nothing is reported
to the authors of cvecatcher.

## What it covers

npm, PyPI, Maven and Gradle, Go, Cargo, NuGet, RubyGems, Composer, Hex, Swift, Dart, R and Haskell; Debian, Ubuntu, Alpine
and RPM packages in container images; and copied-in JavaScript files such as `jquery.min.js`. How well each one is tested
differs: see the [support matrix](docs/support-matrix.md).

Advisories come from [OSV](https://osv.dev), which includes the GitHub Advisory Database; the platform also reads GitHub's
and NVD's own feeds. Findings are ranked with CVSS, CISA KEV (known to be
exploited) and EPSS (likely to be exploited).

## Should you use this?

[Trivy](https://github.com/aquasecurity/trivy), [OSV-Scanner](https://github.com/google/osv-scanner) and
[Dependency-Track](https://dependencytrack.org) are mature, widely used and maintained by teams. If one of them does what you
need, use it. On GitHub, Dependabot alerts are built in.

Look at cvecatcher if you want these in one place:

- a report that lists **what was not checked**, so "0 findings" cannot hide a file nobody could read;
- **one ordered list of upgrades**, with the smallest safe version, across GitHub, GitLab and other hosts;
- each finding sent to the **team that owns the code**, with decisions, history and audit exports (SBOM, VEX).

## Project status

- Maintained on a **best-effort basis** by volunteers. No paid support, no promised response times.
- It ran as a small hosted service in 2026, which is now closed. It has not been used by large teams.
- Much of the code was written with AI assistance and is covered by several thousand automated tests. There has been **no
  independent security audit**. The [known limits](docs/security/README.md#known-limits) are written down.
- No scanner finds everything. No findings does not mean safe.

## More

- [How it works](docs/architecture.md) · [Security](docs/security/README.md) · [Report a vulnerability](SECURITY.md) ·
  [Contributing](CONTRIBUTING.md)

## Licence

[Apache License 2.0](LICENSE). Data and test files from other projects: [NOTICE](NOTICE).
