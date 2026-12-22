# Contributing

Bug reports, missing lockfile formats and small fixes are welcome. The project is maintained on a best-effort basis, so
please [open an issue](https://github.com/harsh010ster/cvecatcher-oss/issues) before starting anything large.

## Set-up

Node.js 22 or newer and pnpm 10 (`corepack enable`). No Docker is needed for the tests.

```sh
git clone https://github.com/harsh010ster/cvecatcher-oss
cd cvecatcher-oss
pnpm install
pnpm typecheck          # every package
pnpm test               # only the suites your change affects
pnpm test:all           # everything
```

One package: `pnpm --filter @cvecatcher/<name> test`. If you changed `deploy/` or `tools/`, also run:

```sh
node deploy/docker/tests/check-dockerfiles.mjs && node deploy/docker/tests/check-prod.mjs
node --test deploy/docker/tests/*.test.mjs deploy/local/tests/*.test.mjs tools/*.test.mjs tools/trust/*.test.mjs tools/security/*.test.mjs
```

## Rules

- TypeScript strict, ES modules, no build step: packages export `src/index.ts`.
- **Never guess silently.** If a file cannot be read or a version is unknown, the scan must say so as a coverage gap. A gap
  must never look like "no vulnerabilities".
- **Never run a scanned project's code** or its build tools.
- Never log secrets, tokens, source code or personal data. Use the injected `Logger`.
- Workflow code (`**/workflows/**`) must be deterministic: no clock, no random numbers, no I/O.
- Tests run without network. Record what you need as a fixture.
- After changing what a reader finds, update the golden snapshots (`apps/cli/test/golden/README.md`) and run
  `node tools/support-matrix.mjs`.
- After changing dependencies, run `node tools/third-party-notices.mjs`.

Some comments mention numbers such as `WP-119`, "wave 16" or "contracts v0.11". They are planning labels from before the
project was published. "Dogfood" means a trial scan of a public
repository, and "the integrator" is whoever connects a module to the app. You can ignore the numbers.

## Licence

By contributing you agree that your contribution is licensed under the [Apache License 2.0](LICENSE).
