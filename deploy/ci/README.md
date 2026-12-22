# CI templates

Two ways to use cvecatcher from a pipeline:

- **Scan in the pipeline** (`scan-github-actions.yml`, `scan-gitlab-ci.yml`): the CLI checks the project on every push or pull
  request and fails the job if you want. No server.
- **Upload to your platform** (the other files): for repositories the platform cannot read itself. The pipeline sends
  dependency files or an SBOM, and they go through the same scan as a push. The rest of this page is about this way.

| File | CI system |
|---|---|
| `scan-github-actions.yml` | GitHub Actions: scan, no server |
| `scan-gitlab-ci.yml` | GitLab CI: scan, no server |
| `github-actions.yml` | GitHub Actions (`.github/workflows/`) |
| `gitlab-ci.yml` | GitLab CI (`.gitlab-ci.yml` / `include:`) |
| `azure-pipelines.yml` | Azure Pipelines |

What is sent:
- **Default:** `cvecatcher upload` collects only dependency files (`isDependencyFile`: manifests, lockfiles, build
  files) from the checkout. Source files, `.env`, `node_modules/`, `.git/`, build output and symlinks are never read.
  `--dry-run` prints the exact list and sends nothing.
- **Alternative:** an SBOM the pipeline already builds (CycloneDX 1.4-1.6 JSON or SPDX 2.3 JSON), with `curl`.

On the cvecatcher side nothing uploaded is executed: SBOMs are parsed, dependency files are read by cvecatcher's own
lockfile readers (cdxgen and every build tool off). Uploads are idempotent per (target, commit, content).

API: `POST /v1/targets/{targetId}/uploads`, `Authorization: Bearer <token>`; JSON (`{sbom}` or `{files:[{path, contentBase64}]}`),
`multipart/form-data` (`sbom` part, or `file` parts whose filename is the repo-relative path) or a raw
`application/vnd.cyclonedx+json` / `application/spdx+json` body. `201` stored, `200` duplicate or unchanged,
`400` rejected path / format (`details.code`), `413` over the limits (20 MB per file, 200 MB per upload, 50 MB per SBOM).

The token needs the upload permission (`teams.write`, a workspace admin).
Store it as a masked secret; the snippets pass it by environment variable name only.
