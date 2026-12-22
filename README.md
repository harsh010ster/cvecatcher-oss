# cvecatcher

cvecatcher checks the open-source packages in your project for known security problems and tells you which upgrade fixes
each one. It is free, and it runs on your own computer or server.

![Overview page with sample data](docs/images/overview.png)

## Scan a project

You need [Docker](https://docs.docker.com/get-docker/) and Git.

**1. Get cvecatcher and build it** (once, takes a few minutes):

```sh
git clone https://github.com/harsh010ster/cvecatcher-oss
cd cvecatcher-oss
docker build -f deploy/docker/cli.Dockerfile -t cvecatcher .
```

**2. Go to your project and scan it:**

```sh
cd path/to/your/project
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -v cvecatcher-cache:/cache cvecatcher scan /src
```

**3. Open `cvecatcher-report.html`** in your browser (it is in your project folder). It starts with what to do, most urgent
first, then lists every problem and anything that could not be checked.

The first scan takes a minute or two because it downloads the public list of known problems. Your code is not uploaded.

[Use it without Docker, scan a container image, and other options](apps/cli/INSTALL.md) ·
[Run it in GitHub Actions or GitLab CI](deploy/ci/README.md)

## Use the web app

The web app watches all your repositories, looks for new problems every hour and can notify your team. It works with GitHub,
GitLab, Bitbucket, Azure DevOps and Gitea.

To try it on your computer, run this in the `cvecatcher-oss` folder (Docker needs about 6 GB of memory, and the first start
takes 10 to 20 minutes):

```sh
deploy/local/up.sh
```

Then open <http://localhost:3000>. To look around with sample data first, open <http://localhost:3005>.

- [Step-by-step guide for your computer](docs/local-testing.md)
- [Set it up on a server for your team](deploy/prod/README.md)
- [What it reads and stores](docs/trust/README.md)

## What it can check

JavaScript, Python, Java, Go, Rust, .NET, Ruby, PHP, Elixir, Swift, Dart, R and Haskell projects, and Linux container images.
Some are better tested than others: see the [full list](docs/support-matrix.md).

## Good to know

- No scanner finds everything. "No problems found" does not mean safe.
- This is a volunteer project with no paid support. Much of the code was written with AI help, and nobody independent has
  audited its security. [Known limits](docs/security/README.md#known-limits)
- If you only need a well-established scanner, look at [Trivy](https://github.com/aquasecurity/trivy) or
  [OSV-Scanner](https://github.com/google/osv-scanner). cvecatcher adds a web app for many repositories, one list of upgrades
  in order of urgency, and a clear list of what it could not check.

## Help and licence

[Report a security problem](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [How it works](docs/architecture.md)

Free to use, change and share under the [Apache 2.0 licence](LICENSE). It includes some [data and test files from other
projects](NOTICE).
