#!/usr/bin/env python3
"""CI-like tests for the cvecatcher Helm chart: helm lint + helm template + assertions.

Hermetic (no cluster, no network) unless the bundled dependencies need fetching; run.sh handles
that. Usage: python3 -I deploy/helm/tests/test_chart.py <chart-dir> [--skip-bundled]
Requires: helm >= 3.14 on PATH, PyYAML.
"""
import os
import re
import subprocess
import sys

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required: pip install pyyaml (or apt-get install python3-yaml)")

HERE = os.path.dirname(os.path.abspath(__file__))
VALUES = os.path.join(HERE, "values")
CHART = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(HERE, "..", "cvecatcher")
SKIP_BUNDLED = "--skip-bundled" in sys.argv
RELEASE = "vc"
COMPONENTS = ["worker", "api", "webhook-bridge", "web"]

failures = []
passed = 0


def check(cond, msg):
    global passed
    if cond:
        passed += 1
    else:
        failures.append(msg)


def helm(*args):
    return subprocess.run(["helm", *args], capture_output=True, text=True)


def render(*args):
    r = helm("template", RELEASE, CHART, "--namespace", "cvecatcher", *args)
    if r.returncode != 0:
        raise AssertionError(f"helm template {' '.join(args)} failed:\n{r.stderr}")
    return [d for d in yaml.safe_load_all(r.stdout) if d]


def values_file(name):
    return ["-f", os.path.join(VALUES, name)]


def by_kind(docs, kind):
    return [d for d in docs if d.get("kind") == kind]


def find(docs, kind, name):
    for d in docs:
        if d.get("kind") == kind and d["metadata"]["name"] == name:
            return d
    return None


def env_of(container):
    return {e["name"]: e for e in container.get("env", [])}


def ours(d):
    return d["metadata"].get("labels", {}).get("app.kubernetes.io/part-of") == "cvecatcher"


# ------------------------------------------------------------------ restricted Pod Security Standard
def assert_restricted(dep):
    name = dep["metadata"]["name"]
    pod = dep["spec"]["template"]["spec"]
    psc = pod.get("securityContext", {})
    check(not pod.get("hostNetwork") and not pod.get("hostPID") and not pod.get("hostIPC"), f"{name}: host namespaces")
    check(psc.get("runAsNonRoot") is True, f"{name}: pod runAsNonRoot")
    check(psc.get("runAsUser", 0) != 0, f"{name}: pod runAsUser must be non-zero")
    check(psc.get("seccompProfile", {}).get("type") == "RuntimeDefault", f"{name}: pod seccomp RuntimeDefault")
    for v in pod.get("volumes", []):
        allowed = {"name", "emptyDir", "secret", "configMap", "persistentVolumeClaim", "projected", "downwardAPI", "ephemeral", "csi"}
        check(set(v) <= allowed, f"{name}: volume {v['name']} uses a non-restricted volume type {set(v) - allowed}")
    for c in pod.get("initContainers", []) + pod["containers"]:
        sc = c.get("securityContext", {})
        cn = f"{name}/{c['name']}"
        check(sc.get("allowPrivilegeEscalation") is False, f"{cn}: allowPrivilegeEscalation false")
        check(sc.get("privileged") in (None, False), f"{cn}: not privileged")
        check(sc.get("readOnlyRootFilesystem") is True, f"{cn}: readOnlyRootFilesystem")
        check(sc.get("capabilities", {}).get("drop") == ["ALL"], f"{cn}: drop ALL capabilities")
        check(not sc.get("capabilities", {}).get("add"), f"{cn}: no added capabilities")
        check(sc.get("seccompProfile", {}).get("type") == "RuntimeDefault", f"{cn}: container seccomp")
        res = c.get("resources", {})
        for kind in ("requests", "limits"):
            for r in ("cpu", "memory"):
                check(r in res.get(kind, {}), f"{cn}: resources.{kind}.{r} missing")
        for p in c.get("ports", []):
            check("hostPort" not in p, f"{cn}: hostPort")
        mounts = {m["mountPath"] for m in c.get("volumeMounts", [])}
        check("/tmp" in mounts, f"{cn}: /tmp must be a writable mount (read-only root FS)")


def test_default():
    docs = render()
    deps = by_kind(docs, "Deployment")
    names = sorted(d["metadata"]["name"] for d in deps)
    check(names == sorted(f"{RELEASE}-cvecatcher-{c}" for c in COMPONENTS), f"default: deployments {names}")
    check(all(ours(d) for d in docs), "default: bundled dependencies must be disabled by default (foreign resources rendered)")
    check(not by_kind(docs, "StatefulSet"), "default: no StatefulSet (bundled Postgres off)")
    for d in deps:
        assert_restricted(d)
        img = d["spec"]["template"]["spec"]["containers"][0]["image"]
        check(img.startswith("ghcr.io/harsh010ster/cvecatcher-") and img.endswith(":0.1.0"), f"default: image {img}")
        check(d["spec"]["template"]["spec"]["automountServiceAccountToken"] is False, f"{d['metadata']['name']}: SA token automount")

    worker = find(docs, "Deployment", f"{RELEASE}-cvecatcher-worker")["spec"]["template"]["spec"]
    wenv = env_of(worker["containers"][0])
    for k, v in {
        "VC_TEMPORAL_ADDRESS": "temporal-frontend.temporal.svc.cluster.local:7233",
        "VC_TEMPORAL_NAMESPACE": "cvecatcher-default",
        "VC_KMS_MODE": "local",
        "VC_REGION": "eu",
        "VC_AI_PROVIDER": "disabled",
        "VC_ENTITLEMENTS": '[{"product":"detect"}]',
        "VC_AIRGAP": "false",
    }.items():
        check(wenv.get(k, {}).get("value") == v, f"worker env {k}={wenv.get(k)} expected {v}")
    check(wenv["DATABASE_URL"]["valueFrom"]["secretKeyRef"] == {"name": "cvecatcher-postgres", "key": "url"}, "worker DATABASE_URL secretKeyRef")
    check("valueFrom" in wenv["VC_KMS_LOCAL_MASTER_KEY"], "worker KMS master key comes from a Secret")
    wvols = {v["name"]: v for v in worker["volumes"]}
    check("emptyDir" in wvols.get("work", {}) and "emptyDir" in wvols.get("tmp", {}), "worker: /work and /tmp emptyDirs")
    check("feeds" not in wvols, "worker: no feed mirror outside airgap mode")

    web = find(docs, "Deployment", f"{RELEASE}-cvecatcher-web")["spec"]["template"]["spec"]["containers"][0]
    webenv = env_of(web)
    check("DATABASE_URL" not in webenv and "VC_KMS_LOCAL_MASTER_KEY" not in webenv, "web must not receive DB/KMS secrets")
    for d in deps:
        for c in d["spec"]["template"]["spec"]["containers"]:
            for e in c.get("env", []):
                if re.search(r"(API_KEY|MASTER_KEY|PASSWORD|_TOKEN$|SECRET|DATABASE_URL)", e["name"]):
                    check("valueFrom" in e, f"{c['name']}: secret-looking env {e['name']} must come from a Secret, not a literal")

    # services: none for the worker
    svcs = sorted(s["metadata"]["name"] for s in by_kind(docs, "Service"))
    check(svcs == sorted(f"{RELEASE}-cvecatcher-{c}" for c in ["api", "webhook-bridge", "web"]), f"services {svcs}")

    # network policies
    nps = {n["metadata"]["name"]: n for n in by_kind(docs, "NetworkPolicy")}
    deny = nps.get(f"{RELEASE}-cvecatcher-default-deny")
    check(deny is not None and deny["spec"]["policyTypes"] == ["Ingress", "Egress"] and "ingress" not in deny["spec"] and "egress" not in deny["spec"], "default-deny policy")
    for c in COMPONENTS:
        check(f"{RELEASE}-cvecatcher-{c}" in nps, f"networkpolicy for {c}")
    wnp = nps[f"{RELEASE}-cvecatcher-worker"]["spec"]
    check(wnp["ingress"] == [], "worker accepts no ingress")
    egress_ports = sorted({p["port"] for r in wnp["egress"] for p in r.get("ports", [])})
    check(egress_ports == [53, 443, 5432, 7233], f"worker egress ports {egress_ports}")
    internet = [r for r in wnp["egress"] for t in r.get("to", []) if t.get("ipBlock", {}).get("cidr") == "0.0.0.0/0"]
    check(internet and "169.254.169.254/32" in internet[0]["to"][0]["ipBlock"]["except"], "worker internet egress excludes metadata + private ranges")
    webnp = nps[f"{RELEASE}-cvecatcher-web"]["spec"]
    web_ports = sorted({p["port"] for r in webnp["egress"] for p in r.get("ports", [])})
    check(web_ports == [53, 8080], f"web egress must be DNS + api only, got {web_ports}")

    pdbs = by_kind(docs, "PodDisruptionBudget")
    check(len(pdbs) == 4, f"4 PDBs expected, got {len(pdbs)}")
    check(not by_kind(docs, "Ingress"), "no ingress by default")
    check(not by_kind(docs, "Namespace"), "no namespace by default")
    cm = find(docs, "ConfigMap", f"{RELEASE}-cvecatcher-config")
    check(cm and cm["data"]["VC_HOSTING_SHAPE"] == "A", "configmap")


def test_aws_kms():
    docs = render(*values_file("aws-kms.yaml"))
    for d in by_kind(docs, "Deployment"):
        env = env_of(d["spec"]["template"]["spec"]["containers"][0])
        name = d["metadata"]["name"]
        check(env["VC_KMS_MODE"]["value"] == "aws", f"{name}: kms aws")
        check("VC_KMS_LOCAL_MASTER_KEY" not in env, f"{name}: no local master key in aws mode")
        if not name.endswith("-web"):
            check(env.get("VC_KMS_AWS_KEY_ARN", {}).get("value", "").startswith("arn:aws:kms:eu-central-1"), f"{name}: key arn")
            check(env.get("AWS_REGION", {}).get("value") == "eu-central-1", f"{name}: AWS_REGION defaults from region pin")
        check(env["VC_AI_PROVIDER"]["value"] == "bedrock-eu", f"{name}: ai provider")
        check("trial" in env["VC_ENTITLEMENTS"]["value"], f"{name}: entitlements JSON")
    sa = by_kind(docs, "ServiceAccount")[0]
    check(sa["metadata"]["annotations"]["eks.amazonaws.com/role-arn"].endswith(":role/cvecatcher"), "IRSA annotation")
    worker = find(docs, "Deployment", f"{RELEASE}-cvecatcher-worker")
    wenv = env_of(worker["spec"]["template"]["spec"]["containers"][0])
    check(wenv.get("VC_AI_BEDROCK_REGION", {}).get("value") == "eu-central-1", "bedrock region on worker")


def test_anthropic_key_only_on_worker():
    docs = render(*values_file("anthropic.yaml"))
    for d in by_kind(docs, "Deployment"):
        env = env_of(d["spec"]["template"]["spec"]["containers"][0])
        has = "ANTHROPIC_API_KEY" in env
        check(has == d["metadata"]["name"].endswith("-worker"), f"{d['metadata']['name']}: ANTHROPIC_API_KEY only on worker")
        if has:
            check(env["ANTHROPIC_API_KEY"]["valueFrom"]["secretKeyRef"]["name"] == "cvecatcher-ai", "AI key secretKeyRef")


def test_airgap():
    docs = render("-f", os.path.join(CHART, "values-airgap.yaml"))
    for d in by_kind(docs, "Deployment"):
        assert_restricted(d)
        c = d["spec"]["template"]["spec"]["containers"][0]
        check(c["image"].startswith("registry.internal.example/cvecatcher/cvecatcher-"), f"airgap image {c['image']}")
        check(env_of(c)["VC_AIRGAP"]["value"] == "true", "VC_AIRGAP true")
        check(env_of(c)["VC_AI_PROVIDER"]["value"] == "disabled", "AI disabled")
    for n in by_kind(docs, "NetworkPolicy"):
        for r in n["spec"].get("egress", []):
            for t in r.get("to", []):
                check(t.get("ipBlock", {}).get("cidr") != "0.0.0.0/0", f"{n['metadata']['name']}: internet egress in airgap mode")
    worker = find(docs, "Deployment", f"{RELEASE}-cvecatcher-worker")["spec"]["template"]["spec"]
    vols = {v["name"]: v for v in worker["volumes"]}
    check(vols.get("feeds", {}).get("persistentVolumeClaim", {}).get("claimName") == "cvecatcher-feeds", "feeds PVC")
    check(vols["feeds"]["persistentVolumeClaim"].get("readOnly") is True, "feeds PVC read-only")
    mounts = {m["name"]: m for m in worker["containers"][0]["volumeMounts"]}
    check(mounts["feeds"].get("readOnly") is True, "feeds mount read-only")
    env = env_of(worker["containers"][0])
    check(env["VC_FEED_MIRROR_DIR"]["value"] == "/var/lib/cvecatcher/feeds/current", "VC_FEED_MIRROR_DIR")
    check(env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"]["value"] == "/var/lib/cvecatcher/feeds/current", "osv-scanner offline db dir")


def test_ingress_digests_tls():
    docs = render(*values_file("ingress-digests.yaml"))
    ing = by_kind(docs, "Ingress")
    check(len(ing) == 1, "one ingress")
    hosts = [r["host"] for r in ing[0]["spec"]["rules"]]
    check(hosts == ["cvecatcher.example.com", "hooks.cvecatcher.example.com"], f"ingress hosts {hosts}")
    paths = {p["path"]: p["backend"]["service"]["name"] for p in ing[0]["spec"]["rules"][0]["http"]["paths"]}
    check(paths == {"/api": f"{RELEASE}-cvecatcher-api", "/": f"{RELEASE}-cvecatcher-web"}, f"ingress paths {paths}")
    imgs = {d["metadata"]["name"]: d["spec"]["template"]["spec"]["containers"][0]["image"] for d in by_kind(docs, "Deployment")}
    check(imgs[f"{RELEASE}-cvecatcher-worker"].endswith("cvecatcher-worker@sha256:" + "0" * 63 + "1"), "worker by digest")
    check(imgs[f"{RELEASE}-cvecatcher-webhook-bridge"].endswith("cvecatcher-webhook-bridge@sha256:" + "0" * 63 + "2"), "webhook-bridge by digest")
    check(imgs[f"{RELEASE}-cvecatcher-api"].endswith(":0.1.0"), "api by tag when no digest")
    for d in by_kind(docs, "Deployment"):
        vols = {v["name"]: v for v in d["spec"]["template"]["spec"]["volumes"]}
        check(vols.get("temporal-tls", {}).get("secret", {}).get("secretName") == "temporal-client-tls", "temporal tls secret mounted")
    ns = by_kind(docs, "Namespace")
    check(len(ns) == 1 and ns[0]["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted", "namespace PSA labels")


def test_component_disabled():
    docs = render(*values_file("web-disabled.yaml"))
    names = [d["metadata"]["name"] for d in docs]
    check(f"{RELEASE}-cvecatcher-web" not in names, "web disabled: no web resources")
    ing = by_kind(docs, "Ingress")[0]
    paths = [p["path"] for p in ing["spec"]["rules"][0]["http"]["paths"]]
    check(paths == ["/api"], f"web disabled: ingress paths {paths}")


def test_migrate_job():
    # Default (mode=start): no Job, one shared login, the worker migrates at start.
    docs = render()
    check(not by_kind(docs, "Job"), "default: no migrate Job")
    wenv = env_of(find(docs, "Deployment", f"{RELEASE}-cvecatcher-worker")["spec"]["template"]["spec"]["containers"][0])
    check("VC_MIGRATIONS" not in wenv, "default: the worker migrates at start")

    docs = render(*values_file("migrate-job.yaml"))
    job = find(docs, "Job", f"{RELEASE}-cvecatcher-migrate")
    check(job is not None, "job mode: a migrate Job")
    if job is None:
        return
    check(job["metadata"]["annotations"]["helm.sh/hook"] == "pre-install,pre-upgrade", "migrate Job is a pre-install/pre-upgrade hook")
    cm = find(docs, "ConfigMap", f"{RELEASE}-cvecatcher-migrate")
    check(cm is not None and int(cm["metadata"]["annotations"]["helm.sh/hook-weight"]) < int(job["metadata"]["annotations"]["helm.sh/hook-weight"]), "scripts ConfigMap exists before the Job")
    check(cm is not None and "ensureServiceRoles" in cm["data"]["vc-roles.mjs"] and "vc-roles.mjs" in cm["data"]["vc-migrate.mjs"], "ConfigMap carries migrate.mjs and roles.mjs")
    pod = job["spec"]["template"]["spec"]
    check(pod["restartPolicy"] == "Never" and pod["automountServiceAccountToken"] is False, "migrate Job pod basics")
    c = pod["containers"][0]
    check(c["image"].endswith("cvecatcher-worker:0.1.0") and c["args"] == ["vc-migrate.mjs"], f"migrate Job runs the worker image: {c['image']} {c.get('args')}")
    jenv = env_of(c)
    check(jenv["DATABASE_URL"]["valueFrom"]["secretKeyRef"]["name"] == "vc-pg-owner", "migrate Job logs in as the owner")
    for k in ("VC_DB_API_PASSWORD", "VC_DB_WORKER_PASSWORD", "VC_DB_BRIDGE_PASSWORD"):
        check(jenv[k]["valueFrom"]["secretKeyRef"] == {"name": "vc-pg-roles", "key": k}, f"migrate Job {k} from the role passwords Secret")
    # restricted PSS for the Job pod too
    assert_restricted({"metadata": job["metadata"], "spec": {"template": job["spec"]["template"]}})
    want = {"worker": "vc-pg-worker", "api": "vc-pg-api", "webhook-bridge": "vc-pg-bridge"}
    for comp, secret in want.items():
        env = env_of(find(docs, "Deployment", f"{RELEASE}-cvecatcher-{comp}")["spec"]["template"]["spec"]["containers"][0])
        check(env["DATABASE_URL"]["valueFrom"]["secretKeyRef"]["name"] == secret, f"job mode: {comp} logs in with its own Secret")
        check(env.get("VC_MIGRATIONS", {}).get("value") == ("external" if comp == "worker" else None), f"job mode: {comp} VC_MIGRATIONS")
        check("vc-pg-owner" not in str(env), f"job mode: {comp} never sees the owner URL")
    np = find(docs, "NetworkPolicy", f"{RELEASE}-cvecatcher-migrate")
    check(np is not None and np["spec"]["ingress"] == [] and any(p.get("port") == 5432 for e in np["spec"]["egress"] for p in e.get("ports", [])), "migrate Job NetworkPolicy: Postgres egress only")


def test_rejections():
    cases = [
        (["--set", "kms.mode=gcp"], "/kms/mode"),
        (["--set", "kms.mode=aws"], "keyArn"),
        (["--set", "kms.mode=aws", "--set", "kms.aws.keyArn=not-an-arn"], "keyArn"),
        (["--set", "airgap.enabled=true", "--set", "ai.provider=bedrock-eu"], "ai.provider=disabled"),
        (["--set", "region=apac"], "region"),
        (["--set", "region=us", "--set", "ai.provider=bedrock-eu"], "region=us"),
        (["--set", "ai.provider=openai"], "provider"),
        (["--set", "ai.provider=anthropic-api"], "existingSecret"),
        (["--set", "entitlements[0].product=enterprise"], "product"),
        (["--set", "entitlements[0].product=detect", "--set", "entitlements[1].product=detect"], "listed twice"),
        (["--set", "postgres.existingSecret="], "postgres.existingSecret"),
        (["--set", "podSecurityContext.runAsNonRoot=false"], "runAsNonRoot"),
        (["--set", "containerSecurityContext.allowPrivilegeEscalation=true"], "allowPrivilegeEscalation"),
        (["--set", "temporal.address=no-port"], "address"),
        (["--set", "temporal.tls.enabled=true"], "secretName"),
        (["--set", "image.digests.worker=latest"], "digests"),
        (["--set", "postgres.migrations.mode=job"], "ownerSecret"),
        (["--set", "postgres.migrations.mode=job", "--set", "postgres.migrations.ownerSecret=o"], "rolePasswordsSecret"),
        (["--set", "postgres.migrations.mode=job", "--set", "postgres.migrations.ownerSecret=o", "--set", "postgres.migrations.rolePasswordsSecret=r"], "postgres.logins."),
        (["--set", "postgres.migrations.mode=always"], "mode"),
    ]
    for args, needle in cases:
        r = helm("template", RELEASE, CHART, *args)
        check(r.returncode != 0, f"expected rejection for {args}")
        # helm < 3.15 names schema paths "/kms/mode", newer ones "kms.mode"
        dotted = needle.strip("/").replace("/", ".") if needle.startswith("/") else needle
        check(needle in r.stderr or dotted in r.stderr, f"rejection for {args} should mention {needle!r}; got: {r.stderr.strip()[:300]}")


def test_bundled():
    docs = render("-f", os.path.join(CHART, "values-bundled.yaml"))
    check(any(d["kind"] == "StatefulSet" and d["metadata"]["name"] == "cvecatcher-postgresql" for d in docs), "bundled postgres StatefulSet")
    check(find(docs, "Service", "cvecatcher-temporal-frontend") is not None, "bundled temporal frontend service")
    worker = find(docs, "Deployment", f"{RELEASE}-cvecatcher-worker")
    env = env_of(worker["spec"]["template"]["spec"]["containers"][0])
    check(env["VC_TEMPORAL_ADDRESS"]["value"] == "cvecatcher-temporal-frontend:7233", "worker points at bundled temporal")


def test_lint():
    for extra in ([], ["-f", os.path.join(CHART, "values-airgap.yaml")], values_file("aws-kms.yaml"), values_file("migrate-job.yaml")):
        r = helm("lint", "--strict", CHART, *extra)
        check(r.returncode == 0, f"helm lint --strict {extra} failed:\n{r.stdout}\n{r.stderr}")


TESTS = [test_lint, test_default, test_aws_kms, test_anthropic_key_only_on_worker, test_airgap,
         test_ingress_digests_tls, test_component_disabled, test_migrate_job, test_rejections]
if not SKIP_BUNDLED:
    TESTS.append(test_bundled)

for t in TESTS:
    before = len(failures)
    try:
        t()
    except AssertionError as e:
        failures.append(f"{t.__name__}: {e}")
    print(f"{'ok  ' if len(failures) == before else 'FAIL'} {t.__name__}")

if SKIP_BUNDLED:
    print("skip test_bundled (dependencies not available offline)")
if failures:
    print(f"\n{len(failures)} assertion(s) failed:")
    for f in failures:
        print(f"  - {f}")
    sys.exit(1)
print(f"\nchart tests OK ({passed} assertions)")
