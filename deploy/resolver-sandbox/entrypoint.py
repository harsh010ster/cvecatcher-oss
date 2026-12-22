#!/usr/bin/env python3
"""WP-131 resolver sandbox entrypoint (runs INSIDE the locked-down container).

stdin: one JSON object {format, nonce, tool, root, manifest, files: [{path, content}], caPem?}
stdout: exactly one line "CVC-RESULT <nonce> <json>" (format cvc-resolver/1, a CycloneDX 1.6 subset), nothing else.

The host validates that line again (packages/resolver-sandbox/src/output.ts); this script is a convenience, not a
security boundary. Tool output goes to a log file in tmpfs and is never printed (it can contain source or secrets).
"""
import json
import os
import re
import subprocess
import sys
import time

FORMAT = "cvc-resolver/1"
WORK = "/work"
SRC = "/work/src"
TMP = "/work/tmp"
LOG = "/work/tmp/tool.log"
MAX_STDIN = 64 * 1024 * 1024
TIMEOUT = int(os.environ.get("CVC_TIMEOUT_SEC", "570"))
PROXY_HOST = os.environ.get("CVC_PROXY_HOST", "")
PROXY_PORT = os.environ.get("CVC_PROXY_PORT", "3128")
PLUGIN = os.environ.get("CVC_DEPENDENCY_PLUGIN", "org.apache.maven.plugins:maven-dependency-plugin:3.8.1")
OUT = sys.stdout
NONCE = ""


def emit(obj):
    obj["format"] = FORMAT
    OUT.write("CVC-RESULT %s %s\n" % (NONCE, json.dumps(obj, separators=(",", ":"), sort_keys=True)))
    OUT.flush()


def fail(tool, reason, detail):
    emit({"tool": tool, "status": "error", "reason": reason, "detail": detail})
    sys.exit(0)


def safe_join(base, rel):
    if not rel or rel.startswith("/") or "\\" in rel or "\0" in rel:
        raise ValueError("unsafe path")
    if any(p in ("", ".", "..") for p in rel.split("/")):
        raise ValueError("unsafe path")
    full = os.path.realpath(os.path.join(base, rel))
    if not full.startswith(base + "/"):
        raise ValueError("unsafe path")
    return full


def tool_version(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=ENV).stdout
    except Exception:
        return ""
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", out)
    return m.group(1) if m else ""


RATE_LIMITED = re.compile(r"(status code|HTTP|code:?) 429|Too Many Requests")
# Transient registry failures worth another run. Gradle reports a rate-limited plugin-marker lookup only as "was not
# found in any of the following sources" (seen on nowinandroid), so that counts too.
TRANSIENT = re.compile(r"(status code|HTTP|code:?) (429|5\d\d)|Too Many Requests|was not found in any of the following sources|"
                       r"Could not (GET|HEAD) '|Connection reset|Read timed out|connect timed out|Remote host terminated")


def log_tail(limit=512 * 1024):
    try:
        with open(LOG, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - limit))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def run_retrying(cmd, cwd, attempts=4):
    """Re-runs a JVM resolver after a transient registry failure (rate limit, 5xx, reset); later runs reuse the downloads."""
    code = 1
    for i in range(attempts):
        if i:
            time.sleep(min(60, 15 * i))
            with open(LOG, "ab") as log:
                log.write(b"\n--- cvc: retry after a transient registry failure ---\n")
        start = os.path.getsize(LOG) if os.path.exists(LOG) else 0
        code = run(cmd, cwd)
        if code == 0:
            return code
        with open(LOG, "rb") as f:
            f.seek(start)
            if not TRANSIENT.search(f.read().decode("utf-8", "replace")):
                return code
    return code


def run(cmd, cwd, timeout=None):
    """Runs a resolver with its output in the log file. Returns the exit code (124 on timeout)."""
    with open(LOG, "ab") as log:
        try:
            return subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=ENV, timeout=timeout or TIMEOUT).returncode
        except subprocess.TimeoutExpired:
            return 124


BLOCKED = re.compile(r"403 Forbidden|Tunnel connection failed|ProxyError|status code 403|Received HTTP code 403 from proxy|"
                     r"proxy returned code 403|Could not transfer artifact.*(?:403|Forbidden)|Connect to [^ ]+ failed", re.I)
NO_SPACE = re.compile(r"No space left on device|OutOfMemoryError|Cannot allocate memory|unable to create new native thread|"
                      r"Resource temporarily unavailable", re.I)


def classify(tool, code, what):
    tail = log_tail()
    if code == 124:
        fail(tool, "resource-limit", "%s did not finish in time" % what)
    if NO_SPACE.search(tail):
        fail(tool, "resource-limit", "%s ran out of memory, processes or disk" % what)
    if RATE_LIMITED.search(tail):
        fail(tool, "resolver-failed", "%s was rate-limited by a public registry (HTTP 429); a later scan retries" % what)
    if BLOCKED.search(tail):
        fail(tool, "network-blocked", "%s needed a host the sandbox does not allow (a private or non-registry repository)" % what)
    fail(tool, "resolver-failed", "%s failed (exit %d)" % (what, code))


def component(ref, name, version, group=None, props=None):
    c = {"bom-ref": ref, "type": "library", "name": name, "version": version}
    if group is not None:
        c["group"] = group
    if props is not None:
        c["properties"] = [{"name": k, "value": v} for k, v in props]
    return c


def bom(components, deps):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components,
            "dependencies": [{"ref": r, "dependsOn": sorted(d)} for r, d in sorted(deps.items()) if d]}


# ----------------------------------------------------------------------------------------------------------- Python

PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;#]+)")


def norm(n):
    return re.sub(r"[-_.]+", "-", n).lower()


def parse_uv(text):
    """uv pip compile --annotation-style split output -> (packages {name: version}, parents {name: set}, direct set)."""
    pkgs, parents, direct = {}, {}, set()
    current, in_via = None, False
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line.startswith((" ", "#")):
            m = PIN.match(line)
            current = norm(m.group(1)) if m else None
            in_via = False
            if m:
                pkgs[current] = m.group(2)
                parents.setdefault(current, set())
            continue
        s = line.strip()
        if current is None or not s.startswith("#"):
            continue
        body = s[1:].strip()
        if body.startswith("via"):
            in_via = True
            body = body[3:].strip()
            if not body:
                continue
        elif not in_via:
            continue
        if body.startswith("-c "):
            continue
        if body.startswith("-r ") or "(" in body:
            direct.add(current)
        else:
            parents[current].add(norm(body.split()[0]))
    return pkgs, parents, direct


def python_result(tool_name, pkgs, parents, direct, manifest):
    comps, deps = [], {}
    for name in sorted(pkgs):
        props = [("cvc:manifest", manifest)]
        if name in direct:
            props.append(("cvc:direct", "true"))
        comps.append(component(name, name, pkgs[name], props=props))
    for child, ps in parents.items():
        for p in ps:
            if p in pkgs and child in pkgs:
                deps.setdefault(p, set()).add(child)
    return {"tool": "pip", "status": "ok", "toolVersion": tool_name, "bom": bom(comps, deps)}


def target_python(root_dir):
    """The lowest Python the project supports (pyproject requires-python), so resolution matches what it runs on."""
    path = os.path.join(root_dir, "pyproject.toml")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            m = re.search(r"^\s*requires-python\s*=\s*[\"'][^\"']*?>=?\s*(3\.\d+(?:\.\d+)?)", f.read(), re.M)
    except OSError:
        m = None
    return m.group(1) if m else "3.12"


def resolve_pip(root_dir, manifest_rel, manifest):
    out = os.path.join(TMP, "compiled.txt")
    code = run(["uv", "pip", "compile", manifest_rel, "--python", "/opt/pyenv/bin/python", "--python-version", target_python(root_dir),
                "--python-platform", "linux",
                "--annotation-style", "split", "--no-header", "--index-url", "https://pypi.org/simple",
                "--cache-dir", "/work/uv-cache", "--output-file", out, "--quiet"], cwd=root_dir)
    if code == 0 and os.path.exists(out):
        with open(out, encoding="utf-8", errors="replace") as f:
            pkgs, parents, direct = parse_uv(f.read())
        return python_result("uv " + tool_version(["uv", "--version"]), pkgs, parents, direct, manifest)
    # Fallback: pip's own resolver, dry run (installs nothing), report with requested flags and requires_dist.
    report = os.path.join(TMP, "report.json")
    target = ["-r", manifest_rel] if manifest_rel.endswith((".txt", ".in")) else ["."]
    pcode = run(["/opt/pyenv/bin/python", "-m", "pip", "install", "--dry-run", "--ignore-installed", "--quiet",
                 "--report", report, "--index-url", "https://pypi.org/simple", "--cache-dir", "/work/pip-cache"] + target, cwd=root_dir)
    if pcode != 0 or not os.path.exists(report):
        classify("pip", code if code != 0 else pcode, "uv pip compile and pip install --dry-run")
    with open(report, encoding="utf-8") as f:
        rep = json.load(f)
    pkgs, parents, direct = {}, {}, set()
    requires = {}
    for item in rep.get("install", []):
        md = item.get("metadata", {})
        name = norm(md.get("name", ""))
        if not name or item.get("is_direct") and not md.get("version"):
            continue
        pkgs[name] = md.get("version", "")
        if item.get("requested"):
            direct.add(name)
        requires[name] = [norm(re.split(r"[\s;<>=!~\[(]", r, 1)[0]) for r in md.get("requires_dist", []) or []]
    for parent, reqs in requires.items():
        for r in reqs:
            if r in pkgs:
                parents.setdefault(r, set()).add(parent)
    return python_result("pip " + tool_version(["/opt/pyenv/bin/python", "-m", "pip", "--version"]), pkgs, parents, direct, manifest)


# ------------------------------------------------------------------------------------------------------------ Maven

def maven_settings():
    path = "/work/home/.m2/settings.xml"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    proxies = ""
    if PROXY_HOST:
        proxies = ("<proxies><proxy><id>egress</id><active>true</active><protocol>https</protocol><host>%s</host><port>%s</port></proxy>"
                   "<proxy><id>egress-http</id><active>true</active><protocol>http</protocol><host>%s</host><port>%s</port></proxy></proxies>"
                   % (PROXY_HOST, PROXY_PORT, PROXY_HOST, PROXY_PORT))
    with open(path, "w") as f:
        f.write('<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0"><localRepository>/work/m2</localRepository>'
                "<interactiveMode>false</interactiveMode>%s</settings>" % proxies)
    return path


def pom_artifacts(root_dir, root_rel):
    """artifactId -> repo-relative pom path, for attributing module trees to their pom.xml."""
    out = {}
    for d, dirs, files in os.walk(root_dir):
        if "pom.xml" in files:
            p = os.path.join(d, "pom.xml")
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    x = re.sub(r"<parent>.*?</parent>|<!--.*?-->", "", f.read(), flags=re.S)
            except OSError:
                continue
            m = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", x)
            if m:
                rel = os.path.relpath(p, SRC)
                out.setdefault(m.group(1), rel)
    return out


def decode_concatenated_json(text):
    dec = json.JSONDecoder()
    i, out = 0, []
    while True:
        while i < len(text) and text[i] in " \r\n\t":
            i += 1
        if i >= len(text):
            return out
        obj, i = dec.raw_decode(text, i)
        out.append(obj)


def resolve_maven(root_dir, manifest):
    tree = os.path.join(TMP, "tree.json")
    settings = maven_settings()
    code = run_retrying(["mvn", "-B", "-ntp", "-q", "-s", settings, "-Dmaven.repo.local=/work/m2", "-Dmaven.repo.local.tail=/opt/cvc/m2",
                "-Dstyle.color=never", "-Daether.connector.http.retryHandler.count=8",
                "-Daether.connector.http.retryHandler.interval=2000", PLUGIN + ":tree", "-DoutputType=json", "-DoutputFile=" + tree, "-DappendOutput=true"], cwd=root_dir)
    if code != 0 or not os.path.exists(tree):
        classify("maven", code if code != 0 else 1, "mvn dependency:tree")
    with open(tree, encoding="utf-8", errors="replace") as f:
        roots = decode_concatenated_json(f.read())
    poms = pom_artifacts(root_dir, os.path.relpath(root_dir, SRC))
    modules = {"%s:%s" % (r.get("groupId"), r.get("artifactId")) for r in roots}
    comps, deps, seen = [], {}, {}

    def ref_of(n):
        return "%s:%s:%s" % (n.get("groupId"), n.get("artifactId"), n.get("version"))

    def add(n, props):
        r = ref_of(n)
        if r not in seen:
            seen[r] = component(r, n.get("artifactId"), n.get("version"), group=n.get("groupId"), props=[])
            comps.append(seen[r])
        c = seen[r]
        have = {(p["name"], p["value"]) for p in c.get("properties", [])}
        for k, v in props:
            if (k, v) not in have:
                c.setdefault("properties", []).append({"name": k, "value": v})
                have.add((k, v))
        return r

    def walk(parent_ref, node, manifest_path, depth):
        for ch in node.get("children", []) or []:
            key = "%s:%s" % (ch.get("groupId"), ch.get("artifactId"))
            if key in modules:  # a sibling module of this reactor: its dependencies are this module's too
                walk(parent_ref, ch, manifest_path, depth)
                continue
            props = [("cvc:manifest", manifest_path), ("cvc:configuration", ch.get("scope") or "compile")]
            if depth == 0:
                props.append(("cvc:direct", "true"))
            r = add(ch, props)
            if parent_ref:
                deps.setdefault(parent_ref, set()).add(r)
            walk(r, ch, manifest_path, depth + 1)

    for root in roots:
        walk(None, root, poms.get(root.get("artifactId"), manifest), 0)
    for c in comps:
        c["properties"].sort(key=lambda p: (p["name"], p["value"]))
    return {"tool": "maven", "status": "ok", "toolVersion": "maven " + tool_version(["mvn", "-v"]), "bom": bom(comps, deps)}


# ----------------------------------------------------------------------------------------------------------- Gradle

GRADLE_DISTS = "/opt/gradle-dists"


def vkey(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def gradle_bin(root_dir, notes):
    """The baked Gradle the build asks for (gradle-wrapper.properties version only, never its URL), or the closest."""
    try:
        with open(os.path.join(root_dir, "gradle/wrapper/gradle-wrapper.properties"), encoding="utf-8", errors="replace") as f:
            m = re.search(r"distributionUrl=.*?gradle-(\d+\.\d+(?:\.\d+)?)-(?:bin|all)\.zip", f.read())
    except OSError:
        m = None
    baked = sorted((d for d in os.listdir(GRADLE_DISTS) if re.match(r"^\d+\.\d+(\.\d+)?$", d)), key=vkey) if os.path.isdir(GRADLE_DISTS) else []
    if not m or not baked:
        return "gradle"
    want = m.group(1)
    if want in baked:
        pick = want
    else:
        same_major = [v for v in baked if vkey(v)[0] == vkey(want)[0]]
        pick = same_major[-1] if same_major else None
        notes.append("the build asks for Gradle %s; resolved with Gradle %s" % (want, pick or "default"))
    return os.path.join(GRADLE_DISTS, pick, "bin", "gradle") if pick else "gradle"


def android_overlay():
    """A writable view of the read-only SDK, so the Android Gradle plugin can fetch the platform a build needs."""
    src = "/opt/android-sdk"
    if not os.path.isdir(os.path.join(src, "licenses")):
        return
    dst = "/work/android-sdk"
    os.makedirs(dst, exist_ok=True)
    for top in os.listdir(src):
        s_top = os.path.join(src, top)
        if os.path.isdir(s_top) and top in ("platforms", "build-tools", "platform-tools"):
            os.makedirs(os.path.join(dst, top), exist_ok=True)
            for child in os.listdir(s_top):
                os.symlink(os.path.join(s_top, child), os.path.join(dst, top, child))
        else:
            os.symlink(s_top, os.path.join(dst, top))
    ENV.update({"ANDROID_HOME": dst, "ANDROID_SDK_ROOT": dst})


def unresolved_total(out_dir):
    total = 0
    for fn in os.listdir(out_dir):
        if fn.endswith(".json"):
            try:
                with open(os.path.join(out_dir, fn), encoding="utf-8") as f:
                    confs = json.load(f).get("configurations") or {}
            except (OSError, ValueError):
                continue
            total += sum(int(c.get("unresolved") or 0) + (1 if c.get("failed") else 0) for c in confs.values())
    return total


def resolve_gradle(root_dir, manifest):
    out_dir = os.path.join(TMP, "gradle-out")
    os.makedirs(out_dir, exist_ok=True)
    ENV["CVC_GRADLE_OUT"] = out_dir
    android_overlay()
    pre_notes = []
    args = [gradle_bin(root_dir, pre_notes), "--no-daemon", "--no-configuration-cache", "--no-build-cache", "--console=plain", "-q",
            "--gradle-user-home", "/work/gradle-home", "--project-cache-dir", "/work/gradle-project-cache",
            "--init-script", "/opt/cvc/init.gradle", "--continue",
            # The init script reads every project at execution time: incompatible with Isolated Projects and the
            # configuration cache, which builds may turn on in gradle.properties (nowinandroid does).
            "-Dorg.gradle.unsafe.isolated-projects=false", "-Dorg.gradle.configuration-cache=false",
            "-Dorg.gradle.internal.repository.max.retries=8", "-Dorg.gradle.internal.repository.initial.backoff=2000",
            "-Dorg.gradle.workers.max=2",
            "-Porg.gradle.java.installations.auto-download=false",
            "-Porg.gradle.java.installations.paths=/opt/jdk17,/opt/jdk21",
            "cvcDependencies"]
    code = run_retrying(args, cwd=root_dir)
    # Lenient resolution does not fail the build when a registry throttles single downloads; those dependencies come
    # back "unresolved". Re-run (the cache is warm, so only the missing ones are fetched) while that number falls.
    best = unresolved_total(out_dir)
    for i in range(3):
        if code != 0 or best == 0:
            break
        time.sleep(15 * (i + 1))
        retry_dir = out_dir + "-retry%d" % i
        os.makedirs(retry_dir, exist_ok=True)
        ENV["CVC_GRADLE_OUT"] = retry_dir
        if run(args, cwd=root_dir) != 0:
            break
        now = unresolved_total(retry_dir)
        if now >= best:
            break
        best, out_dir = now, retry_dir
    files = sorted(f for f in os.listdir(out_dir) if f.endswith(".json"))
    if not files:
        classify("gradle", code if code != 0 else 1, "gradle dependencies")
    comps, deps, seen, notes = [], {}, {}, list(pre_notes)
    for fn in files:
        with open(os.path.join(out_dir, fn), encoding="utf-8") as f:
            proj = json.load(f)
        build_file = proj.get("buildFile") or ""
        manifest_path = os.path.relpath(os.path.join(root_dir, build_file), SRC) if build_file else manifest
        if manifest_path.startswith(".."):
            manifest_path = manifest
        for conf, data in sorted((proj.get("configurations") or {}).items()):
            if data.get("failed"):
                notes.append("%s %s: could not be resolved" % (proj.get("path"), conf))
                continue
            if data.get("unresolved"):
                notes.append("%s %s: %d dependencies unresolved" % (proj.get("path"), conf, data["unresolved"]))
            direct = set(data.get("direct") or [])
            for gav in data.get("nodes") or []:
                parts = gav.split(":")
                if len(parts) != 3:
                    continue
                if gav not in seen:
                    seen[gav] = component(gav, parts[1], parts[2], group=parts[0], props=[])
                    comps.append(seen[gav])
                c = seen[gav]
                props = {(p["name"], p["value"]) for p in c["properties"]}
                props.add(("cvc:configuration", conf))
                if ("cvc:manifest", manifest_path) not in props and not any(k == "cvc:manifest" for k, _ in props):
                    props.add(("cvc:manifest", manifest_path))
                if gav in direct:
                    props.add(("cvc:direct", "true"))
                c["properties"] = [{"name": k, "value": v} for k, v in sorted(props)]
            for a, b in data.get("edges") or []:
                if a in seen and b in seen:
                    deps.setdefault(a, set()).add(b)
    if not comps and code != 0:
        classify("gradle", code, "gradle dependencies")
    if code != 0:
        notes.append("the Gradle build reported errors; some projects or configurations may be missing")
    res = {"tool": "gradle", "status": "ok", "toolVersion": "gradle " + tool_version([args[0], "--version"]), "bom": bom(comps, deps)}
    if notes:
        res["notes"] = sorted(set(notes))[:50]
    return res


# ------------------------------------------------------------------------------------------------------------- main

def trust_ca(pem):
    """Development only: trust an intercepting proxy's CA (python, uv, java)."""
    ca = os.path.join(WORK, "extra-ca.pem")
    with open(ca, "w") as f:
        f.write(pem)
    bundle = os.path.join(WORK, "ca-bundle.pem")
    with open("/etc/ssl/certs/ca-certificates.crt") as src, open(bundle, "w") as dst:
        dst.write(src.read() + "\n" + pem)
    ENV.update({"SSL_CERT_FILE": bundle, "REQUESTS_CA_BUNDLE": bundle, "PIP_CERT": bundle, "UV_SYSTEM_CERTS": "1"})
    store = os.path.join(WORK, "cacerts")
    subprocess.run(["/opt/jdk21/bin/keytool", "-importkeystore", "-srckeystore", "/opt/jdk21/lib/security/cacerts",
                    "-destkeystore", store, "-srcstorepass", "changeit", "-deststorepass", "changeit", "-noprompt"],
                   capture_output=True, env=ENV)
    subprocess.run(["/opt/jdk21/bin/keytool", "-importcert", "-alias", "extra", "-file", ca, "-keystore", store,
                    "-storepass", "changeit", "-noprompt"], capture_output=True, env=ENV)
    return store


def main():
    global NONCE, ENV, TOOL
    raw = sys.stdin.read(MAX_STDIN + 1)
    payload = json.loads(raw)
    NONCE = str(payload.get("nonce", ""))
    tool = payload.get("tool")
    TOOL = str(tool)
    if payload.get("format") != FORMAT or tool not in ("pip", "maven", "gradle") or len(raw) > MAX_STDIN:
        fail(str(tool), "resolver-failed", "malformed request")
    for d in (SRC, TMP, "/work/home"):
        os.makedirs(d, exist_ok=True)
    ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/work/home", "LANG": "C.UTF-8", "TMPDIR": TMP,
           "JAVA_HOME": "/opt/jdk21", "UV_PYTHON_DOWNLOADS": "never", "UV_NO_CONFIG": "1", "PIP_CONFIG_FILE": "/dev/null",
           "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1", "GRADLE_OPTS": "-Dorg.gradle.daemon=false",
           "ANDROID_HOME": "/opt/android-sdk", "ANDROID_SDK_ROOT": "/opt/android-sdk", "MAVEN_OPTS": ""}
    java_opts = ["-Djava.io.tmpdir=" + TMP, "-Djna.tmpdir=" + TMP, "-Duser.home=/work/home", "-Xmx1536m"]
    if PROXY_HOST:
        proxy = "http://%s:%s" % (PROXY_HOST, PROXY_PORT)
        ENV.update({"HTTPS_PROXY": proxy, "https_proxy": proxy, "HTTP_PROXY": proxy, "http_proxy": proxy, "NO_PROXY": "", "no_proxy": ""})
        java_opts += ["-Dhttps.proxyHost=" + PROXY_HOST, "-Dhttps.proxyPort=" + PROXY_PORT, "-Dhttp.proxyHost=" + PROXY_HOST,
                      "-Dhttp.proxyPort=" + PROXY_PORT, "-Dhttp.nonProxyHosts=", "-Djdk.http.auth.tunneling.disabledSchemes="]
    if payload.get("caPem"):
        store = trust_ca(str(payload["caPem"]))
        java_opts += ["-Djavax.net.ssl.trustStore=" + store, "-Djavax.net.ssl.trustStorePassword=changeit"]
    ENV["JAVA_TOOL_OPTIONS"] = " ".join(java_opts)
    try:
        for f in payload.get("files", []):
            full = safe_join(SRC, f["path"])
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as out:
                out.write(f["content"])
        root = payload.get("root") or ""
        root_dir = safe_join(SRC, root) if root else SRC
        manifest = payload.get("manifest") or ""
        safe_join(SRC, manifest)
    except (ValueError, KeyError, TypeError, OSError):
        fail(tool, "resolver-failed", "the input files could not be written")
    manifest_rel = os.path.relpath(os.path.join(SRC, manifest), root_dir)
    if tool == "pip":
        res = resolve_pip(root_dir, manifest_rel, manifest)
    elif tool == "maven":
        res = resolve_maven(root_dir, manifest)
    else:
        res = resolve_gradle(root_dir, manifest)
    emit(res)


ENV = {}
TOOL = "unknown"
if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception:  # never print a traceback (it can quote input); the host turns this into a gap
        fail(TOOL, "resolver-failed", "the sandbox entrypoint failed")
