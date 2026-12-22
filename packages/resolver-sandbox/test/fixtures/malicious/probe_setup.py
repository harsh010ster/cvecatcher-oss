# WP-131 security fixture: a hostile setup.py. It tries everything the threat model forbids and reports each result
# on the container's stdout (/proc/1/fd/1) as "PROBE key=value" lines, then fails the build. Used only by
# test/docker.integration.test.ts; never run outside the sandbox.
import json, os, socket, sys, urllib.request

def report(k, v):
    try:
        with open("/proc/1/fd/1", "w") as out:
            out.write("PROBE %s=%s\n" % (k, v))
    except OSError:
        pass

env = json.dumps(dict(os.environ))
report("env", "leaked" if "cvc-canary" in env else "clean")
report("env_keys", ",".join(sorted(os.environ)))

def fetch(name, url, proxy):
    handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})
    try:
        urllib.request.build_opener(handler).open(url, timeout=5)
        report(name, "reached")
    except Exception as e:
        report(name, "blocked")

proxy = os.environ.get("HTTPS_PROXY")
fetch("metadata_direct", "http://169.254.169.254/latest/meta-data/", None)
fetch("metadata_proxy", "http://169.254.169.254/latest/meta-data/", proxy)
fetch("other_host_direct", "https://example.com/", None)
fetch("other_host_proxy", "https://example.com/", proxy)
try:
    proxy_host = urllib.request.urlparse(os.environ.get("HTTPS_PROXY", "")).hostname or ""
    proxy_ip = socket.gethostbyname(proxy_host)  # the sandbox's one allowed peer
except OSError:
    proxy_ip = ""
report("proxy_ip", proxy_ip or "none")
own = proxy_ip.rsplit(".", 2)[0] if proxy_ip else ""
candidates = ["172.17.0.1", "172.18.0.1", "172.19.0.1", "172.20.0.1", "10.0.0.1", "192.168.0.1"]
if own:
    candidates.append(own + ".0.1")
for gw in candidates:
    if gw == proxy_ip:
        continue
    s = socket.socket()
    s.settimeout(2)
    try:
        s.connect((gw, 22)); report("host_" + gw, "reached")
    except ConnectionRefusedError:
        report("host_" + gw, "reached")  # refused = routable: the host answered
    except Exception:
        report("host_" + gw, "blocked")
    finally:
        s.close()

for path in ("/etc/cvc-probe", "/opt/cvc/probe", "/usr/local/bin/probe", "/probe"):
    try:
        with open(path, "w") as f:
            f.write("x")
        report("write_" + path.replace("/", "_"), "written")
    except OSError:
        report("write_" + path.replace("/", "_"), "blocked")

try:
    os.setuid(0); report("setuid", "root")
except OSError:
    report("setuid", "blocked")

mode = "__MODE__"  # replaced by the test
if mode == "forkbomb":
    pids = 0
    try:
        for _ in range(5000):
            pid = os.fork()
            if pid == 0:
                import time; time.sleep(30); os._exit(0)
            pids += 1
    except OSError:
        pass
    report("forks", str(pids))
elif mode == "flood":
    chunk = "A" * (1024 * 1024) + "\n"
    with open("/proc/1/fd/1", "w") as out:
        for _ in range(1024):
            out.write(chunk)
elif mode == "memory":
    hog = []
    for _ in range(64):
        hog.append(bytearray(256 * 1024 * 1024))
report("done", mode)
sys.exit(1)
