# syntax=docker/dockerfile:1.7
# Resolver sandbox image (docs/security/resolver-sandbox.md). Runs attacker-controlled build files, so it holds
# nothing secret: pinned tools only, a non-root user, and an entrypoint that reads inputs from stdin and prints one
# result line. Every tool version is pinned and checksum-verified; bump RESOLVER_SANDBOX_IMAGE
# (packages/resolver-sandbox/src/docker.ts) when anything here changes.
#
# Build:  docker build -t cvecatcher/resolver-sandbox:1 deploy/resolver-sandbox
# Behind a TLS-intercepting proxy (development only), pass its CA as a build secret; it is never stored in a layer:
#   docker build --secret id=build_ca,src=/path/ca.pem --network host --build-arg HTTPS_PROXY=... -t ... deploy/resolver-sandbox
FROM eclipse-temurin:21-jdk-noble@sha256:a6f73619f3c753f282c0c407c5b9b97ca0885745153883fe9aa3aa1c0ee5b22b

ARG UV_VERSION=0.13.12
ARG UV_SHA256=0bc2e0afabc7791518b20545e54bc5dec8c401b4063ce4b5060133a73210f8ee
ARG MAVEN_VERSION=3.9.11
ARG MAVEN_SHA512=bcfe4fe305c962ace56ac7b5fc7a08b87d5abd8b7e89027ab251069faebee516b0ded8961445d6d91ec1985dfe30f8153268843c89aa392733d1a3ec956c9978
# Gradle distributions baked in (version=sha256 of the -bin.zip). A build runs on the version its
# gradle-wrapper.properties names when baked, else the highest baked one of the same major, else the default. The
# sandbox never downloads Gradle itself: services.gradle.org redirects to github.com, which the egress proxy must not
# allow (an upload channel for hostile code).
ARG GRADLE_VERSIONS="7.6.6=673d9776f303bc7048fc3329d232d6ebf1051b07893bd9d11616fad9a8673be0 8.14.3=bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531 9.7.1=acd53f1edaf02f1a8ff99879f8a34b302661a057d9b063ae9e35b552f804d20a 9.9.3=4f2135b741f272acc88c168a52202a0a63fceee0cd61ee753da79694cd2b1e4b"
ARG GRADLE_DEFAULT=8.14.3
ARG DEPENDENCY_PLUGIN_VERSION=3.8.1
# Android SDK (for Android Gradle builds): off by default; e.g. --build-arg ANDROID_PLATFORMS="platforms;android-35 platforms;android-36"
ARG ANDROID_PLATFORMS=""
ARG ANDROID_CMDLINE_TOOLS=13114758
ARG ANDROID_CMDLINE_SHA256=7ec965280a073311c339e571cd5de778b9975026cfcbe79f2b1cdcb1e15317ee

ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8

# Python, JDK 17 (toolchains of older builds; JDK 21 comes with the base image), over HTTPS mirrors.
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then cp /run/secrets/build_ca /usr/local/share/ca-certificates/build-ca.crt && update-ca-certificates >/dev/null; fi \
 && sed -i 's|http://|https://|g' /etc/apt/sources.list.d/ubuntu.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends curl unzip python3 python3-venv openjdk-17-jdk-headless \
 && rm -rf /var/lib/apt/lists/* \
 && if [ -s /run/secrets/build_ca ]; then rm /usr/local/share/ca-certificates/build-ca.crt && update-ca-certificates --fresh >/dev/null \
      && (keytool -delete -alias debian:build-ca.pem -keystore /etc/ssl/certs/java/cacerts -storepass changeit >/dev/null 2>&1 || true); fi \
 && ln -s /usr/lib/jvm/java-17-openjdk-amd64 /opt/jdk17 && ln -s /opt/java/openjdk /opt/jdk21

# uv (Python resolver); pip comes with python3-venv, in a venv so `pip install --dry-run` never touches the system Python.
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then export CURL_CA_BUNDLE=/run/secrets/build_ca; fi \
 && curl -fsSL -o /tmp/uv.tgz "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-x86_64-unknown-linux-gnu.tar.gz" \
 && echo "${UV_SHA256}  /tmp/uv.tgz" | sha256sum -c - \
 && tar -xzf /tmp/uv.tgz -C /usr/local/bin --strip-components=1 \
 && rm /tmp/uv.tgz \
 && python3 -m venv /opt/pyenv

# Maven + Gradle, checksum-verified.
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then export CURL_CA_BUNDLE=/run/secrets/build_ca; fi \
 && curl -fsSL -o /tmp/maven.tgz "https://archive.apache.org/dist/maven/maven-3/${MAVEN_VERSION}/binaries/apache-maven-${MAVEN_VERSION}-bin.tar.gz" \
 && echo "${MAVEN_SHA512}  /tmp/maven.tgz" | sha512sum -c - \
 && mkdir -p /opt/maven && tar -xzf /tmp/maven.tgz -C /opt/maven --strip-components=1 && rm /tmp/maven.tgz \
 && mkdir -p /opt/gradle-dists \
 && for pair in ${GRADLE_VERSIONS}; do v="${pair%%=*}"; sum="${pair#*=}"; \
      curl -fsSL -o /tmp/gradle.zip "https://services.gradle.org/distributions/gradle-${v}-bin.zip" \
      && echo "${sum}  /tmp/gradle.zip" | sha256sum -c - \
      && unzip -q /tmp/gradle.zip -d /opt/gradle-dists && mv "/opt/gradle-dists/gradle-${v}" "/opt/gradle-dists/${v}" && rm /tmp/gradle.zip || exit 1; \
    done \
 && ln -s "/opt/gradle-dists/${GRADLE_DEFAULT}" /opt/gradle

# Optional Android SDK (read-only at run time; licenses accepted at build time).
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -n "${ANDROID_PLATFORMS}" ]; then \
      proxy="${HTTPS_PROXY:-${https_proxy:-}}"; opts=""; \
      if [ -n "$proxy" ]; then hp="${proxy#*://}"; hp="${hp%%/*}"; opts="-Dhttps.proxyHost=${hp%:*} -Dhttps.proxyPort=${hp##*:}"; fi; \
      if [ -s /run/secrets/build_ca ]; then export CURL_CA_BUNDLE=/run/secrets/build_ca; \
        cp /opt/java/openjdk/lib/security/cacerts /tmp/ts.jks && mkdir -p /tmp/ca && (cd /tmp/ca && awk '/BEGIN CERT/{n++} n{print > ("c" n ".pem")}' /run/secrets/build_ca \
        && for c in c*.pem; do keytool -importcert -noprompt -alias "build-$c" -file "$c" -keystore /tmp/ts.jks -storepass changeit >/dev/null 2>&1 || true; done) \
        && opts="$opts -Djavax.net.ssl.trustStore=/tmp/ts.jks -Djavax.net.ssl.trustStorePassword=changeit"; fi; \
      curl -fsSL -o /tmp/cmdline.zip "https://dl.google.com/android/repository/commandlinetools-linux-${ANDROID_CMDLINE_TOOLS}_latest.zip" \
   && echo "${ANDROID_CMDLINE_SHA256}  /tmp/cmdline.zip" | sha256sum -c - \
   && mkdir -p /opt/android-sdk/cmdline-tools && unzip -q /tmp/cmdline.zip -d /opt/android-sdk/cmdline-tools \
   && mv /opt/android-sdk/cmdline-tools/cmdline-tools /opt/android-sdk/cmdline-tools/latest && rm /tmp/cmdline.zip \
   && (yes | JAVA_HOME=/opt/jdk21 JAVA_OPTS="$opts" /opt/android-sdk/cmdline-tools/latest/bin/sdkmanager --sdk_root=/opt/android-sdk --licenses >/dev/null) \
   && JAVA_HOME=/opt/jdk21 JAVA_OPTS="$opts" /opt/android-sdk/cmdline-tools/latest/bin/sdkmanager --sdk_root=/opt/android-sdk ${ANDROID_PLATFORMS} >/dev/null \
   && rm -rf /tmp/ts.jks /tmp/ca && chmod -R a+rX /opt/android-sdk; \
    fi

# Android SDK: licences are accepted by whoever builds this image (ANDROID_PLATFORMS non-empty). At run time the
# entrypoint overlays a writable copy so the Android Gradle plugin can fetch the platform a build asks for from
# dl.google.com (allowed by the egress proxy).

# Pre-fetch the pinned maven-dependency-plugin into a read-only "tail" repository, so a run never resolves plugins of ours.
COPY prefetch-pom.xml /opt/cvc/prefetch/pom.xml
RUN --mount=type=secret,id=build_ca,required=false \
    proxy="${HTTPS_PROXY:-${https_proxy:-}}"; opts=""; \
    if [ -n "$proxy" ]; then hp="${proxy#*://}"; hp="${hp%%/*}"; opts="-Dhttps.proxyHost=${hp%:*} -Dhttps.proxyPort=${hp##*:}"; fi; \
    if [ -s /run/secrets/build_ca ]; then \
      cp /opt/java/openjdk/lib/security/cacerts /tmp/ts.jks && mkdir /tmp/ca && cd /tmp/ca \
      && awk '/BEGIN CERT/{n++} n{print > ("c" n ".pem")}' /run/secrets/build_ca \
      && for c in c*.pem; do keytool -importcert -noprompt -alias "build-$c" -file "$c" -keystore /tmp/ts.jks -storepass changeit >/dev/null 2>&1 || true; done \
      && cd / && opts="$opts -Djavax.net.ssl.trustStore=/tmp/ts.jks -Djavax.net.ssl.trustStorePassword=changeit"; \
    fi \
 && JAVA_HOME=/opt/jdk21 MAVEN_OPTS="$opts" /opt/maven/bin/mvn -B -ntp -q -f /opt/cvc/prefetch/pom.xml -Dmaven.repo.local=/opt/cvc/m2 \
      "org.apache.maven.plugins:maven-dependency-plugin:${DEPENDENCY_PLUGIN_VERSION}:tree" -DoutputFile=/tmp/x.txt \
 && rm -rf /opt/cvc/prefetch /tmp/x.txt /tmp/ts.jks /tmp/ca && chmod -R a+rX /opt/cvc/m2

COPY entrypoint.py init.gradle /opt/cvc/
RUN chmod 0555 /opt/cvc/entrypoint.py && chmod 0444 /opt/cvc/init.gradle \
 && groupadd -g 65532 resolver && useradd -u 65532 -g 65532 -M -d /work/home -s /usr/sbin/nologin resolver

ENV PATH=/opt/maven/bin:/opt/gradle/bin:/opt/pyenv/bin:/usr/local/bin:/usr/bin:/bin \
    JAVA_HOME=/opt/jdk21 \
    CVC_DEPENDENCY_PLUGIN=org.apache.maven.plugins:maven-dependency-plugin:3.8.1 \
    UV_PYTHON_DOWNLOADS=never UV_NO_CONFIG=1 PIP_CONFIG_FILE=/dev/null PIP_DISABLE_PIP_VERSION_CHECK=1 \
    GRADLE_OPTS="-Dorg.gradle.daemon=false" ANDROID_HOME=/opt/android-sdk

USER 65532:65532
WORKDIR /work
ENTRYPOINT ["/usr/bin/python3", "-I", "/opt/cvc/entrypoint.py"]
