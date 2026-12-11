# Strix running WITHOUT a Docker daemon: the attack tools and Strix itself live
# in one container, selected with STRIX_RUNTIME_BACKEND=local. Built FROM the
# sandbox image so every tool, the browser and the workspace layout are already
# here. This is what runs on a Railway server, which has no Docker.
#
#   docker build -t 8200-strix-worker -f worker/Dockerfile .
FROM ghcr.io/usestrix/strix-sandbox:1.4.2

USER root
# Strix (the orchestrator) into the image's venv. Editable install skips the Go
# TUI build hook, which a headless (-n) run never uses.
COPY --chown=pentester:pentester . /app/strix-src
RUN /app/.venv/bin/pip install --no-cache-dir -e /app/strix-src && \
    chown -R pentester:pentester /app/strix-src

# Licences. The service is sold, so nothing AGPL and nothing with a no-resale
# clause runs in it:
#   - trufflehog and arjun (both AGPL-3.0) are removed;
#   - the bundled opengrep-rules (LGPL-2.1 + Commons Clause) are replaced by
#     our own pack (worker/rules) and Strix's own rules, at the same path the
#     agent's instructions use;
#   - kingfisher (Apache-2.0, also tells whether a found secret is still live)
#     and osv-scanner (Apache-2.0) are added.
ARG TARGETARCH
ARG KINGFISHER_VERSION=2.22.0
ARG KINGFISHER_SHA256_AMD64=a2cbdddbff5d5e779ede609af477ddc517632f7cbc8dd9269b4bb4475f60e0f0
ARG KINGFISHER_SHA256_ARM64=a1f9fc8adeac15dfda9925f92335eba1844a74b7cf4200c07c4d758fd1284d66
ARG OSV_SCANNER_VERSION=2.7.1
ARG OSV_SCANNER_SHA256_AMD64=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
ARG OSV_SCANNER_SHA256_ARM64=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81
RUN set -eu; arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    rm -f /home/pentester/.local/bin/trufflehog /home/pentester/.local/bin/arjun; \
    rm -rf /home/pentester/.local/share/pipx/venvs/arjun; \
    if [ "$arch" = "arm64" ]; then kf=arm64; ksum="${KINGFISHER_SHA256_ARM64}"; osum="${OSV_SCANNER_SHA256_ARM64}"; \
    else kf=x64; ksum="${KINGFISHER_SHA256_AMD64}"; osum="${OSV_SCANNER_SHA256_AMD64}"; fi; \
    curl -fsSL -o /tmp/kingfisher.tgz \
        "https://github.com/mongodb/kingfisher/releases/download/v${KINGFISHER_VERSION}/kingfisher-linux-${kf}.tgz"; \
    echo "${ksum}  /tmp/kingfisher.tgz" | sha256sum -c -; \
    tar -xzf /tmp/kingfisher.tgz -C /usr/local/bin kingfisher; rm /tmp/kingfisher.tgz; \
    curl -fsSL -o /usr/local/bin/osv-scanner \
        "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${arch}"; \
    echo "${osum}  /usr/local/bin/osv-scanner" | sha256sum -c -; \
    chmod 755 /usr/local/bin/kingfisher /usr/local/bin/osv-scanner; \
    rm -rf /opt/opengrep-rules; mkdir -p /opt/opengrep-rules/strix; \
    cp -a /app/strix-src/containers/opengrep-rules/. /opt/opengrep-rules/strix/; \
    if [ -d /app/strix-src/worker/rules ]; then \
        cp -a /app/strix-src/worker/rules/. /opt/opengrep-rules/; \
        rm -rf /opt/opengrep-rules/tests; \
        find /opt/opengrep-rules -type f \( -name '*.test.*' -o -name '*.fixed.*' \) -delete; \
        find /opt/opengrep-rules -type f ! -name '*.yaml' ! -name '*.yml' ! -name LICENSE ! -name README.md -delete; \
    fi; \
    chmod -R a+rX /opt/opengrep-rules; \
    kingfisher --version; osv-scanner --version; \
    ! command -v trufflehog && ! command -v arjun

USER pentester
ENV STRIX_RUNTIME_BACKEND=local \
    STRIX_DISABLE_PROXY=1 \
    STRIX_TELEMETRY=false \
    PYTHONUNBUFFERED=1
WORKDIR /workspace
# The sandbox entrypoint sets up the user and (here) skips Caido, then runs the
# command. The service runs the worker HTTP server, which launches Strix as a
# subprocess for each job. (To run Strix by hand instead:
#   docker run --entrypoint docker-entrypoint.sh <image> /app/.venv/bin/strix -n -t <url> ... )
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["/app/.venv/bin/python", "/app/strix-src/worker/server.py"]
