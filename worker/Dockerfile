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
