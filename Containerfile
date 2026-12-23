# Photophore hub and ingest app. One image, two commands (see compose.yaml).
#
# Build:  podman build -t photophore -f Containerfile .
# Publish: scripts/publish-image.sh (multi-arch, Docker Hub).
# The base image is pinned by digest. To update it, resolve the new digest
# of the tag in the comment and replace both.

# python:3.13-slim (Debian 13), resolved 2026-12-12
FROM docker.io/library/python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# Build metadata. publish-image.sh passes the real values; a plain
# `docker build` gets the defaults.
ARG VERSION=0.1.0
ARG VCS_REF=unknown
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="Photophore" \
      org.opencontainers.image.description="Security monitoring for self-hosted AI." \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.source="https://github.com/Phrourios/photophore" \
      org.opencontainers.image.url="https://photophore.dev" \
      org.opencontainers.image.documentation="https://photophore.dev" \
      org.opencontainers.image.vendor="Soteria Solutions LLC" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.base.name="docker.io/library/python:3.13-slim" \
      org.opencontainers.image.base.digest="sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PHOTOPHORE_DATA=/data

WORKDIR /app

# Hash-pinned runtime lock. pytest lives in requirements-dev.lock.txt
# and stays out of the image.
COPY requirements.lock.txt .
RUN pip install --require-hashes -r requirements.lock.txt

# ExploitGraph from the vendored, hash-pinned wheel (no network, no deps),
# so the ExploitGraph integration runs inside the container.
COPY requirements.vendor.lock.txt .
COPY vendor/wheels/ /tmp/wheels/
RUN pip install --require-hashes --no-index --no-deps --find-links /tmp/wheels \
        -r requirements.vendor.lock.txt \
    && rm -rf /tmp/wheels \
    && exploit-graph --help > /dev/null

# Runtime files only. `tests/`, `.git`, docs and local data stay out through
# this list and .dockerignore.
COPY app/ app/
COPY templates/ templates/
COPY static/ static/
COPY detections/ detections/
COPY scripts/run_hub.py scripts/run_ingest.py scripts/run_alerts.py \
     scripts/run_watch.py scripts/run_integrations.py scripts/backup.py \
     scripts/restore.py scripts/migrate.py scripts/update_intel.py \
     scripts/export_finding.py scripts/

# Fixed non-root uid and gid, so a bind mount can be chowned to match.
RUN groupadd --system --gid 10001 photophore \
    && useradd --system --uid 10001 --gid photophore --home-dir /data \
       --shell /usr/sbin/nologin photophore \
    && mkdir -p /data \
    && chown photophore:photophore /data \
    && chmod 700 /data

USER 10001:10001
VOLUME ["/data"]
STOPSIGNAL SIGTERM

# Hub. It binds loopback, as everywhere else. compose.yaml runs the
# container with host networking, so this is the host's 127.0.0.1.
EXPOSE 8420
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8420", "--no-server-header"]

# The login page answers 200 once the app is up and the schema is ready.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8420/login', timeout=3).status == 200 else 1)"]
