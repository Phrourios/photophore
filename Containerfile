# Photophore hub and ingest app. One image, two commands (see compose.yaml).
#
# Build:  podman build -t photophore -f Containerfile .
# The base image is pinned by digest. To update it, resolve the new digest
# of the tag in the comment and replace both.

# python:3.13-slim (Debian 13), resolved 2026-12-12
FROM docker.io/library/python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PHOTOPHORE_DATA=/data

WORKDIR /app

# pytest is a test dependency only; keep it out of the image.
COPY requirements.txt .
RUN grep -v '^pytest' requirements.txt > /tmp/requirements-run.txt \
    && pip install -r /tmp/requirements-run.txt \
    && rm /tmp/requirements-run.txt

COPY app/ app/
COPY scripts/ scripts/
COPY static/ static/
COPY templates/ templates/

# Fixed non-root uid and gid, so a bind mount can be chowned to match.
RUN groupadd --system --gid 10001 photophore \
    && useradd --system --uid 10001 --gid photophore --home-dir /data \
       --shell /usr/sbin/nologin photophore \
    && mkdir -p /data \
    && chown photophore:photophore /data \
    && chmod 700 /data

USER 10001:10001
VOLUME ["/data"]

# Hub. It binds loopback, as everywhere else. compose.yaml runs the
# container with host networking, so this is the host's 127.0.0.1.
EXPOSE 8420
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8420", "--no-server-header"]
