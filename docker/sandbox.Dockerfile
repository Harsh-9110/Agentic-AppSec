# Build this trusted image separately; runtime verification never pulls/builds it.
# The host resolves its local image ID and uses that immutable ID for every stage.
FROM aquasec/trivy:0.66.0 AS trivy

FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    APPSEC_SANDBOX=1 \
    HOME=/work/home \
    XDG_CACHE_HOME=/work/cache \
    TMPDIR=/tmp \
    LANG=C.UTF-8 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0

RUN apt-get update \
    && apt-get install --yes --no-install-recommends openjdk-17-jdk-headless \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 appsec \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /work/home appsec \
    && groupadd --gid 10002 appsec-probe \
    && useradd --uid 10002 --gid 10002 --no-create-home --home-dir /tmp appsec-probe \
    && mkdir -p /opt/copilot /work /inputs /snapshot

WORKDIR /opt/copilot
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY pyproject.toml ./
COPY app ./app
# Scanner dependencies only: this image has no Anthropic/Chroma/network service.
RUN python -m pip install --no-cache-dir '.[scanners]' \
    && touch /opt/copilot/sandbox-image-marker \
    && chmod 0444 /opt/copilot/sandbox-image-marker

# Only the trusted controller runs as root with SETUID/SETGID/KILL at runtime.
# Every repository function probe is atomically dropped to UID/GID10002.
USER 0:0
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/python3", "-I", "/opt/copilot/app/sandbox/worker.py"]
