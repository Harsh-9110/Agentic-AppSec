# Render's free API/scanner profile. The full local image is docker/Dockerfile.
FROM aquasec/trivy:0.66.0 AS trivy

FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    APPSEC_DATA_DIR=/data \
    APPSEC_TRIAGE_ENABLED=false \
    APPSEC_FIXES_ENABLED=false \
    APPSEC_GRAPH_ENABLED=false \
    APPSEC_POST_COMMENTS_ENABLED=false \
    APPSEC_TRACING_ENABLED=false \
    APPSEC_SCANNER_CONCURRENCY=1 \
    APPSEC_SEMGREP_MAX_MEMORY_MB=128 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    HOME=/tmp/appsec-home

RUN groupadd --gid 10001 appsec \
    && useradd --uid 10001 --gid appsec --no-create-home --home-dir /tmp/appsec-home appsec \
    && mkdir -p /data /opt/copilot /tmp/appsec-home \
    && chown appsec:appsec /data /tmp/appsec-home

WORKDIR /opt/copilot
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY pyproject.toml ./
COPY app ./app
COPY mcp_server ./mcp_server
COPY scripts/start-render.sh ./scripts/start-render.sh
# Keep optional Claude/Chroma/LangGraph SDKs out of this constrained image.
RUN python -m pip install --no-cache-dir '.[scanners]' \
    && python -m pip check

USER 10001:10001
EXPOSE 10000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT', '10000') + '/healthz', timeout=3).read()"]
CMD ["/bin/sh", "/opt/copilot/scripts/start-render.sh"]
