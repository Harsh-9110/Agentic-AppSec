# Scanner versions are explicit. Resolve all Python packages into a lockfile
# before promoting this development image to a production deployment.
FROM aquasec/trivy:0.66.0 AS trivy

FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    APPSEC_DATA_DIR=/data \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    TRIVY_SKIP_VERSION_CHECK=true \
    HOME=/tmp/appsec-home

RUN groupadd --gid 10001 appsec \
    && useradd --uid 10001 --gid appsec --no-create-home --home-dir /tmp/appsec-home appsec \
    && mkdir -p /data /opt/copilot \
    && chown appsec:appsec /data

WORKDIR /opt/copilot
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY pyproject.toml ./
COPY app ./app
COPY mcp_server ./mcp_server
RUN python -m pip install --no-cache-dir '.[scanners,mcp,ai,workflow,tracing]'

USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).read()"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-access-log"]

