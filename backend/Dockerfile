# OBSIDIAN NEXUS API / worker image
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    # addresses whose X-Forwarded-For is trusted (the reverse proxy); uvicorn reads this variable
    FORWARDED_ALLOW_IPS=127.0.0.1
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=docker:29-cli /usr/local/bin/docker /usr/local/bin/docker
COPY requirements.lock .
# exact versions with hashes: a changed or substituted package fails the build
RUN pip install --no-deps --require-hashes -r requirements.lock
COPY alembic.ini ./
COPY onx ./onx
RUN useradd --system --uid 10001 --home /app onx && mkdir -p /app/data && chown -R onx /app/data
USER onx
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD curl -fsS http://127.0.0.1:8000/api/health || exit 1
CMD ["uvicorn", "onx.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
