# syntax=docker/dockerfile:1
# InjectionShield image: the proxy and the dashboard (ADR 0020).
#
#   docker compose up --build           # proxy on :8080, dashboard on :8501
#   docker build -t injection-shield .  # the image alone
#
# The base image is pinned by digest (AGENTS.md A.6). To move to a newer
# Python 3.12 patch release, update the digest from
# `docker buildx imagetools inspect python:3.12-slim-trixie` in one commit.
ARG PYTHON_IMAGE=python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# ---------------------------------------------------------------- build ----
FROM ${PYTHON_IMAGE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 UV_NO_CACHE=1
WORKDIR /src
COPY docker/uv-requirements.txt /tmp/uv-requirements.txt
RUN pip install --require-hashes -r /tmp/uv-requirements.txt
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY shield ./shield
# Runtime dependencies come from uv.lock with hashes: the package and its
# `dashboard` extra, none of the development groups (training, eval, docs).
RUN mkdir /dist \
    && uv export --frozen --no-default-groups --no-dev --extra dashboard \
        --no-emit-project --format requirements-txt -o /dist/requirements.txt \
    && uv build --wheel --out-dir /dist

# -------------------------------------------------------------- runtime ----
FROM ${PYTHON_IMAGE} AS runtime
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH
COPY --from=build /dist /tmp/dist
RUN python -m venv /opt/venv \
    && pip install --require-hashes -r /tmp/dist/requirements.txt \
    && pip install --no-deps /tmp/dist/*.whl \
    && rm -rf /tmp/dist \
    && useradd --uid 10001 --user-group --create-home --home-dir /home/shield shield \
    && install -d -o shield -g shield /data/logs
WORKDIR /app
# Benchmark results for the dashboard's Benchmarks tab (data, not code).
COPY eval/results/*.json /app/eval/results/
# Inside the container the proxy listens on every interface so the published
# port reaches it; compose publishes it on the host's loopback only.
ENV SHIELD_HOST=0.0.0.0 \
    SHIELD_EVENT_LOG_PATH=/data/logs/shield-events.ndjson \
    HOME=/home/shield
USER 10001:10001
EXPOSE 8080 8501
ENTRYPOINT ["injection-shield"]
CMD ["serve"]
