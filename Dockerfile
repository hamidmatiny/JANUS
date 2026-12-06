# JANUS container image (ADR-0018). Base and uv pinned by digest; dependencies from uv.lock.
# Release tags push it to ghcr.io/hamidmatiny/janus (ADR-0019). Build:  docker build -t janus .
# Run:    docker run --rm --read-only --network none -v "$PWD:/scan:ro" janus scan /scan
# TLS probing and firmware extraction need the host's Docker and are NOT supported in here
# (mounting the Docker socket would give the scanner root on the host); use the host CLI.

FROM ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af AS uv

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/janus
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN uv sync --locked --no-dev --no-editable \
 && /opt/janus/bin/janus --version

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
LABEL org.opencontainers.image.title="JANUS" \
      org.opencontainers.image.description="Defensive cryptographic inventory and PQC migration planner" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/hamidmatiny/JANUS" \
      org.opencontainers.image.version="0.10.0"
COPY --from=build /opt/janus /opt/janus
RUN groupadd --system --gid 10001 janus \
 && useradd --system --uid 10001 --gid janus --no-create-home --shell /usr/sbin/nologin janus
ENV PATH=/opt/janus/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
WORKDIR /scan
ENTRYPOINT ["janus"]
CMD ["--help"]
