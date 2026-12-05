# CodeGuard backend image (multi-stage build).
# Based on python:3.12-slim. This image does NOT expose HTTP ports or start a
# web server: it only packages the analysis engine and the CLI. The frontend is
# a separate Python application and is responsible for networking.

# =====================
# Stage 1: builder
# =====================
FROM python:3.12-slim AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

# pyproject.toml points "readme" to README.md, so it must be present.
COPY pyproject.toml README.md ./
COPY codeguard/ ./codeguard/

# Build the project wheel and wheels for its dependencies so the runtime stage
# does not need network access or a compiler.
RUN pip wheel --wheel-dir /wheels .

# =====================
# Stage 2: runtime
# =====================
FROM python:3.12-slim AS runtime

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Non-root user.
RUN useradd --create-home --shell /usr/sbin/nologin appuser

COPY --from=builder /wheels /wheels
RUN pip install --no-index --find-links=/wheels codeguard \
    && rm -rf /wheels

WORKDIR /app

USER appuser

# No EXPOSE on purpose: the backend is invoked, not served.
CMD ["python", "-m", "codeguard", "--help"]
