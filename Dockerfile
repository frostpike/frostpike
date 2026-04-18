# ============================================================
# FrostPike — Production Dockerfile
# Multi-stage build for minimal image size
# ============================================================

# ── Stage 1: Builder ───────────────────────────────────────
FROM python:3.11-slim AS builder

WORKDIR /build

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    git \
    && rm -rf /var/lib/apt/lists/*

# Copy and install dependencies
COPY pyproject.toml setup.py ./
COPY frostpike/ ./frostpike/

# Install with all extras except heavy ML deps
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -e ".[langchain,openai,sandbox-restricted]"

# ── Stage 2: Runtime ───────────────────────────────────────
FROM python:3.11-slim AS runtime

# Security: run as non-root user
RUN groupadd -r frostpike && useradd -r -g frostpike frostpike

WORKDIR /app

# Copy installed packages from builder
COPY --from=builder /usr/local/lib/python3.11 /usr/local/lib/python3.11
COPY --from=builder /usr/local/bin /usr/local/bin

# Copy source
COPY --from=builder /build/frostpike ./frostpike/

# Security hardening
RUN chmod -R 755 /app && \
    chown -R frostpike:frostpike /app

USER frostpike

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import frostpike; print(frostpike.__version__)"

# Labels
LABEL org.opencontainers.image.title="FrostPike"
LABEL org.opencontainers.image.description="The missing security layer for AI agents"
LABEL org.opencontainers.image.source="https://github.com/frostpike/frostpike"
LABEL org.opencontainers.image.licenses="MIT"

ENTRYPOINT ["frostpike"]
CMD ["--help"]
