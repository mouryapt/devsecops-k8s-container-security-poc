# =============================================================================
# Stage 1: builder
# Installs all build-time dependencies. This stage is discarded — none of
# the build tooling (pip, compilers, headers) ends up in the final image.
# =============================================================================
FROM python:3.11-slim@sha256:ad5dadd957a07c001c13a41e32f5627a1a7c942be0d47143e5d4a2c1d0f5eb90 AS builder

# Build arguments for metadata (populated by CI)
ARG BUILD_DATE
ARG GIT_COMMIT
ARG GIT_BRANCH

# Install build dependencies only — curl/wget intentionally excluded
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc=12.2.0-14 \
        libffi-dev=3.4.4-1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy dependency manifest first to leverage layer cache
COPY requirements.txt .

# Install Python dependencies into a prefix directory for clean copying
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# =============================================================================
# Stage 2: production
# Minimal runtime image — only application code and pre-compiled dependencies.
# No pip, no compilers, no shell utilities beyond what the OS base provides.
# =============================================================================
FROM python:3.11-slim@sha256:ad5dadd957a07c001c13a41e32f5627a1a7c942be0d47143e5d4a2c1d0f5eb90 AS production

# Build arguments propagated for OCI labels
ARG BUILD_DATE
ARG GIT_COMMIT
ARG GIT_BRANCH

# OCI standard image labels
LABEL org.opencontainers.image.title="devsecops-poc-app"
LABEL org.opencontainers.image.description="DevSecOps POC — Python FastAPI microservice"
LABEL org.opencontainers.image.authors="Mourya Padmanabhuni <mourya@example.com>"
LABEL org.opencontainers.image.source="https://github.com/mouryapt/devsecops-k8s-container-security-poc"
LABEL org.opencontainers.image.created="${BUILD_DATE}"
LABEL org.opencontainers.image.revision="${GIT_COMMIT}"
LABEL org.opencontainers.image.ref.name="${GIT_BRANCH}"
LABEL security.scan.trivy="enforced"
LABEL security.scan.snyk="enforced"
LABEL security.non-root="true"
LABEL security.read-only-fs="true"

# Install only the runtime OS packages the application actually needs.
# --no-install-recommends prevents pulling in unnecessary transitive packages.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libffi8=3.4.4-1 \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get autoremove -y \
    && apt-get clean

# Copy pre-compiled Python packages from the builder stage
COPY --from=builder /install /usr/local

# Create a dedicated non-root user and group.
# Using a fixed UID/GID (1000) ensures consistent identity across deployments.
RUN groupadd --system --gid 1000 appgroup \
    && useradd --system --uid 1000 --gid appgroup \
               --no-create-home --shell /usr/sbin/nologin \
               appuser

WORKDIR /app

# Copy application source code
COPY --chown=appuser:appgroup app/ ./app/

# Switch to non-root user BEFORE the final image layers are committed.
# Any subsequent RUN commands also execute as non-root.
USER appuser

# Expose application port (documentation only — does not publish the port)
EXPOSE 8000

# Health check so container orchestrators can probe application readiness
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" \
    || exit 1

# Run as module to avoid shell interpretation of arguments
# The read-only filesystem is enforced at runtime by Kubernetes securityContext,
# but /tmp is mounted as an emptyDir tmpfs to allow uvicorn temp files.
ENTRYPOINT ["python", "-m", "uvicorn"]
CMD ["app.main:app", "--host", "0.0.0.0", "--port", "8000", \
     "--workers", "2", "--no-access-log"]
