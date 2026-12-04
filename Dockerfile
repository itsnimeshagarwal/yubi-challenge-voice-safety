FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy

WORKDIR /app

# Install pinned uv package manager for deterministic lockfile installation
RUN pip install --no-cache-dir uv==0.13.12

# Copy dependency definitions, lockfile, README, and source package
COPY pyproject.toml uv.lock README.md ./
COPY policies/ ./policies/
COPY src/ ./src/
COPY tests/ ./tests/

# Install exact locked dependencies without network drift
RUN uv sync --frozen

# Create reports output directory
RUN mkdir -p /app/reports

# One-command default execution: run full automated test suite followed by 100,000-call benchmark
CMD ["sh", "-c", "uv run pytest -v && uv run python -m src.main --calls 100000"]