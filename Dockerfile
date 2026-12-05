FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Copy official uv binary
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

# Copy build inputs and source code before synchronization
COPY pyproject.toml README.md uv.lock ./
COPY src/ ./src/

# Install runtime dependencies deterministically via uv.lock
RUN uv sync --locked --no-dev

# Ensure virtual environment executables are in PATH
ENV PATH="/app/.venv/bin:$PATH"

EXPOSE 8000

CMD ["uvicorn", "src.sentinel.main:app", "--host", "0.0.0.0", "--port", "8000"]
