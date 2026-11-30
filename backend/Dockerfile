# ==============================================================================
# SQLShield Backend Dockerfile
# ==============================================================================
FROM python:3.12-slim

WORKDIR /app

# Install curl for container health checks
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install pinned Python dependencies
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Set Python module search path
ENV PYTHONPATH=/app

# Copy application code, ML engine & artifacts, database models, and Alembic migrations
COPY backend/app /app/backend/app
COPY sqlshield_gateway /app/sqlshield_gateway
COPY backend/alembic /app/backend/alembic
COPY backend/alembic.ini /app/backend/alembic.ini
COPY ml /app/ml

EXPOSE 8001

HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8001/api/v1/health || exit 1

# Automatically execute database migrations and start FastAPI service
CMD ["sh", "-c", "alembic -c backend/alembic.ini upgrade head && uvicorn backend.app.main:app --host 0.0.0.0 --port 8001"]
