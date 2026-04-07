# HF Spaces / OpenEnv Docker build — Server-only Dockerfile
# Uses standard public python:3.11-slim base (replaces the broken openenv-base:latest)
FROM python:3.11-slim

# System deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN useradd -m -u 1000 user
USER user
ENV HOME=/home/user \
    PATH=/home/user/.local/bin:$PATH

WORKDIR /home/user/app

# Install Python deps first for better layer caching
COPY --chown=user requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy the full project
COPY --chown=user . .

# Python module resolution — ensures 'import server.app' works
ENV PYTHONPATH=/home/user/app

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -f http://localhost:7860/health || exit 1

EXPOSE 7860
ENV PORT=7860

CMD ["uvicorn", "server.app:app", "--host", "0.0.0.0", "--port", "7860"]
