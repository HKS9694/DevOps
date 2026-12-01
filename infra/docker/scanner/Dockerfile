# Cloud Watchdog scanner: Prowler and nothing else. Build:  docker build -t watchdog-scanner infra/docker/scanner
# Pin PROWLER_VERSION to the release you have tested against a real account.
FROM python:3.15-slim
ARG PROWLER_VERSION=5.4.0
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN pip install "prowler==${PROWLER_VERSION}" boto3
WORKDIR /app
COPY entrypoint.py .
RUN useradd --uid 10001 --create-home --home-dir /home/scanner --shell /usr/sbin/nologin scanner
USER 10001
HEALTHCHECK NONE
ENTRYPOINT ["python", "/app/entrypoint.py"]
