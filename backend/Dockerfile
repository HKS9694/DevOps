# API, worker and one-off jobs share this image; the command decides which:
#   api (default):  uvicorn app.main:app --host 0.0.0.0 --port 8000
#   worker:         python -m app.worker
#   job:            python -m app.jobs leaks|watchdog|purge|qa
#   migrations:     alembic upgrade head
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /srv
COPY requirements.txt .
# test and lint tools stay out of the runtime image
RUN grep -viE '^(pytest|ruff)' requirements.txt > runtime.txt && pip install -r runtime.txt && rm runtime.txt requirements.txt
COPY app app
COPY migrations migrations
COPY alembic.ini .
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)" || exit 1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
