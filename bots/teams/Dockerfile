# Build from the bots/ directory so the shared core is included:
#   docker build -f bots/teams/Dockerfile bots
FROM python:3.15-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONPATH=/srv
WORKDIR /srv
# Exact versions with hashes (regenerate with infra/scripts/lock.sh); test and lint tools are not in it.
COPY teams/requirements.lock requirements.lock
RUN pip install --require-hashes --no-deps -r requirements.lock && rm requirements.lock
COPY core/it_bot_core it_bot_core
COPY teams/it_teams_bot it_teams_bot
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
USER 10001
EXPOSE 3978
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:3978/healthz', timeout=3)" || exit 1
CMD ["python", "-m", "it_teams_bot.main"]
