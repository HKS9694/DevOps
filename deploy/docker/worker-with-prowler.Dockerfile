# The worker (and the scheduled scan jobs) with Prowler added, for the AWS and Azure security checks.
# The normal backend image has no Prowler. Prowler goes into its own virtual environment so its many libraries cannot
# disturb the backend's pinned, hash-checked dependencies. Build with deploy/scripts/build-images.sh.
# Pin PROWLER_VERSION to a release you have tested against a real account (the repository pins 5.4.0 for the AWS scanner image).
# NOT built by the author (no container engine was available); the first build is the test.
ARG BACKEND_IMAGE=esyshapes-api:local
FROM ${BACKEND_IMAGE}
ARG PROWLER_VERSION=5.4.0
USER root
RUN python -m venv /opt/prowler \
 && /opt/prowler/bin/pip install --no-cache-dir "prowler==${PROWLER_VERSION}"
ENV PROWLER_BIN=/opt/prowler/bin/prowler
USER 10001
CMD ["python", "-m", "app.worker"]
