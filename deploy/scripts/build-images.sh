#!/usr/bin/env bash
# Builds the container images from the repository root. Optionally pushes them.
#   REGISTRY=registry.example.com/myteam TAG=2026-12-02 scripts/build-images.sh           build only
#   REGISTRY=... TAG=... PUSH=1 scripts/build-images.sh                                    build and push
# Names: esyshapes-api, esyshapes-worker (api + Prowler), esyshapes-web, esyshapes-slack, esyshapes-teams.
# Needs a running Docker engine. NOT run by the author of this script (no engine was available): run it once and read the output.
set -euo pipefail
cd "$(dirname "$0")/../.."
REGISTRY="${REGISTRY:-esyshapes}"; TAG="${TAG:-local}"; PUSH="${PUSH:-0}"; PROWLER_VERSION="${PROWLER_VERSION:-5.4.0}"
img() { echo "${REGISTRY}/esyshapes-$1:${TAG}"; }

docker build -t "$(img api)" backend
docker build -t "$(img worker)" --build-arg "BACKEND_IMAGE=$(img api)" --build-arg "PROWLER_VERSION=${PROWLER_VERSION}" -f deploy/docker/worker-with-prowler.Dockerfile deploy/docker
docker build -t "$(img web)" web
docker build -t "$(img slack)" -f bots/slack/Dockerfile bots
docker build -t "$(img teams)" -f bots/teams/Dockerfile bots

if [[ "$PUSH" == "1" ]]; then
  for n in api worker web slack teams; do docker push "$(img $n)"; done
fi
echo "Built: $(img api) $(img worker) $(img web) $(img slack) $(img teams)"
