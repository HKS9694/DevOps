#!/usr/bin/env bash
# Checks that Docker on THIS machine can run the Docker Compose guide, and says what to fix. Changes nothing.
# It catches the mistakes people actually make: Docker installed from snap (it cannot read /opt, /srv or /root, so Compose reports
# "no configuration file provided" or a path under /var/lib/snapd/void), an old Compose, or Docker not running.
set -uo pipefail
bad=0
say() { echo "  $1"; }
fail() { echo "  PROBLEM: $1"; bad=1; }

echo "Checking Docker"
if ! command -v docker >/dev/null 2>&1; then
  fail "docker is not installed (or not on PATH). Install Docker Engine from Docker's own repository, or Docker Desktop with WSL integration on Windows"
  exit 1
fi
real="$(readlink -f "$(command -v docker)" 2>/dev/null || command -v docker)"
say "docker binary: $real"
if [[ "$real" == /snap/* || "$real" == */snap/bin/* ]]; then
  fail "Docker is installed from snap. Snap confines it: it cannot read files under /opt, /srv, /root and similar, so Compose cannot find compose.yaml (you may see /var/lib/snapd/void in the error). Remove it ('sudo snap remove docker') and install Docker from Docker's own repository, or use Docker Desktop with WSL integration"
fi

ver="$(docker compose version --short 2>/dev/null || true)"
if [[ -z "$ver" ]]; then
  fail "'docker compose' does not work: install the Compose plugin (package docker-compose-plugin from Docker's repository)"
else
  ver="${ver#v}"; major="${ver%%.*}"; rest="${ver#*.}"; minor="${rest%%.*}"
  say "docker compose: v$ver"
  if [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] && { [[ "$major" -lt 2 ]] || { [[ "$major" -eq 2 && "$minor" -lt 20 ]]; }; }; then
    fail "Compose v$ver is older than the v2.20 this guide was written for: upgrade the plugin"
  fi
fi

if ! docker info >/dev/null 2>&1; then
  fail "cannot reach the Docker daemon. Linux: 'sudo systemctl start docker'. WSL: switch on Docker Desktop's WSL integration, or 'sudo service docker start'"
fi
if [[ -n "${COMPOSE_FILE:-}" ]]; then
  fail "COMPOSE_FILE is set ($COMPOSE_FILE) and overrides the file Compose reads: run 'unset COMPOSE_FILE'"
fi

if [[ $bad -eq 0 ]]; then echo "OK: Docker looks fine for the Compose guide"; else echo "Fix the problems above and run again."; fi
exit $bad
