#!/usr/bin/env bash
# Formatting and static validation of every Terraform directory. Needs no AWS credentials: validate
# only checks syntax and types against the provider schema.
set -euo pipefail
cd "$(dirname "$0")/.."
terraform fmt -check -recursive
status=0
for dir in modules/* stack envs/*; do
  [ -f "$dir/main.tf" ] || continue
  echo "== $dir"
  (cd "$dir" && terraform init -backend=false -input=false -no-color >/dev/null && terraform validate -no-color) || status=1
done
exit $status
