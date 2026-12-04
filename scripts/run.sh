#!/usr/bin/env bash
# Convenience wrapper: validate the engagement, then run inside the container.
# Usage: scripts/run.sh path/to/engagement.yaml
set -euo pipefail

ENGAGEMENT="${1:-engagement.yaml}"

if [[ ! -f "$ENGAGEMENT" ]]; then
  echo "engagement file not found: $ENGAGEMENT" >&2
  exit 1
fi

# Fail fast on authorization/scope before building anything.
python -m mantis_red check "$ENGAGEMENT"

echo "Building and running the harness in its container..."
docker compose build
docker compose run --rm mantis-red run "$(basename "$ENGAGEMENT")"
