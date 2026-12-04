# Convenience wrapper for Windows hosts.
# Usage: scripts\run.ps1 -Engagement path\to\engagement.yaml
param(
    [string]$Engagement = "engagement.yaml"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $Engagement)) {
    Write-Error "engagement file not found: $Engagement"
    exit 1
}

# Validate authorization/scope first (runs nothing against the target).
python -m mantis_red check $Engagement

Write-Host "Building and running the harness in its container..."
docker compose build
docker compose run --rm mantis-red run (Split-Path $Engagement -Leaf)
