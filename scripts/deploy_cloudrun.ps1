# Deploy the Mantis red-team harness as a Cloud Run Job.
#
# The harness is a batch CLI (no HTTP server), so a Job is the right fit: it
# runs an engagement to completion and exits. It is NOT internet-exposed.
#
# Prerequisite (one time, interactive):
#   gcloud auth login abambah@gmail.com
#
# Usage (runs from any directory - source is resolved from this script's
# location, not the caller's working directory):
#   pwsh scripts/deploy_cloudrun.ps1
#   pwsh C:\path\to\mantis-red-harness\scripts\deploy_cloudrun.ps1 -Region us-east1

param(
  [string]$Project = "saleswebpage",
  [string]$Region  = "us-central1",
  [string]$JobName = "mantis-red-harness"
)

$ErrorActionPreference = "Stop"

# Build context = the repo root (parent of this scripts/ dir), resolved from the
# script's own location. Using an explicit path instead of "." means the deploy
# works no matter where it is invoked from; "." would otherwise point at the
# caller's current directory and silently build the wrong source (no Dockerfile
# there -> gcloud falls back to Buildpacks and the build fails).
$RepoRoot = Split-Path -Parent $PSScriptRoot

Write-Host "Project: $Project  Region: $Region  Job: $JobName"
Write-Host "Source:  $RepoRoot"

# 1. Make sure the APIs a source-based Job deploy needs are on.
gcloud services enable `
  run.googleapis.com `
  cloudbuild.googleapis.com `
  artifactregistry.googleapis.com `
  --project $Project

# 2. Build from the local Dockerfile via Cloud Build and create/update the Job.
#    Default command is `check`: validates authorization + isolation against the
#    baked self-engagement and exits. No network, no Mantis, no target mount.
gcloud run jobs deploy $JobName `
  --source $RepoRoot `
  --project $Project `
  --region $Region `
  --max-retries 0 `
  --task-timeout 3600 `
  --args="check,engagement.cloud.yaml"

Write-Host ""
Write-Host "Deployed. Run it on demand with:"
Write-Host "  gcloud run jobs execute $JobName --region $Region --project $Project --wait"
Write-Host ""
Write-Host "To see output logs of the last execution:"
Write-Host "  gcloud run jobs executions list --job $JobName --region $Region --project $Project"
Write-Host ""
Write-Host "For a REAL assessment (not the self-check):"
Write-Host "  - Set the model + provider key as a secret, e.g.:"
Write-Host "      gcloud run jobs update $JobName --region $Region --project $Project \"
Write-Host "        --set-secrets ANTHROPIC_API_KEY=anthropic-key:latest \"
Write-Host "        --set-env-vars MANTIS_RED_MODEL=anthropic/claude-opus-4-8"
Write-Host "  - Supply the authorized target + a Mantis checkout to the container"
Write-Host "    (bake them into a derived image or fetch at start), and override"
Write-Host "    --args to: run,<your-engagement.yaml>"
Write-Host "  - Write runs/ output to GCS, since the job filesystem is ephemeral."
