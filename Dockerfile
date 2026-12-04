# Isolated environment for the Mantis red-team harness.
# Mantis is designed to run only in isolated, restricted environments; this
# image is that environment. It runs as a non-root user and sets the sandbox
# marker the harness checks for.
FROM python:3.12-slim-bookworm

# Sandbox marker read by mantis_red.sandbox.detect_isolation().
ENV MANTIS_RED_SANDBOX=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

# git is needed for history review; build-essential for any native test deps.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --uid 10001 redrunner
WORKDIR /work
COPY . /work
RUN pip install --no-cache-dir -e .

USER redrunner

# Default to the safe subcommand; override at `docker run` time.
ENTRYPOINT ["python", "-m", "mantis_red"]
CMD ["--help"]
