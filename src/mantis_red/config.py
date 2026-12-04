"""Harness configuration: where Mantis lives and which model to route through.

Model access mirrors Mantis's own approach (LiteLLM in front of Vertex AI,
the Gemini API, Anthropic, OpenAI, or a custom endpoint), so an existing
Mantis configuration carries over. No API keys are stored here; they are read
from the environment at call time.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class HarnessConfig:
    # Path to a checkout of github.com/avnit/mantis (the `reference/` harness
    # is what we drive). If None, the adapter runs in dry-run / plan-only mode.
    mantis_repo: Path | None
    # LiteLLM-style model id, e.g. "anthropic/claude-opus-4-8",
    # "vertex_ai/gemini-2.5-pro", "openai/gpt-...".
    model: str
    runs_dir: Path
    depth: int = 30
    dry_run: bool = False

    @classmethod
    def from_env(cls) -> "HarnessConfig":
        repo = os.environ.get("MANTIS_REPO")
        return cls(
            mantis_repo=Path(repo).expanduser() if repo else None,
            model=os.environ.get("MANTIS_RED_MODEL", "anthropic/claude-opus-4-8"),
            runs_dir=Path(os.environ.get("MANTIS_RED_RUNS", "runs")),
            depth=int(os.environ.get("MANTIS_RED_DEPTH", "30")),
            dry_run=os.environ.get("MANTIS_RED_DRY_RUN") == "1",
        )

    def mantis_available(self) -> bool:
        return (
            self.mantis_repo is not None
            and (self.mantis_repo / "reference").is_dir()
        )
