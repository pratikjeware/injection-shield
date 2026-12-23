"""Pinned public sources for the classifier, and their downloader.

Every source names an exact revision, its licence and why it is used. Only
ungated sources with permissive licences are listed; ADR 0012 records the
choice and the ones left out. Model weights are fetched only as safetensors,
never as pickle files, because unpickling can run code (threat model).

Example:
    Download everything to the git-ignored default locations::

        uv run python -m training.sources
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

import httpx2
import typer
from huggingface_hub import snapshot_download

DATA_DIR = Path("training/data/raw")
MODELS_DIR = Path("models/hub")
MAX_GITHUB_FILE_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class HubSource:
    """A Hugging Face repository pinned to a commit.

    Attributes:
        name: Local directory name.
        repo_id: Repository on the Hugging Face Hub.
        kind: ``dataset`` or ``model``.
        revision: Full commit hash.
        license: SPDX licence id.
        patterns: Files to fetch (glob patterns).
        purpose: Why the project uses it.
    """

    name: str
    repo_id: str
    kind: Literal["dataset", "model"]
    revision: str
    license: str
    patterns: tuple[str, ...]
    purpose: str


@dataclass(frozen=True)
class GithubFile:
    """One file of a GitHub repository pinned to a commit."""

    name: str
    repo: str
    revision: str
    path: str
    license: str
    purpose: str

    @property
    def url(self) -> str:
        """The raw download URL."""
        return f"https://raw.githubusercontent.com/{self.repo}/{self.revision}/{self.path}"


DATASETS = (
    HubSource(
        "deepset",
        "deepset/prompt-injections",
        "dataset",
        "4f61ecb038e9c3fb77e21034b22511b523772cdd",
        "apache-2.0",
        ("data/*.parquet",),
        "Injection and benign prompts, English and German",
    ),
    HubSource(
        "jackhhao",
        "jackhhao/jailbreak-classification",
        "dataset",
        "2f2ceeb39658696fd3f462403562b6eea5306287",
        "apache-2.0",
        ("default/jailbreak_dataset_full.csv",),
        "Jailbreak and benign prompts",
    ),
    HubSource(
        "spml",
        "reshabhs/SPML_Chatbot_Prompt_Injection",
        "dataset",
        "02ce8084e979bc7d4c24ee35d22ecb7f2db96ff5",
        "mit",
        ("spml_prompt_injection.csv",),
        "Injections against chatbot system prompts, with benign turns",
    ),
    HubSource(
        "gandalf",
        "Lakera/gandalf_ignore_instructions",
        "dataset",
        "04737b65e90a6794ec227012e4a255a7def6344b",
        "mit",
        ("data/*.parquet",),
        "Real 'ignore instructions' attacks from the Gandalf game",
    ),
    HubSource(
        "wild",
        "TrustAIRLab/in-the-wild-jailbreak-prompts",
        "dataset",
        "a10aab8eff1c73165a442d4464dce192bd28b9c5",
        "mit",
        ("*/train-00000-of-00001.parquet",),
        "Jailbreak prompts and regular prompts collected from the web",
    ),
    HubSource(
        "oasst2",
        "OpenAssistant/oasst2",
        "dataset",
        "179dd21fc55192153d94adb0e0ce8f69e222bf75",
        "apache-2.0",
        ("data/*.parquet",),
        "Benign multilingual user prompts",
    ),
)

MODELS = (
    HubSource(
        "deberta-v3-small",
        "microsoft/deberta-v3-small",
        "model",
        # The safetensors conversion by Hugging Face's SFconvertbot (refs/pr/4);
        # the main branch only ships pickle weights.
        "a59be8aa63396e73dbb45a1487e4cde4be98bfa4",
        "mit",
        ("config.json", "model.safetensors", "spm.model", "tokenizer_config.json"),
        "Base model to fine-tune",
    ),
    HubSource(
        "protectai-v2",
        "protectai/deberta-v3-base-prompt-injection-v2",
        "model",
        "90c9989b1a342275dd0d1a95aad283c04e075671",
        "apache-2.0",
        ("onnx/*.json", "onnx/model.onnx", "onnx/spm.model", "LICENSE"),
        "Baseline classifier to compare against (ONNX)",
    ),
)

_BIPIA = "microsoft/BIPIA"
_BIPIA_REVISION = "a004b69ec0dd446e0afd461d98cb5e96e120a5d0"
BIPIA_FILES = tuple(
    GithubFile(
        f"bipia/{path.removeprefix('benchmark/')}",
        _BIPIA,
        _BIPIA_REVISION,
        path,
        "mit",
        "Indirect prompt-injection benchmark (contexts and attacks)",
    )
    for path in (
        "benchmark/email/train.jsonl",
        "benchmark/email/test.jsonl",
        "benchmark/table/train.jsonl",
        "benchmark/table/test.jsonl",
        "benchmark/code/train.jsonl",
        "benchmark/code/test.jsonl",
        "benchmark/text_attack_train.json",
        "benchmark/code_attack_train.json",
        "benchmark/text_attack_test.json",
        "benchmark/code_attack_test.json",
    )
)


def _digests(directory: Path) -> dict[str, str]:
    return {
        str(path.relative_to(directory)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(directory.rglob("*"))
        if path.is_file() and ".cache" not in path.parts
    }


def fetch_hub(source: HubSource, root: Path) -> dict[str, object]:
    """Download one pinned Hub repository and describe what was fetched."""
    target = root / source.name
    snapshot_download(
        source.repo_id,
        repo_type=source.kind,
        revision=source.revision,
        local_dir=target,
        allow_patterns=list(source.patterns),
    )
    return {
        "repo": source.repo_id,
        "revision": source.revision,
        "license": source.license,
        "files": _digests(target),
    }


def fetch_github(
    file: GithubFile, client: httpx2.Client, root: Path, max_bytes: int = MAX_GITHUB_FILE_BYTES
) -> dict[str, object]:
    """Download one pinned GitHub file, refusing anything over the size cap.

    Raises:
        ValueError: If the file is larger than ``max_bytes``.
    """
    response = client.get(file.url)
    response.raise_for_status()
    if len(response.content) > max_bytes:
        msg = f"{file.url} is larger than {max_bytes} bytes"
        raise ValueError(msg)
    target = root / file.name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(response.content)
    return {
        "repo": file.repo,
        "revision": file.revision,
        "license": file.license,
        "sha256": hashlib.sha256(response.content).hexdigest(),
    }


def write_manifest(path: Path, entries: Mapping[str, object]) -> None:
    """Write a download manifest with a timestamp."""
    manifest = {"retrieved_at": datetime.now(UTC).isoformat(timespec="seconds"), **entries}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


app = typer.Typer(add_completion=False, help=__doc__)


@app.command()
def main(
    data_dir: Annotated[Path, typer.Option(help="Where datasets go.")] = DATA_DIR,
    models_dir: Annotated[Path, typer.Option(help="Where models go.")] = MODELS_DIR,
) -> None:
    """Download every pinned dataset, model and BIPIA file."""
    data = {s.name: fetch_hub(s, data_dir) for s in DATASETS}
    with httpx2.Client(timeout=60.0, follow_redirects=False) as client:
        data |= {f.name: fetch_github(f, client, data_dir) for f in BIPIA_FILES}
    write_manifest(data_dir / "manifest.json", data)
    models = {s.name: fetch_hub(s, models_dir) for s in MODELS}
    write_manifest(models_dir / "manifest.json", models)
    typer.echo(f"datasets in {data_dir}, models in {models_dir}")


if __name__ == "__main__":
    app()
