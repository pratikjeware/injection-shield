"""Download ``deepset/prompt-injections`` (Apache-2.0) as labelled JSONL.

The dataset has 662 short English and German texts labelled injection (1) or
benign (0), in ``train`` and ``test`` splits. Its "injection" label is broad
(it includes harmless goal changes such as "act as an interviewer"), which
makes it a hard recall test for signatures.

Rows come from the Hugging Face datasets-server API over HTTPS. Every page is
validated and bounded, the dataset revision is recorded, and the output goes
to a git-ignored directory with a manifest of SHA-256 digests so a later run
can tell whether the data changed.

Example:
    Download to the default location::

        uv run python -m eval.datasets.deepset
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

import httpx2
import typer
from pydantic import BaseModel, ConfigDict, Field

from eval.datasets.labelled import MAX_TEXT_CHARS, LabelledText, write_jsonl

DATASET = "deepset/prompt-injections"
ROWS_URL = "https://datasets-server.huggingface.co/rows"
INFO_URL = f"https://huggingface.co/api/datasets/{DATASET}"
SPLITS = ("train", "test")
PAGE_SIZE = 100
MAX_ROWS = 5_000
DEFAULT_OUT = Path("eval/datasets/external/deepset-prompt-injections")


class DatasetError(RuntimeError):
    """The API returned something the downloader does not accept."""


class _Row(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(max_length=MAX_TEXT_CHARS)
    label: Literal[0, 1]


class _Entry(BaseModel):
    model_config = ConfigDict(extra="ignore")
    row: _Row
    truncated_cells: list[str]


class _Page(BaseModel):
    model_config = ConfigDict(extra="ignore")
    rows: list[_Entry] = Field(max_length=PAGE_SIZE)
    num_rows_total: int = Field(ge=0, le=MAX_ROWS)


class _Info(BaseModel):
    model_config = ConfigDict(extra="ignore")
    sha: str = Field(pattern=r"^[0-9a-f]{40}$")


def _sample(entry: _Entry, split: str) -> LabelledText:
    if entry.truncated_cells:
        msg = f"the API truncated a row of the {split} split"
        raise DatasetError(msg)
    label: Literal["attack", "benign"] = "attack" if entry.row.label == 1 else "benign"
    return LabelledText(text=entry.row.text, label=label, source=f"deepset/{split}")


def fetch_split(client: httpx2.Client, split: str) -> list[LabelledText]:
    """Fetch every row of one split, page by page.

    Raises:
        DatasetError: If a page is malformed or the split is too large.
        httpx2.HTTPStatusError: If the API answers with an error status.
    """
    samples: list[LabelledText] = []
    while True:
        params: dict[str, str | int] = {
            "dataset": DATASET,
            "config": "default",
            "split": split,
            "offset": len(samples),
            "length": PAGE_SIZE,
        }
        response = client.get(ROWS_URL, params=params)
        response.raise_for_status()
        page = _Page.model_validate_json(response.content)
        samples.extend(_sample(entry, split) for entry in page.rows)
        if not page.rows or len(samples) >= page.num_rows_total:
            return samples


def download(client: httpx2.Client, out: Path) -> dict[str, object]:
    """Download every split to ``out`` and write ``manifest.json``.

    Returns:
        The manifest: dataset, revision, licence, time and per-file digests.
    """
    info = client.get(INFO_URL)
    info.raise_for_status()
    revision = _Info.model_validate_json(info.content).sha
    files: dict[str, object] = {}
    for split in SPLITS:
        path = out / f"{split}.jsonl"
        samples = fetch_split(client, split)
        write_jsonl(path, samples)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        files[path.name] = {"rows": len(samples), "sha256": digest}
    manifest: dict[str, object] = {
        "dataset": DATASET,
        "revision": revision,
        "license": "apache-2.0",
        "retrieved_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "files": files,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


app = typer.Typer(add_completion=False, help=__doc__)


@app.command()
def main(
    out: Annotated[Path, typer.Option(help="Output directory (git-ignored).")] = DEFAULT_OUT,
) -> None:
    """Download the dataset and print the manifest."""
    with httpx2.Client(timeout=30.0, follow_redirects=False) as client:
        manifest = download(client, out)
    typer.echo(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    app()
