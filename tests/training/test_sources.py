import json
from pathlib import Path

import httpx2
import pytest
from typer.testing import CliRunner

from training import sources
from training.sources import (
    BIPIA_FILES,
    DATASETS,
    MAX_GITHUB_FILE_BYTES,
    MODELS,
    HubSource,
    app,
    fetch_github,
    fetch_hub,
    write_manifest,
)

HEX40 = "0123456789abcdef0123456789abcdef01234567"


def test_every_source_is_pinned_to_a_commit() -> None:
    for source in (*DATASETS, *MODELS):
        assert len(source.revision) == 40
        assert int(source.revision, 16) >= 0
    for file in BIPIA_FILES:
        assert len(file.revision) == 40
        assert file.url.startswith(
            f"https://raw.githubusercontent.com/{file.repo}/{file.revision}/"
        )


def test_models_are_fetched_without_pickle_weights() -> None:
    patterns = [p for model in MODELS for p in model.patterns]
    assert not any(p.endswith((".bin", ".pt", ".pkl", ".pth")) for p in patterns)


def test_fetch_hub_records_revision_and_file_digests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, object]] = []

    def fake_download(repo_id: str, **kwargs: object) -> str:
        calls.append({"repo_id": repo_id, **kwargs})
        target = Path(str(kwargs["local_dir"]))
        (target / ".cache").mkdir(parents=True)
        (target / ".cache" / "lock").write_text("x")
        (target / "data.parquet").write_bytes(b"abc")
        return str(target)

    monkeypatch.setattr(sources, "snapshot_download", fake_download)
    source = HubSource("demo", "org/demo", "dataset", HEX40, "mit", ("*.parquet",), "testing")
    entry = fetch_hub(source, tmp_path)
    assert calls[0]["revision"] == HEX40
    assert calls[0]["allow_patterns"] == ["*.parquet"]
    assert entry["files"] == {
        "data.parquet": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    }


def _client(body: bytes, status: int = 200) -> httpx2.Client:
    return httpx2.Client(
        transport=httpx2.MockTransport(lambda _: httpx2.Response(status, content=body))
    )


def test_fetch_github_writes_the_file_and_its_hash(tmp_path: Path) -> None:
    with _client(b'{"a": 1}') as client:
        entry = fetch_github(BIPIA_FILES[0], client, tmp_path)
    assert (tmp_path / BIPIA_FILES[0].name).read_bytes() == b'{"a": 1}'
    assert entry["revision"] == BIPIA_FILES[0].revision


def test_fetch_github_refuses_oversized_files(tmp_path: Path) -> None:
    with (
        _client(b"x" * (MAX_GITHUB_FILE_BYTES + 1)) as client,
        pytest.raises(ValueError, match="larger"),
    ):
        fetch_github(BIPIA_FILES[0], client, tmp_path)
    assert not (tmp_path / BIPIA_FILES[0].name).exists()


def test_fetch_github_raises_on_http_errors(tmp_path: Path) -> None:
    with _client(b"", status=404) as client, pytest.raises(httpx2.HTTPStatusError):
        fetch_github(BIPIA_FILES[0], client, tmp_path)


def test_write_manifest_adds_a_timestamp(tmp_path: Path) -> None:
    write_manifest(tmp_path / "m" / "manifest.json", {"x": {"revision": HEX40}})
    manifest = json.loads((tmp_path / "m" / "manifest.json").read_text())
    assert manifest["x"] == {"revision": HEX40}
    assert "retrieved_at" in manifest


def test_cli_downloads_everything_and_writes_manifests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sources, "fetch_hub", lambda s, _root: {"revision": s.revision})
    monkeypatch.setattr(sources, "fetch_github", lambda f, _c, _root: {"revision": f.revision})
    data, models = tmp_path / "data", tmp_path / "models"
    result = CliRunner().invoke(app, ["--data-dir", str(data), "--models-dir", str(models)])
    assert result.exit_code == 0, result.output
    assert set(json.loads((data / "manifest.json").read_text())) == {
        "retrieved_at",
        *(s.name for s in DATASETS),
        *(f.name for f in BIPIA_FILES),
    }
    assert set(json.loads((models / "manifest.json").read_text())) == {
        "retrieved_at",
        *(s.name for s in MODELS),
    }
