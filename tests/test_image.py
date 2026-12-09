"""image.py drives docker and curl through a run function; these tests hand in a fake one."""

import hashlib
from pathlib import Path

import pytest

from verifygate.image import fetch_model
from verifygate.release import MODEL

FAKE_MODEL = b"not really a model"
FAKE_PIN = {**MODEL, "sha256": hashlib.sha256(FAKE_MODEL).hexdigest()}


def curl_writing(content: bytes, calls: list[list[str]]):
    def run(command: list[str]) -> bytes:
        calls.append(command)
        Path(command[command.index("-o") + 1]).write_bytes(content)
        return b""

    return run


def test_the_model_is_downloaded_from_its_pinned_revision_and_kept_when_the_hash_matches(
    tmp_path: Path,
) -> None:
    calls: list[list[str]] = []
    path = tmp_path / "models" / MODEL["file"]

    fetch_model(FAKE_PIN, path, curl_writing(FAKE_MODEL, calls))

    assert calls[0][0] == "curl"
    assert calls[0][-1] == (
        "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/"
        "91cad51170dc346986eccefdc2dd33a9da36ead9/qwen2.5-1.5b-instruct-q4_k_m.gguf"
    )
    assert path.read_bytes() == FAKE_MODEL


def test_a_downloaded_model_whose_hash_differs_is_refused_and_deleted(tmp_path: Path) -> None:
    path = tmp_path / MODEL["file"]

    with pytest.raises(ValueError, match="is not the pinned"):
        fetch_model(FAKE_PIN, path, curl_writing(b"a swapped model", []))

    assert not path.exists()


def test_a_model_already_on_disk_is_checked_and_not_downloaded_again(tmp_path: Path) -> None:
    path = tmp_path / MODEL["file"]
    path.write_bytes(FAKE_MODEL)
    calls: list[list[str]] = []

    fetch_model(FAKE_PIN, path, curl_writing(b"", calls))

    assert calls == []
