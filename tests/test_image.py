"""image.py drives docker and curl through a run function; these tests hand in a fake one."""

import hashlib
from pathlib import Path

import pytest

from verifygate.image import GRAMINE_IMAGE, UBUNTU_IMAGE, build_image, fetch_model
from verifygate.release import LLAMA_CPP, MODEL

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


COMMIT = "c0" * 20


def recording(calls: list[list[str]]):
    def run(command: list[str]) -> bytes:
        calls.append(command)
        return f"{COMMIT}\n".encode() if command[0] == "git" else b""

    return run


@pytest.mark.parametrize(
    ("platform", "base", "tag"),
    [
        ("linux/amd64", GRAMINE_IMAGE, "verifygate-server:amd64"),
        ("linux/arm64", UBUNTU_IMAGE, "verifygate-server:arm64"),
    ],
)
def test_the_image_is_built_with_the_pinned_inputs_and_labeled_with_the_commit(
    platform: str, base: str, tag: str
) -> None:
    calls: list[list[str]] = []
    root = Path("/repo")

    assert build_image(platform, root, False, recording(calls)) == tag

    assert calls == [
        ["git", "-C", "/repo", "rev-parse", "HEAD"],
        [
            "docker", "buildx", "build", "--platform", platform, "--load", "--tag", tag,
            "--build-arg", f"BASE={base}",
            "--build-arg", "LLAMA_CPP_TAG=v1.1.1",
            "--build-arg", f"LLAMA_CPP_SHA256={LLAMA_CPP['tarball_sha256']}",
            "--build-arg", "MODEL_FILE=qwen2.5-1.5b-instruct-q4_k_m.gguf",
            "--build-arg", "SOURCE_DATE_EPOCH=0",
            "--build-context", "models=/repo/data/models",
            "--label", f"org.opencontainers.image.revision={COMMIT}",
            "/repo/image",
        ],
    ]  # fmt: skip


def test_a_build_without_the_cache_passes_no_cache_to_docker() -> None:
    calls: list[list[str]] = []

    build_image("linux/amd64", Path("/repo"), True, recording(calls))

    assert "--no-cache" in calls[1]


def test_a_platform_other_than_amd64_or_arm64_is_refused() -> None:
    with pytest.raises(ValueError, match="linux/riscv64 is not linux/amd64 or linux/arm64"):
        build_image("linux/riscv64", Path("/repo"), False, recording([]))
