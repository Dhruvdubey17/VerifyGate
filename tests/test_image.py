"""image.py drives docker and curl through a run function; these tests hand in a fake one."""

import hashlib
import json
from pathlib import Path

import pytest

from verifygate.image import GRAMINE_IMAGE, UBUNTU_IMAGE, build_image, fetch_model, measure_image
from verifygate.measure import dev_measurement, read_sigstruct
from verifygate.release import LLAMA_CPP, MODEL

FIXTURES = Path(__file__).parent / "fixtures"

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


DIGEST = "sha256:" + "d1" * 32
DEV_ARGV = ["/usr/local/bin/llama-server", "--port", "8443", "-m", "/models/model.gguf"]


def inspected(architecture: str) -> bytes:
    config = {
        "Labels": {"org.opencontainers.image.revision": COMMIT},
        "Entrypoint": DEV_ARGV[:1],
        "Cmd": DEV_ARGV[1:],
        "Env": ["PATH=/usr/bin", "EMPTY="],
    }
    return json.dumps([{"Id": DIGEST, "Architecture": architecture, "Config": config}]).encode()


def fake_docker(architecture: str, calls: list[list[str]]):
    def run(command: list[str]) -> bytes:
        calls.append(command)
        if command[:3] == ["docker", "image", "inspect"]:
            return inspected(architecture)
        if "sha256sum" in command:
            sums = f"{'aa' * 32}  /usr/local/bin/llama-server\n{'bb' * 32}  /models/model.gguf\n"
            return sums.encode()
        return (FIXTURES / "tiny.sig").read_bytes()

    return run


def test_an_amd64_image_is_signed_in_its_own_gramine_and_released_with_its_mrenclave(
    tmp_path: Path,
) -> None:
    calls: list[list[str]] = []

    release = measure_image("verifygate-server:amd64", tmp_path, fake_docker("amd64", calls))

    expected = read_sigstruct((FIXTURES / "tiny.sig").read_bytes())
    assert release["mode"] == "sgx"
    assert release["mr_enclave"] == expected.mr_enclave
    assert release["mr_signer"] == expected.mr_signer
    assert release["image_digest"] == DIGEST
    assert release["commit"] == COMMIT
    sign = calls[1]
    assert sign[:5] == ["docker", "run", "--rm", "--platform", "linux/amd64"]
    assert f"{tmp_path / 'data' / 'keys'}:/keys" in sign
    assert f"{tmp_path / 'image'}:/image:ro" in sign
    assert "verifygate-server:amd64" in sign


def test_an_arm64_image_is_released_with_the_dev_measurement_of_its_files_launch_and_env(
    tmp_path: Path,
) -> None:
    calls: list[list[str]] = []

    release = measure_image("verifygate-server:arm64", tmp_path, fake_docker("arm64", calls))

    files = {"/usr/local/bin/llama-server": "aa" * 32, "/models/model.gguf": "bb" * 32}
    env = {"PATH": "/usr/bin", "EMPTY": ""}
    assert release["mode"] == "dev"
    assert release["dev_measurement"] == dev_measurement(files, DEV_ARGV, env)
    assert release["image_digest"] == DIGEST
    assert calls[1][:5] == ["docker", "run", "--rm", "--platform", "linux/arm64"]


def test_an_image_of_another_architecture_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="riscv64 image"):
        measure_image("verifygate-server:riscv64", tmp_path, fake_docker("riscv64", []))
