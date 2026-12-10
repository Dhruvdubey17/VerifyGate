"""image.py drives docker and curl through a run function; these tests hand in a fake one."""

import hashlib
import json
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from verifygate.cli import main
from verifygate.image import GRAMINE_IMAGE, UBUNTU_IMAGE, build_image, fetch_model, measure_image
from verifygate.measure import dev_measurement, read_sigstruct
from verifygate.release import LLAMA_CPP, MODEL

FIXTURES = Path(__file__).parent / "fixtures"
REPO = Path(__file__).parent.parent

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


def inspected(architecture: str, repo_digests: list[str]) -> bytes:
    config = {
        "Labels": {"org.opencontainers.image.revision": COMMIT},
        "Entrypoint": DEV_ARGV[:1],
        "Cmd": DEV_ARGV[1:],
        "Env": ["PATH=/usr/bin", "EMPTY="],
    }
    image = {"Id": DIGEST, "RepoDigests": repo_digests, "Architecture": architecture}
    return json.dumps([{**image, "Config": config}]).encode()


def fake_docker(architecture: str, calls: list[list[str]], repo_digests: list[str] | None = None):
    def run(command: list[str]) -> bytes:
        calls.append(command)
        if command[:3] == ["docker", "image", "inspect"]:
            return inspected(architecture, repo_digests or [])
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
    assert f"{tmp_path / 'build' / 'enclave'}:/out" in sign
    assert f"{tmp_path / 'image'}:/image:ro" in sign
    assert "verifygate-server:amd64" in sign


def test_an_image_pushed_to_a_registry_is_released_with_its_registry_digest(
    tmp_path: Path,
) -> None:
    pushed = "sha256:" + "e2" * 32
    run = fake_docker("amd64", [], [f"ghcr.io/dhruvdubey17/verifygate-server@{pushed}"])

    release = measure_image("verifygate-server:amd64", tmp_path, run)

    assert release["image_digest"] == pushed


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


@pytest.mark.docker
@pytest.mark.model
def test_the_arm64_dev_image_builds_and_its_server_answers_a_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(REPO)
    main(["image", "build", "--platform", "linux/arm64"])
    llama_server = ["--entrypoint", "/usr/local/bin/llama-server", "verifygate-server:arm64"]

    version = subprocess.run(
        ["docker", "run", "--rm", *llama_server, "--version"], capture_output=True, text=True
    )
    assert version.returncode == 0
    assert "version" in version.stdout + version.stderr

    # Plain http, published on the host's 127.0.0.1 only. TLS comes with `verifygate dev up`.
    inside_the_container = "0.0.0.0"  # noqa: S104
    server = ["--host", inside_the_container, "--port", "8080", "-m", "/models/model.gguf"]
    container = subprocess.run(
        ["docker", "run", "-d", "--rm", "-p", "127.0.0.1:18080:8080", *llama_server, *server],
        capture_output=True, text=True, check=True,
    ).stdout.strip()  # fmt: skip
    try:
        for _ in range(120):
            try:
                if httpx.get("http://127.0.0.1:18080/health").status_code == 200:
                    break
            except httpx.TransportError:
                pass
            time.sleep(1)
        reply = httpx.post(
            "http://127.0.0.1:18080/v1/chat/completions",
            json={
                "messages": [{"role": "user", "content": "Say the word yes."}],
                "max_tokens": 8,
                "temperature": 0,
            },
            timeout=120,
        )
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)

    assert reply.status_code == 200
    assert reply.json()["choices"][0]["message"]["content"].strip()
