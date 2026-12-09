"""Builds the server image from image/Dockerfile and measures it. Takes a platform and a run
function (a command in, its stdout out); gives back the image tag, then its release.json dict."""

import hashlib
from collections.abc import Callable
from pathlib import Path

from verifygate.release import LLAMA_CPP, MODEL

type Run = Callable[[list[str]], bytes]

GRAMINE_IMAGE = (
    "gramineproject/gramine:1.9-noble"
    "@sha256:bdf2d0ef9bd09fa10684e14fbe822236df35708d58a852209c5f235842ecb6d7"
)
UBUNTU_IMAGE = (
    "ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
)
# Gramine runs only on x86_64, so the arm64 image is the dev server.
BASES = {"linux/amd64": GRAMINE_IMAGE, "linux/arm64": UBUNTU_IMAGE}
REVISION_LABEL = "org.opencontainers.image.revision"


def fetch_model(model: dict[str, str], path: Path, run: Run) -> None:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://huggingface.co/{model['repo']}/resolve/{model['revision']}/{model['file']}"
        run(
            [
                "curl",
                "--fail",
                "--location",
                "--retry",
                "3",
                "--no-progress-meter",
                "-o",
                str(path),
                url,
            ]
        )
    with path.open("rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    if actual != model["sha256"]:
        path.unlink()
        raise ValueError(f"model {actual[:12]}... is not the pinned {model['sha256'][:12]}...")


def build_image(platform: str, root: Path, no_cache: bool, run: Run) -> str:
    if platform not in BASES:
        raise ValueError(f"{platform} is not linux/amd64 or linux/arm64")
    commit = run(["git", "-C", str(root), "rev-parse", "HEAD"]).decode().strip()
    tag = f"verifygate-server:{platform.removeprefix('linux/')}"
    run([
        "docker", "buildx", "build", "--platform", platform, "--load", "--tag", tag,
        "--build-arg", f"BASE={BASES[platform]}",
        "--build-arg", f"LLAMA_CPP_TAG={LLAMA_CPP['tag']}",
        "--build-arg", f"LLAMA_CPP_SHA256={LLAMA_CPP['tarball_sha256']}",
        "--build-arg", f"MODEL_FILE={MODEL['file']}",
        "--build-arg", "SOURCE_DATE_EPOCH=0",
        "--build-context", f"models={root / 'data' / 'models'}",
        "--label", f"{REVISION_LABEL}={commit}",
        *(["--no-cache"] if no_cache else []),
        str(root / "image"),
    ])  # fmt: skip
    return tag
