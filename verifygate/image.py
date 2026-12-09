"""Builds the server image from image/Dockerfile and measures it. Takes a platform and a run
function (a command in, its stdout out); gives back the image tag, then its release.json dict."""

import hashlib
from collections.abc import Callable
from pathlib import Path

type Run = Callable[[list[str]], bytes]


def fetch_model(model: dict[str, str], path: Path, run: Run) -> None:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://huggingface.co/{model['repo']}/resolve/{model['revision']}/{model['file']}"
        run(["curl", "--fail", "--location", "--retry", "3", "-o", str(path), url])
    with path.open("rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    if actual != model["sha256"]:
        path.unlink()
        raise ValueError(f"model {actual[:12]}... is not the pinned {model['sha256'][:12]}...")
