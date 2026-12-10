"""Builds the server image from image/Dockerfile and measures it. Takes a platform and a run
function (a command in, its stdout out); gives back the image tag, then its release.json dict."""

import hashlib
import json
from collections.abc import Callable
from pathlib import Path

from verifygate.measure import dev_measurement, read_sigstruct
from verifygate.release import LLAMA_CPP, MODEL, make_release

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
# What a dev measurement hashes. The arguments and environment come from the image's config.
DEV_MEASURED_FILES = ["/usr/local/bin/llama-server", "/models/model.gguf"]
# Runs in the amd64 image, so the files Gramine hashes are the ones the image holds. The signing key
# is made once into data/keys/. Logs go to stderr; the SIGSTRUCT is the only thing on stdout. The
# signed manifest and .sig go to build/enclave/, since gramine-sgx needs both to start the enclave.
SIGN_ENCLAVE = """
set -e
cd /tmp
[ -f /keys/enclave-key.pem ] || gramine-sgx-gen-private-key /keys/enclave-key.pem >&2
gramine-manifest /image/llama.manifest.template llama.manifest >&2
gramine-sgx-sign --manifest llama.manifest --output llama.manifest.sgx --sigfile llama.sig \\
  --key /keys/enclave-key.pem >&2
cp llama.manifest.sgx llama.sig /out/
cat llama.sig
"""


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


def dev_measurement_from(sums: bytes, config: dict) -> str:
    # Takes sha256sum's output and a docker config, so an image and a running container from it
    # measure the same way.
    files = {path: digest for digest, path in map(str.split, sums.decode().splitlines())}
    argv = [*(config["Entrypoint"] or []), *(config["Cmd"] or [])]
    env = dict(variable.split("=", 1) for variable in config["Env"] or [])
    return dev_measurement(files, argv, env)


def measure_image(tag: str, root: Path, run: Run) -> dict:
    image = json.loads(run(["docker", "image", "inspect", tag]))[0]
    config = image["Config"]
    commit = config["Labels"][REVISION_LABEL]
    # Once pushed, the image is known by its registry digest, which is what `docker pull` checks.
    pushed = image.get("RepoDigests") or []
    digest = pushed[0].split("@", 1)[1] if pushed else image["Id"]
    match image["Architecture"]:
        case "amd64":
            keys = root / "data" / "keys"
            out = root / "build" / "enclave"
            keys.mkdir(parents=True, exist_ok=True)
            out.mkdir(parents=True, exist_ok=True)
            sig = run([
                "docker", "run", "--rm", "--platform", "linux/amd64",
                "-v", f"{keys}:/keys", "-v", f"{out}:/out", "-v", f"{root / 'image'}:/image:ro",
                "--entrypoint", "/bin/sh", tag, "-c", SIGN_ENCLAVE,
            ])  # fmt: skip
            return make_release(read_sigstruct(sig), digest, commit)
        case "arm64":
            sums = run([
                "docker", "run", "--rm", "--platform", "linux/arm64",
                "--entrypoint", "sha256sum", tag, *DEV_MEASURED_FILES,
            ])  # fmt: skip
            return make_release(dev_measurement_from(sums, config), digest, commit)
        case other:
            raise ValueError(f"{tag} is a {other} image, not amd64 or arm64")
