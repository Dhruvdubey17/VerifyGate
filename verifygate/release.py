"""Builds release.json from a measurement and the image digest, and writes it as canonical bytes
(sorted keys, no spaces) so the same release always signs and hashes the same."""

import json
from dataclasses import asdict

from verifygate.measure import Measurement

SCHEMA = "verifygate.release/v1"
LLAMA_CPP = {
    "tag": "v1.1.1",
    "tarball_sha256": "fc070bab744397dba8bff7caf1b14346ff6305418da6a456ac5b74e293e4ed7b",
}
MODEL = {
    "repo": "Qwen/Qwen2.5-1.5B-Instruct-GGUF",
    "revision": "91cad51170dc346986eccefdc2dd33a9da36ead9",
    "file": "qwen2.5-1.5b-instruct-q4_k_m.gguf",
    "sha256": "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e",
}
GRAMINE = "1.9"


def make_release(measured: Measurement | str, image_digest: str, commit: str) -> dict:
    release = {
        "schema": SCHEMA,
        "image_digest": image_digest,
        "llama_cpp": LLAMA_CPP,
        "model": MODEL,
        "gramine": GRAMINE,
        "commit": commit,
    }
    # A dev server has no enclave, so its measurement is the dev measurement hex.
    if isinstance(measured, str):
        return {**release, "mode": "dev", "platform": "linux/arm64", "dev_measurement": measured}
    return {**release, "mode": "sgx", "platform": "linux/amd64", **asdict(measured)}


def canonical_bytes(release: dict) -> bytes:
    return json.dumps(release, sort_keys=True, separators=(",", ":")).encode()
