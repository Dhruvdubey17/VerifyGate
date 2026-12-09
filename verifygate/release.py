"""Builds release.json from a measurement and the image digest, and writes it as canonical bytes
(sorted keys, no spaces) so the same release always signs and hashes the same."""

import json
import re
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
PLATFORMS = {"sgx": "linux/amd64", "dev": "linux/arm64"}
COMMON_FIELDS = {
    "schema",
    "mode",
    "platform",
    "image_digest",
    "llama_cpp",
    "model",
    "gramine",
    "commit",
}
MEASURED_FIELDS = {
    "sgx": {"mr_enclave", "mr_signer", "isv_prod_id", "isv_svn"},
    "dev": {"dev_measurement"},
}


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
        return {**release, "mode": "dev", "platform": PLATFORMS["dev"], "dev_measurement": measured}
    return {**release, "mode": "sgx", "platform": PLATFORMS["sgx"], **asdict(measured)}


def check_release(release: dict) -> None:
    mode = release.get("mode")
    if mode not in PLATFORMS:
        raise ValueError("mode is not sgx or dev")
    expected = COMMON_FIELDS | MEASURED_FIELDS[mode]
    if missing := sorted(expected - release.keys()):
        raise ValueError(f"the release is missing {', '.join(missing)}")
    if unexpected := sorted(release.keys() - expected):
        raise ValueError(f"the release has an unexpected {', '.join(unexpected)}")
    if release["schema"] != SCHEMA:
        raise ValueError(f"schema is not {SCHEMA}")
    if release["platform"] != PLATFORMS[mode]:
        raise ValueError(f"a release in {mode} mode is for {PLATFORMS[mode]}")
    for field, pinned in (("llama_cpp", LLAMA_CPP), ("model", MODEL), ("gramine", GRAMINE)):
        if release[field] != pinned:
            raise ValueError(f"{field} is not the pinned {field}")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", str(release["image_digest"])):
        raise ValueError("image_digest is not sha256:<64 hex>")
    if not re.fullmatch(r"[0-9a-f]{40}", str(release["commit"])):
        raise ValueError("commit is not 40 lowercase hex")
    for field in {"mr_enclave", "mr_signer", "dev_measurement"} & expected:
        if not re.fullmatch(r"[0-9a-f]{64}", str(release[field])):
            raise ValueError(f"{field} is not 64 lowercase hex")
    for field in {"isv_prod_id", "isv_svn"} & expected:
        value = release[field]
        if type(value) is not int or not 0 <= value <= 0xFFFF:
            raise ValueError(f"{field} is not a 16-bit number")


def canonical_bytes(release: dict) -> bytes:
    check_release(release)
    return json.dumps(release, sort_keys=True, separators=(",", ":")).encode()
