"""Dev evidence: a dev server's TLS cert carries its measurement, signed by the dev root."""

import base64
import hashlib
import json
import subprocess
import time
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from tests.test_image import DEV_ARGV, REPO
from verifygate.cli import run_command
from verifygate.devevidence import DEV_EVIDENCE_OID, dev_cert, dev_root, dev_up
from verifygate.image import measure_image
from verifygate.measure import dev_measurement

MEASUREMENT = "ab" * 32
ROOT = Ed25519PrivateKey.generate()


def made_cert() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key_pem, cert_pem = dev_cert(ROOT, MEASUREMENT)
    key = serialization.load_pem_private_key(key_pem, password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    return key, x509.load_pem_x509_certificate(cert_pem)


def evidence(cert: x509.Certificate) -> dict:
    extension = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(DEV_EVIDENCE_OID))
    assert not extension.critical
    return json.loads(extension.value.value)


def test_the_dev_cert_is_self_signed_for_one_day_and_carries_the_dev_evidence_extension() -> None:
    key, cert = made_cert()

    assert DEV_EVIDENCE_OID.startswith("2.25.")
    assert evidence(cert).keys() == {"payload", "sig"}
    assert isinstance(key.curve, ec.SECP256R1)
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "verifygate-dev"
    assert cert.issuer == cert.subject
    assert cert.not_valid_after_utc - cert.not_valid_before_utc == timedelta(days=1)


def test_the_payload_names_the_measurement_and_the_sha256_of_the_certs_own_key() -> None:
    key, cert = made_cert()

    payload = base64.b64decode(evidence(cert)["payload"])

    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert cert.public_key() == key.public_key()
    assert json.loads(payload) == {
        "v": 1,
        "measurement": MEASUREMENT,
        "spki_sha256": hashlib.sha256(spki).hexdigest(),
    }
    assert (
        payload == json.dumps(json.loads(payload), sort_keys=True, separators=(",", ":")).encode()
    )


def test_the_signature_verifies_under_the_dev_roots_public_key_and_not_under_another() -> None:
    _, cert = made_cert()
    signed = evidence(cert)
    payload, sig = base64.b64decode(signed["payload"]), base64.b64decode(signed["sig"])

    ROOT.public_key().verify(sig, payload)
    with pytest.raises(InvalidSignature):
        Ed25519PrivateKey.generate().public_key().verify(sig, payload)


def test_each_dev_cert_has_a_fresh_key() -> None:
    assert made_cert()[1].public_key() != made_cert()[1].public_key()


def test_the_dev_root_is_made_once_with_its_public_key_beside_it_and_read_back_after(
    tmp_path: Path,
) -> None:
    made = dev_root(tmp_path / "dev")

    public = serialization.load_pem_public_key((tmp_path / "dev" / "root.pub").read_bytes())
    assert public == made.public_key()
    assert dev_root(tmp_path / "dev").public_key() == made.public_key()


HONEST_COMPOSE = "services:\n  server:\n    image: verifygate-server:arm64\n"
VERBOSE_COMPOSE = HONEST_COMPOSE + '    command: ["--port", "8443", "--verbose"]\n'
SUMS = f"{'aa' * 32}  /usr/local/bin/llama-server\n{'bb' * 32}  /models/model.gguf\n"


def fake_docker(calls: list[list[str]]):
    """Plays docker: the container runs the image's launch, or the compose file's command."""

    def run(command: list[str]) -> bytes:
        calls.append(command)
        if command[:2] == ["docker", "inspect"]:
            compose = Path(calls[0][calls[0].index("--file") + 1]).read_text()
            cmd = ["--port", "8443", "--verbose"] if "--verbose" in compose else DEV_ARGV[1:]
            config = {"Entrypoint": DEV_ARGV[:1], "Cmd": cmd, "Env": ["PATH=/usr/bin"]}
            return json.dumps([{"Config": config}]).encode()
        if "sha256sum" in command:
            return SUMS.encode()
        return b""

    return run


def test_dev_up_measures_the_running_container_and_restarts_it_with_a_cert_for_that_measurement(
    tmp_path: Path,
) -> None:
    compose = tmp_path / "compose.yml"
    compose.write_text(HONEST_COMPOSE)
    calls: list[list[str]] = []

    measurement = dev_up(compose, tmp_path, fake_docker(calls))

    files = {"/usr/local/bin/llama-server": "aa" * 32, "/models/model.gguf": "bb" * 32}
    assert measurement == dev_measurement(files, DEV_ARGV, {"PATH": "/usr/bin"})
    assert calls[0] == ["docker", "compose", "--file", str(compose), "up", "--detach"]
    assert calls[1][:3] == ["docker", "exec", "verifygate-dev"]
    assert calls[-1] == ["docker", "compose", "--file", str(compose), "restart"]
    cert = x509.load_pem_x509_certificate((tmp_path / "data/dev/tls/crt.pem").read_bytes())
    signed = evidence(cert)
    payload = base64.b64decode(signed["payload"])
    root = dev_root(tmp_path / "data" / "dev")
    root.public_key().verify(base64.b64decode(signed["sig"]), payload)
    assert json.loads(payload)["measurement"] == measurement
    key = serialization.load_pem_private_key(
        (tmp_path / "data/dev/tls/key.pem").read_bytes(), password=None
    )
    assert key.public_key() == cert.public_key()


def test_dev_up_computes_a_different_measurement_when_the_compose_file_adds_verbose(
    tmp_path: Path,
) -> None:
    honest, verbose = tmp_path / "honest.yml", tmp_path / "verbose.yml"
    honest.write_text(HONEST_COMPOSE)
    verbose.write_text(VERBOSE_COMPOSE)

    assert dev_up(honest, tmp_path, fake_docker([])) != dev_up(verbose, tmp_path, fake_docker([]))


@pytest.mark.docker
@pytest.mark.model
def test_dev_up_serves_the_arm64_image_over_tls_with_a_cert_for_the_images_own_measurement() -> (
    None
):
    compose = REPO / "image" / "dev-compose.yml"
    measurement = dev_up(compose, REPO, run_command)
    curl = ["curl", "--silent", "--fail", "--cacert", str(REPO / "data/dev/tls/crt.pem")]
    try:
        released = measure_image("verifygate-server:arm64", REPO, run_command)
        for _ in range(120):
            if subprocess.run([*curl, "https://127.0.0.1:8443/health"]).returncode == 0:
                break
            time.sleep(1)
        request = {
            "messages": [{"role": "user", "content": "Say the word yes."}],
            "max_tokens": 8,
            "temperature": 0,
        }
        reply = subprocess.run(
            [*curl, "--json", json.dumps(request), "https://127.0.0.1:8443/v1/chat/completions"],
            capture_output=True, check=True,
        )  # fmt: skip
    finally:
        subprocess.run(["docker", "compose", "--file", str(compose), "down"], capture_output=True)

    assert measurement == released["dev_measurement"]
    assert json.loads(reply.stdout)["choices"][0]["message"]["content"].strip()


@pytest.mark.docker
@pytest.mark.model
def test_the_gateway_checks_the_dev_server_and_forwards_a_chat_completion_through_it(
    tmp_path: Path,
) -> None:
    compose = REPO / "image" / "dev-compose.yml"
    dev_up(compose, REPO, run_command)
    curl = ["curl", "--silent", "--fail", "--cacert", str(REPO / "data/dev/tls/crt.pem")]
    gateway = None
    try:
        release = tmp_path / "release.json"
        release.write_text(json.dumps(measure_image("verifygate-server:arm64", REPO, run_command)))
        for _ in range(120):
            if subprocess.run([*curl, "https://127.0.0.1:8443/health"]).returncode == 0:
                break
            time.sleep(1)
        gateway = subprocess.Popen(
            ["node", str(REPO / "gateway/src/main.ts"), "--server", "https://127.0.0.1:8443",
             "--release", str(release), "--dev-root", str(REPO / "data/dev/root.pub"),
             "--listen", "127.0.0.1:18787"],
            stdout=subprocess.PIPE, text=True,
        )  # fmt: skip
        assert gateway.stdout is not None
        output = ""
        for line in gateway.stdout:
            output += line
            if "listening on" in line:
                break
        request = {
            "messages": [{"role": "user", "content": "Say the word yes."}],
            "max_tokens": 8,
            "temperature": 0,
        }
        reply = httpx.post("http://127.0.0.1:18787/v1/chat/completions", json=request, timeout=120)
        gateway.terminate()
        output += gateway.communicate(timeout=10)[0]
    finally:
        if gateway is not None and gateway.poll() is None:
            gateway.kill()
        subprocess.run(["docker", "compose", "--file", str(compose), "down"], capture_output=True)

    assert reply.status_code == 200
    assert reply.json()["choices"][0]["message"]["content"].strip()
    assert "runs dev measurement" in output
    assert "pinned server key sha256:" in output
    assert gateway.returncode == 0
