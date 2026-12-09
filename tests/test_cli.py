"""The verifygate command, with a fake run function in place of docker."""

import base64
import json
from pathlib import Path

import pytest
from cryptography import x509

from tests.test_devevidence import HONEST_COMPOSE, evidence
from tests.test_devevidence import fake_docker as fake_compose
from tests.test_image import fake_docker
from verifygate.cli import main
from verifygate.release import canonical_bytes


def test_image_measure_writes_the_release_as_canonical_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "release.json"

    main(
        ["image", "measure", "verifygate-server:arm64", "--out", str(out)], fake_docker("arm64", [])
    )

    release = json.loads(out.read_bytes())
    assert release["mode"] == "dev"
    assert out.read_bytes() == canonical_bytes(release)


def test_dev_up_starts_the_repos_dev_compose_file_and_prints_the_measurement_in_dev_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    compose = tmp_path / "image" / "dev-compose.yml"
    compose.parent.mkdir()
    compose.write_text(HONEST_COMPOSE)
    calls: list[list[str]] = []

    main(["dev", "up"], fake_compose(calls))

    assert calls[0][:4] == ["docker", "compose", "--file", str(compose)]
    printed = capsys.readouterr().out
    assert "DEV MODE: no hardware attestation" in printed
    cert = x509.load_pem_x509_certificate((tmp_path / "data/dev/tls/crt.pem").read_bytes())
    assert json.loads(base64.b64decode(evidence(cert)["payload"]))["measurement"] in printed
