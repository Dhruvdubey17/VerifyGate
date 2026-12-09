"""The verifygate command, with a fake run function in place of docker."""

import json
from pathlib import Path

import pytest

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
