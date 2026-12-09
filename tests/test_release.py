"""release.json: built from a measurement, written as canonical bytes, refused when malformed."""

import json

from verifygate.measure import Measurement
from verifygate.release import canonical_bytes, make_release

DIGEST = "sha256:" + "d1" * 32
COMMIT = "c0" * 20
MEASUREMENT = Measurement(mr_enclave="3f" * 32, mr_signer="a5" * 32, isv_prod_id=0, isv_svn=0)


def test_canonical_bytes_are_the_same_whatever_the_key_order() -> None:
    release = make_release(MEASUREMENT, DIGEST, COMMIT)
    reordered = dict(reversed(release.items()))

    assert canonical_bytes(reordered) == canonical_bytes(release)
    assert b" " not in canonical_bytes(release)
    assert json.loads(canonical_bytes(release)) == release


def test_an_enclave_measurement_makes_an_amd64_sgx_release() -> None:
    release = make_release(MEASUREMENT, DIGEST, COMMIT)

    assert release["mode"] == "sgx"
    assert release["platform"] == "linux/amd64"
    assert release["mr_enclave"] == "3f" * 32
    assert "dev_measurement" not in release


def test_a_dev_measurement_makes_an_arm64_dev_release() -> None:
    release = make_release("de" * 32, DIGEST, COMMIT)

    assert release["mode"] == "dev"
    assert release["platform"] == "linux/arm64"
    assert release["dev_measurement"] == "de" * 32
    assert "mr_enclave" not in release
