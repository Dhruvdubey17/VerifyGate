"""release.json: built from a measurement, written as canonical bytes, refused when malformed."""

import json

import pytest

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


def test_a_dev_release_without_a_dev_measurement_is_refused() -> None:
    release = make_release("de" * 32, DIGEST, COMMIT)
    del release["dev_measurement"]

    with pytest.raises(ValueError, match="missing dev_measurement"):
        canonical_bytes(release)


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("mr_enclave", "3F" * 32, "mr_enclave is not 64 lowercase hex"),
        ("mr_enclave", "3f" * 31, "mr_enclave is not 64 lowercase hex"),
        ("image_digest", "d1" * 32, "image_digest is not sha256:<64 hex>"),
        ("commit", "main", "commit is not 40 lowercase hex"),
        ("isv_svn", 70000, "isv_svn is not a 16-bit number"),
        ("mode", "debug", "mode is not sgx or dev"),
        ("platform", "linux/arm64", "a release in sgx mode is for linux/amd64"),
        ("schema", "verifygate.release/v2", "schema is not verifygate.release/v1"),
        ("model", {"sha256": "00" * 32}, "model is not the pinned model"),
    ],
)
def test_a_release_with_a_malformed_field_is_refused(
    field: str, value: object, reason: str
) -> None:
    release = make_release(MEASUREMENT, DIGEST, COMMIT)
    release[field] = value

    with pytest.raises(ValueError, match=reason):
        canonical_bytes(release)


def test_a_release_with_an_unexpected_field_is_refused() -> None:
    release = make_release(MEASUREMENT, DIGEST, COMMIT)
    release["dev_measurement"] = "de" * 32

    with pytest.raises(ValueError, match="unexpected dev_measurement"):
        canonical_bytes(release)
