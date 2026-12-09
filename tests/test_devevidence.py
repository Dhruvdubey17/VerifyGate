"""Dev evidence: a dev server's TLS cert carries its measurement, signed by the dev root."""

import base64
import hashlib
import json
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from verifygate.devevidence import DEV_EVIDENCE_OID, dev_cert, dev_root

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
