"""Dev evidence, dev mode's stand-in for an SGX quote. Takes the dev root key and a dev measurement;
gives back a fresh TLS key and a self-signed cert whose extension carries the signed measurement."""

import base64
import hashlib
import ipaddress
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

# 2.25 plus a UUID's decimal value (ITU-T X.667) names an OID without registering one. The UUID is
# 8445b24e-2dd6-4b1b-aaa8-e7e6fe34f53c, and the gateway reads the same OID.
DEV_EVIDENCE_OID = "2.25.175819980389739814694828628822258414908"
DEV_CERT_NAME = "verifygate-dev"


def dev_root(directory: Path) -> Ed25519PrivateKey:
    path = directory / "root.key"
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 key")
        return key
    key = Ed25519PrivateKey.generate()
    directory.mkdir(parents=True, exist_ok=True)
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    path.touch(mode=0o600)
    path.write_bytes(pem)
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    (directory / "root.pub").write_bytes(public)
    return key


def dev_cert(root_key: Ed25519PrivateKey, measurement: str) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    spki = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    claim = {"v": 1, "measurement": measurement, "spki_sha256": hashlib.sha256(spki).hexdigest()}
    payload = json.dumps(claim, sort_keys=True, separators=(",", ":")).encode()
    signed = {
        "payload": base64.b64encode(payload).decode(),
        "sig": base64.b64encode(root_key.sign(payload)).decode(),
    }
    # The extension's value is the JSON bytes themselves, as Gramine's is the raw quote.
    extension = x509.UnrecognizedExtension(
        x509.ObjectIdentifier(DEV_EVIDENCE_OID),
        json.dumps(signed, sort_keys=True, separators=(",", ":")).encode(),
    )
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, DEV_CERT_NAME)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .add_extension(extension, critical=False)
        # Lets a standard client that trusts this cert reach the dev server at 127.0.0.1.
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return key_pem, cert.public_bytes(serialization.Encoding.PEM)
