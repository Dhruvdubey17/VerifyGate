"""read_sigstruct against Gramine's own reading of a real SIGSTRUCT, and dev_measurement."""

import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest

from verifygate.measure import Measurement, dev_measurement, read_sigstruct

FIXTURES = Path(__file__).parent / "fixtures"
GRAMINE_IMAGE = (
    "gramineproject/gramine:1.9-noble"
    "@sha256:bdf2d0ef9bd09fa10684e14fbe822236df35708d58a852209c5f235842ecb6d7"
)
# The steps in fixtures/SOURCES.md, with the template on stdin and the results as a tar on stdout.
SIGN_TINY_ENCLAVE = """
set -e
cd /tmp
cat > tiny.manifest.template
gramine-sgx-gen-private-key -q key.pem >&2
gramine-manifest tiny.manifest.template tiny.manifest >&2
gramine-sgx-sign -q --manifest tiny.manifest --output tiny.manifest.sgx --sigfile tiny.sig \\
  --key key.pem >&2
gramine-sgx-sigstruct-view --output-format json tiny.sig > tiny.sigstruct.json
tar -cf - tiny.sig tiny.sigstruct.json
"""


def gramine_view(view_json: str) -> Measurement:
    view = json.loads(view_json)
    return Measurement(
        mr_enclave=view["mr_enclave"],
        mr_signer=view["mr_signer"],
        isv_prod_id=view["isv_prod_id"],
        isv_svn=view["isv_svn"],
    )


def test_the_fields_read_from_a_sigstruct_match_gramines_own_view() -> None:
    sig = (FIXTURES / "tiny.sig").read_bytes()
    expected = gramine_view((FIXTURES / "tiny.sigstruct.json").read_text())

    assert read_sigstruct(sig) == expected


def test_a_sigstruct_one_byte_short_is_refused() -> None:
    sig = (FIXTURES / "tiny.sig").read_bytes()

    with pytest.raises(ValueError, match="is 1808 bytes, not 1807"):
        read_sigstruct(sig[:-1])


@pytest.mark.parametrize("offset", [0, 24], ids=["header", "header2"])
def test_a_sigstruct_with_a_wrong_header_is_refused(offset: int) -> None:
    sig = bytearray((FIXTURES / "tiny.sig").read_bytes())
    sig[offset] ^= 0xFF

    with pytest.raises(ValueError, match="not the SGX constant"):
        read_sigstruct(bytes(sig))


@pytest.mark.gramine
def test_a_freshly_signed_enclave_reads_as_gramine_sees_it_and_matches_the_fixture() -> None:
    signed = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            "--platform",
            "linux/amd64",
            "--entrypoint",
            "/bin/sh",
            GRAMINE_IMAGE,
            "-c",
            SIGN_TINY_ENCLAVE,
        ],
        input=(FIXTURES / "tiny.manifest.template").read_bytes(),
        capture_output=True,
        check=True,
    )
    with tarfile.open(fileobj=io.BytesIO(signed.stdout)) as tar:
        sig = tar.extractfile("tiny.sig").read()
        view = tar.extractfile("tiny.sigstruct.json").read().decode()

    fresh = read_sigstruct(sig)

    assert fresh == gramine_view(view)
    # A new signing key changes MRSIGNER, never MRENCLAVE.
    assert fresh.mr_enclave == read_sigstruct((FIXTURES / "tiny.sig").read_bytes()).mr_enclave


FILES = {"/usr/local/bin/llama-server": "aa" * 32, "/models/model.gguf": "bb" * 32}
ARGV = ["llama-server", "--port", "8443", "-m", "/models/model.gguf"]
ENV = {"PATH": "/usr/bin", "LD_LIBRARY_PATH": "/lib"}


@pytest.mark.parametrize(
    ("files", "argv", "env"),
    [
        ({**FILES, "/models/model.gguf": "cc" * 32}, ARGV, ENV),
        (FILES, [*ARGV, "--verbose"], ENV),
        (FILES, ARGV, {**ENV, "PATH": "/opt/bin"}),
    ],
    ids=["a file hash", "an argument", "an env value"],
)
def test_the_dev_measurement_changes_when_anything_measured_changes(
    files: dict[str, str], argv: list[str], env: dict[str, str]
) -> None:
    assert dev_measurement(files, argv, env) != dev_measurement(FILES, ARGV, ENV)


def test_the_dev_measurement_does_not_depend_on_dict_order() -> None:
    reordered_files = dict(reversed(FILES.items()))
    reordered_env = dict(reversed(ENV.items()))

    assert dev_measurement(reordered_files, ARGV, reordered_env) == dev_measurement(
        FILES, ARGV, ENV
    )
