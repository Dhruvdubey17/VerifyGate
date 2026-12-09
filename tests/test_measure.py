"""read_sigstruct against Gramine's own reading of a real SIGSTRUCT, and dev_measurement."""

import json
from pathlib import Path

import pytest

from verifygate.measure import Measurement, read_sigstruct

FIXTURES = Path(__file__).parent / "fixtures"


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
