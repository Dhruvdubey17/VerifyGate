"""Reads an enclave's measurement from the SIGSTRUCT that gramine-sgx-sign writes."""

import hashlib
import struct
from dataclasses import dataclass

# Offsets from the Intel SDM's SIGSTRUCT layout (Table 35-21), the same ones Gramine 1.9 uses.
SIGSTRUCT_SIZE = 1808
MODULUS = slice(128, 512)
ENCLAVE_HASH = slice(960, 992)
ISV_PROD_ID_AND_SVN = slice(1024, 1028)


@dataclass(frozen=True)
class Measurement:
    mr_enclave: str
    mr_signer: str
    isv_prod_id: int
    isv_svn: int


def read_sigstruct(data: bytes) -> Measurement:
    if len(data) != SIGSTRUCT_SIZE:
        raise ValueError(f"a SIGSTRUCT is {SIGSTRUCT_SIZE} bytes, not {len(data)}")
    isv_prod_id, isv_svn = struct.unpack("<HH", data[ISV_PROD_ID_AND_SVN])
    return Measurement(
        mr_enclave=data[ENCLAVE_HASH].hex(),
        mr_signer=hashlib.sha256(data[MODULUS]).hexdigest(),
        isv_prod_id=isv_prod_id,
        isv_svn=isv_svn,
    )
