"""Reads an enclave's measurement from the SIGSTRUCT that gramine-sgx-sign writes, and computes
dev mode's stand-in for it from a dev server's file hashes, arguments and environment."""

import hashlib
import json
import struct
from dataclasses import dataclass

# Offsets from the Intel SDM's SIGSTRUCT layout (Table 35-21), the same ones Gramine 1.9 uses.
SIGSTRUCT_SIZE = 1808
HEADER = (slice(0, 16), bytes.fromhex("06000000e10000000000010000000000"))
HEADER2 = (slice(24, 40), bytes.fromhex("01010000600000006000000001000000"))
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
    for where, constant in (HEADER, HEADER2):
        if data[where] != constant:
            raise ValueError(f"the header at byte {where.start} is not the SGX constant")
    isv_prod_id, isv_svn = struct.unpack("<HH", data[ISV_PROD_ID_AND_SVN])
    return Measurement(
        mr_enclave=data[ENCLAVE_HASH].hex(),
        mr_signer=hashlib.sha256(data[MODULUS]).hexdigest(),
        isv_prod_id=isv_prod_id,
        isv_svn=isv_svn,
    )


def dev_measurement(files: dict[str, str], argv: list[str], env: dict[str, str]) -> str:
    measured = {"files": files, "argv": argv, "env": env}
    canonical = json.dumps(measured, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()
