# Test fixtures

## tiny.sig, tiny.sigstruct.json

A SIGSTRUCT made on 2026-12-09 by signing `tiny.manifest.template` in the Gramine 1.9 image
`gramineproject/gramine:1.9-noble@sha256:bdf2d0ef9bd09fa10684e14fbe822236df35708d58a852209c5f235842ecb6d7`
(linux/amd64, run under qemu), with a throwaway RSA-3072 key that was not kept:

```
gramine-sgx-gen-private-key -q key.pem
gramine-manifest tiny.manifest.template tiny.manifest
gramine-sgx-sign -q --manifest tiny.manifest --output tiny.manifest.sgx --sigfile tiny.sig --key key.pem
gramine-sgx-sigstruct-view --output-format json tiny.sig > tiny.sigstruct.json
```

`tiny.sigstruct.json` is Gramine's own reading of `tiny.sig`. MRENCLAVE depends only on the
manifest and the measured files, so signing again with a new key gives the same `mr_enclave` and a
different `mr_signer`. `tests/test_measure.py` repeats these steps under the `gramine` marker.
Made here, so no outside license applies.
