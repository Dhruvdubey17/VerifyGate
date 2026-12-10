# Gateway test fixtures

## npm-provenance.sigstore.json

The SLSA provenance bundle (`https://slsa.dev/provenance/v1`, bundle v0.3, DSSE) that npm
publishes for `@sigstore/verify@4.1.4`, saved on 2026-12-09 from
`https://registry.npmjs.org/-/npm/v1/attestations/@sigstore%2fverify@4.1.4` (the `bundle` field of
the entry with that predicate type, written with two-space indent; the whole response had sha256
`8ebac2405e4bc5c1eb3bc045d3e56735bb5831f34f5a9cc67561004750aac44a`). Signed by
`https://github.com/sigstore/sigstore-js/.github/workflows/release.yml@refs/heads/main` through
`https://token.actions.githubusercontent.com`, public log index 4087625962. sigstore-js is
Apache-2.0.

## trusted_root.json

The Sigstore public-good trusted root, fetched once on 2026-12-09 through TUF from
`https://tuf-repo-cdn.sigstore.dev`, run from `gateway/`:

```
node --input-type=module -e "
import { getTrustedRoot } from '@sigstore/tuf';
import { TrustedRoot } from '@sigstore/protobuf-specs';
import { writeFileSync } from 'node:fs';
const root = await getTrustedRoot({ cachePath: '../build/tuf-cache' });
writeFileSync('test/fixtures/trusted_root.json', JSON.stringify(TrustedRoot.toJSON(root), null, 2) + '\n');
"
```

Sigstore's public data, Apache-2.0. A bundle's certificate and log entry are checked against the
log's own timestamp, so the tests don't depend on today's date.

## sgx_quote and sgx_quote_collateral.json

A real SGX DCAP quote (v3, 4,600 bytes, sha256
`f8b81014b6e443609746822194910f5dc1c92c322fa0584298d1e33e505ca3b5`) and its Intel collateral
(14,050 bytes, sha256 `bdd694bbe50f3a2a1cfe12f9e2bd83125921107a368edcf10780a5523b8501ce`), saved
on 2026-12-09 from dcap-qvl at commit `47ca75bbe2f1055427c712e87e8323743a474a7a`:

```
https://raw.githubusercontent.com/Phala-Network/dcap-qvl/47ca75bbe2f1055427c712e87e8323743a474a7a/sample/sgx_quote
https://raw.githubusercontent.com/Phala-Network/dcap-qvl/47ca75bbe2f1055427c712e87e8323743a474a7a/sample/sgx_quote_collateral.json
```

The dcap-qvl repository is MIT ("Copyright (c) 2026 Phala Network"); the npm package says
Apache-2.0. The tests check the quote at `2025-07-01T00:00:00Z`, inside the collateral's validity:
the QE identity's nextUpdate is `2025-07-19T10:01:18Z` and the PCK CRL's is
`2025-07-19T10:23:18Z`. At that time `@phala/dcap-qvl` 0.7.4 reports TCB status
`ConfigurationAndSWHardeningNeeded` with advisories INTEL-SA-00289 and INTEL-SA-00615, MRENCLAVE
`33d8736db756ed4997e04ba358d27833188f1932ff7b1d156904d3f560452fbb`, and report data
`Hello, world!` followed by zeros, which no key made in a test matches.

## dev_cert.pem and dev_root.pub

A dev evidence cert written by `verifygate/devevidence.py` on 2026-12-09, so the gateway test
reads what the Python side writes. The Ed25519 root was throwaway and its private key wasn't
kept. Run from the repo root:

```
uv run python -c "
from pathlib import Path
from verifygate.devevidence import dev_cert, dev_root
root = dev_root(Path('build/fixture-root'))
_, cert = dev_cert(root, 'ab' * 32)
Path('gateway/test/fixtures/dev_cert.pem').write_bytes(cert)
Path('gateway/test/fixtures/dev_root.pub').write_bytes(Path('build/fixture-root/root.pub').read_bytes())
"
rm -rf build/fixture-root
```

The cert's own validity is one day, which the evidence check doesn't read: the gateway trusts the
signed claim and pins the key, not the cert's dates.

## verifygate-v0.1.0.sigstore.json

VerifyGate's own release bundle (bundle v0.3, DSSE, predicate type
`https://github.com/Dhruvdubey17/VerifyGate/release/v1`), saved on 2026-12-10 from the
`release.sigstore.json` asset of `https://github.com/Dhruvdubey17/VerifyGate/releases/tag/v0.1.0`
(that file had sha256 `7fda4bb5099fc8088bbc8e9fefa7994e7108c346247f0e9cdfc740b807167609`;
saved here with two-space indent). Made by `.github/workflows/release.yml` at commit e20158e, run
48572120178. Signed by `https://github.com/Dhruvdubey17/VerifyGate/.github/workflows/release.yml@refs/tags/v0.1.0`
through `https://token.actions.githubusercontent.com`, public log index 4333176691. Its release has
MRENCLAVE `e8a17225a5c3b366bfebd65738831e9888fc88ed63309b888c47770160f52724`. MIT, like the rest
of this repo.
