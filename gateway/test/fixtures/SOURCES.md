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
