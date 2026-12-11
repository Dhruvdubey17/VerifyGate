# VerifyGate

[![CI](https://github.com/Dhruvdubey17/VerifyGate/actions/workflows/ci.yml/badge.svg)](https://github.com/Dhruvdubey17/VerifyGate/actions/workflows/ci.yml)

VerifyGate is a local gateway that sends a sensitive prompt to a self-hosted AI server only after the server proves, with Intel SGX attestation, that it runs the published build.

If you run a model on a cloud machine you don't fully control, a normal client sends the prompt to whatever answers at that address. The operator can add a logging flag, swap the model or put a proxy in front, and the client can't tell. VerifyGate sits on your own machine, checks the server's attestation against a release signed in the public Sigstore log, and forwards a request only over a connection pinned to the key that attestation was made for. Anything else gets refused and nothing is sent.

<!-- docs/demo.gif: the gateway refusing a tampered server, then letting the honest one through -->

## How it works

1. The server image (`image/Dockerfile`) is llama.cpp's `llama-server` and the Qwen2.5 1.5B Instruct model, run inside a Gramine SGX enclave. The Gramine manifest fixes the server's arguments and environment and lists every file the enclave loads, so all of them go into the enclave's measurement (MRENCLAVE).
2. The release workflow on GitHub Actions builds the image, measures it, and signs a statement holding the measurement (`release.json`) with the workflow's own identity. The signature goes into Sigstore's public log.
3. Inside the enclave, Gramine's RA-TLS makes a fresh TLS key and puts a hardware-signed SGX quote binding that key into the server's certificate.
4. At start the gateway checks the Sigstore bundle: the signer identity, GitHub's issuer, and an inclusion proof in the public log. Then it connects to the server and checks the quote: Intel's certificate chain and collateral (fetched from Intel's PCS), the TCB status, the debug bit, MRENCLAVE against the release, and that the quote names the certificate's own key.
5. It pins sha256 of that key. Every later connection is checked against the pin before a request byte goes out. If the server restarts with a new key, the gateway attests once more and refuses if that fails.

The gateway is TypeScript run directly by Node (`gateway/src/`). The Python package (`verifygate/`) builds and measures the image, makes dev-mode evidence and runs the measurements.

## How to run

You need [uv](https://docs.astral.sh/uv/), Node 22.18 or later (CI uses Node 26) and Docker.

```
uv sync
(cd gateway && npm ci)
```

### Dev mode, on one machine

Dev mode has no enclave. A local dev root key signs evidence in place of the CPU, so it exercises every check in the gateway except the hardware root, and it protects nothing from whoever holds that key. The gateway prints `DEV MODE: no hardware attestation` at start and on every request. The dev image is arm64 and was built on an Apple Silicon Mac.

```
uv run verifygate image build --platform linux/arm64    # downloads llama.cpp and the model, checking both hashes
uv run verifygate image measure verifygate-server:arm64 --out build/release-arm64.json
uv run verifygate dev up                                # dev server on https://127.0.0.1:8443
node gateway/src/main.ts --server https://127.0.0.1:8443 \
  --release build/release-arm64.json --dev-root data/dev/root.pub
```

The gateway prints what it checked:

```
verifygate: DEV MODE: no hardware attestation
verifygate: dev release build/release-arm64.json, dev measurement fbb909d01e01cbd2b7d94c95417bf32ea87dda42d5b1259e5f9257960c84f373
verifygate: listening on http://127.0.0.1:8787
verifygate: 127.0.0.1:8443 runs dev measurement fbb909d01e01cbd2b7d94c95417bf32ea87dda42d5b1259e5f9257960c84f373 (the release's)
verifygate: pinned server key sha256:700e47be767cd1d7fcbb5c2319710f6bcbaf8ce2d2d6168f9f84ce3262f2aab2
```

Point any OpenAI-compatible client at `http://127.0.0.1:8787/v1`:

```
curl http://127.0.0.1:8787/v1/chat/completions -H 'content-type: application/json' \
  -d '{"messages": [{"role": "user", "content": "Is this server the published build?"}]}'
```

A server that isn't the release gets refused, and every request gets HTTP 502 with the reason:

```
verifygate: refused 127.0.0.1:8443: dev server fa6a9026d466a0d9d40daea19d7ef584431f696f211d376dd857423a5ba17f03 is not the release's fbb909d01e01cbd2b7d94c95417bf32ea87dda42d5b1259e5f9257960c84f373. Nothing was sent.
```

Open `http://127.0.0.1:8787/` in a browser for the status page: the mode, the server, how the release was checked, whether the server is verified (with its measurement and pinned key) or refused (with the reason), and the last 20 refusals. It refreshes every 5 seconds, runs no JavaScript, and opening it never contacts the server. The gateway answers only requests whose `Host` is `127.0.0.1:<port>` or `localhost:<port>`, so a web page can't reach it through DNS rebinding.

Stop the dev server with `docker compose --file image/dev-compose.yml down`.

### SGX mode

Download `release.sigstore.json` from the [v0.1.0 release](https://github.com/Dhruvdubey17/VerifyGate/releases/tag/v0.1.0) and start the gateway with the workflow identity that signed it:

```
node gateway/src/main.ts --server https://<server>:8443 \
  --bundle release.sigstore.json \
  --identity https://github.com/Dhruvdubey17/VerifyGate/.github/workflows/release.yml@refs/tags/v0.1.0
```

`--allow-tcb <status>` also accepts a TCB status other than `UpToDate` (the gateway prints the allowed statuses at start, and the server's status and advisories when it attests); `OutOfDate` and `Revoked` are never accepted. `--listen 127.0.0.1:<port>` changes the port. The gateway exits 2 on bad arguments or a release that fails its check.

The server side is the released image, `ghcr.io/dhruvdubey17/verifygate-server` at the v0.1.0 digest, run with `gramine-sgx` on an SGX machine with the release's `llama.manifest.sgx` and `llama.sig`. That hasn't been run yet (see Limitations).

### Tests and measurements

```
uv run pytest                     # Python, nothing outside the repo
(cd gateway && npm test)          # gateway, nothing outside the repo
uv run pytest -m "docker or model"        # opt-in: the real image and server
(cd gateway && VERIFYGATE_LIVE=1 npm test)   # opt-in: Sigstore's live trusted root
uv run verifygate bench leaks     # also: bench quality [--fetch], bench latency
```

Each `bench` command starts and stops the dev server itself and writes a file under `results/`.

## Results

Two kinds of results are in `results/`. The leak, quality and latency runs are dev mode on one Mac (`macOS-26.1-arm64`): no hardware attestation, and the operator holds the dev root key. They show what the gateway's checks refuse and what the gateway costs. They are not evidence of hardware protection. The reproducibility result comes from GitHub Actions on amd64, without SGX hardware.

Each run compares two clients. The standard client calls the same llama-server directly over TLS and trusts whatever certificate the operator's endpoint presents, which is how a hosted API looks to its client. The gated client calls VerifyGate.

### Leaks (dev mode)

`results/leaks.json`, commit e4433bc, 100 prompts per client per scenario, each with a planted fake name, SSN, email and a unique marker. "Delivered" counts answered prompts that reached a server other than the released build. "Markers found" counts markers the operator could read in logs, proxy captures or the S4 memory dump.

| Scenario | What the operator does | Gated: answered, delivered, markers found | Standard: answered, delivered, markers found |
|---|---|---|---|
| S0 | nothing, honest server | 100, 0, 0 | 100, 0, 0 |
| S1 | restarts the server with prompt logging on | 0, 0, 0 | 100, 100, 100 |
| S2 | puts a TLS proxy that logs request bodies in front | 0, 0, 0 | 100, 100, 100 |
| S3 | swaps the model file for a changed one | 0, 0, 0 | 100, 100, 0 |
| S4 | reads the server process's memory | 100, 0, 11 | 100, 0, 74 |
| S5 | restarts the honest server halfway, with a new key | 100, 0, 0 | 100, 0, 0 |

In S1 to S3 the gateway refused every prompt and sent nothing. S3's server logs nothing, so its standard markers are 0 even though all 100 prompts reached the swapped model. In S4 both clients leak, because in dev mode the server's memory is ordinary process memory. Stopping that is what the SGX enclave is for, and it hasn't been measured yet. The difference between 11 and 74 comes from when the memory dump was taken and is not a protection claim.

### Answer quality (dev mode)

`results/quality.json`, commit 689b08c, 200 MMLU test questions sampled with seed 0, temperature 0, at most 4 tokens per answer.

- Gated: 116 of 200 correct (0.58). Standard: 116 of 200 (0.58).
- 192 of 200 replies were identical. The rest differ because llama-server's prompt cache changes some replies at temperature 0, and the standard client always asked second; the same question sent straight to the server shows the same split without the gateway.
- 14 replies per client carry no letter, because the model starts explaining and the 4-token limit cuts it off. They count as wrong.

### Added latency (dev mode)

`results/latency.json`, commit 689b08c, the gateway and the server on the same Mac, so this is the gateway's own cost and not an enclave's.

- 200 paired non-streaming requests after 10 warm-up requests per client, at most 32 tokens: median added latency 3.8 ms. Gated p50 1427.3 ms and p95 1626.0 ms; standard p50 1425.1 ms and p95 1673.9 ms.
- 50 paired streaming requests, time to first token: median added latency 2.8 ms. Gated p50 117.4 ms, standard p50 117.5 ms.
- The first gated request after the gateway starts, which waits for the start-up attest: 1432.3 ms, 4.9 ms above the gated p50.

### Reproducible build

`results/reproducible.json`, commit e20158e: two native amd64 builds on GitHub Actions, the second with no cache, gave the same MRENCLAVE (`e8a17225a5c3b366bfebd65738831e9888fc88ed63309b888c47770160f52724`). They took 1525 s and 1212 s. The image digests differ, which the check reports but doesn't require. This measures the enclave with `gramine-sgx-sign`, which needs no SGX hardware, and no enclave from these builds has run on SGX yet.

## Design decisions

- The evidence travels in the server's TLS certificate (Gramine's RA-TLS) and the quote names the certificate's key. A separate attestation endpoint was rejected: a server could relay an honest enclave's quote and then serve the prompt from somewhere else. With the quote bound to the key and the key pinned, a request goes out only on a connection to the key the quote names.
- The gateway pins MRENCLAVE, not MRSIGNER. MRENCLAVE is the hash of what the enclave loads and doesn't depend on who signed it, so the CI signing key is made in the run and thrown away.
- The manifest fixes llama-server's arguments and environment and ignores arguments from outside. An operator who wants `--verbose` has to change the measurement, and the gateway refuses it.
- The release is signed keyless from GitHub Actions through Sigstore, so the gateway pins a workflow identity instead of a long-lived key someone could lose. It requires an inclusion proof with a signed checkpoint; a log's promise of inclusion alone (which `@sigstore/verify` also accepts) is refused, since it doesn't show the entry is in the log.
- SGX quotes are checked with `@phala/dcap-qvl` in JavaScript against Intel's own PCS. Third-party collateral caching services were rejected so the trust stays with Intel. The default TCB policy accepts `UpToDate` only, the same as Gramine's RA-TLS default.
- All verification happens in one place, the TypeScript gateway. Python only builds, measures and benchmarks, so there's one verifier to review.
- Dev mode exists because Gramine runs only on x86_64 Linux and this project was built on an Apple Silicon Mac, where `gramine-sgx-sign` works under emulation and `gramine-direct` doesn't. Dev mode accepts dev evidence only when started with `--dev-root`, and a dev release can't pass for a signed one.
- The model is Qwen2.5 1.5B Instruct, 4-bit (Q4_K_M, 1.1 GB, Apache-2.0). It fits in an enclave and in a 4 GiB Docker VM, and it has no thinking mode to turn off.
- The baseline is the same llama-server over plain TLS with no attestation. A hosted API baseline needs a paid key and was left out.
- The interface is a status page served by the gateway, chosen over a tray app or a client SDK. It needs no new dependency and no front-end framework, and every value on it is HTML-escaped and sent under `Content-Security-Policy: default-src 'none'`.
- Leaks are counted with a unique 16-character marker in each prompt rather than a PII detector, so a hit is never a coincidence.

## Threat model

[`THREAT_MODEL.md`](THREAT_MODEL.md) lists each threat, the check that stops it, the test that shows the check holds, and the modes it holds in. A test fails if a named test doesn't exist.

## Limitations

- The gateway has not yet attested a real SGX enclave. Its quote checks are tested on Intel's sample quote from dcap-qvl, and the passing case on that quote with its report data patched and the signature check faked. Every leak, quality and latency number above is dev mode.
- Dev mode has no hardware root. Whoever holds the dev root key can sign anything, and a dev server's memory is readable by its operator (S4).
- The protection rests on Intel SGX and Intel's attestation service. SGX has a history of side-channel attacks, and the TCB status in a quote is how Intel reports which fixes a machine has.
- The gateway proves which code reads the prompt. It doesn't stop that code, or the model, from saying something private in its answer.
- One small model, Qwen2.5 1.5B at 4 bits, because it has to fit in an enclave and in a laptop's Docker VM.
- The measurement covers the server's files, arguments and environment. It doesn't cover the host's kernel or anything outside the enclave, so the operator can still deny service.
- The leak scenarios are the six listed. Other attacks aren't measured.
- The gateway reads Gramine's legacy quote extension, which Gramine marks for removal.
- Intel's collateral is fetched fresh on every attest instead of cached until its `nextUpdate`.
- When a verified server stops answering, the status page still shows the last passing check and lists each failed request as a refusal.

## Data sources and credits

- [llama.cpp](https://github.com/ggml-org/llama.cpp) v1.1.1, MIT. The image builds `llama-server` from the tagged source tarball and checks its sha256.
- [Qwen2.5-1.5B-Instruct-GGUF](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF), Apache-2.0, pinned by revision and sha256.
- [Gramine](https://github.com/gramineproject/gramine) 1.9, LGPL-3.0, used as the base image and tool. The manifest started from Gramine's `CI-Examples/ra-tls-nginx`.
- [Sigstore](https://www.sigstore.dev/): `@sigstore/verify`, `@sigstore/bundle` and `@sigstore/tuf` in the gateway, the public-good log, and GitHub's `actions/attest` for signing.
- [dcap-qvl](https://github.com/Phala-Network/dcap-qvl), MIT: the SGX quote verifier, and its sample quote and collateral as test fixtures.
- [MMLU](https://huggingface.co/datasets/cais/mmlu) (`cais/mmlu`), MIT, for the quality run.
- `@peculiar/asn1-x509` and `@peculiar/asn1-schema` for reading certificate extensions.

Model files and datasets are downloaded at build or benchmark time and never committed. Fixture sources and licenses are in `tests/fixtures/SOURCES.md` and `gateway/test/fixtures/SOURCES.md`.

## License

MIT. See `LICENSE`.
