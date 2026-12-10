// The release check on a real public-log bundle (npm provenance for @sigstore/verify@4.1.4).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { TrustedRoot } from "@sigstore/protobuf-specs";
import { getTrustedRoot } from "@sigstore/tuf";
import { readDevRelease, readRelease, verifyBundle } from "../src/release.ts";

const PREDICATE_TYPE = "https://github.com/Dhruvdubey17/VerifyGate/release/v1";
const FIXTURES = new URL("fixtures/", import.meta.url);
const TRUE_IDENTITY =
  "https://github.com/sigstore/sigstore-js/.github/workflows/release.yml@refs/heads/main";
const TRUSTED_ROOT = TrustedRoot.fromJSON(
  JSON.parse(readFileSync(new URL("trusted_root.json", FIXTURES), "utf8")),
);

// What CI signs in M10: an in-toto statement whose predicate is release.json.
function statement(predicateType: string, release: Record<string, unknown>): Buffer {
  return Buffer.from(
    JSON.stringify({
      _type: "https://in-toto.io/Statement/v1",
      subject: [{ name: "verifygate-server", digest: { sha256: "d1".repeat(32) } }],
      predicateType,
      predicate: {
        schema: "verifygate.release/v1",
        mode: "sgx",
        mr_enclave: "3f".repeat(32),
        ...release,
      },
    }),
  );
}

function realBundle() {
  return JSON.parse(readFileSync(new URL("npm-provenance.sigstore.json", FIXTURES), "utf8"));
}

test("the real bundle verifies with its true identity and gives back the statement and log index", () => {
  const { statement, logIndex } = verifyBundle(realBundle(), TRUE_IDENTITY, TRUSTED_ROOT);

  assert.equal(JSON.parse(statement.toString()).predicateType, "https://slsa.dev/provenance/v1");
  assert.equal(logIndex, "4087625962");
});

test("the real bundle also verifies against the trusted root fetched through TUF today", {
  skip: process.env.VERIFYGATE_LIVE !== "1",
}, async () => {
  const cachePath = fileURLToPath(new URL("../../build/tuf-cache", import.meta.url));
  const liveRoot = await getTrustedRoot({ cachePath });

  assert.equal(verifyBundle(realBundle(), TRUE_IDENTITY, liveRoot).logIndex, "4087625962");
});

test("VerifyGate's v0.1.0 bundle verifies with its release workflow's identity and gives back the enclave", () => {
  const bundle = JSON.parse(
    readFileSync(new URL("verifygate-v0.1.0.sigstore.json", FIXTURES), "utf8"),
  );
  const identity =
    "https://github.com/Dhruvdubey17/VerifyGate/.github/workflows/release.yml@refs/tags/v0.1.0";

  const { statement, logIndex } = verifyBundle(bundle, identity, TRUSTED_ROOT);

  assert.equal(logIndex, "4333176691");
  assert.equal(
    readRelease(statement).mr_enclave,
    "e8a17225a5c3b366bfebd65738831e9888fc88ed63309b888c47770160f52724",
  );
});

test("a bundle signed by a different identity is refused", () => {
  const other = "https://github.com/someone/else/.github/workflows/release.yml@refs/heads/main";

  assert.throws(() => verifyBundle(realBundle(), other, TRUSTED_ROOT), /identity/);
});

test("a bundle whose issuer is not the expected one is refused", () => {
  assert.throws(
    () => verifyBundle(realBundle(), TRUE_IDENTITY, TRUSTED_ROOT, "https://gitlab.com"),
    /issuer/,
  );
});

test("a bundle whose payload has one byte changed is refused", () => {
  const bundle = realBundle();
  const payload = Buffer.from(bundle.dsseEnvelope.payload, "base64");
  payload[100] ^= 1;
  bundle.dsseEnvelope.payload = payload.toString("base64");

  assert.throws(() => verifyBundle(bundle, TRUE_IDENTITY, TRUSTED_ROOT), /payload hash mismatch/);
});

test("a bundle with its log entry removed is refused", () => {
  const bundle = realBundle();
  bundle.verificationMaterial.tlogEntries = [];

  assert.throws(() => verifyBundle(bundle, TRUE_IDENTITY, TRUSTED_ROOT), /log/);
});

test("an old-format bundle whose log entry has only a promise of inclusion is refused", () => {
  // Bundle v0.1 needs only the log's signed promise, which the library accepts on its own.
  const bundle = realBundle();
  bundle.mediaType = "application/vnd.dev.sigstore.bundle+json;version=0.1";
  bundle.verificationMaterial.x509CertificateChain = {
    certificates: [bundle.verificationMaterial.certificate],
  };
  delete bundle.verificationMaterial.certificate;
  delete bundle.verificationMaterial.tlogEntries[0].inclusionProof;

  assert.throws(() => verifyBundle(bundle, TRUE_IDENTITY, TRUSTED_ROOT), /inclusion proof/);
});

test("a signed VerifyGate statement gives back its release", () => {
  const release = readRelease(statement(PREDICATE_TYPE, { isv_svn: 0 }));

  assert.equal(release.mr_enclave, "3f".repeat(32));
  assert.equal(release.isv_svn, 0);
});

test("a statement with another predicate type is refused", () => {
  assert.throws(
    () => readRelease(statement("https://slsa.dev/provenance/v1", {})),
    /predicate type https:\/\/slsa.dev\/provenance\/v1 is not VerifyGate's/,
  );
});

test("a statement whose release has another schema is refused", () => {
  assert.throws(
    () => readRelease(statement(PREDICATE_TYPE, { schema: "verifygate.release/v0" })),
    /schema/,
  );
});

test("a signed statement for a dev release is refused", () => {
  assert.throws(() => readRelease(statement(PREDICATE_TYPE, { mode: "dev" })), /mode dev/);
});

const BAD_ENCLAVES: [string, unknown][] = [
  ["in uppercase", "3F".repeat(32)],
  ["one byte short", "3f".repeat(31)],
  ["not hex", `${"3f".repeat(31)}zz`],
  ["a number", 7],
];
for (const [what, mrEnclave] of BAD_ENCLAVES) {
  test(`a statement whose mr_enclave is ${what} is refused`, () => {
    assert.throws(
      () => readRelease(statement(PREDICATE_TYPE, { mr_enclave: mrEnclave })),
      /mr_enclave/,
    );
  });
}

// What `verifygate image measure` writes for the arm64 dev image, cut to the fields checked here.
function devFile(release: Record<string, unknown>): Buffer {
  const fields = { schema: "verifygate.release/v1", mode: "dev", dev_measurement: "fb".repeat(32) };
  return Buffer.from(JSON.stringify({ ...fields, ...release }));
}

test("a dev release file gives back its release", () => {
  assert.equal(readDevRelease(devFile({})).dev_measurement, "fb".repeat(32));
});

test("an unsigned release file that is not mode dev is refused", () => {
  assert.throws(
    () => readDevRelease(devFile({ mode: "sgx" })),
    /release refused: an unsigned release file must be mode dev, not mode sgx/,
  );
});

test("a dev release file with another schema is refused", () => {
  assert.throws(() => readDevRelease(devFile({ schema: "verifygate.release/v0" })), /schema/);
});

test("a dev release file whose dev_measurement is not 64 lowercase hex characters is refused", () => {
  assert.throws(
    () => readDevRelease(devFile({ dev_measurement: "FB".repeat(32) })),
    /release refused: dev_measurement is not 64 lowercase hex characters/,
  );
});

test("a dev release file that is not JSON is refused", () => {
  assert.throws(() => readDevRelease(Buffer.from("mode: dev")), /release refused: /);
});
