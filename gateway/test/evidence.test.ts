// The evidence check on certs made here: the real dcap-qvl sample quote at a fixed time, dev evidence
// signed by a test root, and certs with no, both or broken evidence.
import assert from "node:assert/strict";
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
  sign,
  X509Certificate,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { AsnConvert, OctetString } from "@peculiar/asn1-schema";
import {
  AlgorithmIdentifier,
  Certificate,
  Extension,
  Extensions,
  Name,
  SubjectPublicKeyInfo,
  TBSCertificate,
  Validity,
  Version,
} from "@peculiar/asn1-x509";
import { type Collateral, Quote, type VerifiedReport } from "@phala/dcap-qvl";
import { checkEvidence } from "../src/evidence.ts";
import type { Release } from "../src/release.ts";

const DEV_EVIDENCE_OID = "2.25.175819980389739814694828628822258414908";
const SGX_QUOTE_OID = "1.2.840.113741.1337.6";
const ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2";
const NOW = new Date("2026-12-09T12:00:00Z");
const MEASUREMENT = "fb".repeat(32);
const DEV_RELEASE: Release = {
  schema: "verifygate.release/v1",
  mode: "dev",
  dev_measurement: MEASUREMENT,
};
const SGX_RELEASE: Release = {
  schema: "verifygate.release/v1",
  mode: "sgx",
  mr_enclave: "3f".repeat(32),
};
const NO_TCB: { allowTcb: string[] } = { allowTcb: [] };

type KeyPair = { publicKey: KeyObject; privateKey: KeyObject };

function spkiSha256(key: KeyPair): string {
  return createHash("sha256")
    .update(key.publicKey.export({ type: "spki", format: "der" }))
    .digest("hex");
}

// A self-signed P-256 cert with the given extensions, the shape dev_cert and Gramine both make.
function testCert(key: KeyPair, extensions: { oid: string; value: Buffer }[]): Buffer {
  const algorithm = new AlgorithmIdentifier({ algorithm: ECDSA_WITH_SHA256 });
  const tbsCertificate = new TBSCertificate({
    version: Version.v3,
    serialNumber: new Uint8Array([1]).buffer,
    signature: algorithm,
    issuer: new Name(),
    subject: new Name(),
    validity: new Validity({ notBefore: NOW, notAfter: new Date(NOW.getTime() + 86_400_000) }),
    subjectPublicKeyInfo: AsnConvert.parse(
      key.publicKey.export({ type: "spki", format: "der" }),
      SubjectPublicKeyInfo,
    ),
    extensions: new Extensions(
      extensions.map(
        ({ oid, value }) => new Extension({ extnID: oid, extnValue: new OctetString(value) }),
      ),
    ),
  });
  const signature = sign(
    "sha256",
    Buffer.from(AsnConvert.serialize(tbsCertificate)),
    key.privateKey,
  );
  const cert = new Certificate({
    tbsCertificate,
    signatureAlgorithm: algorithm,
    signatureValue: new Uint8Array(signature).buffer,
  });
  return Buffer.from(AsnConvert.serialize(cert));
}

// What dev_cert in verifygate/devevidence.py writes into the extension.
function devEvidence(root: KeyObject, claim: Record<string, unknown>): Buffer {
  const payload = Buffer.from(JSON.stringify(claim));
  const signed = {
    payload: payload.toString("base64"),
    sig: sign(null, payload, root).toString("base64"),
  };
  return Buffer.from(JSON.stringify(signed));
}

const ROOT = generateKeyPairSync("ed25519");
const SERVER = generateKeyPairSync("ec", { namedCurve: "P-256" });

function devCert(claim: Record<string, unknown>, root = ROOT.privateKey): Buffer {
  const value = devEvidence(root, {
    v: 1,
    measurement: MEASUREMENT,
    spki_sha256: spkiSha256(SERVER),
    ...claim,
  });
  return testCert(SERVER, [{ oid: DEV_EVIDENCE_OID, value }]);
}

test("good dev evidence passes and gives back the measurement and the cert key's hash", () => {
  const result = checkEvidence(devCert({}), { devRoot: ROOT.publicKey }, NO_TCB, DEV_RELEASE, NOW);

  assert.deepEqual(result, {
    ok: true,
    facts: { kind: "dev", measurement: MEASUREMENT },
    spkiSha256: spkiSha256(SERVER),
  });
});

test("dev evidence signed by a different root is refused", () => {
  const other = generateKeyPairSync("ed25519").privateKey;
  const cert = devCert({}, other);

  const result = checkEvidence(cert, { devRoot: ROOT.publicKey }, NO_TCB, DEV_RELEASE, NOW);

  assert.deepEqual(result, { ok: false, reason: "dev evidence is not signed by the dev root" });
});

test("dev evidence for a different measurement is refused", () => {
  const cert = devCert({ measurement: "88".repeat(32) });

  const result = checkEvidence(cert, { devRoot: ROOT.publicKey }, NO_TCB, DEV_RELEASE, NOW);

  assert.deepEqual(result, {
    ok: false,
    reason: `dev server ${"88".repeat(32)} is not the release's ${MEASUREMENT}`,
  });
});

test("dev evidence that names a different key than the cert's is refused", () => {
  const otherKey = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const cert = devCert({ spki_sha256: spkiSha256(otherKey) });

  const result = checkEvidence(cert, { devRoot: ROOT.publicKey }, NO_TCB, DEV_RELEASE, NOW);

  assert.deepEqual(result, {
    ok: false,
    reason: `dev evidence is for key ${spkiSha256(otherKey)}, not the cert's ${spkiSha256(SERVER)}`,
  });
});

test("dev evidence against an sgx release is refused", () => {
  const result = checkEvidence(devCert({}), { devRoot: ROOT.publicKey }, NO_TCB, SGX_RELEASE, NOW);

  assert.deepEqual(result, { ok: false, reason: "dev evidence is refused for an sgx release" });
});

test("dev evidence without a dev root to check it is refused", () => {
  const result = checkEvidence(devCert({}), {}, NO_TCB, DEV_RELEASE, NOW);

  assert.deepEqual(result, { ok: false, reason: "dev evidence needs --dev-root to check it" });
});

test("a cert with no evidence is refused", () => {
  const cert = testCert(SERVER, []);

  const result = checkEvidence(cert, { devRoot: ROOT.publicKey }, NO_TCB, DEV_RELEASE, NOW);

  assert.deepEqual(result, {
    ok: false,
    reason: "the cert carries no SGX quote and no dev evidence",
  });
});

test("a cert with both an SGX quote and dev evidence is refused", () => {
  const value = devEvidence(ROOT.privateKey, {
    v: 1,
    measurement: MEASUREMENT,
    spki_sha256: spkiSha256(SERVER),
  });
  const cert = testCert(SERVER, [
    { oid: DEV_EVIDENCE_OID, value },
    { oid: SGX_QUOTE_OID, value: Buffer.alloc(16) },
  ]);

  const result = checkEvidence(cert, { devRoot: ROOT.publicKey }, NO_TCB, DEV_RELEASE, NOW);

  assert.deepEqual(result, {
    ok: false,
    reason: "the cert carries both an SGX quote and dev evidence",
  });
});

test("a cert with garbage in the dev evidence extension is refused", () => {
  const cert = testCert(SERVER, [{ oid: DEV_EVIDENCE_OID, value: Buffer.from("garbage") }]);

  const result = checkEvidence(cert, { devRoot: ROOT.publicKey }, NO_TCB, DEV_RELEASE, NOW);

  assert.equal(result.ok, false);
  assert.match((result as { reason: string }).reason, /^dev evidence is not valid JSON/);
});

test("signed dev evidence whose claim is not version 1 is refused", () => {
  const result = checkEvidence(
    devCert({ v: 2 }),
    { devRoot: ROOT.publicKey },
    NO_TCB,
    DEV_RELEASE,
    NOW,
  );

  assert.deepEqual(result, { ok: false, reason: "dev evidence version 2 is not 1" });
});

test("bytes that are not a cert are refused", () => {
  const result = checkEvidence(
    Buffer.from("not a cert"),
    { devRoot: ROOT.publicKey },
    NO_TCB,
    DEV_RELEASE,
    NOW,
  );

  assert.equal(result.ok, false);
  assert.match((result as { reason: string }).reason, /^the server's cert can't be read/);
});

// dcap-qvl's sample/sgx_quote and its collateral (fixtures/SOURCES.md), valid on this date.
const FIXTURES = new URL("fixtures/", import.meta.url);
const SAMPLE_QUOTE = readFileSync(new URL("sgx_quote", FIXTURES));
const COLLATERAL: Collateral = JSON.parse(
  readFileSync(new URL("sgx_quote_collateral.json", FIXTURES), "utf8"),
);
const VERIFIED_AT = new Date("2025-07-01T00:00:00Z");
const SAMPLE_MR_ENCLAVE = "33d8736db756ed4997e04ba358d27833188f1932ff7b1d156904d3f560452fbb";
const SAMPLE_RELEASE: Release = { ...SGX_RELEASE, mr_enclave: SAMPLE_MR_ENCLAVE };
const SAMPLE_TCB = { allowTcb: ["ConfigurationAndSWHardeningNeeded"] };
// Offsets in a v3 quote: a 48-byte header, then the enclave report.
const ATTRIBUTES_OFFSET = 48 + 48;
const REPORT_DATA_OFFSET = 48 + 320;

function quoteCert(quote: Buffer): Buffer {
  return testCert(SERVER, [{ oid: SGX_QUOTE_OID, value: quote }]);
}

// Stands in for dcap-qvl's verify where a patched quote would fail its signature first.
function passingVerify(status: string) {
  return (quote: Buffer | Uint8Array) =>
    ({ status, advisory_ids: [], report: Quote.parse(quote).report }) as unknown as VerifiedReport;
}

test("the sample quote verifies at the fixed time and its TCB status is refused by default", () => {
  const cert = quoteCert(SAMPLE_QUOTE);

  const result = checkEvidence(
    cert,
    { collateral: COLLATERAL },
    NO_TCB,
    SAMPLE_RELEASE,
    VERIFIED_AT,
  );

  assert.deepEqual(result, {
    ok: false,
    reason:
      "TCB status ConfigurationAndSWHardeningNeeded is not allowed (advisories INTEL-SA-00289, INTEL-SA-00615)",
  });
});

test("with --allow-tcb ConfigurationAndSWHardeningNeeded the sample quote is refused only because its report data is not the cert key", () => {
  const cert = quoteCert(SAMPLE_QUOTE);

  const result = checkEvidence(
    cert,
    { collateral: COLLATERAL },
    SAMPLE_TCB,
    SAMPLE_RELEASE,
    VERIFIED_AT,
  );

  assert.deepEqual(result, {
    ok: false,
    reason: `the quote's report data is not sha256 of the cert key ${spkiSha256(SERVER)}`,
  });
});

test("a quote whose MRENCLAVE is not the release's is refused", () => {
  const cert = quoteCert(SAMPLE_QUOTE);

  const result = checkEvidence(
    cert,
    { collateral: COLLATERAL },
    SAMPLE_TCB,
    SGX_RELEASE,
    VERIFIED_AT,
  );

  assert.deepEqual(result, {
    ok: false,
    reason: `enclave ${SAMPLE_MR_ENCLAVE} is not the release's ${"3f".repeat(32)}`,
  });
});

test("a quote with one byte flipped is refused", () => {
  const flipped = Buffer.from(SAMPLE_QUOTE);
  flipped[REPORT_DATA_OFFSET] ^= 1;

  const result = checkEvidence(
    quoteCert(flipped),
    { collateral: COLLATERAL },
    SAMPLE_TCB,
    SAMPLE_RELEASE,
    VERIFIED_AT,
  );

  assert.deepEqual(result, {
    ok: false,
    reason: "quote refused: ISV enclave report signature is invalid",
  });
});

for (const [when, part] of [
  ["2025-07-19T10:10:00Z", "QE Identity expired"],
  ["2025-07-20T00:00:00Z", "CRL is expired"],
]) {
  test(`collateral checked at ${when}, past its nextUpdate, is refused`, () => {
    const result = checkEvidence(
      quoteCert(SAMPLE_QUOTE),
      { collateral: COLLATERAL },
      SAMPLE_TCB,
      SAMPLE_RELEASE,
      new Date(when),
    );

    assert.deepEqual(result, { ok: false, reason: `quote refused: ${part}` });
  });
}

test("a quote from an enclave with the debug bit set is refused", () => {
  const debug = Buffer.from(SAMPLE_QUOTE);
  debug[ATTRIBUTES_OFFSET] |= 0x02;

  const result = checkEvidence(
    quoteCert(debug),
    { collateral: COLLATERAL },
    NO_TCB,
    SAMPLE_RELEASE,
    VERIFIED_AT,
    passingVerify("UpToDate"),
  );

  assert.deepEqual(result, {
    ok: false,
    reason: "the enclave has the debug bit set, so its memory can be read from outside",
  });
});

test("an OutOfDate TCB is refused even when --allow-tcb names it", () => {
  const result = checkEvidence(
    quoteCert(SAMPLE_QUOTE),
    { collateral: COLLATERAL },
    { allowTcb: ["OutOfDate"] },
    SAMPLE_RELEASE,
    VERIFIED_AT,
    passingVerify("OutOfDate"),
  );

  assert.deepEqual(result, { ok: false, reason: "TCB status OutOfDate is never allowed" });
});

test("a quote whose report data is the cert key passes and gives back what it checked", () => {
  const bound = Buffer.from(SAMPLE_QUOTE);
  Buffer.from(spkiSha256(SERVER), "hex").copy(bound, REPORT_DATA_OFFSET);
  bound.fill(0, REPORT_DATA_OFFSET + 32, REPORT_DATA_OFFSET + 64);

  const result = checkEvidence(
    quoteCert(bound),
    { collateral: COLLATERAL },
    NO_TCB,
    SAMPLE_RELEASE,
    VERIFIED_AT,
    passingVerify("UpToDate"),
  );

  assert.deepEqual(result, {
    ok: true,
    facts: { kind: "sgx", mrEnclave: SAMPLE_MR_ENCLAVE, tcbStatus: "UpToDate", advisoryIds: [] },
    spkiSha256: spkiSha256(SERVER),
  });
});

test("a quote whose report data has the cert key but not 32 zero bytes after it is refused", () => {
  const bound = Buffer.from(SAMPLE_QUOTE);
  Buffer.from(spkiSha256(SERVER), "hex").copy(bound, REPORT_DATA_OFFSET);
  bound.fill(1, REPORT_DATA_OFFSET + 32, REPORT_DATA_OFFSET + 64);

  const result = checkEvidence(
    quoteCert(bound),
    { collateral: COLLATERAL },
    NO_TCB,
    SAMPLE_RELEASE,
    VERIFIED_AT,
    passingVerify("UpToDate"),
  );

  assert.deepEqual(result, {
    ok: false,
    reason: `the quote's report data is not sha256 of the cert key ${spkiSha256(SERVER)}`,
  });
});

test("an SGX quote against a dev release is refused", () => {
  const result = checkEvidence(
    quoteCert(SAMPLE_QUOTE),
    { collateral: COLLATERAL, devRoot: ROOT.publicKey },
    SAMPLE_TCB,
    DEV_RELEASE,
    VERIFIED_AT,
  );

  assert.deepEqual(result, {
    ok: false,
    reason: "an SGX quote is refused for a dev release, which names no enclave",
  });
});

test("an SGX quote without Intel's collateral to check it is refused", () => {
  const result = checkEvidence(
    quoteCert(SAMPLE_QUOTE),
    {},
    SAMPLE_TCB,
    SAMPLE_RELEASE,
    VERIFIED_AT,
  );

  assert.deepEqual(result, {
    ok: false,
    reason: "an SGX quote needs Intel's collateral to check it",
  });
});

test("the quote fixtures are byte for byte what dcap-qvl published", () => {
  const sha256 = (file: string) =>
    createHash("sha256")
      .update(readFileSync(new URL(file, FIXTURES)))
      .digest("hex");

  assert.equal(
    sha256("sgx_quote"),
    "f8b81014b6e443609746822194910f5dc1c92c322fa0584298d1e33e505ca3b5",
  );
  assert.equal(
    sha256("sgx_quote_collateral.json"),
    "bdd694bbe50f3a2a1cfe12f9e2bd83125921107a368edcf10780a5523b8501ce",
  );
});

test("a cert written by the Python dev_cert passes with its dev root", () => {
  const cert = new X509Certificate(readFileSync(new URL("dev_cert.pem", FIXTURES))).raw;
  const devRoot = createPublicKey(readFileSync(new URL("dev_root.pub", FIXTURES)));
  const release: Release = { ...DEV_RELEASE, dev_measurement: "ab".repeat(32) };

  const result = checkEvidence(cert, { devRoot }, NO_TCB, release, NOW);

  assert.equal(result.ok, true, (result as { reason?: string }).reason);
});
