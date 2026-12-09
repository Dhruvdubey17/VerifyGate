// The evidence check on certs made here: dev evidence signed by a test root, and no or both kinds.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, type KeyObject, sign } from "node:crypto";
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
