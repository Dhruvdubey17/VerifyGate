// Certs for the gateway tests: self-signed P-256 certs with any extensions, and dev evidence signed
// the way verifygate/devevidence.py signs it.
import {
  createHash,
  generateKeyPairSync,
  type KeyObject,
  sign,
  X509Certificate,
} from "node:crypto";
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

export const DEV_EVIDENCE_OID = "2.25.175819980389739814694828628822258414908";
const ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2";
const ISSUED = new Date("2026-12-09T12:00:00Z");

export type KeyPair = { publicKey: KeyObject; privateKey: KeyObject };

export function spkiSha256(key: KeyPair): string {
  return createHash("sha256")
    .update(key.publicKey.export({ type: "spki", format: "der" }))
    .digest("hex");
}

// A self-signed P-256 cert with the given extensions, the shape dev_cert and Gramine both make.
export function testCert(key: KeyPair, extensions: { oid: string; value: Buffer }[]): Buffer {
  const algorithm = new AlgorithmIdentifier({ algorithm: ECDSA_WITH_SHA256 });
  const tbsCertificate = new TBSCertificate({
    version: Version.v3,
    serialNumber: new Uint8Array([1]).buffer,
    signature: algorithm,
    issuer: new Name(),
    subject: new Name(),
    validity: new Validity({
      notBefore: ISSUED,
      notAfter: new Date(ISSUED.getTime() + 86_400_000),
    }),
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
export function devEvidence(root: KeyObject, claim: Record<string, unknown>): Buffer {
  const payload = Buffer.from(JSON.stringify(claim));
  const signed = {
    payload: payload.toString("base64"),
    sig: sign(null, payload, root).toString("base64"),
  };
  return Buffer.from(JSON.stringify(signed));
}

// A fresh key and cert, as PEM for a test TLS server, carrying dev evidence for `measurement`.
export function devServer(
  root: KeyObject,
  measurement: string,
): { key: string; cert: string; spkiSha256: string } {
  const server = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const value = devEvidence(root, { v: 1, measurement, spki_sha256: spkiSha256(server) });
  return {
    key: server.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    // Safe here: the test made this cert, so it holds no PEM text for X509Certificate to misread.
    cert: new X509Certificate(testCert(server, [{ oid: DEV_EVIDENCE_OID, value }])).toString(),
    spkiSha256: spkiSha256(server),
  };
}
