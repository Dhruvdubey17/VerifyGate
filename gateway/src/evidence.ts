// Takes the server's TLS cert (DER) and what to check it against: the release, a dev root key, the policy.
// Gives back the facts it checked and sha256 of the cert's public key, or the reason it refused. No I/O.
import { createHash, type KeyObject, verify, X509Certificate } from "node:crypto";
import { AsnConvert } from "@peculiar/asn1-schema";
import { Certificate } from "@peculiar/asn1-x509";
import type { Release } from "./release.ts";

// The same OID as verifygate/devevidence.py: 2.25 plus UUID 8445b24e-2dd6-4b1b-aaa8-e7e6fe34f53c.
const DEV_EVIDENCE_OID = "2.25.175819980389739814694828628822258414908";
// Gramine 1.9 ra_tls.h, the raw DCAP quote.
const SGX_QUOTE_OID = "1.2.840.113741.1337.6";

export type Trust = { devRoot?: KeyObject };
export type Policy = { allowTcb: string[] };
export type Facts = { kind: "dev"; measurement: string };
export type Evidence =
  | { ok: true; facts: Facts; spkiSha256: string }
  | { ok: false; reason: string };

export function checkEvidence(
  certDer: Buffer,
  trust: Trust,
  _policy: Policy,
  release: Release,
  _now: Date,
): Evidence {
  try {
    const { spkiSha256, evidence } = readCert(certDer);
    if (evidence.length === 0) {
      return { ok: false, reason: "the cert carries no SGX quote and no dev evidence" };
    }
    if (evidence.length > 1) {
      return { ok: false, reason: "the cert carries both an SGX quote and dev evidence" };
    }
    const [{ oid, value }] = evidence;
    switch (oid) {
      case DEV_EVIDENCE_OID:
        return { ok: true, facts: checkDevEvidence(value, trust, release, spkiSha256), spkiSha256 };
      default:
        return { ok: false, reason: "SGX quotes are not checked yet" };
    }
  } catch (error) {
    return { ok: false, reason: (error as Error).message };
  }
}

function readCert(certDer: Buffer): {
  spkiSha256: string;
  evidence: { oid: string; value: Buffer }[];
} {
  let spki: Buffer;
  let certificate: Certificate;
  try {
    spki = new X509Certificate(certDer).publicKey.export({ type: "spki", format: "der" });
    certificate = AsnConvert.parse(certDer, Certificate);
  } catch (error) {
    throw new Error(`the server's cert can't be read: ${(error as Error).message}`);
  }
  const evidence = (certificate.tbsCertificate.extensions ?? [])
    .filter(
      (extension) => extension.extnID === DEV_EVIDENCE_OID || extension.extnID === SGX_QUOTE_OID,
    )
    .map((extension) => ({
      oid: extension.extnID,
      value: Buffer.from(extension.extnValue.buffer),
    }));
  return { spkiSha256: createHash("sha256").update(spki).digest("hex"), evidence };
}

function checkDevEvidence(
  value: Buffer,
  trust: Trust,
  release: Release,
  spkiSha256: string,
): Facts {
  // An sgx release promises an enclave; a key the operator holds can't stand in for one.
  if (release.mode !== "dev") {
    throw new Error("dev evidence is refused for an sgx release");
  }
  if (trust.devRoot === undefined) {
    throw new Error("dev evidence needs --dev-root to check it");
  }
  let signed: { payload?: unknown; sig?: unknown };
  try {
    signed = JSON.parse(value.toString("utf8"));
  } catch (error) {
    throw new Error(`dev evidence is not valid JSON: ${(error as Error).message}`);
  }
  if (typeof signed.payload !== "string" || typeof signed.sig !== "string") {
    throw new Error("dev evidence has no payload and sig strings");
  }
  const payload = Buffer.from(signed.payload, "base64");
  if (!verify(null, payload, trust.devRoot, Buffer.from(signed.sig, "base64"))) {
    throw new Error("dev evidence is not signed by the dev root");
  }
  const claim = JSON.parse(payload.toString("utf8"));
  if (claim.v !== 1) {
    throw new Error(`dev evidence version ${claim.v} is not 1`);
  }
  if (claim.measurement !== release.dev_measurement) {
    throw new Error(
      `dev server ${claim.measurement} is not the release's ${release.dev_measurement}`,
    );
  }
  if (claim.spki_sha256 !== spkiSha256) {
    throw new Error(`dev evidence is for key ${claim.spki_sha256}, not the cert's ${spkiSha256}`);
  }
  return { kind: "dev", measurement: claim.measurement };
}
