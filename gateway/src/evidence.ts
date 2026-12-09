// Takes the server's TLS cert (DER) and what to check it against: Intel's collateral or a dev root
// key, the TCB policy, the release and a time. Gives back the facts it checked and sha256 of the
// cert's public key, or the reason it refused. No I/O.
import { createHash, createPublicKey, type KeyObject, timingSafeEqual, verify } from "node:crypto";
import { AsnConvert } from "@peculiar/asn1-schema";
import { Certificate } from "@peculiar/asn1-x509";
import { type Collateral, verify as dcapVerify } from "@phala/dcap-qvl";
import type { Release } from "./release.ts";

// The same OID as verifygate/devevidence.py: 2.25 plus UUID 8445b24e-2dd6-4b1b-aaa8-e7e6fe34f53c.
const DEV_EVIDENCE_OID = "2.25.175819980389739814694828628822258414908";
// Gramine 1.9 ra_tls.h, the raw DCAP quote.
// shortcut: reads Gramine's legacy quote OID, which Gramine marks for removal; switch to the TCG DICE tagged evidence when a Gramine release drops it.
export const SGX_QUOTE_OID = "1.2.840.113741.1337.6";
// Statuses no --allow-tcb can accept: the platform is missing fixes Intel has already shipped.
const NEVER_ALLOWED_TCB = ["OutOfDate", "OutOfDateConfigurationNeeded", "Revoked"];
// SGX ATTRIBUTES.FLAGS bit 1. A debug enclave's memory can be read with a debugger.
const DEBUG_FLAG = 0x02;

export type Trust = { collateral?: Collateral; devRoot?: KeyObject };
export type Policy = { allowTcb: string[] };
export type Facts =
  | { kind: "sgx"; mrEnclave: string; tcbStatus: string; advisoryIds: string[] }
  | { kind: "dev"; measurement: string };
export type Evidence =
  | { ok: true; facts: Facts; spkiSha256: string }
  | { ok: false; reason: string };

export function checkEvidence(
  certDer: Buffer,
  trust: Trust,
  policy: Policy,
  release: Release,
  now: Date,
  verifyQuote = dcapVerify,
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
      case SGX_QUOTE_OID: {
        const facts = checkQuote(value, trust, policy, release, now, verifyQuote, spkiSha256);
        return { ok: true, facts, spkiSha256 };
      }
      default: // DEV_EVIDENCE_OID, the only other extension readCert keeps
        return { ok: true, facts: checkDevEvidence(value, trust, release, spkiSha256), spkiSha256 };
    }
  } catch (error) {
    return { ok: false, reason: (error as Error).message };
  }
}

export function readCert(certDer: Buffer): {
  spkiSha256: string;
  evidence: { oid: string; value: Buffer }[];
} {
  let spki: Buffer;
  let certificate: Certificate;
  // Not X509Certificate: it reads PEM first, and a quote carries Intel's PCK chain as PEM text.
  try {
    certificate = AsnConvert.parse(certDer, Certificate);
    const der = Buffer.from(AsnConvert.serialize(certificate.tbsCertificate.subjectPublicKeyInfo));
    // Exported again so the bytes are the ones a TLS socket's peer cert gives for the same key.
    spki = createPublicKey({ key: der, format: "der", type: "spki" }).export({
      type: "spki",
      format: "der",
    });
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

function checkQuote(
  quote: Buffer,
  trust: Trust,
  policy: Policy,
  release: Release,
  now: Date,
  verifyQuote: typeof dcapVerify,
  spkiSha256: string,
): Facts {
  if (release.mode !== "sgx") {
    throw new Error("an SGX quote is refused for a dev release, which names no enclave");
  }
  if (trust.collateral === undefined) {
    throw new Error("an SGX quote needs Intel's collateral to check it");
  }
  // Checks the PCK chain to Intel's root, the QE report, the quote signature, TCB info, QE
  // identity and the CRLs, all at `now`.
  let verified: ReturnType<typeof dcapVerify>;
  try {
    verified = verifyQuote(quote, trust.collateral, now.getTime() / 1000);
  } catch (error) {
    throw new Error(`quote refused: ${(error as Error).message}`);
  }
  const report = verified.report.asSgx();
  if (report === null) {
    throw new Error("quote refused: it is not an SGX enclave quote");
  }
  const { status, advisory_ids: advisoryIds } = verified;
  if (NEVER_ALLOWED_TCB.includes(status)) {
    throw new Error(`TCB status ${status} is never allowed`);
  }
  if (status !== "UpToDate" && !policy.allowTcb.includes(status)) {
    throw new Error(
      `TCB status ${status} is not allowed (advisories ${advisoryIds.join(", ") || "none"})`,
    );
  }
  if (report.attributes[0] & DEBUG_FLAG) {
    throw new Error("the enclave has the debug bit set, so its memory can be read from outside");
  }
  const mrEnclave = Buffer.from(report.mrEnclave).toString("hex");
  if (mrEnclave !== release.mr_enclave) {
    throw new Error(`enclave ${mrEnclave} is not the release's ${release.mr_enclave}`);
  }
  // Gramine's RA-TLS puts sha256 of the cert's SPKI in the first half and zeros in the second.
  const expected = Buffer.concat([Buffer.from(spkiSha256, "hex"), Buffer.alloc(32)]);
  if (!timingSafeEqual(Buffer.from(report.reportData), expected)) {
    throw new Error(`the quote's report data is not sha256 of the cert key ${spkiSha256}`);
  }
  return { kind: "sgx", mrEnclave, tcbStatus: status, advisoryIds };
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
